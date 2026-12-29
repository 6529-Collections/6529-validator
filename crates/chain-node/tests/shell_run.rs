//! The mempool shell's logic over a stand-in head (shell::run): a list's
//! items reach the two machines, a head drops what its blocks include and
//! brings back what left, own transactions reach own.log before they go
//! out, and a pick passes over what fails in its block.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use chain_node::driver::chain::Gossip;
use chain_node::shell::items::{self, read, wrap, Kind, ListRefused};
use chain_node::shell::port::list_gossip;
use chain_node::shell::run::{AtNext, BlockItems, ListVerdict, Shell};
use chain_node::shell::{Cap, OwnEvent, OwnState, Room, UNSAVED_WORDS};
use chain_node::sm::mempool::{key_epoch, Budget, Cfg, Dropped, Namespace, Rules as MRules, Tx};
use chain_tx::codes::{
    Reject, AUTH_NO_TDH, AUTH_POP, AUTH_VERSION, BAD_SIGNATURE, FAULT_RECORDED, KEY_REVOKED, NONCE, NONCE_WINDOW,
    PENDING_CAP,
};
use chain_tx::consensus::{encode_auth_item, encode_fault_item, AuthKey, Authorization, Evidence};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, keccak256, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids::asset_fake6529;
use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
use chain_tx::rules::Rules;
use chain_tx::testing::Wallet;

/// A transaction's bytes as judged, and the bytes it was judged after.
type JudgedAfter = (Vec<u8>, Vec<Vec<u8>>);

/// The stand-in head: verdicts by bytes, nexts by namespace.
struct Fake {
    slot_ms: u64,
    rules: Rules,
    txs: BTreeMap<Vec<u8>, Tx>,
    nexts: BTreeMap<Namespace, u64>,
    bad: BTreeMap<Vec<u8>, Reject>,
    /// Items that fail in a block, after the ones before them.
    fail_in_block: BTreeSet<Vec<u8>>,
    /// Bytes judged, in order.
    judged: RefCell<Vec<Vec<u8>>>,
    /// Ids the shell said the pools hold, in order.
    held: RefCell<Vec<B32>>,
    /// Each transaction judged, with what it was judged after, in order.
    lowers: RefCell<Vec<JudgedAfter>>,
    /// Transactions that pass only judged after the given bytes, else are
    /// refused with the code: a commit for epoch n + 1 verifies only under
    /// the key commit n names.
    needs: BTreeMap<Vec<u8>, (Vec<u8>, Reject)>,
    off: bool,
}

impl Fake {
    fn new() -> Fake {
        Fake {
            slot_ms: 1_000_000,
            rules: Rules::v1([7; 32]),
            txs: BTreeMap::new(),
            nexts: BTreeMap::new(),
            bad: BTreeMap::new(),
            fail_in_block: BTreeSet::new(),
            judged: RefCell::new(Vec::new()),
            held: RefCell::new(Vec::new()),
            lowers: RefCell::new(Vec::new()),
            needs: BTreeMap::new(),
            off: false,
        }
    }

    fn verdict(&self, bytes: &[u8]) -> Option<Result<(), Reject>> {
        if self.off {
            return None;
        }
        self.judged.borrow_mut().push(bytes.to_vec());
        Some(self.bad.get(bytes).map_or(Ok(()), |r| Err(*r)))
    }
}

impl AtNext for Fake {
    fn slot_ms(&self) -> u64 {
        self.slot_ms
    }
    fn rules(&self) -> &Rules {
        &self.rules
    }
    fn base_fees(&self) -> (u128, u128) {
        (1, 1)
    }
    fn envelope(&self, signed_tx: &[u8]) -> Option<Result<Tx, Reject>> {
        if self.off {
            return None;
        }
        Some(self.txs.get(signed_tx).copied().ok_or(Reject::new(0x0105)))
    }
    fn next_nonce(&self, ns: &Namespace) -> Option<u64> {
        (!self.off).then(|| self.nexts.get(ns).copied().unwrap_or(0))
    }
    fn admit(&self, lower: &[&[u8]], signed_tx: &[u8]) -> Option<Result<(), Reject>> {
        // A gap below is no failure: the nonce is left out.
        self.lowers.borrow_mut().push((signed_tx.to_vec(), lower.iter().map(|l| l.to_vec()).collect()));
        let v = self.verdict(signed_tx)?;
        match self.needs.get(signed_tx) {
            Some((after, r)) if v.is_ok() && !lower.contains(&after.as_slice()) => Some(Err(*r)),
            _ => Some(v),
        }
    }
    fn auth(&self, item: &[u8]) -> Option<Result<(), Reject>> {
        self.verdict(item)
    }
    /// What checks 6 to 10 refuse, a few reads: the `bad` codes of checks
    /// 6 to 10. It isn't a judging, so `judged` doesn't record it.
    fn auth_first(&self, item: &[u8]) -> Option<Result<(), Reject>> {
        use chain_tx::codes::{AUTH_ACCOUNT, AUTH_DAY, AUTH_KEYS, KEY_BARRED, KEY_CHANGED, KEY_NAMED};
        const FIRST: [u16; 8] =
            [AUTH_ACCOUNT, AUTH_VERSION, AUTH_KEYS, AUTH_DAY, AUTH_NO_TDH, KEY_NAMED, KEY_CHANGED, KEY_BARRED];
        if self.off {
            return None;
        }
        Some(match self.bad.get(item) {
            Some(r) if FIRST.contains(&r.code) => Err(*r),
            _ => Ok(()),
        })
    }
    fn fault(&self, item: &[u8]) -> Option<Result<(), Reject>> {
        self.verdict(item)
    }
    fn held(&self, _: Kind, id: &B32, _: &[u8]) {
        self.held.borrow_mut().push(*id);
    }
    fn in_order(&self, auth: &[&[u8]], faults: &[&[u8]], txs: &[&[u8]]) -> Option<[Vec<bool>; 3]> {
        let ok = |l: &[&[u8]]| l.iter().map(|b| !self.fail_in_block.contains(*b)).collect::<Vec<_>>();
        Some([ok(auth), ok(faults), ok(txs)])
    }
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("h15-shell-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("mempool").join("own.log")
}

fn shell(name: &str) -> Shell {
    shell_on(&dir(name))
}

fn shell_on(own_log: &std::path::Path) -> Shell {
    let rules = MRules { nonce_window: 16, hold_ms: 100, hold_random_wait_ms: 0 };
    Shell::open(own_log, Cfg::new([3; 32]), rules, 1, 1).unwrap().0
}

fn ns(n: u8) -> Namespace {
    Namespace { principal: [0; 32], key_id: [n; 32], lane: 0 }
}

/// A stand-in SignedTx of namespace `space` and `nonce`: bytes that open
/// with the SignedTx schema ID, and the envelope the fake gives for them.
fn tx(f: &mut Fake, space: u8, nonce: u64, tip: u128) -> Vec<u8> {
    let bytes = [&0x4001u16.to_be_bytes()[..], &[space], &nonce.to_be_bytes(), &tip.to_be_bytes()].concat();
    let t = Tx {
        tx_id: keccak256(&bytes),
        ns: ns(space),
        nonce,
        max_fee: 1_000_000,
        tip_per_ru: tip,
        bytes: bytes.len() as u32,
        max_work: 100,
        expires_at: u64::MAX,
    };
    f.txs.insert(bytes.clone(), t);
    bytes
}

/// A real SignedTx, a BALANCE_TRANSFER at `nonce`, as the fake admits it
/// in namespace `space`: own.log's nonce is read back from these bytes.
fn signed(f: &mut Fake, space: u8, nonce: u64) -> Vec<u8> {
    let w = Wallet::from_seed(&[b's', space]);
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: asset_fake6529(),
        amount: 1,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&w.address()),
        memo: ZERO32,
    });
    let h = TxHeader {
        rule_version: 1,
        key_type: 1,
        key_id: w.key_id(),
        nonce,
        expires_at: 60_000,
        fee_mode: 3,
        max_fee: 1_000_000,
        max_work: 100,
        tip_per_ru: 5,
        ..TxHeader::default()
    };
    let mut s = SignedTx {
        network_id: [7; 32],
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = s.tx_id().unwrap();
    s.signatures = vec![w.entry(&id)];
    let bytes = s.encode().unwrap();
    let t = Tx {
        tx_id: keccak256(&bytes),
        ns: ns(space),
        nonce,
        max_fee: 1_000_000,
        tip_per_ru: 5,
        bytes: bytes.len() as u32,
        max_work: 100,
        expires_at: u64::MAX,
    };
    f.txs.insert(bytes.clone(), t);
    bytes
}

/// An AUTH item naming `n` keys: each a PoP check the item costs.
fn auth_keys(wallet: u8, version: u64, n: u8) -> Vec<u8> {
    let keys = (0..n).map(|i| AuthKey { pubkey: [i; 48], share: 1, pop: [i; 96] }).collect();
    let a = Authorization { keys, ..chain_tx::consensus::decode_auth_item(&auth(wallet, version)).unwrap() };
    encode_auth_item(&a).unwrap()
}

fn auth(wallet: u8, version: u64) -> Vec<u8> {
    let a = Authorization {
        wallet: [wallet; 20],
        principal: [0; 32],
        auth_version: version,
        ref_block_number: 1,
        ref_block_hash: [0; 32],
        machine_group: [0; 32],
        keys: vec![],
        limited_key: None,
        wallet_signature: [0; 65],
    };
    encode_auth_item(&a).unwrap()
}

fn fault(n: u8) -> Vec<u8> {
    encode_fault_item(&Evidence::Proposals { a: vec![n; 8], b: vec![n, 1] }).unwrap()
}

fn list(parts: &[Vec<u8>]) -> Vec<u8> {
    items::write(&parts.iter().map(|p| p.as_slice()).collect::<Vec<_>>())
}

/// Every item of the shell's published lists, whole.
fn published(s: &mut Shell) -> Vec<Vec<u8>> {
    s.take_lists()
        .iter()
        .flat_map(|l| read(l).unwrap().into_iter().map(|i| i.block_item.to_vec()).collect::<Vec<_>>())
        .collect()
}

fn room() -> Room {
    Room {
        auth: Cap { items: 8, bytes: 6_144 },
        faults: Cap { items: 4, bytes: 4_096 },
        consensus_bytes: 1 << 20,
        txs: Budget { items: 1_024, bytes: 1 << 20, ru: u64::MAX },
    }
}

/// P61 "Private groups" (6.5): a group's epoch key's commit is judged after
/// every proposal of its group the mempool holds, in index order, since
/// they share the group's day cap; a proposal after the lower indices held
/// in its own slots (the shell's `lower`).
#[test]
fn a_groups_commit_is_judged_after_its_held_proposals() {
    let mut f = Fake::new();
    let mut s = shell("key-epoch");
    let g = [0x47; 32];
    let (c, p) = (key_epoch::commits(&g), key_epoch::proposals(&g));
    f.nexts.insert(c, 3);
    f.nexts.insert(p, key_epoch::proposal_slot(3, 0));
    let p0 = epoch_entry(&mut f, p, key_epoch::proposal_slot(3, 0), 1);
    let p1 = epoch_entry(&mut f, p, key_epoch::proposal_slot(3, 1), 2);
    let commit = epoch_entry(&mut f, c, 3, 3);
    assert_eq!(s.list(&f, [9; 32], true, &list(&[p0.clone(), p1.clone()]), 10), ListVerdict::Accept);
    assert_eq!(s.list(&f, [9; 32], true, &list(std::slice::from_ref(&commit)), 11), ListVerdict::Accept);
    assert_eq!(s.mempool().len(), 3);
    let lowers = f.lowers.borrow();
    let after = |b: &[u8]| lowers.iter().rev().find(|(x, _)| x.as_slice() == b).map(|(_, l)| l.clone());
    assert_eq!(after(&p0), Some(vec![]));
    assert_eq!(after(&p1), Some(vec![p0.clone()]));
    assert_eq!(after(&commit), Some(vec![p0, p1]));
}

/// P61 "Private groups" (6.5): a group's commit is judged after its held
/// proposals and never after a held commit, so a commit for epoch n + 1,
/// which verifies only under the key commit n names, is refused at entry
/// (0x0206) while commit n is only held, and taken once a head includes
/// commit n. Commit n itself is still judged after the held proposal.
#[test]
fn a_commit_for_the_next_epoch_waits_for_this_epochs_commit_in_a_head() {
    let mut f = Fake::new();
    let mut s = shell("key-epoch-next");
    let g = [0x47; 32];
    let (c, p) = (key_epoch::commits(&g), key_epoch::proposals(&g));
    f.nexts.insert(c, 3);
    f.nexts.insert(p, key_epoch::proposal_slot(3, 0));
    let p0 = epoch_entry(&mut f, p, key_epoch::proposal_slot(3, 0), 1);
    let (c3, c4) = (epoch_entry(&mut f, c, 3, 3), epoch_entry(&mut f, c, 4, 4));
    let other_key = Reject::header(KEY_REVOKED, 4);
    f.needs.insert(c4.clone(), (c3.clone(), other_key));
    assert_eq!(s.list(&f, [9; 32], true, &list(&[p0.clone(), c3.clone()]), 10), ListVerdict::Accept);
    assert_eq!(s.mempool().len(), 2);
    assert_eq!(s.add_own(&f, 11, &c4).unwrap_err().reject, other_key, "judged against the head's epoch 3");
    {
        let lowers = f.lowers.borrow();
        let after = |b: &[u8]| lowers.iter().rev().find(|(x, _)| x.as_slice() == b).map(|(_, l)| l.clone());
        assert_eq!(after(&c3), Some(vec![p0.clone()]), "commit 3 after the held proposal");
        assert_eq!(after(&c4), Some(vec![p0.clone()]), "commit 4 after the held proposal, never commit 3");
    }
    assert_eq!(s.mempool().len(), 2);
    // A head includes proposal 0 and commit 3: the group is at epoch 4,
    // its key the one commit 3 names.
    f.nexts.insert(c, 4);
    f.nexts.insert(p, key_epoch::proposal_slot(4, 0));
    f.needs.clear();
    let b = BlockItems { root: [5; 32], slot: 33, txs: vec![p0, c3], ..BlockItems::default() };
    s.head(&f, &[b], &[], 20);
    assert!(s.mempool().is_empty());
    s.add_own(&f, 21, &c4).unwrap();
    assert_eq!(s.mempool().len(), 1);
}

/// A stand-in key-epoch entry of slot namespace `ns` at `nonce`, as the
/// fake admits it.
fn epoch_entry(f: &mut Fake, ns: Namespace, nonce: u64, tag: u8) -> Vec<u8> {
    let bytes = [&0x4001u16.to_be_bytes()[..], &[0xe0, tag], &nonce.to_be_bytes()].concat();
    let t = Tx {
        tx_id: keccak256(&bytes),
        ns,
        nonce,
        max_fee: 1_000_000,
        tip_per_ru: 0,
        bytes: bytes.len() as u32,
        max_work: 100,
        expires_at: u64::MAX,
    };
    f.txs.insert(bytes.clone(), t);
    bytes
}

/// rc.20: a list of transactions that brought every one, each held anew
/// and all held after it, is Accept, so gossipsub forwards it whole, and
/// none of it goes out in the shell's own lists, which would send it twice,
/// or, for one item, as the same bytes gossipsub refuses as a duplicate.
/// Before, every list was Ignore and a transaction alone in its list
/// stopped at the first node (the stuck transfers of 16 Nov).
#[test]
fn a_list_that_brought_every_item_is_accept_and_goes_on_whole() {
    let mut f = Fake::new();
    let mut s = shell("list");
    let (t, u) = (tx(&mut f, 1, 0, 5), tx(&mut f, 2, 0, 5));
    assert_eq!(s.list(&f, [9; 32], true, &list(&[t, u]), 10), ListVerdict::Accept);
    assert_eq!(s.mempool().len(), 2);
    assert!(published(&mut s).is_empty(), "the list carries them on");
    // One transfer alone, from a peer that called in: Accept.
    let v = tx(&mut f, 3, 0, 5);
    assert_eq!(s.list(&f, [8; 32], false, &list(std::slice::from_ref(&v)), 12), ListVerdict::Accept);
    assert_eq!(s.mempool().len(), 3);
    assert!(published(&mut s).is_empty());
    assert_eq!(s.counts().lists_accepted, 2);
}

/// rc.20 forwards transaction lists only: a list with an AUTH or FAULTS
/// item is Ignore, however new its items, and they go out in the own lists
/// as in rc.19. A transaction list beside it is Accept.
#[test]
fn rc20_forwards_transaction_lists_only() {
    let mut f = Fake::new();
    let mut s = shell("txs-only");
    let (t, a, x, u) = (tx(&mut f, 1, 0, 5), auth(1, 3), fault(1), tx(&mut f, 2, 0, 5));
    assert_eq!(s.list(&f, [9; 32], true, &list(&[wrap(Kind::Auth, &a)]), 10), ListVerdict::Ignore);
    assert_eq!(s.list(&f, [9; 32], true, &list(&[wrap(Kind::Fault(2), &x)]), 11), ListVerdict::Ignore);
    assert_eq!(s.list(&f, [9; 32], true, &list(&[t.clone(), wrap(Kind::Auth, &auth(2, 3))]), 12), ListVerdict::Ignore);
    assert_eq!(s.pools().len(), 3);
    let out = published(&mut s);
    assert!(out.contains(&a) && out.contains(&x) && out.contains(&t), "{out:?}");
    assert_eq!(s.list(&f, [9; 32], true, &list(std::slice::from_ref(&u)), 13), ListVerdict::Accept);
    assert_eq!(list_gossip(ListVerdict::Accept), Gossip::Accept);
    assert_eq!(list_gossip(ListVerdict::Ignore), Gossip::Ignore);
}

/// A list that only wraps again what the shell holds is Ignore, so no peer
/// can make every node forward re-wrapped copies: held items in another
/// order or company, or one item twice. A list of no items is Ignore too.
#[test]
fn a_list_of_copies_is_ignore_and_sends_nothing_again() {
    let mut f = Fake::new();
    let mut s = shell("copies");
    let (t, w) = (tx(&mut f, 1, 0, 5), tx(&mut f, 4, 0, 5));
    assert_eq!(s.list(&f, [9; 32], true, &list(&[t.clone(), w.clone()]), 10), ListVerdict::Accept);
    for l in [list(&[w.clone(), t.clone()]), list(std::slice::from_ref(&t)), list(&[t.clone(), t.clone()])] {
        assert_eq!(s.list(&f, [8; 32], true, &l, 11), ListVerdict::Ignore);
    }
    // A held item beside a new one: Ignore, and the new one goes out alone.
    let u = tx(&mut f, 2, 0, 5);
    assert_eq!(s.list(&f, [8; 32], true, &list(&[t, u.clone()]), 12), ListVerdict::Ignore);
    // A new item twice: Ignore, and it goes out once.
    let v = tx(&mut f, 3, 0, 5);
    assert_eq!(s.list(&f, [8; 32], true, &list(&[v.clone(), v.clone()]), 13), ListVerdict::Ignore);
    assert_eq!(published(&mut s), vec![u, v]);
    assert_eq!(s.list(&f, [8; 32], true, &list(&[]), 14), ListVerdict::Ignore);
    assert_eq!(s.counts().lists_accepted, 1);
}

/// A list with an item the machines don't hold after it is Ignore, never
/// forwarded: what it brought goes out once, in the shell's own lists.
#[test]
fn a_list_not_held_whole_is_ignore_and_what_it_brought_goes_out_once() {
    let mut f = Fake::new();
    let mut s = shell("list-part");
    let (t, a, b, x) = (tx(&mut f, 1, 0, 5), auth(1, 3), auth(2, 3), fault(1));
    f.bad.insert(b.clone(), Reject::field(AUTH_NO_TDH, 2, 0));
    let l = list(&[t.clone(), wrap(Kind::Auth, &a), wrap(Kind::Auth, &b), wrap(Kind::Fault(2), &x)]);
    assert_eq!(s.list(&f, [9; 32], true, &l, 10), ListVerdict::Ignore);
    assert_eq!((s.mempool().len(), s.pools().len()), (1, 2));
    let out = published(&mut s);
    assert_eq!(out.len(), 3);
    // A pool item goes out wrapped; the read gives its block item.
    assert!(out.contains(&t) && out.contains(&a) && out.contains(&x));
    // The same list again: copies, nothing goes out.
    assert_eq!(s.list(&f, [8; 32], true, &l, 11), ListVerdict::Ignore);
    assert!(published(&mut s).is_empty());
    // A transaction the head can't judge now isn't held: Ignore.
    let u = tx(&mut f, 2, 0, 5);
    f.off = true;
    assert_eq!(s.list(&f, [8; 32], true, &list(&[u]), 12), ListVerdict::Ignore);
    assert_eq!(s.mempool().len(), 1);
}

/// What came before an Accept list stays in the own lists; only what the
/// list brought leaves them.
#[test]
fn an_accept_list_leaves_out_only_what_it_brought() {
    let mut f = Fake::new();
    let mut s = shell("list-mark");
    let (t, b, u) = (tx(&mut f, 1, 0, 5), auth(2, 3), tx(&mut f, 2, 0, 5));
    f.bad.insert(b.clone(), Reject::field(AUTH_NO_TDH, 2, 0));
    assert_eq!(s.list(&f, [9; 32], true, &list(&[t.clone(), wrap(Kind::Auth, &b)]), 10), ListVerdict::Ignore);
    assert_eq!(s.list(&f, [9; 32], true, &list(&[u]), 11), ListVerdict::Accept);
    assert_eq!(published(&mut s), vec![t]);
}

/// What an Accept list leaves out of the own lists is what it brought, not
/// what its pass took before it: an AUTH item put off to this pass, taken
/// at its start, still goes out.
#[test]
fn an_accept_list_leaves_in_what_its_pass_took_before_it() {
    let mut f = Fake::new();
    let mut s = shell("mark-waiting");
    for p in 1..=4u8 {
        meet(&mut s, &mut f, p, 0);
    }
    for p in 1..=4u8 {
        s.list(&f, [p; 32], true, &list(&[keyed(p)]), 30_000);
    }
    assert_eq!(s.waiting(), 1);
    let _ = published(&mut s);
    let t = tx(&mut f, 1, 0, 5);
    assert_eq!(s.list(&f, [9; 32], true, &list(&[t]), 30_001), ListVerdict::Accept);
    assert_eq!(published(&mut s), vec![auth_keys(4, 1, 16)]);
}

/// A later item can drop an earlier one of its list: here a later
/// authVersion of the same account. Both were taken anew, but the first
/// isn't held after the list, so it is Ignore, and the own lists carry only
/// the item held.
#[test]
fn a_list_whose_later_item_drops_an_earlier_one_is_ignore() {
    let f = Fake::new();
    let mut s = shell("list-drops");
    let (v3, v4) = (auth(1, 3), auth(1, 4));
    let l = list(&[wrap(Kind::Auth, &v3), wrap(Kind::Auth, &v4)]);
    assert_eq!(s.list(&f, [9; 32], true, &l, 10), ListVerdict::Ignore);
    assert_eq!(s.held_auth_ids().into_iter().collect::<Vec<_>>(), vec![keccak256(&wrap(Kind::Auth, &v4))]);
    assert_eq!(published(&mut s), vec![v4]);
}

/// An own list goes out only with what is held when it is taken: a
/// transaction dropped since stays out.
#[test]
fn the_own_lists_carry_only_what_is_held_when_taken() {
    let mut f = Fake::new();
    let mut s = shell("own-held");
    let (t, u) = (tx(&mut f, 1, 0, 5), tx(&mut f, 2, 0, 5));
    s.add_own(&f, 10, &t).unwrap();
    s.add_own(&f, 10, &u).unwrap();
    // A head where t's namespace moved past its nonce: t leaves.
    f.nexts.insert(ns(1), 1);
    s.head(&f, &[], &[], 20);
    assert_eq!(s.mempool().len(), 1);
    assert_eq!(published(&mut s), vec![u]);
}

/// The node's own items are brought by the first received list that
/// carries them, as on a node that sees them first, so a home's verdict
/// doesn't show whose they are: its own list back on its other host is
/// Accept, and so is another list that carries one first beside a new
/// item. After that each is a copy, as anywhere.
#[test]
fn the_nodes_own_items_are_brought_by_the_first_list_that_carries_them() {
    let mut f = Fake::new();
    let mut s = shell("own-back");
    let (t, u, v, w) = (tx(&mut f, 1, 0, 5), tx(&mut f, 2, 0, 5), tx(&mut f, 3, 0, 5), tx(&mut f, 4, 0, 5));
    s.add_own(&f, 10, &t).unwrap();
    s.add_own(&f, 10, &u).unwrap();
    let mine = s.take_lists();
    assert_eq!(mine, vec![list(&[t.clone(), u.clone()])]);
    s.add_own(&f, 11, &v).unwrap();
    assert_eq!(s.take_lists(), vec![list(std::slice::from_ref(&v))]);
    // Its own list back: Accept, as anywhere the first time.
    assert_eq!(s.list(&f, [9; 32], false, &mine[0], 20), ListVerdict::Accept);
    // v first in a list beside a new item: Accept, as on a node that
    // hadn't seen v.
    assert_eq!(s.list(&f, [9; 32], false, &list(&[w, v.clone()]), 21), ListVerdict::Accept);
    // Each a copy now.
    assert_eq!(s.list(&f, [9; 32], false, &list(&[u, t]), 22), ListVerdict::Ignore);
    assert_eq!(s.list(&f, [9; 32], false, &list(&[v]), 23), ListVerdict::Ignore);
    assert!(published(&mut s).is_empty());
    // An own pool item back: Ignore, as an AUTH list is anywhere in rc.20.
    let a = auth(7, 1);
    s.add_own(&f, 24, &wrap(Kind::Auth, &a)).unwrap();
    assert_eq!(published(&mut s), vec![a.clone()]);
    let l = list(&[wrap(Kind::Auth, &a)]);
    assert_eq!(s.list(&f, [9; 32], false, &l, 25), ListVerdict::Ignore);
}

/// rc.20: the node's own transactions still held go out again, each alone,
/// every `OWN_AGAIN_MS` until a block holds them: a send that reached no
/// peer left one nowhere but here. A peer's transaction never does.
#[test]
fn own_transactions_go_out_again_until_a_block_holds_them() {
    use chain_node::shell::run::OWN_AGAIN_MS;
    let mut f = Fake::new();
    let mut s = shell("own-again");
    let (t, u, v) = (tx(&mut f, 1, 0, 5), tx(&mut f, 2, 0, 5), tx(&mut f, 3, 0, 5));
    s.add_own(&f, 10, &t).unwrap();
    s.add_own(&f, 10, &u).unwrap();
    assert_eq!(s.list(&f, [9; 32], true, &list(&[v]), 11), ListVerdict::Accept);
    assert_eq!(s.take_lists(), vec![list(&[t.clone(), u.clone()])]);
    assert!(s.take_own_again(10 + OWN_AGAIN_MS - 1).is_empty());
    let mut due = s.take_own_again(10 + OWN_AGAIN_MS);
    due.sort();
    let mut want = vec![vec![t], vec![u.clone()]];
    want.sort();
    assert_eq!(due, want);
    assert!(s.take_own_again(10 + OWN_AGAIN_MS + 1).is_empty(), "not again before its time");
    // A block holds t: its namespace's next passed its nonce. Only u again.
    f.nexts.insert(ns(1), 1);
    s.head(&f, &[], &[], 20);
    assert_eq!(s.take_own_again(10 + 2 * OWN_AGAIN_MS), vec![vec![u]]);
}

/// rc.20: a list this node took first is offered again [`AGAIN_MS`] later,
/// exactly as it came, while every item of it is still held: the network
/// may not have carried it on (a verdict too late, no ticket). A list of
/// copies isn't, and one with an item gone since is let go.
#[test]
fn a_list_taken_first_is_offered_again_as_it_came_while_held() {
    use chain_node::shell::run::AGAIN_MS;
    let mut f = Fake::new();
    let mut s = shell("again");
    let (t, u, v, w) = (tx(&mut f, 1, 0, 5), tx(&mut f, 2, 0, 5), tx(&mut f, 3, 0, 5), tx(&mut f, 4, 0, 5));
    let first = list(&[t.clone(), w]);
    assert_eq!(s.list(&f, [9; 32], true, &first, 10), ListVerdict::Accept);
    // An AUTH list isn't forwarded in rc.20, nor offered again.
    assert_eq!(s.list(&f, [9; 32], true, &list(&[wrap(Kind::Auth, &auth(1, 3))]), 15), ListVerdict::Ignore);
    let late = list(std::slice::from_ref(&u));
    assert_eq!(s.list_from(&f, [9; 32], true, &late, 20, false), ListVerdict::Ignore);
    assert_eq!(s.list(&f, [9; 32], true, &list(&[t]), 25), ListVerdict::Ignore);
    assert_eq!(s.list(&f, [9; 32], true, &list(std::slice::from_ref(&v)), 30), ListVerdict::Accept);
    assert!(s.take_again(10 + AGAIN_MS - 1).is_empty());
    let again: Vec<Vec<u8>> = s.take_again(20 + AGAIN_MS).iter().map(|g| items::write_group(g)).collect();
    assert_eq!(again, vec![first, late]);
    // A block holds v: its namespace's next passed its nonce. Let go.
    f.nexts.insert(ns(3), 1);
    s.head(&f, &[], &[], 40);
    assert!(s.take_again(30 + AGAIN_MS).is_empty());
}

/// A list the network can no longer forward (it came past its verdict
/// time, with no ticket) is Ignore, and what it brought goes to the own
/// lists, which carry it on when packed into other bytes.
#[test]
fn a_list_the_network_cant_forward_is_ignore_and_its_items_go_out() {
    let mut f = Fake::new();
    let mut s = shell("list-late");
    let t = tx(&mut f, 1, 0, 5);
    assert_eq!(s.list_from(&f, [9; 32], true, &list(std::slice::from_ref(&t)), 10, false), ListVerdict::Ignore);
    assert_eq!(published(&mut s), vec![t]);
}

/// P61 6.5: a transfer whose first copy came from a peer that dialed in is
/// held with no clock. The network's hold copy, the same list from a peer
/// this node dialed, handed on chosen and with no ticket, starts the clock
/// then. It is Ignore, sends nothing out again, and a later one moves the
/// clock no later. (w12, 23 Nov: no such copy ever reached the pool, so a
/// node that only dialed out had its transactions held with no clock by
/// every validator, and they expired.)
#[test]
fn a_hold_copy_starts_the_clock_of_a_transfer_that_came_in_first() {
    let mut f = Fake::new();
    let mut s = shell("hold-copy");
    let t = tx(&mut f, 1, 0, 5);
    let id = keccak256(&t);
    let l = list(std::slice::from_ref(&t));
    assert_eq!(s.list(&f, [8; 32], false, &l, 10), ListVerdict::Accept, "the first copy goes on whole");
    assert_eq!(s.mempool().eligible_at(&id), None, "no clock from a peer that dialed in");
    assert_eq!(s.list_from(&f, [9; 32], true, &l, 50, false), ListVerdict::Ignore);
    assert_eq!(s.mempool().eligible_at(&id), Some(50 + 100), "holdMs from the hold copy");
    assert_eq!(s.list_from(&f, [7; 32], true, &l, 70, false), ListVerdict::Ignore);
    assert_eq!(s.mempool().eligible_at(&id), Some(150), "a later chosen copy moves nothing");
    assert!(published(&mut s).is_empty(), "nothing goes out again");
    assert_eq!((s.mempool().len(), s.counts().lists_accepted), (1, 1));
}

/// A FAULTS item whose fault the pools hold under another item is taken
/// unjudged and not held, so its list is Ignore and never forwarded.
#[test]
fn a_list_with_a_fault_held_under_another_item_is_ignore() {
    let f = Fake::new();
    let mut s = shell("fault-twin");
    let held = encode_fault_item(&Evidence::Proposals { a: vec![1; 8], b: vec![1, 1] }).unwrap();
    let twin = encode_fault_item(&Evidence::Proposals { a: vec![1, 1], b: vec![1; 8] }).unwrap();
    assert_ne!(held, twin);
    assert_eq!(s.list(&f, [1; 32], true, &list(&[wrap(Kind::Fault(2), &held)]), 10), ListVerdict::Ignore);
    let judged = f.judged.borrow().len();
    assert_eq!(s.list(&f, [2; 32], true, &list(&[wrap(Kind::Fault(2), &twin)]), 20), ListVerdict::Ignore);
    assert_eq!(f.judged.borrow().len(), judged, "taken unjudged");
    assert_eq!((s.pools().len(), s.counts().items_refused), (1, 0));
    assert_eq!(published(&mut s), vec![held], "the held one alone, in the own lists");
}

#[test]
fn a_list_6_5_refuses_is_refused_whole_and_nothing_is_taken() {
    let mut f = Fake::new();
    let mut s = shell("refuse-list");
    let t = tx(&mut f, 1, 0, 5);
    let staged = wrap(Kind::Fault(3), &[0, 3, 1, 2]);
    let l = list(&[t, staged]);
    assert_eq!(s.list(&f, [9; 32], true, &l, 10), ListVerdict::Reject(ListRefused::FaultKind(1)));
    assert!(s.mempool().is_empty() && s.pools().is_empty());
    assert_eq!(s.counts().lists_refused, 1);
}

#[test]
fn an_item_that_fails_is_refused_and_the_rest_of_its_list_taken() {
    let mut f = Fake::new();
    let mut s = shell("item-fails");
    let (a, b) = (auth(1, 3), auth(2, 3));
    f.bad.insert(a.clone(), Reject::field(AUTH_NO_TDH, 2, 0));
    s.list(&f, [9; 32], false, &list(&[wrap(Kind::Auth, &a), wrap(Kind::Auth, &b)]), 10);
    assert_eq!(s.pools().len(), 1);
    assert_eq!(s.counts().items_refused, 1);
}

#[test]
fn a_peer_list_skips_nonces_outside_the_window_and_keeps_the_rest() {
    let mut f = Fake::new();
    let rules = MRules { nonce_window: 3, hold_ms: 100, hold_random_wait_ms: 0 };
    let mut s = Shell::open(&dir("peer-window"), Cfg::new([3; 32]), rules, 1, 1).unwrap().0;
    f.nexts.insert(ns(1), 5);
    let stale = tx(&mut f, 1, 4, 5);
    let first = tx(&mut f, 1, 5, 5);
    let last = tx(&mut f, 1, 7, 5);
    let outside = tx(&mut f, 1, 8, 5);
    let items = list(&[outside, first.clone(), stale, last.clone()]);
    assert_eq!(s.list(&f, [9; 32], false, &items, 10), ListVerdict::Ignore);
    assert_eq!(s.counts().items_refused, 2);
    assert_eq!(s.mempool().len(), 2);
    assert_eq!(*f.lowers.borrow(), vec![(first.clone(), vec![]), (last.clone(), vec![first.clone()])]);
    assert_eq!(published(&mut s), vec![first, last]);
}

#[test]
fn local_and_relayed_nonces_keep_their_window_errors_without_admission() {
    let mut f = Fake::new();
    let mut s = shell("local-window");
    f.nexts.insert(ns(1), 5);
    let stale = tx(&mut f, 1, 4, 5);
    let outside = tx(&mut f, 1, 21, 5);
    assert_eq!(s.add_own(&f, 10, &stale).unwrap_err().reject, Reject::header(NONCE, 7));
    assert_eq!(s.add_relayed(&f, 11, &outside).unwrap_err().reject, Reject::header(NONCE_WINDOW, 7));
    assert!(f.lowers.borrow().is_empty());
    assert!(s.mempool().is_empty());
    assert!(s.own(&keccak256(&stale)).is_none());
    assert!(published(&mut s).is_empty());
}

#[test]
fn a_valid_nonce_near_the_limit_keeps_its_predecessor() {
    let mut f = Fake::new();
    let mut s = shell("window-end");
    f.nexts.insert(ns(1), u64::MAX - 1);
    let first = tx(&mut f, 1, u64::MAX - 1, 5);
    let last = tx(&mut f, 1, u64::MAX, 5);
    let items = list(&[first.clone(), last.clone()]);
    assert_eq!(s.list(&f, [9; 32], true, &items, 10), ListVerdict::Accept);
    assert_eq!(*f.lowers.borrow(), vec![(first.clone(), vec![]), (last, vec![first])]);
}

#[test]
fn a_new_head_only_counts_held_predecessors_at_or_after_its_next_nonce() {
    let mut f = Fake::new();
    let mut s = shell("window-head");
    f.nexts.insert(ns(1), 5);
    let first = tx(&mut f, 1, 5, 5);
    let middle = tx(&mut f, 1, 7, 5);
    let last = tx(&mut f, 1, 9, 5);
    let items = list(&[first.clone(), middle.clone(), last.clone()]);
    assert_eq!(s.list(&f, [9; 32], true, &items, 10), ListVerdict::Accept);
    f.lowers.borrow_mut().clear();
    f.nexts.insert(ns(1), 7);
    s.head(&f, &[], &[], 20);
    assert_eq!(*f.lowers.borrow(), vec![(first, vec![]), (middle.clone(), vec![]), (last, vec![middle])]);
    assert_eq!(s.mempool().len(), 2);
}

#[test]
fn an_own_transaction_is_on_disk_before_it_goes_out() {
    let mut f = Fake::new();
    let p = dir("own");
    let rules = MRules { nonce_window: 16, hold_ms: 100, hold_random_wait_ms: 0 };
    let mut s = Shell::open(&p, Cfg::new([3; 32]), rules, 1, 1).unwrap().0;
    let t = tx(&mut f, 1, 0, 5);
    let id = keccak256(&t);
    let added = s.add_own(&f, 500, &t).unwrap();
    assert_eq!((added.tx_id, added.eligible_ms), (id, 600));
    // own.log has it, durably: a second shell over the file sees it.
    let (again, _) = Shell::open(&p, Cfg::new([3; 32]), rules, 1, 1).unwrap();
    assert_eq!(again.own(&id).map(|o| (o.sent_ms, o.state)), Some((500, OwnState::Held)));
    assert_eq!(published(&mut s), vec![t]);
    assert_eq!(s.own_events(), vec![OwnEvent::Held { tx_id: id, at_ms: 500 }]);
}

#[test]
fn an_own_transaction_own_log_cannot_save_is_refused_and_dropped() {
    // H9's Low 1: the sent record fails, so the transaction doesn't go
    // out, the mempool drops it so no pick of this node's carries it, and
    // the holder is told in words, not handed an Added.
    let mut f = Fake::new();
    let p = dir("unsaved");
    let mut s = shell_on(&p);
    let first = tx(&mut f, 1, 0, 5);
    s.add_own(&f, 500, &first).unwrap();
    let _ = published(&mut s);
    let _ = s.own_events();
    // The file cut under the node: own.log takes nothing more.
    std::fs::OpenOptions::new().write(true).open(&p).unwrap().set_len(3).unwrap();
    let t = tx(&mut f, 2, 0, 5);
    let r = s.add_own(&f, 600, &t).unwrap_err();
    assert_eq!((r.reject.code, r.words), (PENDING_CAP, UNSAVED_WORDS));
    assert!(s.mempool().get(&keccak256(&t)).is_none(), "dropped from the mempool");
    assert!(s.own(&keccak256(&t)).is_none());
    assert!(published(&mut s).is_empty());
    assert!(s.own_events().is_empty());
    assert!(!s.pick(&f, 10_000, &room()).txs.contains(&t));
    assert_eq!(s.counts().own_log_failed, 1);
}

#[test]
fn an_own_transaction_refused_writes_nothing() {
    let mut f = Fake::new();
    let mut s = shell("own-refused");
    let t = tx(&mut f, 1, 0, 5);
    f.bad.insert(t.clone(), Reject::header(NONCE, 7));
    let r = s.add_own(&f, 500, &t).unwrap_err();
    assert_eq!(r.reject, Reject::header(NONCE, 7));
    assert!(s.own(&keccak256(&t)).is_none());
    assert!(published(&mut s).is_empty());
    // A head that can't be judged now refuses in the page's words.
    f.off = true;
    let r = s.add_own(&f, 500, &tx(&mut Fake::new(), 2, 0, 5)).unwrap_err();
    assert_eq!(r.reject.code, PENDING_CAP);
    assert_eq!(r.words, chain_node::shell::FULL_WORDS);
}

#[test]
fn a_restart_sends_held_own_transactions_again() {
    let mut f = Fake::new();
    let p = dir("restart");
    let rules = MRules { nonce_window: 16, hold_ms: 100, hold_random_wait_ms: 0 };
    let (t1, t2) = (tx(&mut f, 1, 0, 5), tx(&mut f, 1, 1, 5));
    {
        let mut s = Shell::open(&p, Cfg::new([3; 32]), rules, 1, 1).unwrap().0;
        s.add_own(&f, 500, &t1).unwrap();
        s.add_own(&f, 501, &t2).unwrap();
    }
    let mut s = Shell::open(&p, Cfg::new([3; 32]), rules, 1, 1).unwrap().0;
    assert!(s.mempool().is_empty());
    // t2 no longer passes: own.log says why.
    f.bad.insert(t2.clone(), Reject::new(0x0305));
    s.resend(&f, 900);
    assert_eq!(s.mempool().len(), 1);
    assert_eq!(published(&mut s), vec![t1]);
    assert_eq!(
        s.own(&keccak256(&t2)).map(|o| o.state),
        Some(OwnState::Dropped { why: Dropped::Inadmissible(Reject::new(0x0305)), at_ms: 900 })
    );
}

#[test]
fn a_restarts_held_transaction_goes_out_once_at_the_first_pass_that_can_judge_it() {
    // H2's Lows 2 and 4. A first tick that can't judge leaves own.log's
    // held transaction held, not dropped: "not now" is no refusal. The
    // next tick that can judge offers it, and it is published once,
    // however many ticks and heads follow.
    let mut f = Fake::new();
    let p = dir("resend-wait");
    let t1 = tx(&mut f, 1, 0, 5);
    {
        let mut s = shell_on(&p);
        s.add_own(&f, 500, &t1).unwrap();
    }
    let mut s = shell_on(&p);
    assert_eq!(s.unsent(), 1);
    f.off = true;
    s.tick(&f, f.slot_ms, 900);
    assert_eq!(s.own(&keccak256(&t1)).map(|o| o.state), Some(OwnState::Held));
    assert_eq!((s.unsent(), s.mempool().len()), (1, 0));
    assert!(published(&mut s).is_empty());
    f.off = false;
    s.tick(&f, f.slot_ms, 1_000);
    assert_eq!(published(&mut s), vec![t1.clone()]);
    s.head(&f, &[], &[], 1_100);
    s.tick(&f, f.slot_ms, 1_200);
    assert!(published(&mut s).is_empty(), "once");
    assert_eq!((s.unsent(), s.mempool().len(), s.counts().resent), (0, 1, 1));
    assert_eq!(s.own(&keccak256(&t1)).map(|o| o.state), Some(OwnState::Held));
    // A head offers it too: the next restart's first call is a head.
    drop(s);
    let mut s = shell_on(&p);
    s.head(&f, &[], &[], 1_300);
    assert_eq!(published(&mut s), vec![t1]);
    assert_eq!(s.unsent(), 0);
}

#[test]
fn after_a_restart_own_all_is_what_was_sent_before_it() {
    // C2's send book rebuilds from own_all: every own transaction with
    // where it stands and its nonce, oldest sent first.
    let mut f = Fake::new();
    let p = dir("own-all");
    let (a, b, c) = (signed(&mut f, 1, 0), signed(&mut f, 1, 1), signed(&mut f, 2, 0));
    let before = {
        let mut s = shell_on(&p);
        s.add_own(&f, 500, &a).unwrap();
        s.add_own(&f, 600, &b).unwrap();
        s.add_own(&f, 550, &c).unwrap();
        let block = BlockItems { root: [4; 32], slot: 9, txs: vec![a.clone()], ..BlockItems::default() };
        s.head(&f, &[block], &[], 700);
        s.own_all()
    };
    let s = shell_on(&p);
    let after = s.own_all();
    assert_eq!(after, before);
    assert_eq!(after.iter().map(|t| t.tx_id).collect::<Vec<_>>(), vec![keccak256(&a), keccak256(&c), keccak256(&b)]);
    assert_eq!(after.iter().map(|t| t.nonce()).collect::<Vec<_>>(), vec![Some(0), Some(0), Some(1)]);
    assert_eq!(after[0].state, OwnState::Included { root: [4; 32], slot: 9 });
    assert_eq!((after[1].state, after[2].state), (OwnState::Held, OwnState::Held));
}

#[test]
fn a_head_drops_what_its_blocks_include_and_records_own_inclusions() {
    let mut f = Fake::new();
    let mut s = shell("head");
    let (t, a, x) = (tx(&mut f, 1, 0, 5), auth(1, 3), fault(1));
    s.add_own(&f, 10, &t).unwrap();
    s.list(&f, [9; 32], true, &list(&[wrap(Kind::Auth, &a), wrap(Kind::Fault(2), &x)]), 10);
    s.own_events();
    // A block holds all three; the namespace's next passes the nonce.
    f.nexts.insert(ns(1), 1);
    let b =
        BlockItems { root: [5; 32], slot: 33, auth: vec![a.clone()], faults: vec![x.clone()], txs: vec![t.clone()] };
    s.head(&f, &[b], &[], 20);
    assert!(s.mempool().is_empty() && s.pools().is_empty());
    let id = keccak256(&t);
    assert_eq!(s.own(&id).map(|o| o.state), Some(OwnState::Included { root: [5; 32], slot: 33 }));
    assert_eq!(s.own_events(), vec![OwnEvent::Included { tx_id: id, root: [5; 32], slot: 33 }]);
}

#[test]
fn a_head_rejudges_every_held_item_and_drops_what_fails() {
    let mut f = Fake::new();
    let mut s = shell("rejudge");
    let (t, a, x) = (tx(&mut f, 1, 0, 5), auth(1, 3), fault(1));
    s.list(&f, [9; 32], true, &list(&[t.clone(), wrap(Kind::Auth, &a), wrap(Kind::Fault(2), &x)]), 10);
    f.bad.insert(t.clone(), Reject::new(0x0305));
    f.bad.insert(x.clone(), Reject::new(FAULT_RECORDED));
    f.judged.borrow_mut().clear();
    s.head(&f, &[], &[], 20);
    assert!(s.mempool().is_empty());
    assert_eq!(s.pools().len(), 1);
    // Each held item was judged again.
    let judged = f.judged.borrow();
    assert!(judged.contains(&t) && judged.contains(&a) && judged.contains(&x));
}

#[test]
fn a_head_that_cannot_be_judged_keeps_what_it_holds() {
    let mut f = Fake::new();
    let mut s = shell("unjudged");
    let a = auth(1, 3);
    s.list(&f, [9; 32], true, &list(&[wrap(Kind::Auth, &a)]), 10);
    f.off = true;
    s.head(&f, &[], &[], 20);
    assert_eq!(s.pools().len(), 1);
    assert!(s.counts().unjudged > 0);
}

#[test]
fn a_reorg_brings_back_what_left_the_chain() {
    let mut f = Fake::new();
    let mut s = shell("reorg");
    let (t, o, a) = (tx(&mut f, 1, 0, 5), tx(&mut f, 2, 0, 5), auth(1, 3));
    s.add_own(&f, 10, &o).unwrap();
    s.list(&f, [9; 32], true, &list(&[t.clone(), wrap(Kind::Auth, &a)]), 10);
    f.nexts.insert(ns(1), 1);
    f.nexts.insert(ns(2), 1);
    let b =
        BlockItems { root: [5; 32], slot: 33, auth: vec![a.clone()], faults: vec![], txs: vec![t.clone(), o.clone()] };
    s.head(&f, std::slice::from_ref(&b), &[], 20);
    assert!(s.mempool().is_empty() && s.pools().is_empty());
    published(&mut s);
    s.own_events();
    // The block leaves the head's chain: the nexts fall back.
    f.nexts.insert(ns(1), 0);
    f.nexts.insert(ns(2), 0);
    s.head(&f, &[], &[b], 30);
    assert_eq!(s.mempool().len(), 2);
    assert_eq!(s.pools().len(), 1);
    let oid = keccak256(&o);
    assert_eq!(s.own(&oid).map(|x| x.state), Some(OwnState::Held));
    assert_eq!(s.own_events(), vec![OwnEvent::Back { tx_id: oid, at_ms: 30 }]);
    assert_eq!(published(&mut s).len(), 3);
}

#[test]
fn what_the_pools_turn_away_is_never_judged() {
    // H9's M1: the pools' screen comes before any check. An authVersion at
    // or below the held one, and an item past a peer's bound, cost no
    // check; each is still refused.
    let mut f = Fake::new();
    let mut s = shell("screen");
    s.list(&f, [1; 32], true, &list(&[wrap(Kind::Auth, &auth(1, 5))]), 10);
    let judged = |f: &Fake| f.judged.borrow().len();
    let before = judged(&f);
    s.list(&f, [2; 32], true, &list(&[wrap(Kind::Auth, &auth(1, 4))]), 20);
    assert_eq!((judged(&f), s.counts().items_refused), (before, 1));
    // Peer 3 at its bound of 64 AUTH items, sent 40 seconds apart within
    // its PoP bucket: the 65th isn't judged, whatever budget it has left.
    let full: Vec<Vec<u8>> = (10..74).map(|w| wrap(Kind::Auth, &auth(w, 1))).collect();
    meet(&mut s, &mut f, 3, 60_000);
    for (n, half) in full.chunks(32).enumerate() {
        f.slot_ms += 240_000;
        s.list(&f, [3; 32], true, &list(half), 100_000 + 40_000 * n as u64);
    }
    f.slot_ms += 240_000;
    let at_bound = judged(&f);
    s.list(&f, [3; 32], true, &list(&[wrap(Kind::Auth, &auth(80, 1))]), 200_000);
    // Refused: the stale version, the meeting's item and the 65th.
    assert_eq!((judged(&f), s.counts().items_refused, s.counts().over_budget), (at_bound, 3, 0));
    assert_eq!(s.pools().len(), 65);
}

#[test]
fn an_item_past_its_sections_byte_cap_is_refused_unjudged() {
    // H9's Low 3: held, it would never fit a block.
    let mut f = Fake::new();
    let a = auth(1, 5);
    f.rules.section_caps[usize::from(chain_tx::rules::SECTION_AUTH) - 1].max_bytes = a.len() as u32 - 1;
    let mut s = shell("section-cap");
    let r = s.add_own(&f, 10, &wrap(Kind::Auth, &a)).unwrap_err();
    assert_eq!(r.reject, Reject::new(chain_tx::codes::FIELD_BOUND));
    assert!(f.judged.borrow().is_empty());
    f.rules.section_caps[usize::from(chain_tx::rules::SECTION_AUTH) - 1].max_bytes = a.len() as u32;
    assert!(s.add_own(&f, 10, &wrap(Kind::Auth, &a)).is_ok());
}

#[test]
fn a_list_whose_auth_item_fails_its_signature_is_refused_whole() {
    // H9's M1: check 4 or 5 fails whatever the state, so a peer that
    // judged before forwarding never sends it. The list is refused, the
    // items after it aren't judged, and those before it stay taken.
    let mut f = Fake::new();
    let mut s = shell("bad-signature");
    let (good, forged, pop, later) = (auth(1, 5), auth(2, 5), auth(3, 5), auth(4, 5));
    f.bad.insert(forged.clone(), Reject::field(BAD_SIGNATURE, 9, 0));
    f.bad.insert(pop.clone(), Reject::field(AUTH_POP, 7, 1));
    let items = [&good, &forged, &later].map(|a| wrap(Kind::Auth, a));
    assert_eq!(s.list(&f, [1; 32], true, &list(&items), 10), ListVerdict::Reject(ListRefused::Signature(1)));
    assert!(f.judged.borrow().iter().all(|b| *b != later), "not judged");
    assert_eq!(s.pools().len(), 1);
    assert_eq!(
        s.list(&f, [1; 32], true, &list(&[wrap(Kind::Auth, &pop)]), 20),
        ListVerdict::Reject(ListRefused::Signature(0))
    );
    // A refusal the state makes is the item's alone: Ignore.
    f.bad.insert(later.clone(), Reject::field(AUTH_NO_TDH, 2, 0));
    assert_eq!(s.list(&f, [1; 32], true, &list(&[wrap(Kind::Auth, &later)]), 30), ListVerdict::Ignore);
}

fn keyed(peer_wallet: u8) -> Vec<u8> {
    wrap(Kind::Auth, &auth_keys(peer_wallet, 1, 16))
}

/// Meets peer `p` at `now_ms` with an item its first look refuses (check
/// 7): its bucket starts at PEER_START, less that look's one check, and is
/// full 25 seconds later.
fn meet(s: &mut Shell, f: &mut Fake, p: u8, now_ms: u64) {
    let stale = auth(250, 1);
    f.bad.insert(stale.clone(), Reject::field(AUTH_VERSION, 3, 0));
    s.list(f, [p; 32], true, &list(&[wrap(Kind::Auth, &stale)]), now_ms);
}

#[test]
fn a_peers_bucket_starts_at_8_holds_32_and_refills_one_a_second() {
    // H4's L-f and draft A's M-a2, per peer: a new peer starts with 8
    // checks, a met one holds 32 at most and gets one more each second,
    // and a new slot renews nothing.
    use chain_node::shell::run::{PEER_BURST, PEER_REFILL_MS, PEER_START};
    assert_eq!((PEER_START, PEER_BURST, PEER_REFILL_MS), (8, 32, 1_000));
    let mut f = Fake::new();
    let mut s = shell("bucket");
    // A peer not met before: 8 checks, not a 16-key item's.
    s.list(&f, [2; 32], true, &list(&[keyed(5)]), 1_000);
    assert_eq!((s.pools().len(), s.counts().over_budget), (0, 1));
    meet(&mut s, &mut f, 1, 0);
    let first: Vec<Vec<u8>> = (1..=3).map(keyed).collect();
    assert_eq!(s.list(&f, [1; 32], true, &list(&first), 30_000), ListVerdict::Ignore);
    assert_eq!((s.pools().len(), s.counts().over_budget), (2, 2));
    // A new slot at the same time: the bucket is still empty.
    f.slot_ms += 240_000;
    s.list(&f, [1; 32], true, &list(&[keyed(4)]), 30_000);
    assert_eq!(s.counts().over_budget, 3);
    // 16 seconds later, 16 checks: one more 16-key item, not two.
    s.list(&f, [1; 32], true, &list(&[keyed(6), keyed(7)]), 46_000);
    assert_eq!((s.pools().len(), s.counts().over_budget), (3, 4));
    // An item naming no key costs one, for its recovery.
    meet(&mut s, &mut f, 3, 50_000);
    let keyless: Vec<Vec<u8>> = (100..133).map(|w| wrap(Kind::Auth, &auth(w, 1))).collect();
    s.list(&f, [3; 32], true, &list(&keyless[..16]), 80_000);
    s.list(&f, [3; 32], true, &list(&keyless[16..]), 80_001);
    assert_eq!(s.counts().over_budget, 5);
    // The holder's own items cost no peer's budget.
    for w in 10..13 {
        s.add_own(&f, 80_002, &wrap(Kind::Auth, &auth_keys(w, 1, 16))).unwrap();
    }
    // However long a met peer was quiet, its bucket holds 32 at most.
    meet(&mut s, &mut f, 9, 100_000);
    let before = s.counts().over_budget;
    let late: Vec<Vec<u8>> = (60..=62).map(keyed).collect();
    s.list(&f, [9; 32], true, &list(&late), 900_000);
    s.list(&f, [9; 32], true, &list(&[keyed(63)]), 1_900_000);
    let later: Vec<Vec<u8>> = (64..=66).map(keyed).collect();
    s.list(&f, [9; 32], true, &list(&later), 1_900_001);
    assert_eq!(s.counts().over_budget, before + 3);
}

#[test]
fn a_pass_judges_at_most_48_pop_checks_and_the_rest_wait_their_turn() {
    // M-a2, per pass: the driver's next duties are at most about 50 ms
    // late. Past 48 checks in one pass an item waits, and the next pass
    // takes the waiting first, each once (H4's L-c).
    use chain_node::shell::run::PASS_POPS;
    assert_eq!(PASS_POPS, 48);
    let mut f = Fake::new();
    let mut s = shell("pass");
    for p in (1..=5u8).chain(10..=16) {
        meet(&mut s, &mut f, p, 0);
    }
    for p in 1..=4u8 {
        s.list(&f, [p; 32], true, &list(&[keyed(p)]), 30_000);
    }
    assert_eq!((s.pools().len(), s.waiting(), s.counts().put_off), (3, 1, 1));
    assert!(f.judged.borrow().iter().all(|b| *b != auth_keys(4, 1, 16)), "waits unjudged");
    // The next pass: the waiting item first, then the new list's.
    s.list(&f, [5; 32], true, &list(&[keyed(5)]), 30_001);
    assert_eq!((s.pools().len(), s.waiting()), (5, 0));
    {
        let judged = f.judged.borrow();
        let at = |a: &Vec<u8>| judged.iter().position(|b| b == a).unwrap();
        assert!(at(&auth_keys(4, 1, 16)) < at(&auth_keys(5, 1, 16)));
    }
    // Seven in one pass: three judged, four waiting. The next pass, a tick
    // with no list, takes each waiting item once: three fit, one goes back.
    for p in 10..=16u8 {
        s.list(&f, [p; 32], true, &list(&[keyed(p)]), 40_000);
    }
    assert_eq!(s.waiting(), 4);
    s.tick(&f, f.slot_ms, 40_001);
    assert_eq!((s.waiting(), s.pools().len()), (1, 11));
}

#[test]
fn a_slot_judges_1024_pop_checks_half_kept_for_the_peers_this_node_chose() {
    // M-a2 in all, and H4's M-d part 2: inbound peers share 512 of a slot's
    // 1,024 checks, counted apart from what the peers this node chose
    // spend, and those have the rest.
    use chain_node::shell::run::SLOT_POPS;
    assert_eq!(SLOT_POPS, 1_024);
    let mut f = Fake::new();
    let mut s = shell("slot");
    for p in (0..90u8).chain([200]) {
        meet(&mut s, &mut f, p, 0);
    }
    // Ten the node chose first: 160 checks, none of the inbound half.
    for p in 80..90u8 {
        s.list(&f, [p; 32], true, &list(&[keyed(p + 1)]), 30_000 + u64::from(p));
    }
    // 40 inbound peers, each a 16-key item in a pass of its own: 32 fill
    // the inbound half.
    for p in 0..40u8 {
        s.list(&f, [p; 32], false, &list(&[keyed(p + 1)]), 31_000 + u64::from(p));
    }
    assert_eq!((s.pools().len(), s.counts().over_budget), (42, 8));
    // 40 more the node chose: what is left of the 1,024, 22 items.
    for p in 40..80u8 {
        s.list(&f, [p; 32], true, &list(&[keyed(p + 1)]), 32_000 + u64::from(p));
    }
    assert_eq!((s.pools().len(), s.counts().over_budget), (64, 26));
    f.slot_ms += 240_000;
    s.list(&f, [200; 32], true, &list(&[keyed(201)]), 40_000);
    assert_eq!(s.pools().len(), 65);
    // In this slot the chosen peers spend the 1,024 first: an inbound item
    // after them finds the slot full, though the inbound half is unspent.
    for p in 0..64u8 {
        s.list(&f, [p; 32], true, &list(&[keyed(100 + p)]), 50_000 + u64::from(p));
    }
    assert_eq!((s.pools().len(), s.counts().over_budget), (65 + 63, 27));
    s.list(&f, [70; 32], false, &list(&[keyed(170)]), 51_000);
    assert_eq!((s.pools().len(), s.counts().over_budget), (128, 28));
}

#[test]
fn a_pass_takes_at_most_128_first_looks_and_inbound_peers_half_the_wait() {
    // A pass looks at most 128 AUTH items; past it they wait. Inbound
    // peers' items take at most half of the 256 waiting places, so the
    // peers this node chose always find room.
    use chain_node::shell::run::{PASS_LOOKS, WAITING_ITEMS};
    assert_eq!((PASS_LOOKS, WAITING_ITEMS), (128, 256));
    let mut f = Fake::new();
    let mut s = shell("looks");
    for p in 0..=70u8 {
        meet(&mut s, &mut f, p, 0);
    }
    // 130 items failing their first look, from five peers, in one pass:
    // 128 looked at, two waiting.
    for p in 0..5u8 {
        let junk: Vec<Vec<u8>> = (0..26).map(|k| auth(100 + 26 * (p % 5) + k, 1)).collect();
        for j in &junk {
            f.bad.insert(j.clone(), Reject::field(AUTH_VERSION, 3, 0));
        }
        let l = list(&junk.iter().map(|j| wrap(Kind::Auth, j)).collect::<Vec<_>>());
        s.list(&f, [p; 32], false, &l, 30_000);
    }
    // Every one is refused or not now, the meetings' 71 too.
    assert_eq!((s.waiting(), s.counts().items_refused), (2, 71 + 130));
    // 66 inbound peers, two 16-key items each, in one pass: three judged,
    // the rest put off, and the waiting inbound items stop at 128.
    let mut s = shell("wait-share");
    for p in 0..=70u8 {
        meet(&mut s, &mut f, p, 0);
    }
    for p in 0..66u8 {
        let two = [keyed(2 * p), keyed(2 * p + 1)];
        s.list(&f, [p; 32], false, &list(&two), 30_000);
    }
    assert_eq!((s.pools().len(), s.waiting()), (3, 128));
    let over = s.counts().over_budget;
    assert_eq!(over, 1);
    // One the node chose still waits its turn.
    s.list(&f, [70; 32], true, &list(&[keyed(200)]), 30_000);
    assert_eq!((s.waiting(), s.counts().over_budget), (129, over));
}

#[test]
fn a_flood_of_items_refused_at_their_first_look_spends_no_slot_or_pass_budget() {
    // H4's M-d probe, over two slots: 33 inbound peers with full buckets,
    // each sending two 16-key items that fail check 7 (any account's
    // wallet at a stale authVersion, no signature needed). They cost a
    // check each from their own buckets and nothing of the slot's or the
    // pass's PoP checks, so a valid item later in the slot, from an inbound
    // peer in the first slot and an outbound one in the second, is judged
    // and held.
    let mut f = Fake::new();
    let mut s = shell("first-look-flood");
    for p in (0..33u8).chain([200, 201]) {
        meet(&mut s, &mut f, p, 0);
    }
    for round in 0..2u64 {
        let at = 30_000 + round * 240_000;
        for p in 0..33u8 {
            let junk: Vec<Vec<u8>> = (0..2).map(|k| auth_keys(100 + k + 2 * (p % 60), 1, 16)).collect();
            for j in &junk {
                f.bad.insert(j.clone(), Reject::field(AUTH_VERSION, 3, 0));
            }
            let l = list(&junk.iter().map(|j| wrap(Kind::Auth, j)).collect::<Vec<_>>());
            assert_eq!(s.list(&f, [p; 32], false, &l, at), ListVerdict::Ignore);
        }
        let honest = wrap(Kind::Auth, &auth_keys(220 + round as u8, 1, 1));
        s.list(&f, [200 + round as u8; 32], round == 1, &list(&[honest]), at + 1);
        assert_eq!(s.pools().len(), round as usize + 1, "round {round}");
        f.slot_ms += 240_000;
    }
    assert_eq!(s.counts().over_budget, 0);
}

#[test]
fn a_relay_in_a_tdh_apply_race_or_a_double_naming_race_is_never_refused() {
    // draft A's M-c. Items an honest relay judged at its head before the
    // TDH apply (check 9 here) or before the block naming their key (check
    // 10 here) fail at their first look: each costs its bucket two checks
    // and its list is never refused, however many come.
    use chain_tx::codes::KEY_NAMED;
    let mut f = Fake::new();
    let mut s = shell("races");
    for p in 1..=3u8 {
        meet(&mut s, &mut f, p, 0);
    }
    let no_tdh: Vec<Vec<u8>> = (1..=20).map(|w| auth(w, 1)).collect();
    let named: Vec<Vec<u8>> = (21..=40).map(|w| auth(w, 1)).collect();
    for b in &no_tdh {
        f.bad.insert(b.clone(), Reject::field(AUTH_NO_TDH, 2, 0));
    }
    for b in &named {
        f.bad.insert(b.clone(), Reject::field(KEY_NAMED, 7, 1));
    }
    for (n, b) in no_tdh.iter().enumerate() {
        let v = s.list(&f, [1; 32], true, &list(&[wrap(Kind::Auth, b)]), 30_000 + n as u64);
        assert_eq!(v, ListVerdict::Ignore);
    }
    // Two checks each: 32 hold 16.
    assert_eq!(s.counts().over_budget, 4);
    for (n, b) in named.iter().enumerate() {
        let v = s.list(&f, [2; 32], false, &list(&[wrap(Kind::Auth, b)]), 30_000 + n as u64);
        assert_eq!(v, ListVerdict::Ignore);
    }
    assert_eq!(s.counts().over_budget, 8);
    // Another first-look refusal costs one check.
    let stale = auth(50, 1);
    f.bad.insert(stale.clone(), Reject::field(AUTH_VERSION, 3, 0));
    for n in 0..20u64 {
        s.list(&f, [3; 32], true, &list(&[wrap(Kind::Auth, &stale)]), 30_000 + n);
    }
    assert_eq!(s.counts().over_budget, 8);
}

#[test]
fn the_port_hears_of_each_item_the_pools_take_and_no_other() {
    // The hook that pins a held item's PoP answers (shell::sigs).
    let mut f = Fake::new();
    let mut s = shell("held-hook");
    let (good, bad) = (auth(1, 1), auth(2, 1));
    f.bad.insert(bad.clone(), Reject::field(AUTH_NO_TDH, 2, 0));
    s.list(&f, [1; 32], true, &list(&[wrap(Kind::Auth, &good), wrap(Kind::Auth, &bad)]), 10);
    s.list(&f, [2; 32], true, &list(&[wrap(Kind::Auth, &good)]), 20);
    assert_eq!(*f.held.borrow(), vec![keccak256(&wrap(Kind::Auth, &good))]);
    // Each head pins every held AUTH item again (draft A's L-a).
    s.head(&f, &[], &[], 30);
    assert_eq!(f.held.borrow().len(), 2);
    assert_eq!(s.held_auth_ids().into_iter().collect::<Vec<_>>(), vec![keccak256(&wrap(Kind::Auth, &good))]);
}

#[test]
fn a_held_items_copy_in_another_list_costs_its_sender_nothing() {
    // The same AUTH item from a second peer: Ignore, as the first list was
    // (rc.20 forwards transaction lists only), nothing refused, and not
    // judged again. A different item at the held authVersion is refused
    // (0x2C14), still with Ignore: no peer pays for gossip.
    let f = Fake::new();
    let mut s = shell("copy");
    let a = auth(1, 5);
    let wrapped = wrap(Kind::Auth, &a);
    assert_eq!(s.list(&f, [1; 32], true, &list(std::slice::from_ref(&wrapped)), 10), ListVerdict::Ignore);
    let judged = f.judged.borrow().len();
    assert_eq!(s.list(&f, [2; 32], false, &list(&[wrapped]), 20), ListVerdict::Ignore);
    assert_eq!(s.counts().items_refused, 0);
    assert_eq!(f.judged.borrow().len(), judged, "a copy isn't judged");
    let mut other = auth(1, 5);
    *other.last_mut().unwrap() ^= 1;
    assert_eq!(s.list(&f, [2; 32], false, &list(&[wrap(Kind::Auth, &other)]), 30), ListVerdict::Ignore);
    assert_eq!(s.counts().items_refused, 1);
    assert_eq!(s.pools().len(), 1);
}

#[test]
fn an_auth_version_at_or_below_the_held_one_is_refused_through_the_shell() {
    let f = Fake::new();
    let mut s = shell("auth-version");
    s.list(&f, [9; 32], true, &list(&[wrap(Kind::Auth, &auth(1, 5))]), 10);
    let r = s.add_own(&f, 11, &wrap(Kind::Auth, &auth(1, 4))).unwrap_err();
    assert_eq!(r.reject, Reject::field(AUTH_VERSION, 3, 0));
    // A higher one supersedes it.
    s.add_own(&f, 12, &wrap(Kind::Auth, &auth(1, 6))).unwrap();
    assert_eq!(s.pools().len(), 1);
}

#[test]
fn a_pick_passes_over_an_item_that_fails_in_its_block_and_fills_the_room() {
    let mut f = Fake::new();
    let mut s = shell("pick");
    let auths: Vec<Vec<u8>> = (1..=10).map(|w| auth(w, 1)).collect();
    for a in &auths {
        s.add_own(&f, 10, &wrap(Kind::Auth, a)).unwrap();
    }
    let t = tx(&mut f, 1, 0, 5);
    s.list(&f, [9; 32], true, &list(std::slice::from_ref(&t)), 10);
    // The second-oldest AUTH item fails after the first: another takes its place.
    f.fail_in_block.insert(auths[1].clone());
    let p = s.pick(&f, 10_000, &room());
    assert_eq!(p.auth.len(), 8);
    assert!(!p.auth.contains(&auths[1]));
    assert_eq!(p.auth[0], auths[0]);
    assert_eq!(p.txs, vec![t]);
    // Within AUTH's section cap of the rule set however large the room.
    let mut big = room();
    big.auth = Cap { items: 100, bytes: 1 << 20 };
    assert_eq!(s.pick(&f, 10_000, &big).auth.len(), usize::from(f.rules.section_cap(4).max_items));
}

#[test]
fn a_pick_whose_failures_last_all_four_rounds_carries_none_of_them() {
    // Each round's replacement fails in its turn, so the fourth round
    // still has a failure. The pick stops there and carries only the items
    // that passed, never the fourth round's failure.
    let f0 = Fake::new();
    let mut f = Fake::new();
    let mut s = shell("pick4");
    let auths: Vec<Vec<u8>> = (1..=20).map(|w| auth(w, 1)).collect();
    for a in &auths {
        s.add_own(&f0, 10, &wrap(Kind::Auth, a)).unwrap();
    }
    // The cap is 8: rounds pick a0..a7, then a8, a9 and a10 in turn as
    // each one before fails.
    for i in [7, 8, 9, 10] {
        f.fail_in_block.insert(auths[i].clone());
    }
    let p = s.pick(&f, 10_000, &room());
    assert_eq!(p.auth, auths[..7].to_vec());
    assert!(p.auth.iter().all(|a| !f.fail_in_block.contains(a)));
    // A fifth failure would need a fifth round: a11 is never asked for.
    assert!(!p.auth.contains(&auths[11]));
}

#[test]
fn a_pick_passes_over_what_the_block_refused_and_a_transactions_later_nonces() {
    // pick_without, for the proposer's refusals: a held-back AUTH item is
    // passed over and another takes its room; a held-back transaction
    // takes its namespace's later nonces with it, and another namespace's
    // stays.
    let mut f = Fake::new();
    let mut s = shell("held-back");
    let (a1, a2) = (auth(1, 5), auth(2, 5));
    s.list(&f, [9; 32], true, &list(&[wrap(Kind::Auth, &a1), wrap(Kind::Auth, &a2)]), 10);
    let (t0, t1, u) = (tx(&mut f, 1, 0, 5), tx(&mut f, 1, 1, 5), tx(&mut f, 2, 0, 5));
    s.list(&f, [9; 32], true, &list(&[t0.clone(), t1.clone(), u.clone()]), 10);
    let all = s.pick(&f, 10_000, &room());
    assert_eq!((all.auth.len(), all.txs.len()), (2, 3));
    let back: BTreeSet<_> = [s.held_id(4, &a1).unwrap(), s.held_id(6, &t0).unwrap()].into();
    let p = s.pick_without(&f, 10_000, &room(), &back);
    assert_eq!(p.auth, vec![a2]);
    assert_eq!(p.txs, vec![u]);
    // The ids are the shell's: a pool item's wrapped hash, a txId.
    assert_eq!(s.held_id(4, &a1), Some(keccak256(&wrap(Kind::Auth, &a1))));
    assert_eq!(s.held_id(6, &t1), Some(keccak256(&t1)));
    assert_eq!(s.held_id(4, &auth(7, 1)), None);
    assert_eq!(s.held_id(3, &t0), None);
}

#[test]
fn a_tick_drops_expired_transactions_and_own_log_says_so() {
    let mut f = Fake::new();
    let mut s = shell("tick");
    let t = tx(&mut f, 1, 0, 5);
    if let Some(e) = f.txs.get_mut(&t) {
        e.expires_at = 2_000_000;
    }
    s.add_own(&f, 10, &t).unwrap();
    s.own_events();
    s.tick(&f, 2_000_000, 2_000_000);
    assert!(s.mempool().is_empty());
    assert_eq!(
        s.own(&keccak256(&t)).map(|o| o.state),
        Some(OwnState::Dropped { why: Dropped::Expired, at_ms: 2_000_000 })
    );
}
