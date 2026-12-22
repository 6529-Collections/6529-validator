//! AUTH's signature checks, their answers kept (8.1's checks 4 and 5).
//!
//! An AUTH item's cost is one secp256k1 recovery of its wallet and a PoP
//! check, two BLS pairings, for each of up to 16 keys. Each answer is a
//! pure function of its bytes: check 4's of the digest and the signature,
//! check 5's of the proof's digest, the key and the proof. The pool judges
//! a held item again at every head, takes copies from every peer, and sees
//! later authVersions that reuse their PoPs, since popDigest binds no
//! authVersion. So the pool keeps the answers in a [`SigMemo`] and looks
//! them up:
//! - chain-exec's pool check of checks 1 to 5,
//!   `auth::check_signatures_memo`, reads and keeps both through
//!   [`Answers`], the core's `auth::SigMemo` over this memo;
//! - the whole item the pool then runs, as a block's AUTH does, checks its
//!   PoPs through [`Kept`], the engine's BLS with this memo in front. Its
//!   recovery chain-exec computes each time.
//!
//! Only the pool's judging reads the memo; a block's checks never do.
//!
//! **Two kinds of answer.** A held item's answers are pinned
//! ([`SigMemo::pin`]) while the pools hold it, and dropped at the head
//! after it leaves ([`SigMemo::keep_only`]): at most the pools' AUTH bound
//! at 17 answers each. Every other answer is fresh: an item judged and
//! refused, or not yet held. Fresh answers are bounded by [`MEMO_ENTRIES`];
//! past it they start again empty, which costs a check again, never a
//! wrong answer. So refused items never push out a held item's answers,
//! however many come (H9's round 2, M-b).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use chain_exec::consensus::auth;
use chain_exec::consensus::{Bls, Counted};
use chain_tx::consensus::{
    daily_pop_digest, decode_auth_item_under, pop_digest, validator_key_id, AuthItem, Authorization, GrantAuthorization,
};
use chain_tx::hash::{keccak256_parts, B32};
use chain_tx::rules::Rules;
use chain_tx::sig::SigError;

/// The most fresh answers kept: the pools' 1,088 AUTH items (1,024 and 64
/// own or returning) at 16 keys and a wallet each, about twice over.
pub const MEMO_ENTRIES: usize = 36_864;

/// One kept answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    /// Check 4's: the wallet the signature recovers, or why none.
    Wallet(Result<[u8; 20], SigError>),
    /// Check 5's: whether the PoP verifies.
    Pop(bool),
}

/// The memo's key for check 5 on one PoP.
pub fn pop_key(digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> B32 {
    keccak256_parts(&[b"pop", digest, pubkey, pop])
}

/// The memo's key for check 4 on a wallet's signature.
pub fn wallet_key(digest: &B32, sig: &[u8; 65]) -> B32 {
    keccak256_parts(&[b"wallet", digest, sig])
}

/// The memo's keys for a chain authorization's checks 4 and 5 under
/// `network_id` and `registry_domain`, the start check's (8.1): its
/// wallet's signature over the digest both salt, then each PoP over
/// popDigest, which binds the NETWORK_ID alone. No wallet key for one with
/// no digest, which checks 1 to 5 refuse first.
pub fn item_keys(network_id: &B32, registry_domain: &B32, it: &Authorization) -> Vec<B32> {
    let wallet = it.try_digest(network_id, registry_domain).ok().map(|d| wallet_key(&d, &it.wallet_signature));
    let pops = it
        .keys
        .iter()
        .map(|k| pop_key(&pop_digest(network_id, &validator_key_id(&k.pubkey), &it.wallet), &k.pubkey, &k.pop));
    wallet.into_iter().chain(pops).collect()
}

/// The memo's keys for a daily grant join's (AUTH kind 2) check 5 under
/// `registry_domain`: each PoP over the daily popDigest, as the whole item
/// checks it through [`Kept`]. Its wallet's recovery is computed each
/// time, as a kind 1's is in the whole item.
pub fn grant_keys(registry_domain: &B32, g: &GrantAuthorization) -> Vec<B32> {
    g.keys
        .iter()
        .map(|k| {
            let digest = daily_pop_digest(registry_domain, &validator_key_id(&k.pubkey), &g.wallet);
            pop_key(&digest, &k.pubkey, &k.pop)
        })
        .collect()
}

/// The kept answers, keyed by [`pop_key`] and [`wallet_key`].
#[derive(Debug, Default)]
pub struct SigMemo {
    fresh: RefCell<BTreeMap<B32, Answer>>,
    /// Held items' answers, each with the number of held items that
    /// name it.
    pinned: RefCell<BTreeMap<B32, (Answer, u32)>>,
    /// Each held item's keys it pinned.
    pins: RefCell<BTreeMap<B32, BTreeSet<B32>>>,
    /// Answers computed, and answers looked up.
    counts: RefCell<(u64, u64)>,
}

impl SigMemo {
    /// Answers computed, then answers looked up, since the memo was made.
    pub fn counts(&self) -> (u64, u64) {
        *self.counts.borrow()
    }

    /// Fresh answers, then pinned ones.
    pub fn len(&self) -> (usize, usize) {
        (self.fresh.borrow().len(), self.pinned.borrow().len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == (0, 0)
    }

    fn get(&self, key: &B32) -> Option<Answer> {
        let a = self.pinned.borrow().get(key).map(|p| p.0).or_else(|| self.fresh.borrow().get(key).copied());
        if a.is_some() {
            self.counts.borrow_mut().1 += 1;
        }
        a
    }

    fn keep(&self, key: B32, a: Answer) {
        self.counts.borrow_mut().0 += 1;
        let mut fresh = self.fresh.borrow_mut();
        if fresh.len() >= MEMO_ENTRIES {
            fresh.clear();
        }
        fresh.insert(key, a);
    }

    /// The pools hold item `id`, whose answers' keys are `keys`: those
    /// already had stay until the item leaves. Pinned again, at each head's
    /// judging, it pins the answers it lacked, those a fresh flush took
    /// before it was first pinned.
    pub fn pin(&self, id: B32, keys: Vec<B32>) {
        let mut pins = self.pins.borrow_mut();
        let mine = pins.entry(id).or_default();
        let mut pinned = self.pinned.borrow_mut();
        let mut fresh = self.fresh.borrow_mut();
        for k in keys {
            if mine.contains(&k) {
                continue;
            }
            if let Some(p) = pinned.get_mut(&k) {
                p.1 += 1;
                mine.insert(k);
            } else if let Some(a) = fresh.remove(&k) {
                pinned.insert(k, (a, 1));
                mine.insert(k);
            }
        }
    }

    /// [`SigMemo::pin`] for an AUTH item's section bytes, of a kind
    /// `rules` reads (`decode_auth_item_under`), under its NETWORK_ID and
    /// `registry_domain`, the start check's: a kind 1's
    /// [`item_keys`], a kind 2's [`grant_keys`]. Nothing for a kind 3: the
    /// memo keeps no rejoin signature's answer, so a held rejoin costs one
    /// pairing each time the pool judges it again, one item an account.
    /// Nothing for an item that doesn't decode. A kind 5 or a kind 6 (rule
    /// version 19) pins its earlier kind's keys, as its proofs are the
    /// same. A kind 5's wallet key is over the wallet's own form, which its
    /// check never recovers, so no answer is kept under it.
    pub fn pin_item(&self, rules: &Rules, registry_domain: &B32, id: B32, item: &[u8]) {
        match decode_auth_item_under(item, rules) {
            Ok(AuthItem::Authorization(a) | AuthItem::ByDelegate(a, _)) => {
                self.pin(id, item_keys(&rules.network_id, registry_domain, &a))
            }
            Ok(AuthItem::Grant(g) | AuthItem::GrantByDelegate(g, _)) => self.pin(id, grant_keys(registry_domain, &g)),
            Ok(AuthItem::Rejoin(_)) | Err(_) => {}
        }
    }

    /// Unpins every item but `held`: their answers go, but those another
    /// held item names.
    pub fn keep_only(&self, held: &BTreeSet<B32>) {
        let gone: Vec<BTreeSet<B32>> = {
            let mut pins = self.pins.borrow_mut();
            let ids: Vec<B32> = pins.keys().filter(|id| !held.contains(*id)).copied().collect();
            ids.into_iter().filter_map(|id| pins.remove(&id)).collect()
        };
        let mut pinned = self.pinned.borrow_mut();
        for keys in gone {
            for k in keys {
                if let Some(p) = pinned.get_mut(&k) {
                    p.1 -= 1;
                    if p.1 == 0 {
                        pinned.remove(&k);
                    }
                }
            }
        }
    }

    /// The core's `auth::SigMemo` over this memo, for
    /// `auth::check_signatures_memo`.
    pub fn answers(&self) -> Answers<'_> {
        Answers(self)
    }
}

/// The core's `auth::SigMemo` over a [`SigMemo`]: checks 4 and 5's answers
/// read and kept by their bytes.
pub struct Answers<'a>(&'a SigMemo);

impl auth::SigMemo for Answers<'_> {
    fn wallet(&mut self, digest: &B32, sig: &[u8; 65]) -> Option<Result<[u8; 20], SigError>> {
        match self.0.get(&wallet_key(digest, sig)) {
            Some(Answer::Wallet(w)) => Some(w),
            _ => None,
        }
    }

    fn keep_wallet(&mut self, digest: &B32, sig: &[u8; 65], wallet: Result<[u8; 20], SigError>) {
        self.0.keep(wallet_key(digest, sig), Answer::Wallet(wallet));
    }

    fn pop(&mut self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> Option<bool> {
        match self.0.get(&pop_key(digest, pubkey, pop)) {
            Some(Answer::Pop(ok)) => Some(ok),
            _ => None,
        }
    }

    fn keep_pop(&mut self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96], ok: bool) {
        self.0.keep(pop_key(digest, pubkey, pop), Answer::Pop(ok));
    }
}

/// The engine's BLS with check 5's answers kept in a [`SigMemo`], for the
/// whole item the pool runs after its first checks. Everything else goes
/// to the engine's as it is, but the two notices: a pool's judging writes
/// nothing that lasts, so it queues no key for the node's sync.
pub struct Kept<'a> {
    pub bls: &'a dyn Bls,
    pub memo: &'a SigMemo,
}

impl Bls for Kept<'_> {
    fn decodes_pubkey(&self, pubkey: &[u8; 48]) -> bool {
        self.bls.decodes_pubkey(pubkey)
    }

    fn decodes_signature(&self, sig: &[u8; 96]) -> bool {
        self.bls.decodes_signature(sig)
    }

    fn verify_pop(&self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> bool {
        let key = pop_key(digest, pubkey, pop);
        if let Some(Answer::Pop(ok)) = self.memo.get(&key) {
            return ok;
        }
        let ok = self.bls.verify_pop(digest, pubkey, pop);
        self.memo.keep(key, Answer::Pop(ok));
        ok
    }

    fn verify_counted(&self, digest: &B32, keys: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted {
        self.bls.verify_counted(digest, keys, sig)
    }

    fn key_sum(&self, start: Option<[u8; 48]>, keys: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        self.bls.key_sum(start, keys)
    }

    fn verify_sum(&self, digest: &B32, sum: &[u8; 48], sig: &[u8; 96]) -> Counted {
        self.bls.verify_sum(digest, sum, sig)
    }

    fn keep_roster(&self, _: &[[u8; 48]]) {}

    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}
