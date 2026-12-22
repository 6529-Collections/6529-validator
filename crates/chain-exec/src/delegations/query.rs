//! Reading delegations for a node's API (P61 1.14): ranges of keys over
//! full state (`StateScan`), never consensus. Each walk takes a filter, a
//! cursor and a limit, and returns the records it kept with the cursor its
//! next call starts from.
//!
//! - `by_holder`: what a wallet (its ADDRESS records) or an identity (its
//!   IDENTITY records) delegated; `holders_of_wallet` gives the two
//!   holders whose records cover a wallet, and readers apply
//!   NFTDelegation's precedence between them, as 6529.io does.
//! - `by_delegate`: whose delegate an address is, through
//!   DelegationByDelegate.
//! - `by_collection`: who delegated in a collection, through
//!   DelegationByCollection. `ALL_COLLECTIONS` is a collection of its own
//!   here: a reader asking about a contract also asks about it.
//! - `by_use_case`: every record of a use case, a walk over all records
//!   that a call bounds at `MAX_SCAN` keys.
//!
//! Each record of an answer is provable (4.6); that an answer is complete
//! is not, since a key's path is hashed.

use chain_state::keys::{family, KeyBuilder};
use chain_state::records::{self, AccessError};
use chain_state::state::{StateScan, StateView};
use chain_tx::hash::{address_word, B32};
use chain_tx::ops::{SCOPE_ADDRESS, SCOPE_IDENTITY};

use super::DelegationKey;
use crate::error::ExecError;
use crate::policy;
use crate::typed::{self, Delegation, Record};

/// The most records one call returns.
pub const MAX_PAGE: usize = 1_000;
/// The most keys one call reads before it returns with a cursor, so a
/// filtered walk over a large range stays bounded.
pub const MAX_SCAN: usize = 20_000;
/// Keys read from state at a time.
const BATCH: usize = 512;

/// What a walk keeps: every record by default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub use_case: Option<u16>,
    pub collection: Option<[u8; 20]>,
    pub delegate: Option<[u8; 20]>,
    /// Leaves out the records expired at this block time, in ms
    /// (`Delegation::expired_at`).
    pub live_at_ms: Option<u64>,
}

impl Filter {
    fn keeps_key(&self, k: &DelegationKey) -> bool {
        self.use_case.is_none_or(|u| u == k.use_case)
            && self.collection.is_none_or(|c| c == k.collection)
            && self.delegate.is_none_or(|d| d == k.delegate)
    }

    fn keeps(&self, d: &Delegation) -> bool {
        self.live_at_ms.is_none_or(|t| !d.expired_at(t))
    }
}

/// One call's records, in key order, and where the next call starts:
/// `next` is its `after`, `None` once the walk has passed every key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub records: Vec<(DelegationKey, Delegation)>,
    pub next: Option<Vec<u8>>,
}

/// Whose records: a wallet's own (scope 2) or an identity's (scope 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    Wallet([u8; 20]),
    Identity(B32),
}

impl Holder {
    /// The scope and holder word a record's key starts with.
    pub fn scope_and_holder(&self) -> (u8, B32) {
        match self {
            Holder::Wallet(a) => (SCOPE_ADDRESS, address_word(a)),
            Holder::Identity(p) => (SCOPE_IDENTITY, *p),
        }
    }
}

/// The holders whose records cover wallet `a` (P61 1.14): its own
/// records, then its identity's when it is bound to one.
pub fn holders_of_wallet<V: StateView + ?Sized>(view: &V, a: &[u8; 20]) -> Result<Vec<Holder>, ExecError> {
    let mut out = vec![Holder::Wallet(*a)];
    if let Some(p) = policy::bound_to(view, a)? {
        out.push(Holder::Identity(p));
    }
    Ok(out)
}

/// An identity's primary address as readers take it (P61 1.14's reader
/// rule at the reference; no rule of rule version 6
/// reads it): among p's IDENTITY records of use case 997 for every
/// collection (`ALL_COLLECTIONS`) and all tokens that have not expired and
/// whose delegate is bound to p, both at the block read (`view` and
/// `time_ms`), the delegate of the one with the highest `setHeight`, then
/// the lowest delegate address; with none, `Principal.anchor`.
pub fn primary_address<V: StateScan + ?Sized>(view: &V, p: &B32, time_ms: u64) -> Result<[u8; 20], ExecError> {
    let filter = Filter {
        use_case: Some(super::use_case::PRIMARY_ADDRESS),
        collection: Some(super::ALL_COLLECTIONS),
        live_at_ms: Some(time_ms),
        ..Filter::default()
    };
    let mut best: Option<(u64, std::cmp::Reverse<[u8; 20]>)> = None;
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = by_holder(view, Holder::Identity(*p), &filter, after.as_deref(), MAX_PAGE)?;
        for (k, d) in page.records {
            let rank = (d.set_height, std::cmp::Reverse(k.delegate));
            if k.all_tokens == 1 && best.is_none_or(|b| rank > b) && policy::bound_to(view, &k.delegate)? == Some(*p) {
                best = Some(rank);
            }
        }
        match page.next {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    match best {
        Some((_, std::cmp::Reverse(a))) => Ok(a),
        None => Ok(typed::get::<typed::Principal, _>(view, &chain_state::keys::principal(p))?.anchor),
    }
}

/// The holders an identity-level delegation answer reads (P61 1.14's
/// reader rules: "an answer for an identity, as 6529.io gives one per
/// profile, takes the ADDRESS records of every wallet bound to it and its
/// IDENTITY records"): each wallet bound to p, then p. A plain fold: the
/// API's reader rule for an identity with a policy (chain-api's
/// `reads::identity_answer_holders`) is not this function's, so no caller
/// inherits it by accident.
pub fn holders_of_identity<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<Vec<Holder>, ExecError> {
    let mut out: Vec<Holder> = crate::bindings::bound_wallets(view, p)?.into_iter().map(Holder::Wallet).collect();
    out.push(Holder::Identity(*p));
    Ok(out)
}

/// The one delegate a reader keeps, as 6529.io does for an airdrop address
/// (P61 1.14's reader rules at the reference and draft A): over
/// `holders`' records for all tokens that have not expired at `time_ms`,
/// use case 3 for `collection`, else 3 for every collection
/// (`ALL_COLLECTIONS`), else 1 for `collection`, else 1 for every
/// collection. Within one of those, a record set on the chain (SET) beats
/// an imported one; between set records the higher `setHeight` wins, then
/// the lower delegate address; between imported records the later
/// registration on Ethereum (`ethBlock`, then `logIndex`), then the lower
/// delegate address. `None` when no record counts.
pub fn one_delegate<V: StateScan + ?Sized>(
    view: &V,
    holders: &[Holder],
    collection: &[u8; 20],
    time_ms: u64,
) -> Result<Option<(DelegationKey, Delegation)>, ExecError> {
    use super::use_case::{AIRDROPS, ALL};
    use std::cmp::Reverse;
    let all = super::ALL_COLLECTIONS;
    let mut tiers = vec![(AIRDROPS, *collection), (AIRDROPS, all), (ALL, *collection), (ALL, all)];
    tiers.dedup();
    type Rank = (bool, u64, u64, u32, Reverse<[u8; 20]>);
    for (use_case, c) in tiers {
        let filter =
            Filter { use_case: Some(use_case), collection: Some(c), live_at_ms: Some(time_ms), ..Filter::default() };
        let mut best: Option<(Rank, DelegationKey, Delegation)> = None;
        for h in holders {
            let mut after: Option<Vec<u8>> = None;
            loop {
                let page = by_holder(view, *h, &filter, after.as_deref(), MAX_PAGE)?;
                for (k, d) in page.records {
                    if k.all_tokens != 1 {
                        continue;
                    }
                    let set = d.source == Delegation::SET;
                    let rank: Rank = if set {
                        (true, d.set_height, 0, 0, Reverse(k.delegate))
                    } else {
                        (false, 0, d.eth_block, d.log_index, Reverse(k.delegate))
                    };
                    if best.as_ref().is_none_or(|b| rank > b.0) {
                        best = Some((rank, k, d));
                    }
                }
                match page.next {
                    Some(n) => after = Some(n),
                    None => break,
                }
            }
        }
        if let Some((_, k, d)) = best {
            return Ok(Some((k, d)));
        }
    }
    Ok(None)
}

/// What `holder` delegated, ascending by (collection, delegate, use case,
/// allTokens, tokenId). A filter's collection, and with it its delegate,
/// narrow the range read.
pub fn by_holder<V: StateScan + ?Sized>(
    view: &V,
    holder: Holder,
    filter: &Filter,
    after: Option<&[u8]>,
    limit: usize,
) -> Result<Page, ExecError> {
    let (scope, word) = holder.scope_and_holder();
    let mut prefix = KeyBuilder::new(family::DELEGATION).u8(scope).b32(&word);
    if let Some(c) = &filter.collection {
        prefix = prefix.bytes_n(c);
        if let Some(d) = &filter.delegate {
            prefix = prefix.bytes_n(d);
        }
    }
    walk(view, &prefix.build(), filter, after, limit)
}

/// The records naming `delegate`, ascending by (scope, holder, collection,
/// use case, allTokens, tokenId).
pub fn by_delegate<V: StateScan + ?Sized>(
    view: &V,
    delegate: &[u8; 20],
    filter: &Filter,
    after: Option<&[u8]>,
    limit: usize,
) -> Result<Page, ExecError> {
    let prefix = KeyBuilder::new(family::DELEGATION_BY_DELEGATE).bytes_n(delegate).build();
    walk(view, &prefix, filter, after, limit)
}

/// The records of `collection`, ascending by (scope, holder, delegate, use
/// case, allTokens, tokenId).
pub fn by_collection<V: StateScan + ?Sized>(
    view: &V,
    collection: &[u8; 20],
    filter: &Filter,
    after: Option<&[u8]>,
    limit: usize,
) -> Result<Page, ExecError> {
    let prefix = KeyBuilder::new(family::DELEGATION_BY_COLLECTION).bytes_n(collection).build();
    walk(view, &prefix, filter, after, limit)
}

/// The records of `use_case`, ascending by key, from a walk over every
/// record (no index has the use case first). The filter's own use case is
/// replaced by this one.
pub fn by_use_case<V: StateScan + ?Sized>(
    view: &V,
    use_case: u16,
    filter: &Filter,
    after: Option<&[u8]>,
    limit: usize,
) -> Result<Page, ExecError> {
    let f = Filter { use_case: Some(use_case), ..*filter };
    walk(view, &KeyBuilder::new(family::DELEGATION).build(), &f, after, limit)
}

fn state(e: chain_state::StateError) -> ExecError {
    ExecError::State(AccessError::State(e))
}

/// The walk under `prefix`, a prefix of one of the three families.
fn walk<V: StateScan + ?Sized>(
    view: &V,
    prefix: &[u8],
    filter: &Filter,
    after: Option<&[u8]>,
    limit: usize,
) -> Result<Page, ExecError> {
    let limit = limit.clamp(1, MAX_PAGE);
    let mut cursor: Option<Vec<u8>> = after.map(<[u8]>::to_vec);
    let mut records = Vec::new();
    let mut scanned = 0usize;
    loop {
        let batch = view.range(prefix, cursor.as_deref(), BATCH).map_err(state)?;
        let last = batch.len() < BATCH;
        for (k, v) in batch {
            scanned += 1;
            let dk = super::parse_key(&k).ok_or(ExecError::Invariant("a delegation key that doesn't parse"))?;
            if filter.keeps_key(&dk) {
                let d = if chain_state::keys::family_of(&k) == Some(family::DELEGATION) {
                    let fields =
                        records::decode_value(family::DELEGATION, &v).map_err(|e| ExecError::State(e.into()))?;
                    Delegation::from_fields(&fields).ok_or(ExecError::Invariant("a delegation that doesn't fit"))?
                } else {
                    typed::get_present::<Delegation, _>(view, &dk.record(), "an index record without its delegation")?
                };
                if filter.keeps(&d) {
                    records.push((dk, d));
                }
            }
            cursor = Some(k);
            if records.len() == limit || scanned >= MAX_SCAN {
                return Ok(Page { records, next: cursor });
            }
        }
        if last {
            return Ok(Page { records, next: None });
        }
    }
}

/// Checks that the three families agree (P61 1.14: every record writes its
/// two index records with it and deletes them with it): each Delegation
/// has its DelegationByDelegate and DelegationByCollection records, and
/// each index record its Delegation. Returns the number of records; an
/// error names the first key that breaks it. For tests, the import's
/// checks and a node's own audit; it reads every key of the three.
pub fn check_indexes<V: StateScan + ?Sized>(view: &V) -> Result<u64, String> {
    let all = |fam: u16| -> Result<Vec<DelegationKey>, String> {
        let mut out = Vec::new();
        let mut after: Option<Vec<u8>> = None;
        loop {
            let prefix = fam.to_be_bytes();
            let batch = view.range(&prefix, after.as_deref(), BATCH).map_err(|e| e.to_string())?;
            let last = batch.len() < BATCH;
            for (k, _) in batch {
                out.push(super::parse_key(&k).ok_or(format!("0x{fam:04X}: a key that doesn't parse"))?);
                after = Some(k);
            }
            if last {
                return Ok(out);
            }
        }
    };
    let mut main = all(family::DELEGATION)?;
    let mut by_delegate = all(family::DELEGATION_BY_DELEGATE)?;
    let mut by_collection = all(family::DELEGATION_BY_COLLECTION)?;
    main.sort_unstable();
    by_delegate.sort_unstable();
    by_collection.sort_unstable();
    for (name, index) in [("by delegate", &by_delegate), ("by collection", &by_collection)] {
        if let Some(k) = main.iter().find(|k| index.binary_search(k).is_err()) {
            return Err(format!("{k:?} has no index record {name}"));
        }
        if let Some(k) = index.iter().find(|k| main.binary_search(k).is_err()) {
            return Err(format!("the index record {name} {k:?} has no delegation"));
        }
    }
    Ok(main.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegations::{put, remove, ALL_COLLECTIONS};
    use crate::typed::{put as put_typed, AddressBinding};
    use chain_state::{keys, State};

    const W: [u8; 20] = [0x10; 20];
    const P: B32 = [0x70; 32];
    const C1: [u8; 20] = [0xc1; 20];
    const D1: [u8; 20] = [0xd1; 20];
    const D2: [u8; 20] = [0xd2; 20];
    /// 25 November 2026, 00:00 UTC, in ms.
    const NOW_MS: u64 = 1_795_564_800_000;

    fn k(holder: Holder, collection: [u8; 20], delegate: [u8; 20], use_case: u16) -> DelegationKey {
        let (scope, holder) = holder.scope_and_holder();
        DelegationKey { scope, holder, collection, delegate, use_case, all_tokens: 1, token_id: [0; 32] }
    }

    fn rec(expiry: u64) -> Delegation {
        Delegation { expiry, source: Delegation::SET, set_height: 1, set_by: W, ..Delegation::default() }
    }

    /// Six records: the wallet's four, the identity's two; one expired, and
    /// one with expiry 0, which never expires.
    fn world() -> (State, Vec<DelegationKey>) {
        let mut s = State::new();
        let never = u64::MAX;
        let ks = vec![
            k(Holder::Wallet(W), ALL_COLLECTIONS, D1, 1),
            k(Holder::Wallet(W), ALL_COLLECTIONS, D2, 3),
            k(Holder::Wallet(W), C1, D1, 2),
            k(Holder::Wallet(W), C1, D2, 2),
            k(Holder::Identity(P), C1, D1, 997),
            k(Holder::Identity(P), ALL_COLLECTIONS, D2, 2),
        ];
        for (i, key) in ks.iter().enumerate() {
            let expiry = match i {
                0 => crate::delegations::NO_EXPIRY,
                3 => NOW_MS / 1_000,
                _ => never,
            };
            put(&mut s, key, &rec(expiry)).unwrap();
        }
        (s, ks)
    }

    fn keys_of(p: &Page) -> Vec<DelegationKey> {
        p.records.iter().map(|(k, _)| *k).collect()
    }

    fn sorted(mut v: Vec<DelegationKey>) -> Vec<DelegationKey> {
        v.sort_unstable();
        v
    }

    #[test]
    fn by_holder_reads_one_holders_records() {
        let (s, ks) = world();
        let all = Filter::default();
        let w = by_holder(&s, Holder::Wallet(W), &all, None, 100).unwrap();
        assert_eq!(keys_of(&w), sorted(ks[..4].to_vec()));
        assert_eq!(w.next, None);
        let p = by_holder(&s, Holder::Identity(P), &all, None, 100).unwrap();
        assert_eq!(keys_of(&p), sorted(ks[4..].to_vec()));
        // A collection narrows the range, a delegate further.
        let c = Filter { collection: Some(C1), ..all };
        assert_eq!(keys_of(&by_holder(&s, Holder::Wallet(W), &c, None, 100).unwrap()), vec![ks[2], ks[3]]);
        let cd = Filter { delegate: Some(D2), ..c };
        assert_eq!(keys_of(&by_holder(&s, Holder::Wallet(W), &cd, None, 100).unwrap()), vec![ks[3]]);
        // A delegate alone filters.
        let d = Filter { delegate: Some(D1), ..all };
        assert_eq!(keys_of(&by_holder(&s, Holder::Wallet(W), &d, None, 100).unwrap()), sorted(vec![ks[0], ks[2]]));
        // Expired records are kept, and a reader can leave them out.
        let live = Filter { live_at_ms: Some(NOW_MS), ..all };
        assert_eq!(keys_of(&by_holder(&s, Holder::Wallet(W), &live, None, 100).unwrap()), sorted(ks[..3].to_vec()));
        let before = Filter { live_at_ms: Some(NOW_MS - 1), ..all };
        assert_eq!(by_holder(&s, Holder::Wallet(W), &before, None, 100).unwrap().records.len(), 4);
    }

    #[test]
    fn by_delegate_collection_and_use_case() {
        let (s, ks) = world();
        let all = Filter::default();
        let d1 = by_delegate(&s, &D1, &all, None, 100).unwrap();
        assert_eq!(sorted(keys_of(&d1)), sorted(vec![ks[0], ks[2], ks[4]]));
        // The records come back whole, through the index.
        for (k, d) in &d1.records {
            assert_eq!(*d, rec(if *k == ks[0] { 0 } else { u64::MAX }));
        }
        let c1 = by_collection(&s, &C1, &all, None, 100).unwrap();
        assert_eq!(sorted(keys_of(&c1)), sorted(vec![ks[2], ks[3], ks[4]]));
        let every = by_collection(&s, &ALL_COLLECTIONS, &Filter { use_case: Some(2), ..all }, None, 100).unwrap();
        assert_eq!(keys_of(&every), vec![ks[5]]);
        let two = by_use_case(&s, 2, &all, None, 100).unwrap();
        assert_eq!(sorted(keys_of(&two)), sorted(vec![ks[2], ks[3], ks[5]]));
        let live_two = by_use_case(&s, 2, &Filter { live_at_ms: Some(NOW_MS), use_case: Some(9), ..all }, None, 100);
        assert_eq!(sorted(keys_of(&live_two.unwrap())), sorted(vec![ks[2], ks[5]]), "the walk's use case wins");
        assert!(by_use_case(&s, 998, &all, None, 100).unwrap().records.is_empty());
    }

    #[test]
    fn pages_walk_every_record_once() {
        let (s, ks) = world();
        for limit in [1, 2, 3, 7] {
            let mut seen = Vec::new();
            let mut after: Option<Vec<u8>> = None;
            for _ in 0..10 {
                let p = by_delegate(&s, &D2, &Filter::default(), after.as_deref(), limit).unwrap();
                assert!(p.records.len() <= limit);
                seen.extend(keys_of(&p));
                after = p.next;
                if after.is_none() {
                    break;
                }
            }
            assert_eq!(after, None, "limit {limit}: the walk ends");
            assert_eq!(sorted(seen), sorted(vec![ks[1], ks[3], ks[5]]), "limit {limit}");
        }
        // A limit of 0 reads as 1.
        assert_eq!(by_use_case(&s, 2, &Filter::default(), None, 0).unwrap().records.len(), 1);
    }

    #[test]
    fn a_wallets_holders() {
        let (mut s, _) = world();
        assert_eq!(holders_of_wallet(&s, &W), Ok(vec![Holder::Wallet(W)]));
        put_typed(
            &mut s,
            &keys::address_binding(&W),
            &AddressBinding { principal_id: P, via: 7, ..Default::default() },
        )
        .unwrap();
        assert_eq!(holders_of_wallet(&s, &W), Ok(vec![Holder::Wallet(W), Holder::Identity(P)]));
    }

    #[test]
    fn the_primary_address() {
        let (mut s, _) = world();
        let anchor = [0xaa; 20];
        let pr = typed::Principal { kind: 1, status: 1, anchor, wallets: 1, ..Default::default() };
        put_typed(&mut s, &keys::principal(&P), &pr).unwrap();
        let bind = |s: &mut State, w: &[u8; 20], p: B32| {
            put_typed(s, &keys::address_binding(w), &AddressBinding { principal_id: p, via: 8, ..Default::default() })
                .unwrap()
        };
        // P's 997 record names D1 for one collection: no primary, though D1
        // is P's wallet; nor is one for one token of every collection.
        assert_eq!(primary_address(&s, &P, NOW_MS), Ok(anchor));
        bind(&mut s, &D1, P);
        assert_eq!(primary_address(&s, &P, NOW_MS), Ok(anchor), "a 997 record of one collection");
        let one_token =
            DelegationKey { all_tokens: 0, token_id: [7; 32], ..k(Holder::Identity(P), ALL_COLLECTIONS, D1, 997) };
        put(&mut s, &one_token, &rec(u64::MAX)).unwrap();
        assert_eq!(primary_address(&s, &P, NOW_MS), Ok(anchor), "a 997 record of one token");
        // Every collection and all tokens: D1.
        put(&mut s, &k(Holder::Identity(P), ALL_COLLECTIONS, D1, 997), &rec(u64::MAX)).unwrap();
        assert_eq!(primary_address(&s, &P, NOW_MS), Ok(D1));
        // A newer 997 record to another wallet of P wins while it is live.
        let newer = k(Holder::Identity(P), ALL_COLLECTIONS, D2, 997);
        put(&mut s, &newer, &Delegation { set_height: 5, ..rec(NOW_MS / 1_000 + 60) }).unwrap();
        assert_eq!(primary_address(&s, &P, NOW_MS), Ok(D1), "D2 is not P's wallet");
        bind(&mut s, &D2, P);
        assert_eq!(primary_address(&s, &P, NOW_MS), Ok(D2));
        assert_eq!(primary_address(&s, &P, NOW_MS + 60_000), Ok(D1), "once it has expired");
        // At one setHeight, the lower delegate address.
        put(&mut s, &newer, &Delegation { set_height: 1, ..rec(u64::MAX) }).unwrap();
        assert_eq!(primary_address(&s, &P, NOW_MS), Ok(D1), "D1 is below D2");
        // A wallet's own 997 record is no identity's primary.
        let q: B32 = [0x71; 32];
        put_typed(&mut s, &keys::principal(&q), &typed::Principal { anchor: W, ..pr }).unwrap();
        bind(&mut s, &W, q);
        put(&mut s, &k(Holder::Wallet(W), ALL_COLLECTIONS, D1, 997), &rec(u64::MAX)).unwrap();
        assert_eq!(primary_address(&s, &q, NOW_MS), Ok(W));
    }

    #[test]
    fn the_one_delegate_a_reader_keeps() {
        let mut s = State::new();
        let c = C1;
        let one =
            |s: &State, hs: &[Holder], c: &[u8; 20]| one_delegate(s, hs, c, NOW_MS).unwrap().map(|(k, _)| k.delegate);
        let w = [Holder::Wallet(W)];
        assert_eq!(one(&s, &w, &c), None);
        let imported = |eth_block: u64, log_index: u32| Delegation {
            source: Delegation::IMPORTED,
            eth_block,
            log_index,
            set_height: 1,
            expiry: u64::MAX,
            set_by: W,
        };
        let set = |set_height: u64| Delegation { set_height, ..rec(u64::MAX) };
        // The four tiers, last first: use case 1 for every collection, 1
        // for the collection, 3 for every collection, 3 for the collection.
        put(&mut s, &k(Holder::Wallet(W), ALL_COLLECTIONS, [0x01; 20], 1), &imported(10, 1)).unwrap();
        assert_eq!(one(&s, &w, &c), Some([0x01; 20]));
        put(&mut s, &k(Holder::Wallet(W), c, [0x02; 20], 1), &imported(5, 1)).unwrap();
        assert_eq!(one(&s, &w, &c), Some([0x02; 20]));
        put(&mut s, &k(Holder::Wallet(W), ALL_COLLECTIONS, [0x03; 20], 3), &imported(1, 1)).unwrap();
        assert_eq!(one(&s, &w, &c), Some([0x03; 20]));
        put(&mut s, &k(Holder::Wallet(W), c, [0x09; 20], 3), &imported(1, 1)).unwrap();
        assert_eq!(one(&s, &w, &c), Some([0x09; 20]));
        // Within a tier: the later registration among imported records, a
        // SET record over any imported one, the higher setHeight among SET
        // records, then the lower delegate.
        put(&mut s, &k(Holder::Wallet(W), c, [0x08; 20], 3), &imported(1, 2)).unwrap();
        assert_eq!(one(&s, &w, &c), Some([0x08; 20]), "logIndex 2 after 1");
        put(&mut s, &k(Holder::Wallet(W), c, [0x0a; 20], 3), &set(3)).unwrap();
        assert_eq!(one(&s, &w, &c), Some([0x0a; 20]));
        put(&mut s, &k(Holder::Wallet(W), c, [0x0b; 20], 3), &set(4)).unwrap();
        assert_eq!(one(&s, &w, &c), Some([0x0b; 20]));
        put(&mut s, &k(Holder::Wallet(W), c, [0x05; 20], 3), &set(4)).unwrap();
        assert_eq!(one(&s, &w, &c), Some([0x05; 20]), "the lower delegate at one setHeight");
        // One token's record and an expired one count for nothing.
        let token = DelegationKey { all_tokens: 0, token_id: [7; 32], ..k(Holder::Wallet(W), c, [0x04; 20], 3) };
        put(&mut s, &token, &set(9)).unwrap();
        put(&mut s, &k(Holder::Wallet(W), c, [0x06; 20], 3), &Delegation { set_height: 9, ..rec(NOW_MS / 1_000) })
            .unwrap();
        assert_eq!(one(&s, &w, &c), Some([0x05; 20]));
        // Asked for every collection: its two tiers alone.
        assert_eq!(one(&s, &w, &ALL_COLLECTIONS), Some([0x03; 20]));
        // An identity's answer: its wallets' records and its own, one order.
        let q = [Holder::Wallet(D1), Holder::Identity(P)];
        put(&mut s, &k(Holder::Identity(P), ALL_COLLECTIONS, [0x0c; 20], 3), &set(2)).unwrap();
        assert_eq!(one(&s, &q, &c), Some([0x0c; 20]));
        put(&mut s, &k(Holder::Wallet(D1), ALL_COLLECTIONS, [0x0d; 20], 3), &set(3)).unwrap();
        assert_eq!(one(&s, &q, &c), Some([0x0d; 20]), "the higher setHeight, whichever holder");
    }

    #[test]
    fn the_indexes_agree_with_the_records() {
        let (mut s, ks) = world();
        assert_eq!(check_indexes(&s), Ok(6));
        remove(&mut s, &ks[0]).unwrap();
        assert_eq!(check_indexes(&s), Ok(5));
        // An index record left behind, or one missing, is found.
        let mut broken = s.fork();
        records::remove(&mut broken, &ks[1].by_collection()).unwrap();
        assert!(check_indexes(&broken).unwrap_err().contains("no index record by collection"));
        let mut stray = s.fork();
        records::write(&mut stray, &ks[0].by_delegate(), vec![]).unwrap();
        assert!(check_indexes(&stray).unwrap_err().contains("has no delegation"));
        // A walk through an index whose record is gone stops: a broken
        // invariant, never a short answer.
        assert!(matches!(
            by_delegate(&stray, &D1, &Filter::default(), None, 100),
            Err(ExecError::Invariant("an index record without its delegation"))
        ));
    }
}
