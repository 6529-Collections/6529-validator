//! Optional API-mode explanations. Never used to derive or accept a day.
//! Share singleton records. Retain no transfer lots, input history or JSON.

mod disk;

use super::days::ComputedInput;
use chain_tx::hash::B32;
use commit::tdh::Export;
use std::collections::BTreeMap;
use std::sync::Arc;
use tdh_core::bignum::U256;
use tdh_core::scores::{boost_parts, BoostParts, Record};
use tdh_core::types::{Address, Collection};

#[derive(Default)]
pub(super) struct Cache(BTreeMap<u32, Arc<Details>>);

impl Cache {
    pub(super) fn put(&mut self, day: u32, details: Details) {
        self.0.insert(day, Arc::new(details));
        // Keep yesterday while a new candidate awaits application.
        while self.0.len() > 2 {
            self.0.pop_first();
        }
    }

    pub(super) fn get(&self, day: u32, wallet: &B32, token: &B32) -> Option<Arc<Details>> {
        let d = self.0.get(&day)?;
        d.matches(wallet, token).then(|| d.clone())
    }
}

pub struct Details {
    wallet_root: B32,
    token_root: B32,
    wallets: BTreeMap<[u8; 20], Arc<Figures>>,
    clusters: BTreeMap<B32, Arc<Figures>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Figures {
    pub wallets: Vec<Address>,
    pub balance: u128,
    pub raw: u128,
    pub base: u128,
    pub boost: BoostParts,
    pub season_ids: Vec<usize>,
    pub max_edition: u128,
    pub beta: u128,
    pub final_tdh: u128,
    pub rate_e4: u128,
    pub tokens: Vec<Token>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Token {
    pub collection: Collection,
    pub contract: Address,
    pub id: U256,
    pub balance: u64,
    pub positive_copies: u64,
    pub raw: u64,
    pub base: u64,
    pub final_tdh: u64,
    pub rate_cents: u128,
    pub denominator: u64,
}

impl Figures {
    fn capture(c: &ComputedInput<'_>, r: &Record) -> Option<Self> {
        let elig = &c.output.eligibility;
        let mut season_ids = Vec::new();
        let boost = boost_parts(&r.tokens, elig, c.registry, |id| season_ids.push(id));
        if boost.beta() != r.beta {
            return None;
        }
        let mut tokens = Vec::with_capacity(r.tokens.len());
        for (k, v) in &r.tokens {
            let denominator = match k.0 {
                Collection::Memes => *elig.editions.get(&k.1)?,
                Collection::Gradients => elig.gradient_count,
                Collection::NextGen => {
                    let id = tdh_core::eligibility::nextgen_collection(&k.1, c.registry);
                    *elig.nextgen_counts.get(&id)?
                }
            };
            tokens.push(Token {
                denominator: denominator.try_into().ok()?,
                collection: k.0,
                contract: c.registry.address_of(k.0),
                id: k.1,
                balance: v.balance.try_into().ok()?,
                positive_copies: v.positive_copies.try_into().ok()?,
                raw: v.raw.try_into().ok()?,
                base: v.base.try_into().ok()?,
                final_tdh: (*r.token_finals.get(k)?).try_into().ok()?,
                rate_cents: *elig.rates.get(k)?,
            });
        }
        Some(Self {
            wallets: r.wallets.clone(),
            balance: r.balance,
            raw: r.raw,
            base: r.base,
            boost,
            season_ids,
            max_edition: elig.h,
            beta: r.beta,
            final_tdh: r.final_tdh,
            rate_e4: r.rate_e4,
            tokens,
        })
    }
}

impl Details {
    /// Both applied lists must match. Equal aggregate scores alone say
    /// nothing about the membership or the token calculation.
    pub fn matches(&self, wallet_root: &B32, token_root: &B32) -> bool {
        self.wallet_root == *wallet_root && self.token_root == *token_root
    }

    pub(super) fn capture(c: &ComputedInput<'_>, export: &Export) -> Option<Self> {
        let mut wallets = BTreeMap::new();
        let mut clusters = BTreeMap::new();
        for leaf in &export.wallet_leaves {
            let wallet = Arc::new(Figures::capture(c, c.output.wallets.get(&leaf.wallet)?)?);
            if wallet.final_tdh != u128::from(leaf.wallet_tdh) {
                return None;
            }
            if let std::collections::btree_map::Entry::Vacant(slot) = clusters.entry(leaf.cid) {
                let group = if leaf.wallet_count == 1 {
                    wallet.clone()
                } else {
                    let key = c.output.clusters.identity_key(&leaf.wallet);
                    Arc::new(Figures::capture(c, c.output.identities.get(&key)?)?)
                };
                if group.final_tdh != u128::from(leaf.identity_tdh) {
                    return None;
                }
                slot.insert(group);
            }
            wallets.insert(leaf.wallet.0, wallet);
        }
        Some(Self { wallet_root: export.wallet_root, token_root: export.token_root, wallets, clusters })
    }

    pub fn wallet(&self, wallet: &[u8; 20]) -> Option<&Figures> {
        self.wallets.get(wallet).map(Arc::as_ref)
    }

    pub fn cluster(&self, cid: &B32) -> Option<&Figures> {
        self.clusters.get(cid).map(Arc::as_ref)
    }
}

/// Two token rows and one cutoff group for the API's paging tests.
#[cfg(feature = "test-utils")]
pub fn fixture(wallet: [u8; 20], peer: [u8; 20], cid: B32) -> Details {
    fixture_with_roots(wallet, peer, cid, [0; 32], [0; 32])
}

#[cfg(any(test, feature = "test-utils"))]
pub fn fixture_with_roots(wallet: [u8; 20], peer: [u8; 20], cid: B32, wallet_root: B32, token_root: B32) -> Details {
    let make = |members, n| {
        let token = |id| Token {
            collection: Collection::Memes,
            contract: Address([0x33; 20]),
            id: U256::from_u128(id),
            balance: 1,
            positive_copies: 1,
            raw: n,
            base: n,
            final_tdh: n,
            rate_cents: 123,
            denominator: 100,
        };
        Arc::new(Figures {
            wallets: members,
            balance: 2,
            raw: u128::from(n) * 2,
            base: u128::from(n) * 2,
            boost: BoostParts::default(),
            season_ids: vec![],
            max_edition: 123,
            beta: 100,
            final_tdh: u128::from(n) * 2,
            rate_e4: 24600,
            tokens: vec![token(1), token(2)],
        })
    };
    Details {
        wallet_root,
        token_root,
        wallets: BTreeMap::from([(wallet, make(vec![Address(wallet)], 500))]),
        clusters: BTreeMap::from([(cid, make(vec![Address(wallet), Address(peer)], 1500))]),
    }
}
