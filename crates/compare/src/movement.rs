//! T1's signature (P38 §3.3.2): an identity with two or more movements of
//! one token inside one block.
//!
//! Inside a block the live system orders an identity's rows by its
//! same-second comparator over merged rows (DEV-1, DEV-2, BUG-1 to BUG-3),
//! TDH v1.4 by log position across transactions, with each token's movements
//! netted within one transaction (P26 §7.1, D131). Only such a block can
//! make the two disagree.
//! The signature does not prove the cause: it selects the tokens that
//! [`crate::legacy`]'s emulation replays, and only a reproduction of the
//! live record classifies; otherwise the signature is a hint.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use tdh_core::consolidation::ClusterMap;
use tdh_core::registry::Registry;
use tdh_core::types::{Address, TokenKey, Transfer};

/// For each identity, the tokens with a T1 signature.
#[derive(Clone, Debug, Default)]
pub struct MovementIndex {
    /// Identity, by its smallest member, to signature tokens.
    by_rep: BTreeMap<Address, BTreeSet<TokenKey>>,
    rep: HashMap<Address, Address>,
    /// Number of (identity, token, block) groups with two or more movements.
    pub groups: usize,
}

impl MovementIndex {
    /// Index the transfers of blocks `<= cutoff_block` under `clusters`.
    /// A movement is a transfer that moves something (amount above 0,
    /// sender not the recipient); it touches the identities of its sender
    /// and recipient that are not among the registry's sinks (P26 §3.4,
    /// §10), once each.
    pub fn build(transfers: &[Transfer], cutoff_block: u64, clusters: &ClusterMap, reg: &Registry) -> MovementIndex {
        let mut rep: HashMap<Address, Address> = HashMap::new();
        for c in &clusters.clusters {
            if let Some(first) = c.iter().min() {
                for w in c {
                    rep.insert(*w, *first);
                }
            }
        }
        let rep_of = |w: &Address| *rep.get(w).unwrap_or(w);
        let mut counts: HashMap<(Address, TokenKey, u64), u32> = HashMap::new();
        for t in transfers {
            if t.block > cutoff_block || t.amount == 0 || t.from == t.to {
                continue;
            }
            let mut touched: Vec<Address> = Vec::with_capacity(2);
            for w in [t.from, t.to] {
                if !reg.is_sink(&w) {
                    let r = rep_of(&w);
                    if !touched.contains(&r) {
                        touched.push(r);
                    }
                }
            }
            for r in touched {
                *counts.entry((r, t.token_key(), t.block)).or_insert(0) += 1;
            }
        }
        let mut by_rep: BTreeMap<Address, BTreeSet<TokenKey>> = BTreeMap::new();
        let mut groups = 0;
        for ((r, k, _), n) in counts {
            if n >= 2 {
                groups += 1;
                by_rep.entry(r).or_default().insert(k);
            }
        }
        MovementIndex { by_rep, rep, groups }
    }

    /// The signature tokens of the identity that `wallet` belongs to.
    pub fn tokens_of_wallet(&self, wallet: &Address) -> Option<&BTreeSet<TokenKey>> {
        self.by_rep.get(self.rep.get(wallet).unwrap_or(wallet))
    }

    /// The signature tokens of an identity given by its members.
    pub fn tokens_of_identity(&self, wallets: &[Address]) -> Option<&BTreeSet<TokenKey>> {
        wallets.iter().min().and_then(|w| self.tokens_of_wallet(w))
    }

    /// Identities with at least one signature token.
    pub fn identities(&self) -> usize {
        self.by_rep.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tdh_core::bignum::U256;
    use tdh_core::types::{Collection, ZERO};

    pub fn tr(block: u64, from: Address, to: Address, id: u128) -> Transfer {
        Transfer {
            block,
            tx_index: 0,
            log_index: 0,
            batch_pos: 0,
            timestamp: block * 12,
            tx_hash: [0; 32],
            collection: Collection::Memes,
            token: U256::from_u128(id),
            from,
            to,
            amount: 1,
        }
    }

    #[test]
    fn two_movements_in_one_block() {
        let (a, b, c) = (Address([1; 20]), Address([2; 20]), Address([3; 20]));
        let clusters = ClusterMap::default();
        let t = vec![
            tr(10, ZERO, a, 1),
            tr(20, a, b, 1), // out and back in one block: both a and b
            tr(20, b, a, 1),
            tr(30, a, c, 2), // one movement per block only
            tr(31, c, a, 2),
            tr(40, a, a, 3), // a self-transfer moves nothing
            tr(40, a, a, 3),
        ];
        let idx = MovementIndex::build(&t, 100, &clusters, &Registry::v1_0());
        let one: BTreeSet<TokenKey> = [(Collection::Memes, U256::from_u128(1))].into_iter().collect();
        assert_eq!(idx.tokens_of_wallet(&a), Some(&one));
        assert_eq!(idx.tokens_of_wallet(&b), Some(&one));
        assert_eq!(idx.tokens_of_wallet(&c), None);
        assert_eq!(idx.groups, 2);
        // Blocks after the cutoff do not count.
        assert_eq!(MovementIndex::build(&t, 19, &clusters, &Registry::v1_0()).identities(), 0);
    }
}
