//! A devnet's weights (ARCHITECTURE.md, "Devnet"): each test identity of
//! the genesis weighs what the identity of its rank weighs in the replayed
//! cycle, so the roster, the cap and the certificate's shares are real in
//! size while every wallet is a test wallet.

use node_api::types::{Address, IdentityWeights};
use node_api::{DevnetGenesis, B32};
use protocol::cap::{GroupDef, GroupSet, MemberFlag};
use std::collections::BTreeMap;

fn parse_wallets(list: &[String]) -> Result<Vec<Address>, String> {
    let mut v = list.iter().map(|w| Address::parse(w)).collect::<Result<Vec<Address>, String>>()?;
    v.sort();
    v.dedup();
    Ok(v)
}

/// The cid of a genesis identity: `commit::tdh::cid` of its wallets,
/// ascending.
///
/// # Errors
///
/// A wallet that is not an address, or none.
pub fn identity_cid(wallets: &[String]) -> Result<(B32, Vec<Address>), String> {
    let w = parse_wallets(wallets)?;
    Ok((commit::tdh::cid(&w)?, w))
}

/// The weights the roster uses on a devnet: the genesis's test identities
/// (cid of their wallets) with the TDH of the real identity of each one's
/// rank in `replayed`, which keeps its `weight_basis` and `network_tdh`.
///
/// Ranks count from 1, the identity with the most TDH, ties to the lower
/// cid. A rank beyond the replayed identities weighs nothing. Two test
/// identities may share a rank: each weighs that identity's TDH.
///
/// # Errors
///
/// A genesis identity whose wallets are not addresses, or two test
/// identities with the same wallets.
pub fn proxy_weights(replayed: &IdentityWeights, genesis: &DevnetGenesis) -> Result<IdentityWeights, String> {
    // The chain's devnet wallet list ranks by the same function.
    let ranked = chain_node::engine::daily::derive::ranked_tdh(&replayed.identity_tdh);
    let mut identity_tdh = BTreeMap::new();
    let mut identity_wallets = BTreeMap::new();
    for (i, id) in genesis.identities.iter().enumerate() {
        let (cid, wallets) = identity_cid(&id.wallets).map_err(|e| format!("identity {i}: {e}"))?;
        let tdh = chain_node::engine::daily::derive::tdh_of_rank(&ranked, id.rank);
        if identity_wallets.insert(cid, wallets).is_some() {
            return Err(format!("identity {i}: the same wallets as an earlier identity"));
        }
        identity_tdh.insert(cid, tdh);
    }
    Ok(IdentityWeights {
        cycle_day: replayed.cycle_day,
        weight_basis: replayed.weight_basis,
        network_tdh: replayed.network_tdh,
        identity_tdh,
        identity_wallets,
    })
}

/// The cap's designated groups on a devnet (the genesis's, over test
/// wallets); mainnet uses `protocol::cap::GroupSet::d115()`.
///
/// The protocol crate names groups with `&'static str`: the names are
/// leaked, once per call. The node calls this once when it starts.
///
/// # Errors
///
/// A wallet that is not an address, or a `full` wallet that is not a
/// member.
pub fn groups(genesis: &DevnetGenesis) -> Result<GroupSet, String> {
    let mut groups = Vec::new();
    for g in &genesis.groups {
        let members = parse_wallets(&g.wallets)?;
        let full = parse_wallets(&g.full)?;
        if let Some(f) = full.iter().find(|f| !members.contains(f)) {
            return Err(format!("group {:?}: {f} is full but not a member", g.name));
        }
        let name: &'static str = Box::leak(g.name.clone().into_boxed_str());
        groups.push(GroupDef {
            name,
            wallets: members
                .iter()
                .map(|a| (*a, if full.contains(a) { MemberFlag::Full } else { MemberFlag::Cut }))
                .collect(),
        });
    }
    Ok(GroupSet { version: if groups.is_empty() { 0 } else { 1 }, groups })
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::devnet::{Bundles, DevnetGroup, DevnetIdentity, DevnetNode, DEVNET_FORMAT};

    fn addr(i: u8) -> String {
        format!("0x{}", format!("{i:02x}").repeat(20))
    }

    fn genesis(ranks: &[(Vec<u8>, u32)]) -> DevnetGenesis {
        DevnetGenesis {
            format: DEVNET_FORMAT,
            name: "w".into(),
            epoch_real_unix_ms: 0,
            first_day: 10,
            last_day: 12,
            cycle_seconds: 720,
            lead_seconds: 3600,
            finality_delay_seconds: 900,
            chain_tdh_days_from_slot: None,
            champion_keys: None,
            bundles: Bundles::Synthetic { seed: 1 },
            identities: ranks
                .iter()
                .map(|(w, r)| DevnetIdentity { wallets: w.iter().map(|i| addr(*i)).collect(), rank: *r })
                .collect(),
            groups: vec![],
            nodes: vec![DevnetNode {
                name: "node-0".into(),
                listen: "/ip4/127.0.0.1/tcp/47000".into(),
                peer_id: "x".into(),
                ui_bind: "127.0.0.1:46000".into(),
                bootstrap: true,
            }],
        }
    }

    /// The chain's devnet wallet list gives each test identity's wallets
    /// what the daily side weighs that identity (`proxy_weights`): the same
    /// cid and the same TDH, over a day with a tie, a shared rank and a
    /// rank past the replay. Both rank by chain-node's `ranked_tdh`.
    #[test]
    fn the_chains_devnet_list_weighs_each_test_identity_as_the_daily_side() {
        use chain_node::engine::daily::derive::DevnetTdh;
        let g = genesis(&[(vec![1], 1), (vec![2, 3], 2), (vec![4], 2), (vec![5], 3), (vec![6], 9)]);
        let r = replayed();
        let daily = proxy_weights(&r, &g).unwrap();
        let ids: Vec<(Vec<[u8; 20]>, u32)> = g
            .identities
            .iter()
            .map(|i| (i.wallets.iter().map(|w| Address::parse(w).unwrap().0).collect(), i.rank))
            .collect();
        let export = commit::tdh::Export {
            wallet_leaves: vec![],
            token_leaves: vec![],
            wallet_root: [0; 32],
            token_root: [0; 32],
            identity_count: 0,
            total_tdh: 0,
            identity_tdh: r.identity_tdh.clone(),
            identity_wallets: BTreeMap::new(),
        };
        let leaves = DevnetTdh::new(ids).unwrap().leaves(&export);
        assert_eq!(leaves.len(), 6, "every test wallet listed");
        for l in &leaves {
            let cid = daily
                .identity_wallets
                .iter()
                .find(|(_, ws)| ws.iter().any(|w| w.0 == l.wallet))
                .map(|(c, _)| *c)
                .expect("the wallet's identity");
            assert_eq!(l.cid, cid, "the same cid");
            assert_eq!(l.identity_tdh, daily.identity_tdh[&cid], "the same TDH for {:?}", l.wallet);
        }
    }

    fn replayed() -> IdentityWeights {
        let identity_tdh: BTreeMap<B32, u64> =
            [([1; 32], 500), ([2; 32], 900), ([3; 32], 900), ([4; 32], 10), ([5; 32], 0)].into_iter().collect();
        IdentityWeights {
            cycle_day: 9,
            weight_basis: [7; 32],
            network_tdh: 2_310,
            identity_wallets: identity_tdh.keys().map(|k| (*k, vec![])).collect(),
            identity_tdh,
        }
    }

    #[test]
    fn test_identities_borrow_the_tdh_of_their_rank() {
        let g = genesis(&[(vec![0x22, 0x11], 1), (vec![0x33], 3), (vec![0x44], 2), (vec![0x55], 9)]);
        let w = proxy_weights(&replayed(), &g).unwrap();
        assert_eq!(w.weight_basis, [7; 32]);
        assert_eq!(w.network_tdh, 2_310);
        assert_eq!(w.cycle_day, 9);
        let (c1, w1) = identity_cid(&[addr(0x22), addr(0x11)]).unwrap();
        assert_eq!(w1[0].0[0], 0x11, "wallets ascending");
        assert_eq!(w.identity_tdh[&c1], 900, "rank 1: the higher of two tied 900s, ties to the lower cid");
        let (c3, _) = identity_cid(&[addr(0x33)]).unwrap();
        assert_eq!(w.identity_tdh[&c3], 500);
        let (c2, _) = identity_cid(&[addr(0x44)]).unwrap();
        assert_eq!(w.identity_tdh[&c2], 900);
        let (c9, _) = identity_cid(&[addr(0x55)]).unwrap();
        assert_eq!(w.identity_tdh[&c9], 0, "beyond the ranked identities");
        assert_eq!(w.identity_wallets.len(), 4);
        // The same wallets twice is refused.
        let g = genesis(&[(vec![0x11], 1), (vec![0x11], 2)]);
        assert!(proxy_weights(&replayed(), &g).is_err());
    }

    #[test]
    fn groups_come_from_the_genesis() {
        let mut g = genesis(&[(vec![0x11], 1)]);
        assert_eq!(groups(&g).unwrap(), GroupSet::none());
        g.groups =
            vec![DevnetGroup { name: "test group".into(), wallets: vec![addr(1), addr(2)], full: vec![addr(2)] }];
        let s = groups(&g).unwrap();
        assert_eq!(s.groups.len(), 1);
        assert_eq!(s.groups[0].party_id(), keys::keccak256(b"test group"));
        let a2 = Address::parse(&addr(2)).unwrap();
        assert_eq!(s.group_of(&[a2]), Some((0, MemberFlag::Full)));
        g.groups[0].full = vec![addr(3)];
        assert!(groups(&g).is_err());
    }
}
