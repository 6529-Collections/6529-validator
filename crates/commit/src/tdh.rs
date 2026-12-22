//! The TDH export tree, the per-token tree and the cycle root.
//!
//! - cid: P28 §2.4.
//! - Export leaves and tree: P28 §4.3-§4.4, the tree P49 §4.4 reads TDH from.
//! - Per-token leaves and tree: P28 §4.12.
//! - `tdhRuleId` and P28's own export header: P28 §4.5.
//! - The cycle root validators sign: P53 §4.2.

use crate::abi::Abi;
use crate::tree;
use crate::{keccak256, B32};
use std::collections::BTreeMap;
use tdh_core::bignum::U256;
use tdh_core::registry::Registry;
use tdh_core::snapshot::CycleOutput;
use tdh_core::types::Address;

/// `cid = H("6529.TdhIdentity.v1", address[] wallets)`, wallets strictly
/// ascending (P28 §2.4).
pub fn cid(wallets: &[Address]) -> Result<B32, String> {
    if wallets.is_empty() || wallets.windows(2).any(|w| w[0] >= w[1]) {
        return Err("cid wallets must be non-empty and strictly ascending".into());
    }
    Ok(Abi::tagged("6529.TdhIdentity.v1").addresses(wallets).hash())
}

/// One export leaf (P28 §4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletLeaf {
    pub wallet: Address,
    pub cid: B32,
    pub identity_tdh: u64,
    pub wallet_tdh: u64,
    pub wallet_count: u8,
}

impl WalletLeaf {
    pub fn hash(&self) -> B32 {
        Abi::tagged("6529.TdhWalletLeaf.v1")
            .address(&self.wallet)
            .bytes32(&self.cid)
            .uint(self.identity_tdh)
            .uint(self.wallet_tdh)
            .uint(self.wallet_count as u64)
            .hash()
    }
}

/// One per-token leaf (P28 §4.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenLeaf {
    pub cid: B32,
    pub contract: Address,
    pub token_id: U256,
    pub token_tdh: u64,
}

impl TokenLeaf {
    pub fn hash(&self) -> B32 {
        Abi::tagged("6529.TdhTokenLeaf.v1")
            .bytes32(&self.cid)
            .address(&self.contract)
            .uint256(&self.token_id.0)
            .uint(self.token_tdh)
            .hash()
    }
}

/// `tdhRuleId = H("6529.TdhRule.v1", keccak256(rule version), registryHash)`
/// (P28 §4.5).
pub fn rule_id(rule_version: &str, registry_hash: &B32) -> B32 {
    Abi::tagged("6529.TdhRule.v1").bytes32(&keccak256(rule_version.as_bytes())).bytes32(registry_hash).hash()
}

/// Whether the export keeps the registry's sinks, the zero and dead
/// addresses (the network D168).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Sinks {
    /// P28 §4.3, §4.5 and the token leaves as written on 2026-10-11: no
    /// leaves for the sink identities, and `totalTDH` without them. Chain
    /// `6529-validator-1`, whose days end at cycle 20764.
    Left,
    /// TDH v1.4 as written (D168): the sink identities keep their wallet and
    /// token leaves, `identityCount` counts them, and `totalTDH` is P26's
    /// `total_final`, the total 6529.io shows. Chain `6529-validator-2`,
    /// from cycle 20765. Vote weights still leave the sinks out (D121).
    Kept,
}

/// The export of one cycle: both trees and the counts the header binds.
#[derive(Clone, Debug)]
pub struct Export {
    /// Ascending by wallet address.
    pub wallet_leaves: Vec<WalletLeaf>,
    /// Ascending by (cid, contract, tokenId).
    pub token_leaves: Vec<TokenLeaf>,
    pub wallet_root: B32,
    pub token_root: B32,
    /// Identities with a wallet record; the sink identities only under
    /// [`Sinks::Kept`].
    pub identity_count: u32,
    /// Sum of identity TDH (P26 §8.5): `total_final_excluding_sinks` under
    /// [`Sinks::Left`], `total_final` under [`Sinks::Kept`].
    pub total_tdh: u64,
    /// Identity TDH by cid, non-sink identities only under either rule: the
    /// weights of the next cycle's votes (P53 §6.1).
    pub identity_tdh: BTreeMap<B32, u64>,
    /// Wallets of each non-sink identity by cid, ascending.
    pub identity_wallets: BTreeMap<B32, Vec<Address>>,
}

fn u64_of(v: u128, what: &str) -> Result<u64, String> {
    u64::try_from(v).map_err(|_| format!("{} = {} does not fit uint64", what, v))
}

/// An identity of one of the registry's sinks (P26 §3.4, §10). A sink is
/// never consolidated (§6.1), so its identity is the sink alone.
fn is_sink_identity(wallets: &[Address], reg: &Registry) -> bool {
    wallets.len() == 1 && reg.is_sink(&wallets[0])
}

/// Build the export of a computed cycle (P28 §4.3, §4.4, §4.12), with the
/// sink identities left out or kept ([`Sinks`]).
pub fn build_export(out: &CycleOutput, reg: &Registry, sinks: Sinks) -> Result<Export, String> {
    // Identities by key, with their cids.
    let mut by_key: BTreeMap<&str, (B32, u64)> = BTreeMap::new();
    let mut identity_tdh = BTreeMap::new();
    let mut identity_wallets = BTreeMap::new();
    let mut token_leaves = Vec::new();
    for (key, rec) in &out.identities {
        let sink = is_sink_identity(&rec.wallets, reg);
        if sink && sinks == Sinks::Left {
            continue;
        }
        let c = cid(&rec.wallets)?;
        let f = u64_of(rec.final_tdh, "identity TDH")?;
        by_key.insert(key.as_str(), (c, f));
        // A sink cannot authorize a key, so it never weighs a vote (D121,
        // D168): the weights are the same under either rule.
        if !sink {
            identity_tdh.insert(c, f);
            identity_wallets.insert(c, rec.wallets.clone());
        }
        for (tk, tf) in &rec.token_finals {
            if *tf == 0 {
                continue;
            }
            token_leaves.push(TokenLeaf {
                cid: c,
                contract: reg.address_of(tk.0),
                token_id: tk.1,
                token_tdh: u64_of(*tf, "token TDH")?,
            });
        }
    }
    token_leaves.sort_by_key(|l| (l.cid, l.contract, l.token_id));

    let mut wallet_leaves = Vec::with_capacity(out.wallets.len());
    for (w, rec) in &out.wallets {
        let key = out.clusters.identity_key(w);
        let Some(&(c, itdh)) = by_key.get(key.as_str()) else {
            continue; // a sink identity under Sinks::Left: no leaf (P28 §4.3)
        };
        let members = out.clusters.members(w);
        wallet_leaves.push(WalletLeaf {
            wallet: *w,
            cid: c,
            identity_tdh: itdh,
            wallet_tdh: u64_of(rec.final_tdh, "wallet TDH")?,
            wallet_count: u8::try_from(members.len()).map_err(|_| "cluster larger than 255")?,
        });
    }
    // BTreeMap order is byte order, which is numeric address order.
    let wh: Vec<B32> = wallet_leaves.iter().map(WalletLeaf::hash).collect();
    let th: Vec<B32> = token_leaves.iter().map(TokenLeaf::hash).collect();
    Ok(Export {
        wallet_root: tree::root("6529.TdhWalletRoot.v1", &wh),
        token_root: tree::root("6529.TdhTokenRoot.v1", &th),
        identity_count: u32::try_from(by_key.len()).map_err(|_| "identity count")?,
        total_tdh: u64_of(
            match sinks {
                Sinks::Left => out.totals.final_excluding_sinks,
                Sinks::Kept => out.totals.final_tdh,
            },
            "total TDH",
        )?,
        wallet_leaves,
        token_leaves,
        identity_tdh,
        identity_wallets,
    })
}

/// The cycle header (P53 §4.2): the preimage of the cycle root without
/// NETWORK_ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CycleHeader {
    pub cycle_day: u32,
    pub boundary: u64,
    pub tdh_rule_id: B32,
    pub cutoff_number: u64,
    pub cutoff_hash: B32,
    pub cutoff_timestamp: u64,
    pub wallet_root: B32,
    pub wallet_count: u32,
    pub identity_count: u32,
    pub total_tdh: u64,
    pub token_root: B32,
    pub token_count: u32,
}

impl CycleHeader {
    /// Assemble the header of cycle `day` from its export and cutoff.
    pub fn new(day: u32, rule_id: B32, cutoff: (u64, B32, u64), export: &Export) -> Result<Self, String> {
        Ok(CycleHeader {
            cycle_day: day,
            boundary: day as u64 * 86_400,
            tdh_rule_id: rule_id,
            cutoff_number: cutoff.0,
            cutoff_hash: cutoff.1,
            cutoff_timestamp: cutoff.2,
            wallet_root: export.wallet_root,
            wallet_count: u32::try_from(export.wallet_leaves.len()).map_err(|_| "wallet count")?,
            identity_count: export.identity_count,
            total_tdh: export.total_tdh,
            token_root: export.token_root,
            token_count: u32::try_from(export.token_leaves.len()).map_err(|_| "token count")?,
        })
    }

    /// `cycleRoot_N = H("6529.TdhCycleRoot.v1", NETWORK_ID, header fields)`.
    pub fn root(&self, network_id: &B32) -> B32 {
        Abi::tagged("6529.TdhCycleRoot.v1")
            .bytes32(network_id)
            .uint(self.cycle_day as u64)
            .uint(self.boundary)
            .bytes32(&self.tdh_rule_id)
            .uint(self.cutoff_number)
            .bytes32(&self.cutoff_hash)
            .uint(self.cutoff_timestamp)
            .bytes32(&self.wallet_root)
            .uint(self.wallet_count as u64)
            .uint(self.identity_count as u64)
            .uint(self.total_tdh)
            .bytes32(&self.token_root)
            .uint(self.token_count as u64)
            .hash()
    }
}

/// P28 §4.5's export header, for the later posting path. v1 does not sign
/// it (P53 §4.3).
#[derive(Clone, Debug)]
pub struct ExportHeader {
    pub network_id: B32,
    pub cycle_day: u32,
    pub boundary: u64,
    pub tdh_rule_id: B32,
    pub eth_cycle_commitment: B32,
    pub cutoff_number: u64,
    pub cutoff_hash: B32,
    pub cutoff_timestamp: u64,
    pub accounting_root: B32,
    pub wallet_root: B32,
    pub wallet_count: u32,
    pub identity_count: u32,
    pub total_tdh: u64,
    pub prev_export_hash: B32,
}

impl ExportHeader {
    pub fn hash(&self) -> B32 {
        Abi::tagged("6529.TdhExport.v1")
            .bytes32(&self.network_id)
            .uint(self.cycle_day as u64)
            .uint(self.boundary)
            .bytes32(&self.tdh_rule_id)
            .bytes32(&self.eth_cycle_commitment)
            .uint(self.cutoff_number)
            .bytes32(&self.cutoff_hash)
            .uint(self.cutoff_timestamp)
            .bytes32(&self.accounting_root)
            .bytes32(&self.wallet_root)
            .uint(self.wallet_count as u64)
            .uint(self.identity_count as u64)
            .uint(self.total_tdh)
            .bytes32(&self.prev_export_hash)
            .hash()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::network_id;
    use crate::{hex32, tree};

    fn a(d: u8) -> Address {
        Address([d; 20])
    }

    /// P28 §4.11: five wallets, identity X = {0x11.., 0x33..}.
    #[test]
    fn p28_section_4_11_vector() {
        let x = cid(&[a(0x11), a(0x33)]).unwrap();
        assert_eq!(hex32(&x), "0xcdee55c0e111c2a4cc7cad2d3f9f65f752f4a6c36082f45e258638ba5dd0afcb");
        assert_eq!(
            hex32(&cid(&[a(0x22)]).unwrap()),
            "0x8fc6d9e3416c326a713c42349054a4e77b0273481ed91688b4cc78ff9c55fdbe"
        );
        let rows = [
            (0x11, x, 1500, 1000, 2),
            (0x22, cid(&[a(0x22)]).unwrap(), 250, 250, 1),
            (0x33, x, 1500, 400, 2),
            (0x44, cid(&[a(0x44)]).unwrap(), 0, 0, 1),
            (0x55, cid(&[a(0x55)]).unwrap(), 77, 77, 1),
        ];
        let leaves: Vec<B32> = rows
            .iter()
            .map(|&(w, c, i, wt, n)| {
                WalletLeaf { wallet: a(w), cid: c, identity_tdh: i, wallet_tdh: wt, wallet_count: n }.hash()
            })
            .collect();
        assert_eq!(hex32(&leaves[0]), "0x005264c8752c7274f89dd66a99cd739157773a98d3efcd2cb25fddb56f00f2b3");
        assert_eq!(hex32(&leaves[4]), "0xf81ac8ff2dcc842a7eb5dcce1d7666c5baed3041baba55a2822f23bdccb0c94f");
        assert_eq!(hex32(&tree::top(&leaves)), "0x21fdd4b984cf0643cc2099d912fd866feefc40f4d973fc0184302022c60c6bb0");
        let root5 = tree::root("6529.TdhWalletRoot.v1", &leaves);
        assert_eq!(hex32(&root5), "0x0e83847e3e2988382cfeea799feb510e088af122c8978ade3b19da2a287b9ac9");
        assert_eq!(
            hex32(&tree::root("6529.TdhWalletRoot.v1", &leaves[..1])),
            "0x8c1f0c3a6b7375da3fec06336de8e8c7b0be10596675696940e1ed25ee88d9df"
        );
        assert_eq!(
            hex32(&tree::root("6529.TdhWalletRoot.v1", &[])),
            "0x050255c7eaea8b83a08b806d8e0bb60f8f05789acfa7a6f30d67be6721376899"
        );
        let p2 = tree::proof(&leaves, 2);
        assert_eq!(p2.len(), 3);
        assert_eq!(p2[0], leaves[3]);
        assert_eq!(p2[2], leaves[4]);
        assert_eq!(tree::proof(&leaves, 4).len(), 1);

        let nid = network_id("6529-devnet-1", &keccak256(b"example genesis commitment"));
        let header = ExportHeader {
            network_id: nid,
            cycle_day: 20_737,
            boundary: 20_737 * 86_400,
            tdh_rule_id: keccak256(b"example rule"),
            eth_cycle_commitment: keccak256(b"example eth cycle"),
            cutoff_number: 26_165_481,
            cutoff_hash: keccak256(b"example cutoff"),
            cutoff_timestamp: 1_791_676_799,
            accounting_root: keccak256(b"example accounting"),
            wallet_root: root5,
            wallet_count: 5,
            identity_count: 4,
            total_tdh: 1_827,
            prev_export_hash: [0u8; 32],
        };
        assert_eq!(hex32(&header.hash()), "0x3d50a0ece059a5ac675b8237e26deca937430b8e324fb28525d57dd495d197c1");
    }

    /// D168's vector: P28 §4.11's five wallets plus the two sinks, the zero
    /// address (identity and wallet TDH 900) and the dead address (100),
    /// each its own identity with one wallet. Seven leaves ascending by
    /// address (zero, dead, then §4.11's), identityCount 6 and totalTDH
    /// 2,827, the §4.11 header otherwise. Program B checks the same values
    /// (`crates/tdh-b/tests/p28.rs`, `d168_vector_with_sinks`).
    #[test]
    fn d168_vector_with_sinks() {
        let zero = Address([0; 20]);
        let mut dead = [0u8; 20];
        dead[18] = 0xde;
        dead[19] = 0xad;
        let dead = Address(dead);
        let x = cid(&[a(0x11), a(0x33)]).unwrap();
        let rows = [
            (zero, cid(&[zero]).unwrap(), 900, 900, 1),
            (dead, cid(&[dead]).unwrap(), 100, 100, 1),
            (a(0x11), x, 1500, 1000, 2),
            (a(0x22), cid(&[a(0x22)]).unwrap(), 250, 250, 1),
            (a(0x33), x, 1500, 400, 2),
            (a(0x44), cid(&[a(0x44)]).unwrap(), 0, 0, 1),
            (a(0x55), cid(&[a(0x55)]).unwrap(), 77, 77, 1),
        ];
        assert!(rows.windows(2).all(|w| w[0].0 < w[1].0), "ascending by address");
        let leaves: Vec<B32> = rows
            .iter()
            .map(|&(w, c, i, wt, n)| {
                WalletLeaf { wallet: w, cid: c, identity_tdh: i, wallet_tdh: wt, wallet_count: n }.hash()
            })
            .collect();
        let root7 = tree::root("6529.TdhWalletRoot.v1", &leaves);
        let nid = network_id("6529-devnet-1", &keccak256(b"example genesis commitment"));
        let header = ExportHeader {
            network_id: nid,
            cycle_day: 20_737,
            boundary: 20_737 * 86_400,
            tdh_rule_id: keccak256(b"example rule"),
            eth_cycle_commitment: keccak256(b"example eth cycle"),
            cutoff_number: 26_165_481,
            cutoff_hash: keccak256(b"example cutoff"),
            cutoff_timestamp: 1_791_676_799,
            accounting_root: keccak256(b"example accounting"),
            wallet_root: root7,
            wallet_count: 7,
            identity_count: 6,
            total_tdh: 2_827,
            prev_export_hash: [0u8; 32],
        };
        let got = [
            hex32(&rows[0].1),
            hex32(&rows[1].1),
            hex32(&leaves[0]),
            hex32(&leaves[1]),
            hex32(&tree::top(&leaves)),
            hex32(&root7),
            hex32(&header.hash()),
        ];
        let want = [
            "0x6420d6452d15eda5c55e5a601d7e4e802482c22c5d7b1177553daac5adfbf2ae",
            "0xb6aa3c4c98799abbf65bb237fc43ed9aa2648019d49b367dbea7b2d3997becc1",
            "0x56f4bb977567b52130979e1420c783f36b0fb07caede2119e73c4d1106ef09a4",
            "0xb9b849db83b60fc8610ef6e2dc5f02426e210aae291c6a2340eb868266dfb49f",
            "0x99841f9338dae5add66dec2583059d7aaa19f2fc9e87bc79eb20377a0a8de735",
            "0x64d9437a22354788c2ce13860feaf33d5485ca27587d5cd0fd16d6484cf6dcf2",
            "0x9f0438d0a49128bee3bbeecaa6707e4b98486be97c4af529c705cfdd97fb89c1",
        ];
        assert_eq!(got, want);
        // The §4.11 leaves are the same leaves here.
        let (_, rest) = leaves.split_at(2);
        assert_eq!(hex32(&rest[0]), "0x005264c8752c7274f89dd66a99cd739157773a98d3efcd2cb25fddb56f00f2b3");
        assert_eq!(hex32(&rest[4]), "0xf81ac8ff2dcc842a7eb5dcce1d7666c5baed3041baba55a2822f23bdccb0c94f");
    }

    /// P28 §6.6: three validators in an LT-sum roster.
    #[test]
    fn p28_section_6_6_roster_vector() {
        let leaf = |d: u8, w: u64| {
            let h = Abi::tagged("6529.RosterLeaf.v1")
                .uint(1)
                .bytes32(&crate::abi::word_address(&a(d)))
                .uint(w)
                .bytes32(&[0u8; 32])
                .hash();
            (h, w)
        };
        let leaves = [leaf(0xaa, 600), leaf(0xbb, 300), leaf(0xcc, 300)];
        assert_eq!(hex32(&leaves[0].0), "0x2f2e5b08fc3cba70f383f22ff8fbabd40a6ecec2d67deedcfcd8156438084751");
        let (top, w) = tree::sum_top(&leaves).unwrap();
        assert_eq!(hex32(&top), "0x1cd4a3ca3e65c3aaf87d8409dab196d9617fa004fadf41cc97056a1a27944e27");
        assert_eq!(w, 1200);
        let (root, _) = tree::sum_root("6529.RosterRoot.v1", &leaves).unwrap();
        assert_eq!(hex32(&root), "0x5aff2602a7f928dab662f38b2d13873e3d11639590ec3d87592ec680f963ea96");
    }

    #[test]
    fn cid_rejects_unsorted() {
        assert!(cid(&[a(2), a(1)]).is_err());
        assert!(cid(&[a(1), a(1)]).is_err());
        assert!(cid(&[]).is_err());
    }

    /// TDH v1.4 (the network D136, D137; P26 §10): the registry
    /// hash and rule ID P26 §10 and vector 28 quote.
    #[test]
    fn rule_id_of_tdh_v1_4() {
        let reg = Registry::v1_0();
        let hash = reg.registry_hash();
        let rid = rule_id(tdh_core::RULE_VERSION, &hash);
        // Pinned here so a change in the registry or the rule string shows.
        assert_eq!(tdh_core::RULE_VERSION, "tdh-v1.4");
        assert_eq!(hash, crate::parse32("0x3cfa0e6eae7b8769516597e117ecd55580ecb6b75194139f053d3e0ec09d9f36").unwrap());
        assert_eq!(rid, crate::parse32("0x772d61ed465c80ed3a801927d81183895e4d1f37b069bb9ceaef959a7418ab3f").unwrap());
    }
}
