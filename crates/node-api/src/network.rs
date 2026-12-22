//! Which network a node is on (P53 §3.1).
//!
//! Mainnet is `6529-validator-1` with no genesis through cycle 20764, then
//! `6529-validator-2` from cycle 20765 (the network D168): signed TDH starts
//! again on chain 2, whose export keeps the burn addresses. Both chains are
//! in the family `6529-validator`, so grants carry over; votes, roots,
//! reports, gossip topics and peers bind NETWORK_ID, so nothing of chain 1
//! counts on chain 2. A devnet is `6529-validator-devnet-<name>` in the
//! family `6529-validator-devnet`, so neither its votes (NETWORK_ID) nor its
//! grants (registryDomain) verify on mainnet, and its gossip topics
//! (`/6529/validator/1/<id8>/...`) never share a mesh with mainnet's. A
//! devnet's `[devnet] switch_day` gives it a chain 2 of its own,
//! `6529-validator-devnet-<name>-2`.

use crate::B32;
use serde::{Deserialize, Serialize};

/// Chain IDs of devnets start with this.
pub const DEVNET_CHAIN_PREFIX: &str = "6529-validator-devnet-";

/// The network family of every devnet: its grants bind a registryDomain
/// that mainnet's never equals.
pub const DEVNET_FAMILY: &str = "6529-validator-devnet";

/// Mainnet or a devnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkKind {
    /// `6529-validator-1` (P53 §3.1).
    Mainnet,
    /// A local test network with an accelerated clock and replayed cycles.
    Devnet,
}

/// A network's identity: what votes, grants, topics and the signer state
/// bind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkParams {
    /// Mainnet or devnet.
    pub kind: NetworkKind,
    /// `6529-validator-1`, or `6529-validator-devnet-<name>`.
    pub chain_id: String,
    /// `6529-validator`, or `6529-validator-devnet`.
    pub network_family: String,
    /// `H("6529.Network.v1", keccak256(chainId), genesisCommitment)`.
    pub network_id: B32,
    /// `H("6529.RegistryDomain.v1", keccak256(networkFamily))`: the grants'
    /// EIP-712 salt.
    pub registry_domain: B32,
    /// 1 or 2 (D168).
    pub chain: u8,
    /// Chain 2's first signed day, the first cycle whose votes it counts;
    /// 0 on chain 1.
    pub first_signed_day: u32,
    /// On chain 1, the cycle from which chain 2 takes over (mainnet 20765;
    /// a devnet's `[devnet] switch_day`); `None` when no chain follows.
    pub next_chain_from: Option<u32>,
}

impl NetworkParams {
    /// Mainnet's chain 1, from the `keys` crate's provisional values (VA2),
    /// followed by chain 2 from cycle 20765 (D168).
    pub fn mainnet() -> Self {
        NetworkParams {
            kind: NetworkKind::Mainnet,
            chain_id: keys::provisional::CHAIN_ID.to_string(),
            network_family: keys::provisional::NETWORK_FAMILY.to_string(),
            network_id: keys::provisional::network_id(),
            registry_domain: keys::provisional::registry_domain(),
            chain: 1,
            first_signed_day: 0,
            next_chain_from: Some(keys::provisional::FIRST_SIGNED_DAY_2),
        }
    }

    /// Mainnet's chain 2, `6529-validator-2`, from cycle 20765 (D168).
    pub fn mainnet_2() -> Self {
        NetworkParams {
            kind: NetworkKind::Mainnet,
            chain_id: keys::provisional::CHAIN_ID_2.to_string(),
            network_family: keys::provisional::NETWORK_FAMILY.to_string(),
            network_id: keys::provisional::network_id_2(),
            registry_domain: keys::provisional::registry_domain(),
            chain: 2,
            first_signed_day: keys::provisional::FIRST_SIGNED_DAY_2,
            next_chain_from: None,
        }
    }

    /// The devnet named `name`: 1 to 32 characters of `a-z`, `0-9` and `-`.
    ///
    /// # Errors
    ///
    /// Any other name.
    pub fn devnet(name: &str) -> Result<Self, String> {
        let ok = !name.is_empty()
            && name.len() <= 32
            && name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
        if !ok {
            return Err(format!("devnet name {name:?}: 1 to 32 characters of a-z, 0-9 and -"));
        }
        let chain_id = format!("{DEVNET_CHAIN_PREFIX}{name}");
        let genesis = keys::keccak256(format!("{chain_id} no genesis").as_bytes());
        Ok(NetworkParams {
            kind: NetworkKind::Devnet,
            network_id: commit::network::network_id(&chain_id, &genesis),
            registry_domain: commit::network::registry_domain(DEVNET_FAMILY),
            chain_id,
            network_family: DEVNET_FAMILY.to_string(),
            chain: 1,
            first_signed_day: 0,
            next_chain_from: None,
        })
    }

    /// This chain 1, followed by a chain 2 from cycle `day`: a devnet's
    /// `[devnet] switch_day`. Chain 2 is left as it is.
    pub fn switching_at(mut self, day: u32) -> Self {
        if self.chain == 1 {
            self.next_chain_from = Some(day);
        }
        self
    }

    /// The chain that follows this one, if any: mainnet's chain 2, or a
    /// devnet's, `<chain ID>-2`, whose genesis commitment is built as
    /// mainnet's with no history pin (a devnet replays its own history).
    pub fn next_chain(&self) -> Option<NetworkParams> {
        let day = self.next_chain_from?;
        Some(match self.kind {
            NetworkKind::Mainnet => NetworkParams::mainnet_2(),
            NetworkKind::Devnet => {
                let chain_id = format!("{}-2", self.chain_id);
                let genesis =
                    commit::network::genesis_commitment(&chain_id, day, &keys::provisional::TDH_RULE_ID_2, &[0u8; 32]);
                NetworkParams {
                    kind: NetworkKind::Devnet,
                    network_id: commit::network::network_id(&chain_id, &genesis),
                    registry_domain: self.registry_domain,
                    chain_id,
                    network_family: self.network_family.clone(),
                    chain: 2,
                    first_signed_day: day,
                    next_chain_from: None,
                }
            }
        })
    }

    /// The chain whose time it is at protocol second `now`: this one, or
    /// the next from `t_(next_chain_from)` on. `ran_next` says this data
    /// folder already ran the next chain, which then holds whatever the
    /// clock says: a node never goes back to chain 1.
    pub fn current(self, now: u64, ran_next: bool) -> NetworkParams {
        match (self.switch_unix(), self.next_chain()) {
            (Some(t), Some(next)) if now >= t || ran_next => next,
            _ => self,
        }
    }

    /// The chain whose time it is for the data directory `data` at
    /// protocol second `now` ([`NetworkParams::current`]), reading whether
    /// the folder already ran the next chain from its chain file.
    pub fn current_for(self, now: u64, data: &crate::DataDir) -> NetworkParams {
        let ran_next = self.next_chain().is_some_and(|n| ran_chain(data, &n.chain_id));
        self.current(now, ran_next)
    }

    /// `t_N` of the cycle from which the next chain takes over.
    pub fn switch_unix(&self) -> Option<u64> {
        self.next_chain_from.map(|d| u64::from(d) * 86_400)
    }

    /// Whether this chain counts votes of cycle `day`: from its first
    /// signed day, and before the next chain's.
    pub fn counts_day(&self, day: u32) -> bool {
        day >= self.first_signed_day && self.next_chain_from.is_none_or(|n| day < n)
    }

    /// Whether the export keeps the burn addresses (D168): on chain 2.
    pub fn sinks(&self) -> commit::tdh::Sinks {
        if self.chain >= 2 {
            commit::tdh::Sinks::Kept
        } else {
            commit::tdh::Sinks::Left
        }
    }

    /// The tag in this chain's signer files, `<keyId>.<tag>.signer`: none on
    /// chain 1, whose file stays `<keyId>.signer`; the chain ID on chain 2,
    /// so its record of each key starts apart from chain 1's.
    pub fn signer_tag(&self) -> Option<&str> {
        (self.chain >= 2).then_some(self.chain_id.as_str())
    }

    /// Whether this is one of mainnet's NETWORK_IDs (either chain), whatever
    /// `kind` says.
    pub fn is_mainnet_id(&self) -> bool {
        self.network_id == commit::network::v1_network_id() || self.network_id == keys::provisional::network_id_2()
    }

    /// The first 8 hex digits of NETWORK_ID, which name the gossip topics
    /// (P53 §8.2).
    pub fn topic_tag(&self) -> String {
        self.network_id[..4].iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Whether the data directory's chain file names `chain_id`: the folder has
/// run that chain and dropped the chain before it.
pub fn ran_chain(data: &crate::DataDir, chain_id: &str) -> bool {
    std::fs::read_to_string(data.chain_file()).is_ok_and(|t| t.trim() == chain_id)
}

/// Records that the data directory now runs `chain_id` (its chain file),
/// durably.
///
/// # Errors
///
/// I/O.
pub fn mark_chain(data: &crate::DataDir, chain_id: &str) -> std::io::Result<()> {
    let path = data.chain_file();
    let dir = path.parent().map(std::path::Path::to_path_buf).unwrap_or_default();
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join("chain.tmp");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(
            format!(
                "{chain_id}
"
            )
            .as_bytes(),
        )?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_is_p53s_values() {
        let m = NetworkParams::mainnet();
        assert_eq!(
            crate::hex::h32(&m.network_id),
            "0x305a60a8768fcb3908a775373e58a0f8c60642dba778d8158c8cbd75284cd102"
        );
        assert_eq!(
            crate::hex::h32(&m.registry_domain),
            "0xa4d41ae1171d32737944fb118f91b8dba1d7084559658d457310a4bf12e52bf0"
        );
        assert_eq!(m.topic_tag(), "305a60a8");
        assert!(m.is_mainnet_id());
    }

    /// D168: chain 2's values. Its genesis binds cycle 20765, the TDH v1.4
    /// rule and the history of cycle 20762 as rc.8's checkpoint holds it;
    /// grants carry over (same registryDomain), nothing else does.
    #[test]
    fn mainnet_chain_2_is_d168s_values() {
        let one = NetworkParams::mainnet();
        let two = NetworkParams::mainnet_2();
        assert_eq!(two.chain_id, "6529-validator-2");
        assert_eq!(two.registry_domain, one.registry_domain);
        assert_ne!(two.network_id, one.network_id);
        assert_ne!(two.topic_tag(), one.topic_tag());
        assert!(two.is_mainnet_id() && one.is_mainnet_id());
        // The pin is rc.8's history checkpoint of cycle 20762.
        let rc8 = "20762:26344898:0x4866d84ac6fffa87c41b0a8361fb7d8718333dd99f48ca37cef72e83e51e48d9:417475:                   0x36862dcf718d73da58213f7dd852b57641cefca2a3bb917b8b4896ee9dc2514e:                   0xdfd18b69ba9bff2068775ea784fdb926f0fd2ccdda8642ca6f03b132ce58c64f";
        let cp = crate::release::HistoryCheckpoint::parse(rc8).unwrap();
        let (day, cutoff, root, count) = keys::provisional::GENESIS_PIN_2;
        assert_eq!(
            (cp.pin.cycle_day, cp.pin.cutoff_number, cp.pin.history_root, cp.pin.history_count),
            (day, cutoff, root, count)
        );
        // The rule is TDH v1.4's.
        let reg = tdh_core::registry::Registry::v1_0();
        assert_eq!(
            keys::provisional::TDH_RULE_ID_2,
            commit::tdh::rule_id(tdh_core::RULE_VERSION, &reg.registry_hash())
        );
        // Pinned, so a change in any of them shows.
        assert_eq!(
            crate::hex::h32(&keys::provisional::genesis_commitment_2()),
            "0xe97d178382e428ca19ee6db38cd96002a1f7d1d1addb1b04210f7fcfb91b1392"
        );
        assert_eq!(
            crate::hex::h32(&two.network_id),
            "0x25e6b17a932ef0ac9ee3d4931c7fa43f6a90758493f8939617d28dbfe043a070"
        );
        assert_eq!(two.topic_tag(), "25e6b17a");
    }

    /// D168: which chain runs when, and that a folder never goes back.
    #[test]
    fn the_chain_whose_time_it_is() {
        let t = 20_765 * 86_400;
        let one = NetworkParams::mainnet();
        assert_eq!(one.switch_unix(), Some(t));
        assert_eq!(one.clone().current(t - 1, false).chain, 1);
        assert_eq!(one.clone().current(t, false).chain, 2);
        assert_eq!(one.clone().current(t - 86_400, true).chain, 2, "a folder that ran chain 2 stays on it");
        assert_eq!(NetworkParams::mainnet_2().current(0, false).chain, 2);
        assert!(one.counts_day(20_764) && !one.counts_day(20_765));
        let two = NetworkParams::mainnet_2();
        assert!(!two.counts_day(20_764) && two.counts_day(20_765) && two.counts_day(30_000));
        assert_eq!(one.sinks(), commit::tdh::Sinks::Left);
        assert_eq!(two.sinks(), commit::tdh::Sinks::Kept);
        assert_eq!(one.signer_tag(), None);
        assert_eq!(two.signer_tag(), Some("6529-validator-2"));
        // A devnet switches only when told, to a chain of its own.
        let d = NetworkParams::devnet("local").unwrap();
        assert_eq!(d.next_chain(), None);
        assert_eq!(d.clone().current(u64::MAX, true).chain, 1);
        let d2 = d.clone().switching_at(20_746).next_chain().unwrap();
        assert_eq!(d2.chain_id, "6529-validator-devnet-local-2");
        assert_eq!((d2.chain, d2.first_signed_day, d2.registry_domain), (2, 20_746, d.registry_domain));
        assert!(!d2.is_mainnet_id());
        assert_ne!(d2.network_id, d.network_id);
        assert_ne!(d2.network_id, two.network_id);
        // The chain file.
        let dir = std::env::temp_dir().join(format!("node-api-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data = crate::DataDir::new(&dir);
        assert!(!ran_chain(&data, "6529-validator-2"));
        assert_eq!(one.clone().current_for(t - 1, &data).chain, 1);
        mark_chain(&data, "6529-validator-2").unwrap();
        assert!(ran_chain(&data, "6529-validator-2"));
        assert_eq!(one.current_for(t - 1, &data).chain, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_devnet_shares_nothing_with_mainnet() {
        let m = NetworkParams::mainnet();
        let d = NetworkParams::devnet("local").unwrap();
        assert_eq!(d.chain_id, "6529-validator-devnet-local");
        assert_ne!(d.network_id, m.network_id);
        assert_ne!(d.registry_domain, m.registry_domain);
        assert_ne!(d.topic_tag(), m.topic_tag());
        assert!(!d.is_mainnet_id());
        assert_ne!(NetworkParams::devnet("a").unwrap().network_id, NetworkParams::devnet("b").unwrap().network_id);
        assert_eq!(
            NetworkParams::devnet("a").unwrap().registry_domain,
            NetworkParams::devnet("b").unwrap().registry_domain
        );
        for bad in ["", "Local", "a b", "x".repeat(33).as_str(), "über"] {
            assert!(NetworkParams::devnet(bad).is_err(), "{bad:?}");
        }
    }
}
