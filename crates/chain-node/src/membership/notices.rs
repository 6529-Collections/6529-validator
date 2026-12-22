//! Prepare holder notices before importing identities. Wallet kinds come
//! from a reviewed inventory at the import's Ethereum block. An approval
//! signer or a wallet with code alone does not identify a Safe.
//! This read has no effect on import, membership or delivery.
use chain_exec::import::ImportPlan;
use chain_tx::hash::{hex, B32};
use std::collections::BTreeMap;

type Wallet = [u8; 20];

/// An inventory must classify every imported wallet exactly once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Safe,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    WrongFile,
    WrongBlock,
    Duplicate(Wallet),
    Unclassified(Wallet),
    OutsideImport(Wallet),
}

/// One notice per affected identity. A wallet can be affected even if
/// it has no profile, no delegate or is the only wallet in its identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub principal: B32,
    pub recipients: Vec<Wallet>,
    pub safes: Vec<Wallet>,
}

impl Notice {
    /// Only the identity's affected wallets appear in its message.
    pub fn message(&self) -> String {
        let wallets = self.safes.iter().map(|w| hex(w)).collect::<Vec<_>>().join(", ");
        format!("Before the identity import, review the Safe wallets in your identity. When Safe approvals are enabled, each listed Safe can sign for this identity under its rules, directly by approval or through its current delegate. A Safe can replace its delegate or leave the identity by its own approval on Ethereum. Review these wallets and their delegates before import.\n{wallets}")
    }
}

/// Match an inventory to a verified import plan. The inventory must name
/// the file hash, block number and block hash it was prepared against.
/// A partial inventory cannot produce a clean bill of health.
pub fn prepare(
    plan: &ImportPlan,
    file_hash: B32,
    freeze_block: u64,
    freeze_hash: B32,
    inventory: impl IntoIterator<Item = (Wallet, Kind)>,
) -> Result<Vec<Notice>, Refused> {
    if file_hash != plan.file_hash() {
        return Err(Refused::WrongFile);
    }
    let f = plan.file();
    if freeze_block != f.header.freeze_block || freeze_hash != f.header.freeze_block_hash || freeze_hash == [0; 32] {
        return Err(Refused::WrongBlock);
    }
    let mut kinds = BTreeMap::new();
    for (wallet, kind) in inventory {
        if kinds.insert(wallet, kind).is_some() {
            return Err(Refused::Duplicate(wallet));
        }
    }
    let mut notices = Vec::new();
    for (i, entry) in f.identities.iter().enumerate() {
        let mut safes = Vec::new();
        for w in &entry.wallets {
            if kinds.remove(w).ok_or(Refused::Unclassified(*w))? == Kind::Safe {
                safes.push(*w);
            }
        }
        if !safes.is_empty() {
            notices.push(Notice { principal: plan.principal(i), recipients: entry.wallets.clone(), safes });
        }
    }
    if let Some(w) = kinds.keys().next() {
        return Err(Refused::OutsideImport(*w));
    }
    Ok(notices)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_exec::import::identities::verify_bytes;
    use chain_tx::identities::{file_hash, Header, IdentitiesFile, IdentityEntry};
    const BLOCK: B32 = [7; 32];
    fn plan() -> ImportPlan {
        let entry = |id: u8, wallets: Vec<Wallet>| IdentityEntry {
            legacy_id: [id; 16],
            primary: wallets[0],
            wallets,
            ..Default::default()
        };
        let file = IdentitiesFile {
            header: Header { freeze_block: 70, freeze_block_hash: BLOCK, ..Default::default() },
            identities: vec![
                entry(0, vec![[1; 20]]),
                entry(1, vec![[2; 20], [3; 20], [4; 20]]),
                entry(2, vec![[5; 20]]),
            ],
            ..Default::default()
        }
        .with_counts()
        .encode();
        verify_bytes(&file_hash(&file), Some(&file), 100, 16).unwrap()
    }
    fn inventory() -> Vec<(Wallet, Kind)> {
        vec![
            ([5; 20], Kind::Other),
            ([4; 20], Kind::Safe),
            ([2; 20], Kind::Other),
            ([1; 20], Kind::Safe),
            ([3; 20], Kind::Safe),
        ]
    }
    #[test]
    fn one_notice_lists_only_this_identity_s_safes_for_all_its_members() {
        let plan = plan();
        let notices = prepare(&plan, plan.file_hash(), 70, BLOCK, inventory()).unwrap();
        assert_eq!(notices.len(), 2);
        assert_eq!(
            notices[0],
            Notice { principal: plan.principal(0), recipients: vec![[1; 20]], safes: vec![[1; 20]] }
        );
        assert_eq!(
            notices[1],
            Notice {
                principal: plan.principal(1),
                recipients: vec![[2; 20], [3; 20], [4; 20]],
                safes: vec![[3; 20], [4; 20]]
            }
        );
        let message = notices[1].message();
        for w in 1..=5 {
            assert_eq!(message.contains(&hex(&[w; 20])), matches!(w, 3 | 4));
        }
        assert_eq!(prepare(&plan, plan.file_hash(), 70, BLOCK, inventory().into_iter().rev()), Ok(notices));
    }

    #[test]
    fn reject_unmatched_or_incomplete_inventories_before_returning_any_notices() {
        let plan = plan();
        let hash = plan.file_hash();
        assert_eq!(prepare(&plan, [0; 32], 70, BLOCK, inventory()), Err(Refused::WrongFile));
        assert_eq!(prepare(&plan, hash, 71, BLOCK, inventory()), Err(Refused::WrongBlock));
        assert_eq!(prepare(&plan, hash, 70, [8; 32], inventory()), Err(Refused::WrongBlock));
        let check = |list| prepare(&plan, hash, 70, BLOCK, list);
        let mut list = inventory();
        list.pop();
        assert_eq!(check(list), Err(Refused::Unclassified([3; 20])));
        for (w, why) in [([2; 20], Refused::Duplicate([2; 20])), ([9; 20], Refused::OutsideImport([9; 20]))] {
            let mut list = inventory();
            list.push((w, Kind::Safe));
            assert_eq!(check(list), Err(why));
        }
    }
}
