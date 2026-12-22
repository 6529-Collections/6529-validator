//! This computer's accounts on the chain, for the awards routes
//! (`ChainRead::accounts`): from the daily node's keys view, the wallets
//! that authorize its keys.
//!
//! A daily grant's wallet is an address account on the chain: its principal
//! is the wallet's address as a word, and its address is the wallet. Each
//! wallet that signed a grant this computer holds for one of its keys is an
//! account here, with the keys of this computer its grants list. A key's
//! possession proof made for a wallet (its key code) adds that wallet too,
//! before any grant. The chain says which of the keys it names for the
//! account: the others read as this computer's and not named, and an
//! account with none named is one this computer watches. A wallet that
//! left this computer's daily account is none of these (rc.26,
//! `KeyView::departed_wallets`).

use std::collections::BTreeMap;

use chain_node::read::{OwnAccount, OwnKey};
use chain_tx::hash::address_word;
use keys::Address;
use node_api::hex::parse32;
use node_api::status::KeysView;
use node_api::types::KeyInfo;

/// The accounts of `view`, one a wallet, ascending by address; each with
/// its keys of this computer in the order `view` lists them.
pub fn accounts(view: &KeysView) -> Vec<OwnAccount> {
    let own: Vec<(&KeyInfo, [u8; 32])> =
        view.keys.iter().filter_map(|k| parse32(&k.key.key_id).ok().map(|id| (&k.key, id))).collect();
    let mut wallets: BTreeMap<[u8; 20], Vec<[u8; 32]>> = BTreeMap::new();
    let mut add = |wallet: &str, key: [u8; 32]| {
        if let Ok(a) = Address::parse(wallet) {
            let keys = wallets.entry(a.0).or_default();
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    };
    // rc.26: a wallet that left this computer's account isn't one of its
    // accounts, whatever its old grants list (KeyView::departed_wallets).
    let departed: Vec<&str> = view.keys.iter().flat_map(|k| k.departed_wallets.iter().map(String::as_str)).collect();
    let left = |w: &str| departed.iter().any(|d| d.eq_ignore_ascii_case(w));
    // Signed grants only: a draft authorizes nothing yet.
    for g in view.grants.iter().filter(|g| g.grant_hash.is_some() && !left(&g.account)) {
        for (id, _) in &g.keys {
            if let Some((_, key)) = own.iter().find(|(_, k)| parse32(id).ok() == Some(*k)) {
                add(&g.account, *key);
            }
        }
    }
    for (info, key) in &own {
        if let Some(wallet) = &info.account {
            add(wallet, *key);
        }
    }
    wallets
        .into_iter()
        .map(|(wallet, mut ids)| {
            ids.sort_by_key(|id| own.iter().position(|(_, k)| k == id));
            let keys = ids
                .into_iter()
                .map(|key_id| OwnKey {
                    key_id,
                    name: own.iter().find(|(_, k)| *k == key_id).and_then(|(i, _)| i.label.clone()),
                })
                .collect();
            OwnAccount { account: address_word(&wallet), address: Some(wallet), keys }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::status::{GrantView, KeyView};

    fn key(id: u8, label: Option<&str>, account: Option<&str>) -> KeyView {
        let info = KeyInfo {
            key_id: node_api::hex::h32(&[id; 32]),
            pubkey: String::new(),
            account: account.map(str::to_string),
            label: label.map(str::to_string),
            created_unix: 0,
        };
        serde_json::from_value(serde_json::json!({ "key": info, "streak_days": 0 })).unwrap()
    }

    fn grant(wallet: &str, keys: &[u8], signed: bool) -> GrantView {
        serde_json::from_value(serde_json::json!({
            "account": wallet,
            "auth_version": 1,
            "grant_hash": signed.then(|| node_api::hex::h32(&[9; 32])),
            "ref_block_number": 1,
            "keys": keys.iter().map(|k| (node_api::hex::h32(&[*k; 32]), 1)).collect::<Vec<_>>(),
            "state": if signed { "EFFECTIVE" } else { "DRAFT" },
        }))
        .unwrap()
    }

    const A: &str = "0x00000000000000000000000000000000000000aa";
    const B: &str = "0x00000000000000000000000000000000000000bb";
    const C: &str = "0x00000000000000000000000000000000000000cc";

    /// Each wallet that signed a grant for one of this computer's keys is
    /// an address account, with the keys its grants list; a key code's
    /// wallet is one too. A draft adds nothing, and a key of another
    /// computer in a grant is left out.
    #[test]
    fn every_wallet_of_this_computers_keys_is_an_address_account() {
        let view = KeysView {
            keys: vec![key(1, Some("Closet Pi"), None), key(2, None, None), key(3, None, Some(C))],
            grants: vec![grant(B, &[2, 7], true), grant(A, &[2, 1], true), grant(C, &[1], false)],
            account_keys: vec![],
        };
        let word = |s: &str| address_word(&Address::parse(s).unwrap().0);
        let got = accounts(&view);
        let ids = |a: &OwnAccount| a.keys.iter().map(|k| k.key_id[0]).collect::<Vec<_>>();
        assert_eq!(got.iter().map(|a| a.account).collect::<Vec<_>>(), vec![word(A), word(B), word(C)]);
        assert_eq!(got[0].address, Some(Address::parse(A).unwrap().0));
        assert_eq!(ids(&got[0]), vec![1, 2], "this computer's keys, in its order");
        assert_eq!(got[0].keys[0].name.as_deref(), Some("Closet Pi"));
        assert_eq!(ids(&got[1]), vec![2], "key 7 isn't this computer's");
        assert_eq!(ids(&got[2]), vec![3], "the key code's wallet; the draft adds key 1 nowhere");
        assert!(accounts(&KeysView { keys: vec![], grants: vec![], account_keys: vec![] }).is_empty());
    }

    /// rc.26: a wallet that left this computer's account still lists its
    /// key in an old grant; it is no account of this computer's.
    #[test]
    fn a_wallet_that_left_the_account_is_not_an_account_here() {
        let mut k = key(1, None, None);
        k.departed_wallets = vec![B.to_uppercase().replace("0X", "0x")];
        let view =
            KeysView { keys: vec![k], grants: vec![grant(A, &[1], true), grant(B, &[1], true)], account_keys: vec![] };
        let got = accounts(&view);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].address, Some(Address::parse(A).unwrap().0));
    }
}
