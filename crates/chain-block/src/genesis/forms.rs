//! The genesis tools' input files, as JSON (the `forms` feature): the one
//! definition the release tooling (`chain-schedule genesis-roster`) reads
//! and the node's exports write.
//!
//! The authorizations file, the collected authorizations:
//!
//! ```text
//! { "format": 1, "networkId": "0x<32 bytes>",
//!   "authorizations": ["0x<AUTH item: uint16 kind 1 || Authorization, CE>", ...] }
//! ```
//!
//! The wallet list of a TDH day (5.2), the list the node computes daily,
//! ascending by wallet. TDH values are decimal strings of digits, no sign
//! and no leading zero, since a uint64 does not fit a JSON number. `walletRoot`, when given, must be the leaves'
//! root, so a list copied from the day's export is checked against the
//! day's certificate. `cutoffBlock`, the day's cutoff block, is what the
//! first roster from the daily grants takes each wallet's latest grant at
//! (8.1):
//!
//! ```text
//! { "format": 1, "day": 20768, "walletRoot": "0x<32 bytes>", "cutoffBlock": 24000000,
//!   "leaves": [{ "wallet": "0x<20 bytes>", "cid": "0x<32 bytes>",
//!                "identityTdh": "1000", "walletTdh": "1000", "walletCount": 1 }, ...] }
//! ```

use chain_exec::tdh::{wallet_root, TdhLeaf};
use chain_tx::consensus::{decode_auth_item, encode_auth_item, Authorization};
use chain_tx::hash::{hex, unhex, unhex32, B32};
use serde_json::{json, Value};

use super::WalletList;

/// The files' form version.
pub const FORMAT: u64 = 1;

fn json_of(contents: &[u8], what: &str) -> Result<Value, String> {
    let v: Value = serde_json::from_slice(contents).map_err(|e| format!("{what}: not JSON: {e}"))?;
    if v["format"].as_u64() != Some(FORMAT) {
        return Err(format!("{what}: format {FORMAT} expected"));
    }
    Ok(v)
}

fn hex_field(v: &Value, name: &str, at: &str) -> Result<Vec<u8>, String> {
    v[name].as_str().and_then(unhex).ok_or_else(|| format!("{at}: {name} is not 0x-hex"))
}

/// The authorizations of an authorizations file, which must name
/// `network_id`.
pub fn read_authorizations(contents: &[u8], network_id: &B32) -> Result<Vec<Authorization>, String> {
    let v = json_of(contents, "the authorizations file")?;
    let named =
        v["networkId"].as_str().and_then(unhex32).ok_or("the authorizations file: networkId is not 32 bytes of hex")?;
    if named != *network_id {
        return Err(format!("the authorizations file is for network {}, not {}", hex(&named), hex(network_id)));
    }
    let list = v["authorizations"].as_array().ok_or("the authorizations file: authorizations is not a list")?;
    list.iter()
        .enumerate()
        .map(|(i, a)| {
            let b = a.as_str().and_then(unhex).ok_or_else(|| format!("authorization {i}: not 0x-hex"))?;
            decode_auth_item(&b).map_err(|r| format!("authorization {i}: not an AUTH item: {r}"))
        })
        .collect()
}

/// An authorizations file of `network_id` holding `auths`.
pub fn authorizations_json(network_id: &B32, auths: &[Authorization]) -> Result<Value, String> {
    let items = auths
        .iter()
        .map(|a| encode_auth_item(a).map(|b| Value::String(hex(&b))).map_err(|r| format!("{}: {r}", hex(&a.wallet))))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "format": FORMAT, "networkId": hex(network_id), "authorizations": items }))
}

/// A uint64 as a decimal string: digits only, no sign, no leading zero
/// but "0" itself.
fn digits(s: &str) -> Option<u64> {
    let canonical = !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    canonical.then(|| s.parse().ok()).flatten()
}

/// The wallet list of a wallet list file.
pub fn read_wallets(contents: &[u8]) -> Result<WalletList, String> {
    read_wallets_rooted(contents).map(|(w, _)| w)
}

/// A wallet list file whole: the list, and the `walletRoot` and
/// `cutoffBlock` it gave, if it gave them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletDay {
    pub list: WalletList,
    pub root: Option<B32>,
    pub cutoff_block: Option<u64>,
}

/// The wallet list of a wallet list file and the `walletRoot` it gave,
/// which its leaves give.
pub fn read_wallets_rooted(contents: &[u8]) -> Result<(WalletList, Option<B32>), String> {
    read_wallet_day(contents).map(|d| (d.list, d.root))
}

/// A wallet list file whole.
pub fn read_wallet_day(contents: &[u8]) -> Result<WalletDay, String> {
    let v = json_of(contents, "the wallet list")?;
    let day = v["day"].as_u64().and_then(|d| u32::try_from(d).ok()).ok_or("the wallet list: day is not a uint32")?;
    let list = v["leaves"].as_array().ok_or("the wallet list: leaves is not a list")?;
    let tdh = |l: &Value, name: &str, at: &str| -> Result<u64, String> {
        l[name]
            .as_str()
            .and_then(digits)
            .ok_or_else(|| format!("{at}: {name} is not a uint64 as a decimal string of digits"))
    };
    let mut leaves = Vec::with_capacity(list.len());
    for (i, l) in list.iter().enumerate() {
        let at = format!("leaf {i}");
        leaves.push(TdhLeaf {
            wallet: hex_field(l, "wallet", &at)?.try_into().map_err(|_| format!("{at}: wallet is not 20 bytes"))?,
            cid: hex_field(l, "cid", &at)?.try_into().map_err(|_| format!("{at}: cid is not 32 bytes"))?,
            identity_tdh: tdh(l, "identityTdh", &at)?,
            wallet_tdh: tdh(l, "walletTdh", &at)?,
            wallet_count: l["walletCount"]
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or_else(|| format!("{at}: walletCount is not a uint8"))?,
        });
    }
    let given = match v.get("walletRoot") {
        None => None,
        Some(root) => {
            let root = root.as_str().and_then(unhex32).ok_or("the wallet list: walletRoot is not 32 bytes of hex")?;
            if root != wallet_root(&leaves) {
                return Err(format!(
                    "the wallet list: its leaves' root is {}, not the walletRoot given",
                    hex(&wallet_root(&leaves))
                ));
            }
            Some(root)
        }
    };
    let cutoff_block = match v.get("cutoffBlock") {
        None => None,
        Some(c) => Some(c.as_u64().ok_or("the wallet list: cutoffBlock is not a block number")?),
    };
    Ok(WalletDay { list: WalletList { day, leaves }, root: given, cutoff_block })
}

/// A wallet list file of `list`, with its root and the day's cutoff block.
pub fn wallet_day_json(list: &WalletList, cutoff_block: u64) -> Value {
    let mut v = wallets_json(list);
    v["cutoffBlock"] = json!(cutoff_block);
    v
}

/// A wallet list file of `list`, with its root.
pub fn wallets_json(list: &WalletList) -> Value {
    let leaves: Vec<Value> = list
        .leaves
        .iter()
        .map(|l| {
            json!({ "wallet": hex(&l.wallet), "cid": hex(&l.cid), "identityTdh": l.identity_tdh.to_string(),
                    "walletTdh": l.wallet_tdh.to_string(), "walletCount": l.wallet_count })
        })
        .collect();
    json!({ "format": FORMAT, "day": list.day, "walletRoot": hex(&wallet_root(&list.leaves)), "leaves": leaves })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::consensus::AuthKey;
    use chain_tx::hash::keccak256;
    use chain_tx::testing::Wallet;

    fn auth(w: &Wallet, n: u8) -> Authorization {
        Authorization {
            wallet: w.address(),
            principal: [0; 32],
            auth_version: 1,
            ref_block_number: 24_000_000,
            ref_block_hash: keccak256(b"forms"),
            machine_group: [0; 32],
            keys: vec![AuthKey { pubkey: [n; 48], share: 1, pop: [n; 96] }],
            limited_key: None,
            wallet_signature: [n; 65],
        }
    }

    fn alone(w: &Wallet, tdh: u64) -> TdhLeaf {
        TdhLeaf {
            wallet: w.address(),
            cid: keccak256(&w.address()),
            identity_tdh: tdh,
            wallet_tdh: tdh,
            wallet_count: 1,
        }
    }

    #[test]
    fn the_forms_round_trip() {
        let nid = keccak256(b"forms network");
        let (a, b) = (Wallet::from_seed(b"forms a"), Wallet::from_seed(b"forms b"));
        let auths = [auth(&a, 1), auth(&b, 2)];
        let text = authorizations_json(&nid, &auths).unwrap().to_string();
        assert_eq!(read_authorizations(text.as_bytes(), &nid).unwrap(), auths);
        let other = keccak256(b"another network");
        assert!(read_authorizations(text.as_bytes(), &other).unwrap_err().contains("is for network"));
        // TDH past 2^53, which a JSON number would round, stays exact.
        let big = (1u64 << 60) + 1;
        let mut leaves = vec![alone(&a, big), TdhLeaf { wallet_count: 2, ..alone(&b, 5) }];
        leaves.sort_by_key(|l| l.wallet);
        let day = WalletList { day: 20_768, leaves };
        let v = wallets_json(&day);
        assert!(v.to_string().contains(&big.to_string()));
        assert_eq!(read_wallets(v.to_string().as_bytes()).unwrap(), day);
        assert_eq!(unhex32(v["walletRoot"].as_str().unwrap()), Some(wallet_root(&day.leaves)));
        // Another format, TDH given as a number, and a root the leaves
        // don't give.
        let mut x = v.clone();
        x["format"] = 2.into();
        assert!(read_wallets(x.to_string().as_bytes()).unwrap_err().contains("format 1"));
        for bad in
            [json!(5), json!("+5"), json!("-1"), json!("05"), json!(" 5"), json!(""), json!("18446744073709551616")]
        {
            let mut x = v.clone();
            x["leaves"][0]["walletTdh"] = bad.clone();
            assert!(read_wallets(x.to_string().as_bytes()).unwrap_err().contains("decimal string"), "{bad}");
        }
        let mut x = v.clone();
        x["leaves"][0]["walletTdh"] = "0".into();
        x.as_object_mut().unwrap().remove("walletRoot");
        assert_eq!(read_wallets(x.to_string().as_bytes()).unwrap().leaves[0].wallet_tdh, 0);
        // The cutoff block, when given.
        let d = read_wallet_day(wallet_day_json(&day, 24_000_000).to_string().as_bytes()).unwrap();
        assert_eq!((d.list, d.cutoff_block), (day.clone(), Some(24_000_000)));
        assert_eq!(read_wallet_day(v.to_string().as_bytes()).unwrap().cutoff_block, None);
        // Whether the file gave its root.
        assert_eq!(read_wallets_rooted(v.to_string().as_bytes()).unwrap().1, Some(wallet_root(&day.leaves)));
        let mut x = v.clone();
        x.as_object_mut().unwrap().remove("walletRoot");
        assert_eq!(read_wallets_rooted(x.to_string().as_bytes()).unwrap(), (day.clone(), None));
        let mut x = v;
        x["walletRoot"] = Value::String(hex(&[7; 32]));
        assert!(read_wallets(x.to_string().as_bytes()).unwrap_err().contains("not the walletRoot given"));
    }
}
