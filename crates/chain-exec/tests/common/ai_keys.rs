//! The serving-key properties that 6529 AI's generator checks after every
//! grant it accepts (docs/chain-transactions.md, "Getting it
//! into a validator release"), on a provider's records:
//! - an index is in the Provider record's `keys` exactly when its
//!   ServingKey's `retiredAt` is 0;
//! - a key's ServingKeyOwner names its provider and its newest index;
//! - one key's lives under its indexes never overlap: each runs from its
//!   `activeFrom` to its `retiredAt`, or for good while 0, and a life that
//!   ends before it starts counts no signature.

use std::collections::BTreeMap;

use chain_exec::typed::{self, Provider, ServingKey, ServingKeyOwner};
use chain_state::keys::{self, family};
use chain_state::state::StateScan;
use chain_tx::hash::{hex, B32};

/// Every provider's records on `st`, against the three properties; an
/// error names the first that breaks.
pub fn check<S: StateScan>(st: &S) -> Result<(), String> {
    for (k, _) in st.range(&family::PROVIDER.to_be_bytes(), None, usize::MAX).unwrap() {
        let pid: B32 = k[2..34].try_into().unwrap();
        let p: Provider = typed::get(st, &k).unwrap();
        let prefix = [&family::SERVING_KEY.to_be_bytes()[..], &pid].concat();
        let mut lives: BTreeMap<B32, Vec<(u64, u64, u16)>> = BTreeMap::new();
        for (sk, _) in st.range(&prefix, None, usize::MAX).unwrap() {
            let i = u16::from_be_bytes([sk[34], sk[35]]);
            let key: ServingKey = typed::get(st, &sk).unwrap();
            if i >= p.next_key_index {
                return Err(format!("{}: index {i} at or past nextKeyIndex", hex(&pid)));
            }
            let listed = p.keys.contains(&i);
            if listed != (key.retired_at == 0) {
                return Err(format!("{}: index {i} in keys {listed}, retiredAt {}", hex(&pid), key.retired_at));
            }
            let end = if key.retired_at == 0 { u64::MAX } else { key.retired_at };
            lives.entry(key.public_key).or_default().push((key.active_from, end, i));
        }
        for (public_key, mut ls) in lives {
            let owner: ServingKeyOwner = typed::get(st, &keys::serving_key_owner(&public_key)).unwrap();
            let newest = ls.iter().map(|l| l.2).max().unwrap();
            if (owner.provider, owner.key_index) != (pid, newest) {
                let named = owner.key_index;
                return Err(format!("{}: the owner record names index {named}, not {newest}", hex(&public_key)));
            }
            ls.retain(|(from, end, _)| end > from);
            ls.sort_unstable();
            if ls.windows(2).any(|w| w[0].1 > w[1].0) {
                return Err(format!("{}: two lives overlap", hex(&public_key)));
            }
        }
    }
    Ok(())
}
