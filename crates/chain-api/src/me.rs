//! `GET /api/v1/chain/me`: this computer's chain keys, each with the
//! wallet whose chain authorization names it, and the wallet the page
//! shows first.
//!
//! A key's wallet is the account its KeyAuth names, NAMED, as the head's
//! state holds it for this computer's accounts: an address account's own
//! address. Before the chain starts, and for a key no authorization on the
//! chain names yet, it is null; the authorization routes (H13's) give the
//! collected authorizations before the start.

use chain_node::read::ChainRead;
use node_api::chain::{ChainMe, ChainMeKey};
use node_api::hex::{h, key_code};

use crate::Mine;

/// The route's answer from the node's keys and grant, `mine`, and the
/// driver's latest read, when there is one.
pub fn view(mine: &Mine, read: Option<&ChainRead>) -> ChainMe {
    let wallet_of = |key: &chain_tx::hash::B32| -> Option<String> {
        let read = read?;
        read.accounts
            .iter()
            .filter(|a| !a.unread)
            .find(|a| a.keys.iter().any(|k| k.key_id == *key && k.named))
            .and_then(|a| a.address.as_ref().map(|w| h(w)))
    };
    let keys: Vec<ChainMeKey> = mine
        .keys
        .iter()
        .map(|(id, pubkey)| ChainMeKey { code: key_code(pubkey), pubkey: h(pubkey), wallet: wallet_of(id) })
        .collect();
    let wallet = keys.first().and_then(|k| k.wallet.clone()).or_else(|| mine.grant.as_ref().map(|g| h(g)));
    ChainMe { keys, wallet }
}
