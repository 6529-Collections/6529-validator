//! What the chain holds of Ethereum, for the operations of later rule
//! versions and for anyone reading the state (P61 "Reading Ethereum by
//! proof": "an operation that needs a fact reads it by name, at 3,700 RU a
//! record, and carries no proof itself").
//!
//! Each function reads one record and returns `None` where there is none:
//! a fact never proven, or deleted by its ETH_PROOF_END once its keep time
//! ran (7 days from its proof, whatever happened to its header). A caller
//! adds the read to its own opWork at the rule set's present or absent
//! price (`read_price`), as rule version 7's operations price their reads.
//!
//! Freshness is the caller's rule: a fact says what Ethereum held at block
//! `number`; `eth_header` gives that block's timestamp while it is held,
//! and `eth_head` the newest committed head's.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateView;
use chain_tx::eth_input::EthHead;
use chain_tx::hash::B32;
use chain_tx::rules::Rules;

use crate::error::ExecError;
use crate::typed::{self, EthAccount, EthHeader, EthInput, EthLog, EthSlot};

pub use chain_tx::eth_proof::log_hash;

/// A present read's and an absent read's price under `rules` (5.4): 3,700
/// and 2,400 at rule version 13's.
pub fn read_price(rules: &Rules) -> (u64, u64) {
    let p = rules.prices();
    (p.read(), p.absent())
}

/// `EthInput[0]`, or `None` before the opening.
pub fn eth_input<V: StateView + ?Sized>(v: &V) -> Result<Option<EthInput>, ExecError> {
    let k = keys::eth_input();
    if !records::exists(v, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get(v, &k)?))
}

/// The newest committed head, `EthInput[0].head`: the opening's start (its
/// roots zero) until the first head commits; `None` before the opening.
pub fn eth_head<V: StateView + ?Sized>(v: &V) -> Result<Option<EthHead>, ExecError> {
    Ok(eth_input(v)?.map(|i| i.head))
}

/// `EthHeader[(0, number)]`: a committed head (`source` 1) or a header
/// 0x0D01 recorded (`source` 2), while it is held.
pub fn eth_header<V: StateView + ?Sized>(v: &V, number: u64) -> Result<Option<EthHeader>, ExecError> {
    let k = keys::eth_header(number);
    if !records::exists(v, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get(v, &k)?))
}

/// `EthAccount[(number, account)]`: the account at block `number`, or one
/// proven absent (`exists` 0).
pub fn eth_account<V: StateView + ?Sized>(
    v: &V,
    number: u64,
    account: &[u8; 20],
) -> Result<Option<EthAccount>, ExecError> {
    let k = keys::eth_account(number, account);
    if !records::exists(v, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get(v, &k)?))
}

/// The storage word of `slot` of `account` at block `number`, zero for a
/// slot proven empty.
pub fn eth_slot<V: StateView + ?Sized>(
    v: &V,
    number: u64,
    account: &[u8; 20],
    slot: &B32,
) -> Result<Option<B32>, ExecError> {
    let k = keys::eth_slot(number, account, slot);
    if !records::exists(v, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<EthSlot, _>(v, &k)?.word))
}

/// Log `log_pos` of the receipt of transaction `tx_index` of block
/// `number`: the receipt's status and the log's `logHash` (`log_hash` of
/// its address, topics and data).
pub fn eth_log<V: StateView + ?Sized>(
    v: &V,
    number: u64,
    tx_index: u16,
    log_pos: u16,
) -> Result<Option<EthLog>, ExecError> {
    let k = keys::eth_log(number, tx_index, log_pos);
    if !records::exists(v, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get(v, &k)?))
}
