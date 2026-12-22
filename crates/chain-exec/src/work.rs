//! Work (CHAIN-SPEC §5.4), in resource units (RU):
//!
//! ```text
//! ruUsed(tx)    = opWork(tx) + sigWork(tx) + stateRuPerByte x newStateBytes(tx)
//! newStateBytes = the sum, over every key the transaction writes, of
//!                 max(0, size after - size before)
//! size          = len(stateKey) + len(value) + 64 for a present record, 0 for an absent one
//! ```
//!
//! 5.4's prices, the admission opWork and step 9's work bound are
//! chain-tx's (`chain_tx::work`, re-exported here): one table for both
//! crates. What is execution's:
//! - `opWork` is added as the handler goes, through its transaction's
//!   meter (`meter`): step 9's policy read first (12 RU a byte of the
//!   principal's AccountPolicy value, when it holds one), the base when
//!   the handler starts (`tx`), each extra at the point the operation's
//!   text names, and a list's work item by item, before that item's
//!   checks.
//! - The keys counted are those the envelope writes (the Nonce record, and
//!   a Receivable for a signer not yet proven) and, when the handler
//!   succeeds, those it writes. "Before" is the state before the
//!   transaction. The fee's own writes are not counted: the caller keeps
//!   them out of the diff it meters.
//! - Deleting a record refunds nothing.
//! - A queue item's price comes from the system budget (`item_work`).

use chain_state::records::AccessError;
use chain_state::state::{Diff, StateView};

pub use chain_tx::work::{
    admission_bound, admission_bound_for, admission_bound_stored, admission_op_work, admission_op_work_stored,
    base_op_work_in, check_bound, handler_bound_bytes, op_work_extra, policy_read, record_size, ru_used, sig_work,
    signatures_work, Stored, APPROVE_PER_APPROVAL, CLAIM_HANDLER_STATE_BYTES, CLAIM_PER_ITEM, ED25519_SIG_WORK,
    ENVELOPE_STATE_BYTES, EXECUTE_PER_READ, IDENTITY_PER_EXTRA_WALLET, KEEP_HANDLER_STATE_BYTES, KEEP_STARTS_ROUND,
    LEAF_OVERHEAD, LEAVE_HANDLER_STATE_BYTES, MAX_WALLETS_CEILING, PAYOUT_PER_ACCOUNT, PER_MEMBER, PER_MERGED_ALIAS,
    POLICY_READ_MAX, POLICY_READ_PER_BYTE, RATING_PER_CAP_WALLET, SECP256K1_SIG_WORK, TRANSFER_PENDS,
};

/// A queue item's work from the system budget (5.4's table): 5,000, and
/// NAMESPACE_CLEANUP's 20,000, which folds up to 16 namespaces. GRANT_END
/// costs the same, since it does that fold (5.8). KEEP_DUE's price is
/// `held::keep_due_work`; PROPOSAL_PURGE's is `proposal::purge_work_at` at
/// the rule set's item prices, and PROPOSAL_END's is those prices' own
/// (`items::item_cost_at`), which rule version 6's table re-derives.
pub const ITEM_WORK: u64 = 5_000;
pub const NAMESPACE_CLEANUP_WORK: u64 = 20_000;

/// A queue item's work by kind, but KEEP_DUE's and PROPOSAL_PURGE's,
/// which their data or the rule values set (`items::item_cost`), at rule
/// version 1's and rule set L's prices.
pub fn item_work(kind: u16) -> u64 {
    if kind == chain_state::queue::NAMESPACE_CLEANUP || kind == chain_state::queue::GRANT_END {
        NAMESPACE_CLEANUP_WORK
    } else {
        ITEM_WORK
    }
}

/// `item_work` at a rule set's item prices (`prices::Prices::items`): rule
/// version 6's re-derive GRANT_END, NAMESPACE_CLEANUP and
/// HANDLE_COOLDOWN_END (P61 1.14, 5.4).
pub fn item_work_at(kind: u16, p: &crate::prices::ItemPrices) -> u64 {
    match kind {
        chain_state::queue::NAMESPACE_CLEANUP | chain_state::queue::GRANT_END => p.grant_end(),
        chain_state::queue::HANDLE_COOLDOWN_END => p.handle_cooldown_end(),
        _ => p.other(),
    }
}

/// newStateBytes of a transaction's writes against the state before it.
pub fn new_state_bytes<V: StateView + ?Sized>(before: &V, diff: &Diff) -> Result<u64, AccessError> {
    let mut total: u64 = 0;
    for (k, after) in diff {
        let was = record_size(k, before.get(k)?.as_deref());
        let now = record_size(k, after.as_deref());
        total = total.saturating_add(now.saturating_sub(was));
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::keys;
    use chain_state::state::StateWrite;
    use chain_state::{Overlay, State};

    fn val(k: &[u8], payload: &[u8]) -> Vec<u8> {
        [&k[..2], &[0, 1][..], payload].concat()
    }

    #[test]
    fn sizes_count_key_value_and_overhead() {
        // A Nonce record: a 70-byte key and a 12-byte value.
        let k = keys::nonce(&[1; 32], &[2; 32], 3);
        assert_eq!(k.len(), 70);
        assert_eq!(record_size(&k, Some(&val(&k, &[0; 8]))), 70 + 12 + 64);
        assert_eq!(record_size(&k, None), 0);
    }

    #[test]
    fn only_growth_counts() {
        let a = keys::nonce(&[1; 32], &[2; 32], 0);
        let b = keys::nonce(&[1; 32], &[2; 32], 1);
        let c = keys::profile(&[1; 32]);
        let d = keys::profile(&[2; 32]);
        let mut s = State::new();
        s.set(&a, val(&a, &[0; 8])).unwrap();
        s.set(&c, val(&c, &[0; 20])).unwrap();
        s.set(&d, val(&d, &[0; 20])).unwrap();
        let mut o = Overlay::new(&s);
        o.set(&a, val(&a, &[1; 8])).unwrap(); // same size: 0
        o.set(&b, val(&b, &[1; 8])).unwrap(); // new: 146
        o.set(&c, val(&c, &[0; 25])).unwrap(); // grows by 5
        o.delete(&d).unwrap(); // deleted: no refund
        assert_eq!(new_state_bytes(&s, o.diff()), Ok(146 + 5));
        // Shrinking refunds nothing either.
        let mut o = Overlay::new(&s);
        o.set(&c, val(&c, &[0; 2])).unwrap();
        assert_eq!(new_state_bytes(&s, o.diff()), Ok(0));
    }

    #[test]
    fn queue_items() {
        // 5.4's table: 5,000 an item; GRANT_END and
        // NAMESPACE_CLEANUP 20,000.
        assert_eq!(item_work(chain_state::queue::GRANT_END), 20_000);
        assert_eq!(item_work(chain_state::queue::HANDLE_COOLDOWN_END), 5_000);
        assert_eq!(item_work(chain_state::queue::NAMESPACE_CLEANUP), 20_000);
    }
}
