//! Held credits on the explorer's records (P61 "Held transfers from
//! addresses", rule version 11), from the index's extra rows
//! (`chain_node::store::index::extra`): where a transfer's or a batch
//! output's held credit is (`held` on `/chain/tx/{id}` and the
//! `/transfers` rows), and the credits
//! that came back unclaimed beside an account's list (`returns` on
//! `/chain/account/{account}/txs`).
//!
//! A transfer whose credit landed at once, and one in a block whose held
//! rows the node doesn't know (a block a release before them kept, a
//! rebuilt one), reads `held` null.

use chain_node::read::ChainRead;
use chain_node::store::index::extra::Made;
use chain_node::store::index::{At, Index, IndexBlock, IndexTx, OnChain};
use chain_tx::hash::B32;
use node_api::chain::{Amount, Held, HeldReturn, HeldState};
use node_api::hex::{h, h32};

/// Where the credit of transfer `t` in block `b` is on `chain`, when it
/// was held. None for a batch, whose outputs each have their own: its
/// `/transfers` rows carry them ([`held_to`]).
pub fn held_of(ix: &Index, b: &IndexBlock, t: &IndexTx, chain: &dyn OnChain) -> Option<Held> {
    if t.op_type == chain_tx::ops::code::BATCH_TRANSFER {
        return None;
    }
    let m = b.extra.tx(t.position)?.made.first()?;
    Some(state_of(ix, m, chain))
}

/// Where the credit of transaction `t` in block `b` to address word `to`
/// is on `chain`, when it was held: a transfer's, or a batch output's (a
/// batch names a recipient once).
pub fn held_to(ix: &Index, b: &IndexBlock, t: &IndexTx, to: &B32, chain: &dyn OnChain) -> Option<Held> {
    let a = chain_tx::hash::word_address(to)?;
    let m = b.extra.tx(t.position)?.made.iter().find(|m| m.recipient == a)?;
    Some(state_of(ix, m, chain))
}

/// Where each payment of batch `t` in block `b` is on `chain`, in its
/// body's order: its held credit's state, or `None` for one that landed at
/// once. `None` for any other transaction, and where the block's held rows
/// are unknown.
pub fn held_outputs(ix: &Index, b: &IndexBlock, t: &IndexTx, chain: &dyn OnChain) -> Option<Vec<Option<Held>>> {
    if t.op_type != chain_tx::ops::code::BATCH_TRANSFER || !b.extra.held_known {
        return None;
    }
    let o = b.extra.tx(t.position)?.outputs.as_deref()?;
    Some(o.to.iter().map(|(to, _)| held_to(ix, b, t, to, chain)).collect())
}

/// Whether the node can't say where transaction `t`'s credit in block `b`
/// went (`held_unknown`): a transfer or a batch from an address account to
/// an address, not failed, under a rule set that holds transfers, in a
/// block whose held rows are unknown. It is on the safe side: a credit
/// that would have landed at once (a recipient that had used the chain,
/// an amount under the least held), and so each of a batch's payments, is
/// marked too, since without the block's rows the node can't tell those
/// from credits that wait; it never says a credit landed that may wait.
pub fn held_unknown(b: &IndexBlock, t: &IndexTx, read: &ChainRead) -> bool {
    unknown_under(b, t, read.schedule.rules_at(b.slot).is_some_and(|r| r.held_transfers))
}

/// [`held_unknown`] with `holds` whether the block's rule set holds
/// transfers.
fn unknown_under(b: &IndexBlock, t: &IndexTx, holds: bool) -> bool {
    holds
        && !b.extra.held_known
        && t.principal == [0; 32]
        && t.result.is_none_or(|r| r.code == chain_tx::codes::OK)
        && (t.op_type == chain_tx::ops::code::BATCH_TRANSFER
            || t.transfer.as_ref().is_some_and(|x| x.recipient_kind == chain_tx::ops::RECIPIENT_ADDRESS))
}

/// Held credit `m`'s state on `chain`: closed by a claim or by the expiry's
/// return, at its block's time, or waiting.
pub fn state_of(ix: &Index, m: &Made, chain: &dyn OnChain) -> Held {
    let (state, at) = match ix.held_closed(&m.pending_id, chain) {
        Some((b, Some(_))) => (HeldState::Claimed, Some(b.time_ms)),
        Some((b, None)) => (HeldState::Returned, Some(b.time_ms)),
        None => (HeldState::Waiting, None),
    };
    Held { until: m.expires_ms, state, at }
}

/// The held credits the expiry returned to `account` on `chain` that go
/// with a page of its list ([`Index::returns_for_page`]: from `cursor`, its
/// rows `rows`, `more` whether more follow), newest first.
pub fn returns_of(
    ix: &Index,
    account: &B32,
    chain: &dyn OnChain,
    cursor: Option<(u64, u32)>,
    rows: &[At],
    more: bool,
) -> Vec<HeldReturn> {
    ix.returns_for_page(account, chain, cursor, rows, more)
        .into_iter()
        .filter_map(|(b, id)| {
            let (_, tx, m) = ix.held_made(&id, chain)?;
            Some(HeldReturn {
                kind: "held_return".into(),
                tx_id: h32(&tx.tx_id),
                amount: Amount(m.amount),
                recipient: h(&m.recipient),
                at: b.time_ms,
                height: b.height,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_node::store::index::{TransferBody, TxOutcome};

    fn transfer(principal: B32, code: Option<u16>, kind: u8) -> IndexTx {
        IndexTx {
            position: 0,
            tx_id: [1; 32],
            op_type: chain_tx::ops::code::BALANCE_TRANSFER,
            principal,
            key_id: [0; 32],
            nonce_lane: 0,
            nonce: 0,
            max_fee: 1,
            transfer: Some(TransferBody { asset_id: [0; 32], amount: 1, recipient_kind: kind, recipient: [2; 32] }),
            result: code.map(|c| TxOutcome { code: c, detail: 0, fee_paid: 1, ru_used: 1 }),
        }
    }

    /// Unknown only where the credit could have been held and the block's
    /// held rows weren't recorded, under a rule set that holds transfers.
    #[test]
    fn held_unknown_is_only_a_transfer_that_could_have_been_held() {
        use chain_tx::ops::{RECIPIENT_ADDRESS, RECIPIENT_PRINCIPAL};
        let info = chain_node::store::BlockInfo { root: [1; 32], parent: [0; 32], slot: 1, height: 1, day: 0 };
        let mut b = IndexBlock::from_body(&info, &Default::default(), 0);
        let ok = transfer([0; 32], Some(0), RECIPIENT_ADDRESS);
        assert!(unknown_under(&b, &ok, true));
        assert!(unknown_under(&b, &transfer([0; 32], None, RECIPIENT_ADDRESS), true), "a rebuilt row");
        assert!(!unknown_under(&b, &ok, false), "a rule set that holds nothing");
        assert!(!unknown_under(&b, &transfer([0; 32], Some(0x1007), RECIPIENT_ADDRESS), true), "failed");
        assert!(!unknown_under(&b, &transfer([9; 32], Some(0), RECIPIENT_ADDRESS), true), "an identity's");
        assert!(!unknown_under(&b, &transfer([0; 32], Some(0), RECIPIENT_PRINCIPAL), true));
        let batch = IndexTx { op_type: chain_tx::ops::code::BATCH_TRANSFER, transfer: None, ..ok.clone() };
        assert!(unknown_under(&b, &batch, true), "a batch's outputs");
        b.extra.held_known = true;
        assert!(!unknown_under(&b, &ok, true), "the rows say it landed");
    }
}
