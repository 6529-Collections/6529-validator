//! Where a transaction this node sent stands (C2's txstatus), a pure
//! function of what the reader's chain says about it:
//! - the API's index, when a block of the reader's chain holds it: its
//!   result and whether that block is final;
//! - else its own `expiresAt` against the chain's time, the slot start of
//!   the reader's finalized block.
//!
//! The chain decides, never this node's wall clock or its pool. A
//! transaction no block of the reader's chain holds is waiting until the
//! finalized block's slot starts at or past its `expiresAt`: from there no
//! block that can still join the chain can take it. Before that it may
//! land, whatever this node's pool did with it: a pool's drop (evicted,
//! replaced, outside its window, no longer covering the base fee) is this
//! node's verdict, and peers that still hold it can propose it. So the
//! status never steps from a terminal state back to a block: expired is
//! final, and failed and final come only from the chain. A block a head
//! move takes away puts it back to waiting, as API-SAMPLES 4 has it.

use chain_tx::codes::OK;

/// The index's row of the transaction on the reader's chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InBlock {
    /// Its result, when execution recorded one.
    pub result: Option<(u16, u32)>,
    pub fin: bool,
}

/// Where it stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    /// Sent, in no block of the reader's chain yet, and still able to land.
    Waiting,
    /// In a block of the reader's chain, not final.
    InBlock,
    Final,
    /// In a block, with a non-zero result: its fee charged, nothing else.
    Failed {
        code: u16,
        detail: u32,
    },
    /// The chain's time passed its `expiresAt` with no block holding it.
    Expired,
}

/// The status of a transaction this node sent, which expires at
/// `expires_ms`, on a chain whose finalized block's slot starts at
/// `final_ms`.
pub fn status(row: Option<InBlock>, expires_ms: u64, final_ms: u64) -> TxStatus {
    if let Some(r) = row {
        return match r.result {
            Some((code, detail)) if code != OK => TxStatus::Failed { code, detail },
            _ if r.fin => TxStatus::Final,
            _ => TxStatus::InBlock,
        };
    }
    if final_ms >= expires_ms {
        TxStatus::Expired
    } else {
        TxStatus::Waiting
    }
}

/// Whether a transaction no block of the reader's chain holds can still
/// land: the chain's time hasn't passed its expiry.
pub fn may_land(expires_ms: u64, final_ms: u64) -> bool {
    final_ms < expires_ms
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::codes::INSUFFICIENT_BALANCE;

    const EXP: u64 = 10_000;

    /// The index's row wins: in a block, final, failed; a rebuilt row with
    /// no result in a final block reads final.
    #[test]
    fn a_block_of_the_readers_chain_is_the_chains_word() {
        let row = |result, fin| Some(InBlock { result, fin });
        assert_eq!(status(row(Some((OK, 0)), false), EXP, 20_000), TxStatus::InBlock, "even past expiry");
        assert_eq!(status(row(Some((OK, 0)), true), EXP, 0), TxStatus::Final);
        assert_eq!(status(row(None, true), EXP, 0), TxStatus::Final, "a rebuilt row");
        assert_eq!(
            status(row(Some((INSUFFICIENT_BALANCE, 0)), true), EXP, 0),
            TxStatus::Failed { code: INSUFFICIENT_BALANCE, detail: 0 }
        );
    }

    /// Short of a block it waits until the chain's time, the finalized
    /// block's, reaches its expiry; this node's clock never ends it.
    #[test]
    fn short_of_a_block_the_chains_time_decides() {
        assert_eq!(status(None, EXP, EXP - 1), TxStatus::Waiting);
        assert_eq!(status(None, EXP, EXP), TxStatus::Expired);
        assert!(may_land(EXP, EXP - 1) && !may_land(EXP, EXP));
    }

    /// Never backwards: once expired by the chain's time, no later read
    /// can show it in a block, since a later finalized block's time is no
    /// earlier; a waiting one may land.
    #[test]
    fn expired_is_final_and_waiting_may_land() {
        let reads = [(None, EXP - 1), (Some(InBlock { result: Some((OK, 0)), fin: false }), EXP - 1)];
        let seen: Vec<_> = reads.iter().map(|(row, fin)| status(*row, EXP, *fin)).collect();
        assert_eq!(seen, vec![TxStatus::Waiting, TxStatus::InBlock]);
        assert_eq!(status(None, EXP, EXP + 5), TxStatus::Expired);
    }
}
