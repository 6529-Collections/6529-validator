//! Rule version 13's prices (P61 "Ethereum input: rule version 13",
//! "Reading Ethereum by proof: rule version 13", their "Work"), derived as
//! rule version 7's are: each present read at 3,700 and each absent one at
//! 2,400 (the reads of the table rule version 13 runs at, `derived`), the
//! envelope's included, plus a compute figure, the catalogue's estimate on
//! the 9 November basis, so each errs high (the spec's [NEXT]: each row's
//! compute from a calibrated run). Each is the same in every table, as
//! every row but BALANCE_TRANSFER's.
//!
//! - **0x0D02 EXTERNAL_INPUT_SUBMIT** starts at 59,200: a wallet's
//!   envelope, 22,000 (1.14's: IdentityImport, Principal, the signer's
//!   AddressBinding and p's Balance present, AccountPolicy, the Nonce and
//!   the Receivable absent), six reads of its own priced present (EthHeader,
//!   EthAccount for STORAGE, the start's EthStep, the record the step would
//!   write or the EthLeaf, Queue and QueueBucket), and 15,000 of compute.
//!   It adds 2,000 a node and 12 a byte of `nodes` before the verifier or
//!   the parser reads them. Admission: its start, 8 x 2,000 and 12 x
//!   maxEthStepBytes, 118,400 at 3,600.
//! - **0x0D01 EXTERNAL_CHECKPOINT_SUBMIT** starts at 50,500: the envelope,
//!   EthHeader at m absent, three present (EthHeader at m + 1 or the
//!   history slot's EthSlot, Queue and QueueBucket) and 15,000 of compute;
//!   it adds 12 a byte of `header` and `child`. Admission: its start and 12
//!   x 2,048, 75,076.
//! - **The bound** (step 9) adds each handler's worst new state, so neither
//!   fails 0x1009: 878 bytes for 0x0D02 (a first part's EthLeaf, 529, and
//!   its ETH_PROOF_END item's QueueItem, 167, QueueBucket, 87, and Queue,
//!   95); 526 for 0x0D01 (the EthHeader, 200, and its item's three records,
//!   144, 87, 95).
//! - **ETH_PROOF_END** (queue item 0x0F80), from the system budget: 8,700,
//!   its record and 5,000 of compute; 16,100 in case 4, which reads Queue
//!   and QueueBucket to add itself.

use super::Prices;

/// A wallet's envelope, 1.14's: four present reads and three absent.
pub const ENVELOPE_PRESENT_READS: u64 = 4;
pub const ENVELOPE_ABSENT_READS: u64 = 3;
/// 0x0D02's own reads, priced present.
pub const INPUT_OWN_READS: u64 = 6;
/// 0x0D01's own reads: one absent (EthHeader at m), three present.
pub const CHECKPOINT_PRESENT_READS: u64 = 3;
pub const CHECKPOINT_ABSENT_READS: u64 = 1;
/// Each operation's compute.
pub const COMPUTE: u64 = 15_000;
/// 0x0D02's opWork as it starts, the same in every table, as every row but
/// BALANCE_TRANSFER's: the envelope, its six reads and its compute at
/// 3,700 a present read and 2,400 an absent one (`derived`).
pub const INPUT_START: u64 = 59_200;
/// 0x0D01's opWork as it starts: the envelope, one absent read and three
/// present, and its compute.
pub const CHECKPOINT_START: u64 = 50_500;
/// 0x0D02's charges as it goes: a node, and a byte of `nodes`; 0x0D01's a
/// byte of `header` and `child`.
pub const PER_NODE: u64 = 2_000;
pub const PER_BYTE: u64 = 12;
/// The most bytes of `header` and `child` together.
pub const CHECKPOINT_MAX_BYTES: u64 = 2 * 1_024;
/// The most nodes a step carries.
pub const MAX_NODES: u64 = 8;
/// The handlers' worst new state, in bytes (the bound, step 9).
pub const INPUT_STATE_BYTES: u64 = 878;
pub const CHECKPOINT_STATE_BYTES: u64 = 526;
/// ETH_PROOF_END's compute and reads: its record; in case 4 Queue and
/// QueueBucket too. Its prices, the same in every table: 8,700 and 16,100.
pub const PROOF_END_COMPUTE: u64 = 5_000;
pub const PROOF_END_READS: u64 = 1;
pub const PROOF_END_AGAIN_READS: u64 = 3;
pub const PROOF_END: u64 = 8_700;
pub const PROOF_END_AGAIN: u64 = 16_100;

/// The records' sizes with 4.1's 64 bytes (the spec's "Sizes").
pub mod size {
    pub const ETH_STEP: u64 = 142;
    pub const ETH_ACCOUNT: u64 = 211;
    pub const ETH_SLOT: u64 = 171;
    pub const ETH_LOG: u64 = 123;
    pub const ETH_LEAF_MOST: u64 = 529;
    pub const ETH_HEADER: u64 = 200;
    pub const ETH_INPUT: u64 = 207;
    pub const ETH_TALLY: u64 = 142;
    pub const ETH_ROUND_FIXED: u64 = 90;
    pub const ETH_ROOT_AT: u64 = 118;
    pub const ETH_CLEAN_MOST: u64 = 842;
}

/// The figures as 5.4 derives them from a table's read and absent prices:
/// (0x0D02's start, 0x0D01's start, ETH_PROOF_END, its case 4). At the
/// table rule version 13 runs at, the constants above; a test holds them
/// together.
pub const fn derived(p: &Prices) -> (u64, u64, u64, u64) {
    let envelope = ENVELOPE_PRESENT_READS * p.read() + ENVELOPE_ABSENT_READS * p.absent();
    (
        envelope + INPUT_OWN_READS * p.read() + COMPUTE,
        envelope + CHECKPOINT_PRESENT_READS * p.read() + CHECKPOINT_ABSENT_READS * p.absent() + COMPUTE,
        PROOF_END_COMPUTE + PROOF_END_READS * p.read(),
        PROOF_END_COMPUTE + PROOF_END_AGAIN_READS * p.read(),
    )
}

/// What 0x0D02 adds for its nodes when its handler starts, before check
/// 1: 2,000 a node and 12 a byte.
pub fn input_nodes(nodes: u64, bytes: u64) -> u64 {
    PER_NODE.saturating_mul(nodes).saturating_add(PER_BYTE.saturating_mul(bytes))
}

/// 0x0D02's admission opWork: its start, eight nodes and
/// `maxEthStepBytes` bytes (118,400 at 3,600).
pub fn input_admission(max_eth_step_bytes: u32) -> u64 {
    INPUT_START + input_nodes(MAX_NODES, u64::from(max_eth_step_bytes))
}

/// What 0x0D01 adds for its header and child: 12 a byte.
pub fn checkpoint_bytes(bytes: u64) -> u64 {
    PER_BYTE.saturating_mul(bytes)
}

/// 0x0D01's admission opWork: its start and 2,048 bytes (75,076).
pub fn checkpoint_admission() -> u64 {
    CHECKPOINT_START + checkpoint_bytes(CHECKPOINT_MAX_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The spec's figures (`rv13ProofPrices`) at the table rule version 13
    /// runs at, rule version 6's (`W1`, its rows' reads at 3,700 and
    /// 2,400).
    #[test]
    fn the_figures() {
        let p = &Prices::W1;
        assert_eq!((p.read(), p.absent()), (3_700, 2_400));
        assert_eq!(derived(p), (INPUT_START, CHECKPOINT_START, PROOF_END, PROOF_END_AGAIN));
        assert_eq!((INPUT_START, CHECKPOINT_START), (59_200, 50_500));
        assert_eq!(input_admission(3_600), 118_400);
        assert_eq!(checkpoint_admission(), 75_076);
        assert_eq!((PROOF_END, PROOF_END_AGAIN), (8_700, 16_100));
        // The least maxWork: admission, one secp256k1 signature, and the
        // envelope's and the handler's state at 50 RU a byte.
        let least = |admission: u64, state: u64| admission + 90_000 + (236 + state) * 50;
        assert_eq!(least(input_admission(3_600), INPUT_STATE_BYTES), 264_100);
        assert_eq!(least(checkpoint_admission(), CHECKPOINT_STATE_BYTES), 203_176);
        // The bound's parts.
        assert_eq!(size::ETH_LEAF_MOST + 167 + 87 + 95, INPUT_STATE_BYTES);
        assert_eq!(size::ETH_HEADER + 144 + 87 + 95, CHECKPOINT_STATE_BYTES);
    }
}
