//! The chain's caps where two crates meet: p2p's chain-tdh-lists answer
//! cap is the largest answer chain-block's chunk sizes give (P61 3.5).

use chain_block::tdh_chunks;
use p2p::chain::MAX_TDH_ANSWER_BYTES;

/// The largest chunk answer of the four lists.
const LARGEST: usize = {
    let mut max = 0;
    let mut list = 1;
    while list <= 4 {
        if let Some(n) = tdh_chunks::answer_max(list) {
            if n > max {
                max = n;
            }
        }
        list += 1;
    }
    max
};

const _: () = assert!(MAX_TDH_ANSWER_BYTES == LARGEST);

/// The same, as a test the run lists: the actors' chunk, 22,371 bytes.
#[test]
fn p2p_caps_a_chunk_answer_at_chain_blocks_largest() {
    assert_eq!(MAX_TDH_ANSWER_BYTES, LARGEST);
    assert_eq!(tdh_chunks::answer_max(4), Some(MAX_TDH_ANSWER_BYTES));
}
