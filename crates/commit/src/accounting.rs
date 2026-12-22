//! The TDH accounting root in P53 §4.4's v1-draft layout.
//!
//! P28 §5.3 fixes the key order and the encoding pattern and leaves the
//! leaf fields to P26's adoption. Validator v1 reports this root as a
//! diagnostic, outside the signed cycle root, so a difference localizes a
//! disagreement without splitting a certificate.
//!
//! ```text
//! kind 1  contract, tokenId, wallet       -> uint32 count, bytes32 stackHash
//! kind 2  lo, hi (unordered pair)         -> uint8 orientation, block,
//!                                            txIndex, logIndex, bool confirmed
//! kind 3  contract, tokenId               -> firstMint, minted, editionFloor
//! kind 4  (none)                          -> registryHash
//! ```
//!
//! Kind 2 holds P26 §6.2's pair rows as P53 §4.4 lists them, of the events
//! the cycle's clusters come from (§6.0): none under the chain's
//! membership; the
//! registration time of each direction, which TDH v1.4's rows keep for the
//! fourth wallet's gate (D136), is not in the v1-draft leaf.
//!
//! Kind 1 holds the acquisition stacks of P26 §7.1, which `holdings::replay`
//! builds from the transfers after transaction netting (D131); kind 3 holds
//! P26 §5's mint facts, which use the transfers before netting. Its
//! `editionFloor` is P26 §5.2's `floor[i]` for every Meme with a first mint,
//! eligible or not: P53 §11.3's read set gives
//! `totalMax` for every such Meme below the threshold, the only ones whose
//! floor is not 0, so the value is exact.

use crate::abi::Abi;
use crate::{keccak256, tree, B32};
use tdh_core::consolidation::{kept_events, pair_state, Source};
use tdh_core::eligibility::mint_info;
use tdh_core::holdings;
use tdh_core::registry::Registry;
use tdh_core::snapshot::{canonical_transfers, CycleInput};
use tdh_core::types::Collection;

const LEAF: &str = "6529.TdhAccountingLeaf.v1";
const ROOT: &str = "6529.TdhAccountingRoot.v1";

/// The accounting root after the cycle whose canonical input is `input`.
pub fn accounting_root(input: &CycleInput, reg: &Registry) -> Result<B32, String> {
    let canonical = canonical_transfers(&input.transfers, input.cutoff_block)?;
    let (b, t) = (input.cutoff_block, input.cutoff_timestamp);
    // P26 §6.0: the pair rows of the events the cycle's clusters come from,
    // none for the chain's membership.
    let kept = kept_events(&input.delegation_events, reg, b, t)?;
    let rows = match &input.consolidation {
        Source::Events => pair_state(&kept),
        Source::EventsThrough(f) => pair_state(&kept.into_iter().filter(|e| e.position.0 <= *f).collect::<Vec<_>>()),
        Source::Membership(_) => Default::default(),
    };
    let clusters =
        tdh_core::consolidation::ClusterMap::of_source(&input.consolidation, &input.delegation_events, reg, b, t)?;
    let stacks = holdings::replay(&canonical, &clusters, reg)?; // §7.1: nets each transaction
    let mints = mint_info(&canonical)?; // §5: the transfers before netting

    // (sort key, leaf hash); the key is kind || key fields as fixed-width
    // big-endian bytes, so byte order is the order of P53 §4.4.
    let mut leaves: Vec<(Vec<u8>, B32)> = Vec::new();

    for (tk, per_wallet) in &stacks {
        let contract = reg.address_of(tk.0);
        for (w, st) in per_wallet {
            let n = st.len();
            if n == 0 {
                continue;
            }
            let mut ts = Vec::with_capacity(8 * n as usize);
            for &(t, count) in st.runs() {
                for _ in 0..count {
                    ts.extend_from_slice(&t.to_be_bytes());
                }
            }
            let count = u32::try_from(n).map_err(|_| "stack longer than uint32")?;
            let h = Abi::tagged(LEAF)
                .uint(1)
                .address(&contract)
                .uint256(&tk.1 .0)
                .address(w)
                .uint(count as u64)
                .bytes32(&keccak256(&ts))
                .hash();
            let mut key = vec![1u8];
            key.extend_from_slice(&contract.0);
            key.extend_from_slice(&tk.1 .0);
            key.extend_from_slice(&w.0);
            leaves.push((key, h));
        }
    }

    for ((lo, hi), row) in &rows {
        let orientation = if row.w1 == *lo { 0 } else { 1 };
        let h = Abi::tagged(LEAF)
            .uint(2)
            .address(lo)
            .address(hi)
            .uint(orientation)
            .uint(row.position.0)
            .uint(row.position.1)
            .uint(row.position.2)
            .boolean(row.confirmed)
            .hash();
        let mut key = vec![2u8];
        key.extend_from_slice(&lo.0);
        key.extend_from_slice(&hi.0);
        leaves.push((key, h));
    }

    for (tk, m) in &mints {
        let contract = reg.address_of(tk.0);
        // P26 §5.2: a floor applies only below the threshold (300); from
        // there on no top-up is made and the minted count is the edition.
        let floor = if tk.0 == Collection::Memes {
            let adj = if tk.1 == reg.firstgm_id { i128::from(reg.firstgm_edition_adjustment) } else { 0 };
            let m = m.minted as i128 + adj;
            match input.claim_total_max.get(&tk.1) {
                Some(&tm) if tm > 0 && m < i128::from(reg.edition_floor_threshold) => {
                    tm.min(u128::from(reg.edition_floor_cap))
                }
                _ => 0,
            }
        } else {
            0
        };
        let minted = u64::try_from(m.minted).map_err(|_| "minted does not fit uint64")?;
        let floor = u64::try_from(floor).map_err(|_| "floor does not fit uint64")?;
        let h = Abi::tagged(LEAF)
            .uint(3)
            .address(&contract)
            .uint256(&tk.1 .0)
            .uint(m.first_mint)
            .uint(minted)
            .uint(floor)
            .hash();
        let mut key = vec![3u8];
        key.extend_from_slice(&contract.0);
        key.extend_from_slice(&tk.1 .0);
        leaves.push((key, h));
    }

    leaves.push((vec![4u8], Abi::tagged(LEAF).uint(4).bytes32(&reg.registry_hash()).hash()));

    leaves.sort_by(|a, b| a.0.cmp(&b.0));
    if leaves.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err("duplicate accounting key".into());
    }
    let hashes: Vec<B32> = leaves.into_iter().map(|(_, h)| h).collect();
    Ok(tree::root(ROOT, &hashes))
}
