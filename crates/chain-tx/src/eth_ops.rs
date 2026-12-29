//! Rule version 13's two operations (P61 "Reading Ethereum by proof: rule
//! version 13"): their bodies and step-6 rules. The
//! verifier and the leaf parser their handlers run are `eth_proof`'s; the
//! handlers are chain-exec's.
//!
//! ```text
//! ExternalCheckpointSubmitBody(bytes header,uint8 via,bytes child,uint64 anchor)
//! ExternalInputSubmitBody(uint8 trie,uint64 number,address account,bytes32 key,uint8 skip,
//!                         bytes[] nodes,uint16 logPos,uint16 line,uint8 last)
//! ```
//!
//! `header` and `child` are at most 1,024 bytes each; `nodes` at most 8, each
//! at most 4,096 bytes (CE's bounds, the decoder's), and at most
//! `maxEthStepBytes` in all (step 6).

use crate::codes::{self, Reject};
use crate::eth_proof::{self, part, trie};
use crate::hash::B32;
use crate::rules::Rules;
use crate::schema::Value;
use crate::wave_ops::{body, BodyField};

/// CE bounds of the two bodies.
pub const MAX_HEADER_BYTES: u32 = 1_024;
pub const MAX_NODE_BYTES: u32 = 4_096;
pub const MAX_NODES: u32 = 8;

/// The most nibbles a step starts after: a path is at most 64.
pub const MAX_SKIP: u8 = 63;

/// The transaction indexes a receipt's key names: below 65,536.
pub const MAX_TX_INDEX: u32 = 65_535;

/// 0x0D01's `via`.
pub mod via {
    /// The next block's header, held, names this one as its parent.
    pub const CHILD: u8 = 1;
    /// EIP-2935's history contract at a held header holds its hash.
    pub const HISTORY: u8 = 2;
}

// `nodes`, a `list<bytes>`, reads and writes with the AI row's
// `impl BodyField for Vec<Vec<u8>>` (`ai_ops`, P61 1.17), the same CE.

body! {
    /// EXTERNAL_CHECKPOINT_SUBMIT (0x0D01): the header of an Ethereum block
    /// that is not a committed head, reached from a held header by its
    /// CHILD or by EIP-2935's HISTORY.
    ExternalCheckpointSubmit {
        header: Vec<u8> = "header",
        via: u8 = "via",
        child: Vec<u8> = "child",
        anchor: u64 = "anchor",
    }
}

body! {
    /// EXTERNAL_INPUT_SUBMIT (0x0D02): one step of a path in an Ethereum
    /// trie against a held header, or one part of a receipt's leaf.
    ExternalInputSubmit {
        trie: u8 = "trie",
        number: u64 = "number",
        account: [u8; 20] = "account",
        key: B32 = "key",
        skip: u8 = "skip",
        nodes: Vec<Vec<u8>> = "nodes",
        log_pos: u16 = "logPos",
        line: u16 = "line",
        last: u8 = "last",
    }
}

impl ExternalInputSubmit {
    /// `key` as a transaction index (RECEIPTS, RECEIPT_LEAF), or `None`
    /// at 65,536 or above.
    pub fn tx_index(&self) -> Option<u16> {
        self.key[..30].iter().all(|&b| b == 0).then(|| u16::from_be_bytes([self.key[30], self.key[31]]))
    }

    /// Whether it is a RECEIPT_LEAF part after the first.
    pub fn later_part(&self) -> bool {
        self.trie == trie::RECEIPT_LEAF && self.last != part::FIRST
    }

    /// The path the step walks (the verifier's rule 1): `None` for a
    /// receipt index at 65,536 or above, which step 6 refuses.
    pub fn path(&self) -> Option<Vec<u8>> {
        Some(match self.trie {
            trie::STATE => eth_proof::path_state(&self.account),
            trie::STORAGE => eth_proof::path_storage(&self.key),
            _ => eth_proof::path_receipt(self.tx_index()?),
        })
    }

    /// The nodes' bytes together.
    pub fn node_bytes(&self) -> u64 {
        self.nodes.iter().map(|n| n.len() as u64).sum()
    }
}

fn field(code: u16, f: u32, item: u32) -> Reject {
    Reject::field(code, f, item)
}

/// 0x0D02's step 6, in field order with 5.5's codes: `trie` 1 to 4 (0x010A,
/// field 1); `account` zero for RECEIPTS and RECEIPT_LEAF (0x010D, field
/// 3); `key` zero for STATE, below 65,536 for RECEIPTS and RECEIPT_LEAF
/// (0x010D, field 4); `skip` at most 63 (0x0109, field 5), and 0 on a
/// RECEIPT_LEAF part whose `last` is not FIRST (0x010D, field 5); each node
/// at least 1 byte and their sum at most `maxEthStepBytes` (0x0109, field
/// 6, the first node that passes the sum or is empty), empty only for
/// STORAGE with `skip` 0 (0x010D, field 6), one node for RECEIPT_LEAF (a
/// second 0x0109, field 6, item 2); `logPos` zero for STATE and STORAGE
/// (0x010D, field 7); `line` 0, or from rule version 18 1 to maxEthLines
/// on a STATE step (0x010D, field 8); `last` 0, 1 or 2 for
/// RECEIPT_LEAF (0x010A, field 9), 0 for the other tries (0x010D, field 9).
pub fn check_input(o: &ExternalInputSubmit, rules: &Rules) -> Result<(), Reject> {
    let t = o.trie;
    if !(trie::STATE..=trie::RECEIPT_LEAF).contains(&t) {
        return Err(field(codes::BAD_ENUM, 1, 0));
    }
    let receipts = matches!(t, trie::RECEIPTS | trie::RECEIPT_LEAF);
    if receipts && o.account != [0; 20] {
        return Err(field(codes::FIELD_RULE, 3, 0));
    }
    if (t == trie::STATE && o.key != [0; 32]) || (receipts && o.tx_index().is_none()) {
        return Err(field(codes::FIELD_RULE, 4, 0));
    }
    if o.skip > MAX_SKIP {
        return Err(field(codes::FIELD_BOUND, 5, 0));
    }
    if t == trie::RECEIPT_LEAF && o.last != part::FIRST && o.skip != 0 {
        return Err(field(codes::FIELD_RULE, 5, 0));
    }
    // A receipt's path is 2, 4 or 6 nibbles (twice the bytes of the RLP of
    // its index): `skip` goes no further.
    if receipts && o.path().is_some_and(|p| usize::from(o.skip) > p.len()) {
        return Err(field(codes::FIELD_RULE, 5, 0));
    }
    let mut total = 0u64;
    for (i, n) in o.nodes.iter().enumerate() {
        total += n.len() as u64;
        if n.is_empty() || total > u64::from(rules.max_eth_step_bytes) {
            return Err(field(codes::FIELD_BOUND, 6, i as u32 + 1));
        }
    }
    if o.nodes.is_empty() && !(t == trie::STORAGE && o.skip == 0) {
        return Err(field(codes::FIELD_RULE, 6, 0));
    }
    if t == trie::RECEIPT_LEAF && o.nodes.len() > 1 {
        return Err(field(codes::FIELD_BOUND, 6, 2));
    }
    if matches!(t, trie::STATE | trie::STORAGE) && o.log_pos != 0 {
        return Err(field(codes::FIELD_RULE, 7, 0));
    }
    // Rule version 18 opens field 8 (P61 1.24, "0x0D02 with
    // `line`"): 0, or from 1 to maxEthLines on a STATE step.
    let line_ok = o.line == 0 || (rules.eth_lines() && t == trie::STATE && o.line <= rules.max_eth_lines);
    if !line_ok {
        return Err(field(codes::FIELD_RULE, 8, 0));
    }
    if t == trie::RECEIPT_LEAF {
        if o.last > part::LAST {
            return Err(field(codes::BAD_ENUM, 9, 0));
        }
    } else if o.last != 0 {
        return Err(field(codes::FIELD_RULE, 9, 0));
    }
    Ok(())
}

/// 0x0D01's step 6, in field order: `header` a header of the shape
/// `eth_proof::header_fields` takes with `rules.eth_header_items()`
/// (0x010D, field 1); `via` CHILD or HISTORY (0x010A, field 2); for
/// CHILD, `child` of such a shape, for HISTORY empty (0x010D, field 3);
/// `anchor` zero for CHILD and above zero for HISTORY (0x010D, field 4).
/// Each is read alone, so where the rules take 21 and 23 items a 21-item
/// header with a 23-item child passes, the last block before Amsterdam
/// with the first after it. The count is a shape only: the hash link is
/// what makes a header true.
pub fn check_checkpoint(o: &ExternalCheckpointSubmit, rules: &Rules) -> Result<(), Reject> {
    let items = rules.eth_header_items();
    if eth_proof::header_fields(&o.header, items).is_err() {
        return Err(field(codes::FIELD_RULE, 1, 0));
    }
    if !matches!(o.via, via::CHILD | via::HISTORY) {
        return Err(field(codes::BAD_ENUM, 2, 0));
    }
    let child_ok = match o.via {
        via::CHILD => eth_proof::header_fields(&o.child, items).is_ok(),
        _ => o.child.is_empty(),
    };
    if !child_ok {
        return Err(field(codes::FIELD_RULE, 3, 0));
    }
    if (o.via == via::CHILD) != (o.anchor == 0) {
        return Err(field(codes::FIELD_RULE, 4, 0));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::registry;

    fn names(body: &str) -> Vec<&'static str> {
        registry().fields(body).unwrap().iter().map(|(n, _)| *n).collect()
    }

    #[test]
    fn the_bodies_follow_the_registry() {
        assert_eq!(ExternalCheckpointSubmit::FIELDS, names("ExternalCheckpointSubmitBody"));
        assert_eq!(ExternalInputSubmit::FIELDS, names("ExternalInputSubmitBody"));
        let x = ExternalInputSubmit {
            trie: 3,
            number: 9,
            key: {
                let mut k = [0; 32];
                k[31] = 3;
                k
            },
            nodes: vec![vec![1, 2], vec![3]],
            ..ExternalInputSubmit::default()
        };
        assert_eq!(ExternalInputSubmit::from_fields(&x.to_fields()), Some(x.clone()));
        assert_eq!((x.tx_index(), x.node_bytes(), x.path()), (Some(3), 3, Some(vec![0, 3])));
        let mut big = x.clone();
        big.key[29] = 1;
        assert_eq!((big.tx_index(), big.path()), (None, None));
        let c = ExternalCheckpointSubmit { header: vec![0xC0], via: 2, child: vec![], anchor: 5 };
        assert_eq!(ExternalCheckpointSubmit::from_fields(&c.to_fields()), Some(c));
        let _: Value = x.to_value();
    }

    /// Field 8, `line`: 0 under every rule set; from rule version 18's
    /// listed contracts (P61 1.24, "0x0D02 with `line`") 1 to maxEthLines
    /// on a STATE step, and on no other trie (0x010D naming field 8).
    #[test]
    fn line_is_open_only_on_a_state_step_under_the_listed_contracts() {
        let start = crate::rules::EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 };
        let (before, lines) = (Rules::eth_input_preview([1; 32], start), Rules::eth_lines_preview([1; 32], start));
        assert!(!before.eth_lines() && lines.eth_lines() && lines.max_eth_lines == 32);
        let state = ExternalInputSubmit {
            trie: trie::STATE,
            number: 1,
            account: [1; 20],
            nodes: vec![vec![1]],
            ..ExternalInputSubmit::default()
        };
        let storage = ExternalInputSubmit { trie: trie::STORAGE, ..state.clone() };
        let at = |line: u16, step: &ExternalInputSubmit, r: &Rules| {
            check_input(&ExternalInputSubmit { line, ..step.clone() }, r)
        };
        let refused = Err(field(codes::FIELD_RULE, 8, 0));
        for r in [&before, &lines] {
            assert_eq!((at(0, &state, r), at(0, &storage, r)), (Ok(()), Ok(())));
        }
        for line in [1, 32] {
            assert_eq!(at(line, &state, &before), refused, "{line} before");
            assert_eq!(at(line, &state, &lines), Ok(()), "{line}");
            assert_eq!(at(line, &storage, &lines), refused, "{line} on a storage step");
        }
        assert_eq!(at(33, &state, &lines), refused, "past maxEthLines");
    }
}
