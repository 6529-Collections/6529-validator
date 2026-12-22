//! Properties of the codec and the copy check over generated values and
//! bytes: what decodes encodes back to the same bytes, every value round
//! trips, and no input panics the decoder, the copy check or the
//! container rules. The vectors' blocks, edited at random, reach past the
//! first bytes into the TXS items and the roots.

mod common;

use chain_block::codec::{Block, BlockBody, BlockContext, ResourceUse, Section, SignedBlockHeader};
use chain_block::copy;
use chain_block::validity::{check_body, check_header, check_size, Parent};
use chain_tx::rules::Rules;
use common::{b48, bytes, nid, s2, KeysBls};
use proptest::prelude::*;

fn b32() -> impl Strategy<Value = [u8; 32]> {
    proptest::array::uniform32(any::<u8>())
}

fn b96() -> impl Strategy<Value = [u8; 96]> {
    proptest::collection::vec(any::<u8>(), 96).prop_map(|v| v.try_into().unwrap())
}

fn resource() -> impl Strategy<Value = ResourceUse> {
    (any::<u8>(), any::<u64>(), any::<u128>()).prop_map(|(resource, used, base_fee)| ResourceUse {
        resource,
        used,
        base_fee,
    })
}

prop_compose! {
    fn header()(
        ids in (b32(), b32(), b32()),
        roots in (b32(), b32(), b32()),
        nums in (any::<u32>(), any::<u64>(), any::<u64>(), any::<u32>(), any::<u16>()),
        randao_reveal in b96(),
        signature in b96(),
        resources in proptest::collection::vec(resource(), 0..=8),
    ) -> SignedBlockHeader {
        SignedBlockHeader {
            network_id: ids.0,
            rule_version: nums.0,
            slot: nums.1,
            height: nums.2,
            parent_root: ids.1,
            proposer_key_id: ids.2,
            randao_reveal,
            state_commitment: roots.0,
            body_root: roots.1,
            results_root: roots.2,
            body_bytes: nums.3,
            body_encoding: nums.4,
            resources,
            signature,
        }
    }
}

fn body() -> impl Strategy<Value = BlockBody> {
    let item = proptest::collection::vec(any::<u8>(), 0..48);
    let section = (any::<u16>(), proptest::collection::vec(item, 0..5)).prop_map(|(id, items)| Section { id, items });
    proptest::collection::vec(section, 0..6).prop_map(|sections| BlockBody { sections })
}

prop_compose! {
    fn context()(
        nums in (any::<u64>(), any::<u64>(), any::<u64>(), any::<u32>(), any::<u32>()),
        words in (b32(), b32(), b32()),
    ) -> BlockContext {
        BlockContext {
            slot: nums.0,
            time_ms: nums.1,
            epoch: nums.2,
            cycle_day: nums.3,
            rule_version: nums.4,
            parent_root: words.0,
            proposer_key_id: words.1,
            randao_mix: words.2,
        }
    }
}

/// The vectors' blocks: block 1 with four transactions, block 2, and the
/// judged block of 45 transactions.
fn seeds() -> Vec<Vec<u8>> {
    let mut v = vec![bytes(&s2()["block1"]["block"]), bytes(&s2()["block2"]["block"])];
    let full = s2()["judged"].as_array().unwrap().iter().find(|c| c["name"].as_str().unwrap().starts_with("45 "));
    v.push(bytes(&full.unwrap()["block"]));
    v
}

/// An edit at a position, as a fraction of the length so it lands
/// anywhere in any seed.
#[derive(Clone, Debug)]
enum Edit {
    Flip(u32, u8),
    Truncate(u32),
    Insert(u32, u8),
    Delete(u32),
    /// Four bytes of 0xff: a count or a length at its largest.
    Max(u32),
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        (any::<u32>(), 1..=255u8).prop_map(|(p, x)| Edit::Flip(p, x)),
        any::<u32>().prop_map(Edit::Truncate),
        (any::<u32>(), any::<u8>()).prop_map(|(p, x)| Edit::Insert(p, x)),
        any::<u32>().prop_map(Edit::Delete),
        any::<u32>().prop_map(Edit::Max),
    ]
}

fn apply(mut b: Vec<u8>, edits: &[Edit]) -> Vec<u8> {
    for e in edits {
        let at = |p: u32, n: usize| if n == 0 { 0 } else { (p as usize) % n };
        match *e {
            Edit::Flip(p, x) if !b.is_empty() => {
                let i = at(p, b.len());
                b[i] ^= x;
            }
            Edit::Truncate(p) => b.truncate(at(p, b.len() + 1)),
            Edit::Insert(p, x) => {
                let i = at(p, b.len() + 1);
                b.insert(i, x);
            }
            Edit::Delete(p) if !b.is_empty() => {
                let i = at(p, b.len());
                b.remove(i);
            }
            Edit::Max(p) if b.len() >= 4 => {
                let i = at(p, b.len() - 3);
                b[i..i + 4].copy_from_slice(&[0xff; 4]);
            }
            _ => {}
        }
    }
    b
}

/// Everything the crate does with bytes from a peer, before state: the
/// decoders, the copy check with its signature, and the stateless rules on
/// a copy that matched. Nothing may panic; a decoded copy encodes back to
/// its bytes.
fn take(raw: &[u8]) {
    let n = nid();
    let rules = Rules::v1(n);
    let _ = SignedBlockHeader::decode(raw);
    let _ = BlockBody::decode(raw);
    let _ = BlockContext::decode(raw);
    if let Ok(b) = Block::decode(raw) {
        assert_eq!(b.encode(), raw);
        assert_eq!(b.encoded_len(), raw.len());
    }
    if let Ok(m) = copy::match_bytes(raw, &n, &rules, &common::KeysBls) {
        let _ = m.check_signature(&n, &b48(&s2()["block1"]["proposer"]["publicKey"]), &KeysBls);
        let parent = Parent { slot: 1, height: m.block().header.height.wrapping_sub(1), root: [0; 32] };
        let _ = check_header(m.block(), &parent, &rules);
        let _ = check_size(m.block(), &rules);
        let _ = check_body(&m.block().body, &rules);
    }
}

proptest! {
    #[test]
    fn a_header_round_trips(h in header()) {
        let b = h.encode();
        prop_assert_eq!(b.len(), h.encoded_len());
        prop_assert_eq!(SignedBlockHeader::decode(&b), Ok(h));
    }

    #[test]
    fn a_body_round_trips(b in body()) {
        let bytes = b.encode();
        prop_assert_eq!(bytes.len(), b.encoded_len());
        prop_assert_eq!(BlockBody::decode(&bytes), Ok(b));
    }

    #[test]
    fn a_block_round_trips(h in header(), b in body()) {
        let block = Block { header: SignedBlockHeader { body_encoding: 1, ..h }, body: b };
        let bytes = block.encode();
        prop_assert_eq!(bytes.len(), block.encoded_len());
        prop_assert_eq!(Block::decode(&bytes), Ok(block));
    }

    #[test]
    fn a_context_round_trips(c in context()) {
        prop_assert_eq!(BlockContext::decode(&c.encode()), Ok(c));
    }

    #[test]
    fn random_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..1024)) {
        take(&raw);
        // The same bytes behind a Block's and a header's schema IDs reach
        // the header's fields and the body.
        let mut framed = vec![0x41, 0x03, 0, 1, 0x41, 0x01, 0, 1];
        framed.extend_from_slice(&raw);
        take(&framed);
    }

    #[test]
    fn edited_blocks_never_panic(seed in 0usize..3, edits in proptest::collection::vec(edit(), 1..4)) {
        take(&apply(seeds()[seed].clone(), &edits));
    }
}
