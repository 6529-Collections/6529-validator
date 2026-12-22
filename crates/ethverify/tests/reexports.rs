//! The re-exported alloy-eips gives callers the EIP-2718 encoding of the
//! receipts the crate verifies, at the pinned version.

mod common;

use ethverify::alloy_eips::eip2718::Encodable2718;
use ethverify::receipts_root;

#[test]
fn receipt_encodings_through_the_reexport() {
    let b = common::block(common::B_N);
    let mut total = 0;
    for r in &b.receipts {
        let mut buf = Vec::new();
        r.encode_2718(&mut buf);
        assert_eq!(buf.len(), r.encode_2718_len());
        total += buf.len();
    }
    assert!(total > 0);
    // The encodings are the trie's leaves: the root is the header's.
    assert_eq!(receipts_root(&b.receipts), b.header.receipts_root());
}
