//! The FAULTS items a node builds from a double vote (shell::evidence),
//! judged at the next slot on chain-block's test chain: an inline item
//! that describes roster keys by their bits passes 8.5's checks, the same
//! signer described as a foreign entry is refused (vector case
//! 8.faults.refusals[15]'s rule, -v1 draft A), and a pair with a foreign
//! signer or past FAULTS' bytes goes to the bundle path.

use chain_block::frame::judge::NextSlot;
use chain_block::frame::slot_step;
use chain_block::testing::{sign, Chain, N0, NID};
use chain_node::shell::evidence::{double_vote, Side};
use chain_tx::codes::{Reject, VOTE_COUNTS};
use chain_tx::consensus::{
    decode_fault_item, encode_fault_item, ChainCheckpoint, ChainVote, Description, Evidence, EvidenceVote,
};
use chain_tx::hash::ZERO32;

fn vote(head: u8) -> ChainVote {
    ChainVote {
        slot: 1,
        head: [head; 32],
        source: ChainCheckpoint { epoch: 0, root: ZERO32 },
        target: ChainCheckpoint { epoch: 0, root: ZERO32 },
        roster_root: ZERO32,
    }
}

/// Key 0 of day N0's list, alone, voting for `head`.
fn side(c: &Chain, head: u8) -> Side {
    let list = c.list(N0);
    let v = vote(head);
    Side {
        vote: v,
        signature: sign(&v.digest(&NID), &[(&list[0].pubkey, 1)]),
        roster_len: list.len() as u32,
        signers: vec![(0, 1)],
        foreign: 0,
    }
}

/// A FAULTS item's verdict at slot 2 on the chain's head.
fn judged(c: &Chain, item: &[u8]) -> Result<(), Reject> {
    let ev = decode_fault_item(item)?;
    let p = c.parent();
    let step = slot_step(&p, 2, &c.inputs()).unwrap();
    let n = NextSlot::new(&p, &step, &c.inputs()).unwrap().unwrap();
    let mut o = n.state(&p).unwrap();
    let mut b = n.faults_block(&p, &c.inputs()).unwrap();
    n.fault(&mut o, &p, &c.inputs(), &mut b, &ev).unwrap()
}

#[test]
fn a_native_double_vote_becomes_one_item_that_passes() {
    let c = Chain::logs();
    let key = c.list(N0)[0].key_id;
    let item = double_vote(&NID, key, &side(&c, 1), &side(&c, 2), 4_096).unwrap().expect("fits one item");
    assert_eq!(judged(&c, &item), Ok(()));
    // Its descriptions name no foreign key: roster keys by their bits.
    match decode_fault_item(&item).unwrap() {
        Evidence::Votes { a, b, .. } => {
            assert!(a.desc.foreign.is_empty() && b.desc.foreign.is_empty());
            assert!(a.parts.is_empty() && b.parts.is_empty());
            assert!(a.vote.digest(&NID) <= b.vote.digest(&NID));
        }
        e => panic!("{e:?}"),
    }
    // The order the two sides come in doesn't change the bytes.
    assert_eq!(double_vote(&NID, key, &side(&c, 2), &side(&c, 1), 4_096).unwrap(), Some(item));
}

#[test]
fn a_roster_key_described_as_foreign_is_refused() {
    // 8.5's check 2: a foreign entry whose keyId is on the vote
    // day's roster list fails 0x2C08, field 2 or 3. The builder never
    // makes one; here is the item it would be.
    let c = Chain::logs();
    let e = c.list(N0)[0];
    let n = c.list(N0).len() as u32;
    let foreign = |head: u8| {
        let v = vote(head);
        Box::new(EvidenceVote {
            vote: v,
            signature: sign(&v.digest(&NID), &[(&e.pubkey, 1)]),
            parts: vec![],
            desc: Description::of(n, &[], &[(e.key_id, 1)]).unwrap(),
        })
    };
    let item = encode_fault_item(&Evidence::Votes { key_id: e.key_id, a: foreign(1), b: foreign(2) }).unwrap();
    assert_eq!(judged(&c, &item).map_err(|r| r.code), Err(VOTE_COUNTS));
}

#[test]
fn a_foreign_signer_or_an_item_past_faults_bytes_goes_to_the_bundle_path() {
    let c = Chain::logs();
    let key = c.list(N0)[0].key_id;
    let mut f = side(&c, 2);
    f.foreign = 1;
    assert_eq!(double_vote(&NID, key, &side(&c, 1), &f, 4_096), Ok(None));
    let item = double_vote(&NID, key, &side(&c, 1), &side(&c, 2), 4_096).unwrap().unwrap();
    assert_eq!(double_vote(&NID, key, &side(&c, 1), &side(&c, 2), item.len() as u32 - 1), Ok(None));
    assert_eq!(double_vote(&NID, key, &side(&c, 1), &side(&c, 2), item.len() as u32), Ok(Some(item)));
}

#[test]
fn signers_no_description_can_carry_are_refused() {
    let c = Chain::logs();
    let key = c.list(N0)[0].key_id;
    let mut bad = side(&c, 2);
    bad.signers = vec![(bad.roster_len, 1)];
    assert_eq!(double_vote(&NID, key, &side(&c, 1), &bad, 4_096).map_err(|r| r.code), Err(VOTE_COUNTS));
}
