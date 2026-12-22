use chain_exec::consensus::randao;
use chain_exec::money;
use chain_state::keys::HolderKind;
use chain_tx::codes;
use chain_tx::hash::address_word;
use chain_tx::header::TxHeader;
use chain_tx::ids::asset_fake6529;
use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
use chain_tx::testing::Wallet;

use super::*;
use crate::copy::match_bytes;
use crate::frame::{apply_block, slot_step};
use crate::testing::*;

const ONE: u128 = 1_000_000_000_000_000_000;

fn wallet(i: u8) -> Wallet {
    Wallet::from_seed(&[b'w', i])
}

/// Wallet 1 pays wallet 3 one $fake6529 at `nonce`, valid from slot
/// `slot`'s start for a minute.
fn pay_w3(nonce: u64, slot: u64) -> Vec<u8> {
    let from = wallet(1);
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: asset_fake6529(),
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&wallet(3).address()),
        memo: ZERO32,
    });
    let at = T0 + slot * SLOT_MS;
    let h = TxHeader {
        rule_version: 1,
        principal: ZERO32,
        key_type: 1,
        key_id: from.key_id(),
        nonce,
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_fee: ONE,
        max_work: 200_000,
        tip_per_ru: 1_000_000_000,
        ..TxHeader::default()
    };
    let (op_type, body) = (op.code(), op.to_value());
    let mut tx = SignedTx { network_id: NID, header: h, op_type, op_version: 1, body, signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![from.entry(&id)];
    tx.encode().unwrap()
}

/// The logs chain with wallet 1's address account holding 100 $fake6529.
fn funded() -> Chain {
    let mut c = Chain::logs();
    money::credit(&mut c.state, HolderKind::Address, &address_word(&wallet(1).address()), &asset_fake6529(), 100 * ONE)
        .unwrap();
    c
}

/// The slot's proposer's reveal, as the stand-in BLS signs it.
fn reveal(c: &Chain, step: &StepAhead) -> [u8; 96] {
    let epoch = c.sched.epoch(step.slot()).unwrap();
    sign(&randao::digest(&NID, epoch), &[(&step.proposer().pubkey, 1)])
}

/// `assemble` on the chain's head at `slot`, sealed by the slot's
/// proposer.
fn proposed(c: &Chain, slot: u64, contents: &Contents) -> Block {
    let step = slot_step(&c.parent(), slot, &c.inputs()).unwrap();
    let (r, key) = (reveal(c, &step), step.proposer().pubkey);
    let u = assemble(&c.parent(), step, r, contents, &c.inputs()).unwrap().unwrap();
    let sig = sign(&u.digest(), &[(&key, 1)]);
    u.seal(sig).0
}

/// The verdict a peer gives the block's bytes at its slot.
fn judged(c: &Chain, b: &Block) -> Verdict {
    let m = match_bytes(&b.encode(), &NID, &c.sched, &Keyed).unwrap();
    apply_block(&c.parent(), &m, b.header.slot, &c.inputs()).unwrap()
}

#[test]
fn the_backup_builds_its_own_block() {
    // 8.2 from rule version 4: the slot's backup builds on the slot's step
    // with its own keyId in field 6 and its own reveal (`assemble_as`).
    // The bytes are the test chain's own build by that key, and a peer
    // finds the block valid, its maker the backup, rank 1. The proposer's
    // reveal under the backup's key is 0x2C0C, and a key that is neither
    // maker is 0x2C0B. Must fail: field 6 or the context taken from the
    // step's proposer.
    let e = |version: u32, day: u64, params: Vec<(u16, Vec<u8>)>| {
        chain_tx::schedule::Entry::new(version, params, 4 * day, T0 + day * chain_tx::rules::DAY_MS)
    };
    let v3 = vec![(0x0404, vec![0, 1]), (0x040C, vec![0, 0]), (0x090C, vec![0, 1])];
    let v4 = vec![(0x0105, 15_000u32.to_be_bytes().to_vec())];
    let mut c = Chain::new(sched(vec![e(2, 1, vec![]), e(3, 2, v3), e(4, 3, v4)]));
    c.apply(&c.build(1, Body::default()));
    let step = slot_step(&c.parent(), 13, &c.inputs()).unwrap();
    let (p, b) = (*step.proposer(), *step.backup().expect("slot 13's backup"));
    let epoch = c.sched.epoch(13).unwrap();
    let r = sign(&randao::digest(&NID, epoch), &[(&b.pubkey, 1)]);
    let u = assemble_as(&c.parent(), step.clone(), &b.key_id, r, &Contents::default(), &c.inputs()).unwrap().unwrap();
    assert_eq!(u.block().header.proposer_key_id, b.key_id);
    assert_eq!((u.applied().proposer, u.applied().rank), (b, randao::RANK_BACKUP));
    let sig = sign(&u.digest(), &[(&b.pubkey, 1)]);
    let got = u.seal(sig).0;
    assert_eq!(got.encode(), c.build_by(13, Body::default(), b).block.encode());
    let a = verdict(judged(&c, &got));
    assert_eq!((a.proposer, a.rank), (b, randao::RANK_BACKUP));
    // The proposer's reveal, field 6 the backup's: the reveal is checked
    // under the backup's key.
    let pr = sign(&randao::digest(&NID, epoch), &[(&p.pubkey, 1)]);
    let got = assemble_as(&c.parent(), step.clone(), &b.key_id, pr, &Contents::default(), &c.inputs()).unwrap();
    assert!(matches!(got, Err(Invalid::Reveal)));
    let third = *c.list(N0).iter().find(|x| x.account != p.account && x.account != b.account).unwrap();
    let tr = sign(&randao::digest(&NID, epoch), &[(&third.pubkey, 1)]);
    let got = assemble_as(&c.parent(), step, &third.key_id, tr, &Contents::default(), &c.inputs()).unwrap();
    assert!(matches!(got, Err(Invalid::NotProposer)));
}

#[test]
fn the_proposers_block_is_the_one_the_test_chain_builds() {
    // On the logs chain after block 1, a block at slot 2 with slot 1's
    // vote, and one at slot 1 with a transfer: `assemble` and the seal
    // give the bytes the test chain's own `build` gives for the same
    // body, and a peer finds the block valid with the state its run gave.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let vote = c.vote(1, 0, b1.root());
    let want = c.build(2, Body { votes: vec![vote.clone()], ..Body::default() });
    let got = proposed(&c, 2, &Contents { votes: vec![vote], ..Contents::default() });
    assert_eq!(got.encode(), want.block.encode());
    let a = verdict(judged(&c, &got));
    assert_eq!(a.commitment.hash(), got.header.state_commitment);

    let c = funded();
    let want = c.build(1, Body { txs: vec![pay_w3(0, 1)], ..Body::default() });
    let got = proposed(&c, 1, &Contents { txs: vec![pay_w3(0, 1)], ..Contents::default() });
    assert_eq!(got.encode(), want.block.encode());
    let a = verdict(judged(&c, &got));
    assert_eq!((a.results.len(), a.results[0].code), (1, 0));
}

#[test]
fn the_block_carries_what_its_run_gives_and_its_root_is_what_is_signed() {
    // Fields 8, 10 and 13 are the run's, and the digest the proposer signs
    // is proposalDigest over the root of the header with them; sealing
    // changes field 14 alone, so the root stays the one signed.
    let c = funded();
    let step = slot_step(&c.parent(), 1, &c.inputs()).unwrap();
    let r = reveal(&c, &step);
    let u = assemble(&c.parent(), step, r, &Contents { txs: vec![pay_w3(0, 1)], ..Contents::default() }, &c.inputs())
        .unwrap()
        .unwrap();
    let h = &u.block().header;
    assert_eq!(h.state_commitment, u.applied().commitment.hash());
    assert_eq!(h.results_root, u.applied().results_root);
    assert_eq!(h.resources, u.applied().field13);
    assert_eq!(h.signature, [0; 96]);
    let (root, digest) = (u.root(), u.digest());
    assert_eq!(digest, proposal_digest(&NID, 1, &root));
    let (b, _) = u.seal([5; 96]);
    assert_eq!(block_root(&b.header), root);
    assert_eq!(b.header.signature, [5; 96]);
}

#[test]
fn a_reveal_that_does_not_verify_is_refused_before_the_run() {
    // Header field 7 must verify under the slot's proposer's key over its
    // epoch's randaoDigest (0x2C0C); the reveal of another epoch doesn't.
    let c = Chain::logs();
    let step = slot_step(&c.parent(), 1, &c.inputs()).unwrap();
    let wrong = sign(&randao::digest(&NID, 9), &[(&step.proposer().pubkey, 1)]);
    let got = assemble(&c.parent(), step, wrong, &Contents::default(), &c.inputs()).unwrap();
    assert!(matches!(got, Err(Invalid::Reveal)), "{got:?}");
}

#[test]
fn an_item_the_block_refuses_comes_back_named() {
    // A TXS item that doesn't decode under the slot's rule set is that
    // item's 1.5 step 1 code; one that decodes but isn't admissible at its
    // place is the run's refusal, by its index: nonce 1 before nonce 0.
    let c = funded();
    let step = slot_step(&c.parent(), 1, &c.inputs()).unwrap();
    let r = reveal(&c, &step);
    let junk = Contents { txs: vec![pay_w3(0, 1), vec![1, 2, 3]], ..Contents::default() };
    let got = assemble(&c.parent(), step.clone(), r, &junk, &c.inputs()).unwrap();
    assert!(matches!(got, Err(Invalid::Tx { item: 1, .. })), "{got:?}");
    let order = Contents { txs: vec![pay_w3(1, 1), pay_w3(0, 1)], ..Contents::default() };
    let got = assemble(&c.parent(), step.clone(), r, &order, &c.inputs()).unwrap();
    assert!(matches!(got, Err(Invalid::Tx { item: 0, reject }) if reject.code != codes::MALFORMED), "{got:?}");
    // The step, cloned before, builds the block without them.
    assert!(assemble(&c.parent(), step, r, &Contents::default(), &c.inputs()).unwrap().is_ok());
}

#[test]
fn a_step_of_another_parent_stops() {
    // A step computed on the anchor is not a step on block 1.
    let mut c = Chain::logs();
    let old = slot_step(&c.parent(), 2, &c.inputs()).unwrap();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let r = reveal(&c, &old);
    assert!(assemble(&c.parent(), old, r, &Contents::default(), &c.inputs()).is_err());
}

#[test]
fn the_byte_counts_add_up_to_the_blocks_size() {
    // fixed_bytes and section_bytes give the encoding's length before the
    // block is built: the vote block and the transfer block above.
    let mut c = Chain::logs();
    let rules = c.sched.rules_at(1).unwrap().clone();
    let empty = proposed(&c, 1, &Contents::default());
    assert_eq!(empty.encoded_len() as u64, fixed_bytes(&rules));
    c.apply(&Owned { block: empty.clone(), signer: [0; 48] });
    let b1 = empty;
    let vote = c.vote(1, 0, block_root(&b1.header));
    let item = vote.encode().unwrap();
    let b2 = proposed(&c, 2, &Contents { votes: vec![vote], ..Contents::default() });
    assert_eq!(b2.encoded_len() as u64, fixed_bytes(&rules) + section_bytes([item.len() as u64]));
    assert_eq!(section_bytes([]), 0);
    assert_eq!(section_bytes([10, 20]), SECTION_HEAD + 2 * ITEM_PREFIX + 30);

    let f = funded();
    let tx = pay_w3(0, 1);
    let b = proposed(&f, 1, &Contents { txs: vec![tx.clone()], ..Contents::default() });
    assert_eq!(b.encoded_len() as u64, fixed_bytes(&rules) + section_bytes([tx.len() as u64]));
}
