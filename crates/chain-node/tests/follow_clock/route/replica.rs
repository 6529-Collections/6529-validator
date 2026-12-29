//! A second engine receives the original signed bytes at their own slots.
//! It gets the agreed anchor and fresh daily inputs, never the first
//! node's state snapshots, history journals, transaction results or cache.
use super::*;
use chain_block::{
    codec::Block,
    roots::{block_root, results_root},
};
use chain_tx::hash::{hex, keccak256};

#[path = "replica/finalized.rs"]
mod finalized;

impl Chain {
    fn import_signed(&mut self, bytes: Vec<u8>) -> u32 {
        let b = Block::decode(&bytes).unwrap();
        assert_eq!(b.encode(), bytes);
        let root = block_root(&b.header);
        let slot = b.header.slot;
        assert_eq!(b.header.parent_root, self.root());
        assert_eq!(b.header.height, self.height() + 1);
        assert!(slot > self.slot());
        let received_ms = self.sched().slot_start_ms(slot).unwrap();
        let hash = keccak256(&bytes);
        let packet = Copy { bytes, from: 2, received_ms };
        let mut gossip = vec![];
        let events = self.node_mut().receive(packet, slot, &mut |v| gossip.push(v)).unwrap();
        assert_eq!(gossip, [Gossip::Accept]);
        assert!(matches!(&events[..], [Out::Checked { root: r, .. }] if *r == root), "{events:?}");
        let keep = self.node_mut().keep(&root, slot).unwrap();
        assert!(matches!(&keep[..], [Out::Kept { root: r }] if *r == root), "{keep:?}");
        self.node_mut().set_head(&root).unwrap();
        let applied = &self.node().tree().get(&root).unwrap().applied;
        assert_eq!(applied.commitment.hash(), b.header.state_commitment);
        assert_eq!(results_root(&applied.results), b.header.results_root);
        assert_eq!(self.state().roots(), applied.prepared.roots());
        let results = applied.results.clone();
        self.receipts.extend(results);
        self.blocks.push((root, hash));
        let voted = self.finality().finalized;
        if voted.epoch != 0 && self.node().tree().base().root != voted.root {
            self.node_mut().finalize(&voted.root).unwrap();
        }
        b.header.rule_version
    }

    fn same_head(&self, peer: &Chain) {
        assert_eq!(peer.root(), self.root());
        assert_eq!(peer.height(), self.height());
        assert_eq!(peer.slot(), self.slot());
        assert_eq!(peer.state().roots(), self.state().roots());
        assert_eq!(peer.finality(), self.finality());
        assert_eq!(peer.node().tree().base().root, self.node().tree().base().root);
        assert_eq!(peer.blocks, self.blocks);
        assert_eq!(peer.receipts, self.receipts);
        let base = self.node().tree().base().height as usize;
        for (root, _) in &self.blocks[base..] {
            let left = &self.node().tree().get(root).unwrap().applied;
            let right = &peer.node().tree().get(root).unwrap().applied;
            assert_eq!(left.results, right.results);
            assert_eq!(left.commitment.hash(), right.commitment.hash());
            assert_eq!(left.prepared.diff(), right.prepared.diff());
        }
    }

    fn reimport(&self) -> Self {
        let mut peer = Self::empty(self.sched().clone(), Rc::clone(&self.anchor));
        let original = self.node().store();
        let mut preceding = 0;
        for (root, hash) in &self.blocks {
            let bytes = original.block_bytes(root).unwrap().unwrap();
            assert_eq!(&keccak256(&bytes), hash);
            if peer.import_signed(bytes) < 19 {
                preceding += 1;
            }
            assert_eq!(peer.root(), *root);
        }
        self.same_head(&peer);
        peer.cold();
        self.same_head(&peer);
        let copy = peer.node().store();
        let mut journals = 0;
        let base = peer.node().tree().base().height as usize;
        for (i, (root, _)) in self.blocks.iter().enumerate() {
            assert_eq!(original.beside(root).unwrap().unwrap(), copy.beside(root).unwrap().unwrap());
            let history = original.history(root).unwrap();
            assert_eq!(history.is_some(), (preceding..base).contains(&i));
            journals += usize::from(history.is_some());
            assert_eq!(history, copy.history(root).unwrap());
        }
        assert!(journals > 0);
        assert_eq!(journals, base - preceding);
        println!(
            "FOLLOW_REIMPORT|{}|{}|{}|{}|{}|{}",
            peer.height(),
            peer.node().tree().base().height,
            peer.slot(),
            journals,
            peer.receipts.len(),
            hex(&peer.root())
        );
        peer
    }
}
