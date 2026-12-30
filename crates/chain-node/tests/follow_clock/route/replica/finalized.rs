//! Let real committee votes settle the paid item after its live replay.
//! Read the checkpoint and openings from each reopened store independently.
//! The trust anchor for the openings is each node's own finalized record.
use super::*;
use chain_block::{
    codec::SEC_TXS,
    copy::match_bytes,
    finalized::Record,
    history_proof::{Ancestry, Inclusion, TransactionProof},
};
use chain_state::{keys, StateProof, StateView};
use chain_tx::block::HEADER_VERSION;
use std::collections::BTreeMap;

#[derive(Debug, PartialEq, Eq)]
struct Openings {
    record: Vec<u8>,
    ancestry: Vec<u8>,
    payment: Vec<u8>,
    at_execution: Vec<u8>,
    at_finality: Vec<u8>,
}

impl Chain {
    fn openings(&self, height: u64, receipt: TxResult, key: &[u8], prior: &Record, expected: (u16, u16)) -> Openings {
        let node = self.node();
        let disk = node.store();
        let end = node.finalized_record().unwrap().unwrap();
        assert!(prior.header.height < height && height < end.header.height);
        assert_eq!(end.root, self.finality().finalized.root);
        assert_eq!(Record::decode(&end.encode()), Some(end.clone()));

        // Use the reopened disk index only to locate candidates. The
        // ancestry path and both transaction roots authenticate them.
        let index: BTreeMap<_, _> = disk.valid_above(0).into_iter().map(|i| (i.height, i.root)).collect();
        assert_eq!(index.len() as u64, self.height());
        let block_at = |h| {
            let bytes = disk.block_bytes(index.get(&h)?).ok()??;
            match_bytes(&bytes, &NET, self.sched(), node.bls()).ok()
        };
        let history_at = |h| Some(disk.beside(index.get(&h)?).ok()??.history);
        let tx_block = block_at(height).unwrap();
        let header = &tx_block.block().header;
        let root = tx_block.root();
        let ancestry = Ancestry::from_archive(&end, height, root, block_at, history_at).unwrap().encode();
        let path = Ancestry::decode(&ancestry).unwrap();
        assert!(path.verify(&end, height, &root));
        assert!(!path.verify(prior, height, &root));
        assert!(!path.verify(&end, height - 1, &root));

        let [request] = tx_block.block().body.section(SEC_TXS).unwrap().items.as_slice() else {
            panic!("expected a single paid item")
        };
        let rules = self.sched().rules_at(header.slot).unwrap();
        let tx = chain_tx::admit(request, rules).unwrap();
        assert_eq!((tx.tx.op_type, tx.tx.op_version), expected);
        let (row, at_execution) = self.history(self.next_slot(), |_, _, b| {
            let (state, h, fields) = b.snapshot(height).unwrap();
            assert_eq!(h, header);
            let items = b.items();
            let frames = b.frames(&items).unwrap();
            let frame = frames.iter().find(|f| f.header == header).unwrap();
            let [r] = frame.items else { panic!("missing execution result") };
            assert_eq!(r.bytes, request);
            let row =
                TxResult { tx_id: tx.tx_id, code: r.code, detail: r.detail, fee_paid: r.fee_paid, ru_used: r.ru_used };
            let proof = StateProof {
                header_version: HEADER_VERSION,
                header_fields_hash: h.fields_hash(),
                fields: fields.clone(),
                proof: state.prove(key).unwrap(),
            };
            (row, proof.encode())
        });
        assert_eq!(row, receipt);
        assert!(row.code == 0 && row.fee_paid > 0 && row.ru_used > 0);
        let payment = TransactionProof::new(&tx_block, self.sched(), 0, Some(&[row])).unwrap().encode();
        let paid = TransactionProof::decode(&payment).unwrap();
        assert_eq!(
            paid.verify_signed(&end, &path, header, 0, request, rules),
            Some((row.tx_id, Inclusion::Executed(row)))
        );
        assert!(paid.verify_signed(&end, &path, header, 1, request, rules).is_none());
        let wrong = TxResult { fee_paid: row.fee_paid - 1, ..row };
        assert!(TransactionProof::new(&tx_block, self.sched(), 0, Some(&[wrong])).is_none());

        let historic = StateProof::decode(&at_execution).unwrap();
        historic.verify(&root).unwrap();
        assert_eq!(historic.proof.state_key, key);
        assert!(historic.proof.value.is_some());
        let current = end.state_proof(disk.finalized_state(), key).unwrap();
        assert_eq!(current.proof.value, historic.proof.value);
        assert_eq!(current.proof.value, self.state().get(key).unwrap());
        let at_finality = current.encode();
        assert_eq!(end.membership(key, &at_finality), Some(true));
        assert_eq!(end.membership(key, &at_execution), None);
        assert_eq!(prior.membership(key, &at_finality), None);
        Openings { record: end.encode(), ancestry, payment, at_execution, at_finality }
    }

    pub(crate) fn finalize_follow(&mut self, id: &B32, receipt: TxResult) {
        self.finalize_item(&keys::st_store(id), receipt, (chain_tx::actions::FOLLOW, 1), "FOLLOW_FINAL");
    }

    pub(crate) fn finalize_ballot(&mut self, recipient: &B32, receipt: TxResult) {
        let key = keys::balance(keys::HolderKind::Address, recipient, &self.next_rules().currency_asset);
        self.finalize_item(&key, receipt, (chain_tx::champion_lifecycle::ACT, 4), "BALLOT_FINAL");
    }

    pub(crate) fn finalize_item(&mut self, key: &[u8], receipt: TxResult, expected: (u16, u16), tag: &str) {
        let mut peer = self.reimport();
        let height = self.height();
        let prior = self.node().finalized_record().unwrap().unwrap();
        assert_eq!(peer.node().finalized_record().unwrap().unwrap(), prior);
        assert!(prior.header.height < height);
        self.advance(self.slot() + 32);
        for (root, _) in &self.blocks[height as usize..] {
            let bytes = self.node().store().block_bytes(root).unwrap().unwrap();
            peer.import_signed(bytes);
        }
        self.same_head(&peer);
        self.cold();
        peer.cold();
        self.same_head(&peer);
        let base = self.node().tree().base();
        assert!(base.height > height);
        for (root, _) in &self.blocks[prior.header.height as usize..base.height as usize] {
            let ours = self.node().store().history(root).unwrap().unwrap();
            assert_eq!(peer.node().store().history(root).unwrap().unwrap(), ours);
        }
        let p = self.openings(height, receipt, key, &prior, expected);
        assert_eq!(peer.openings(height, receipt, key, &prior, expected), p);
        println!(
            "{tag}|{height}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            base.height,
            base.slot,
            self.finality().finalized.epoch,
            hex(&base.root),
            p.record.len(),
            p.ancestry.len(),
            p.payment.len(),
            p.at_execution.len(),
            p.at_finality.len()
        );
    }
}
