//! The generic test producer decodes these transactions without a schedule.
//! A shared mandate needs the active rules, so use the node's decoder.
use super::*;
use chain_block::{
    codec::{Section, SEC_TXS},
    frame::{judge::NextSlot, Invalid},
    roots::{body_roots, proposal_digest},
};
use chain_state::{state::Diff, Overlay};
use chain_tx::codes::Reject;

fn sign_proposal(block: &mut Owned) {
    let h = &block.block.header;
    let digest = proposal_digest(&h.network_id, h.slot, &block.root());
    block.block.header.signature = chain_block::testing::sign(&digest, &[(&block.signer, 1)]);
}

impl<'a> History<'a> {
    pub(super) fn new(s: Schedule, other: Schedule, observe: &'a mut dyn FnMut(&Chain, &[u8])) -> Self {
        assert_eq!(other.check(), Vec::<String>::new());
        let first = Chain::anchored(s.clone(), anchor(&s));
        let second = Chain::anchored(other.clone(), anchor(&other));
        assert_eq!(first.root, second.root);
        Self { first, second, observe, counts: [0, 0], fees: 0 }
    }

    pub(super) fn before(&mut self, next: u64) {
        assert!(self.next() <= next);
        while self.next() < next {
            let block = self.first.build((next - 1).min(self.first.slot + 240), Body::default());
            self.apply(&block);
        }
    }

    fn apply(&mut self, block: &Owned) -> frame::Applied {
        let raw = block.block.encode();
        let first = self.first.apply(block);
        let copy = &mut self.second;
        let net = copy.sched.rules_at(0).unwrap().network_id;
        let matched = match_bytes(&raw, &net, &copy.sched, &Keyed).unwrap();
        let other = verdict(frame::apply_block(&copy.parent(), &matched, self.first.slot, &copy.inputs()).unwrap());
        assert_eq!(first.results, other.results);
        assert_eq!(first.commitment.hash(), other.commitment.hash());
        copy.state.commit(other.prepared).unwrap();
        copy.lists.keep(&other.fixes);
        copy.root = matched.root();
        copy.beside = other.beside;
        copy.height += 1;
        copy.slot = block.block.header.slot;
        assert_eq!(copy.root, self.first.root);
        assert_eq!(copy.state.roots(), self.first.state.roots());
        (self.observe)(&self.first, &raw);
        first
    }

    fn draft(&self, item: &[u8]) -> (Owned, frame::Verdict) {
        let c = &self.first;
        let r = self.rules();
        let mut block = c.draft(self.next(), Body::default());
        block.block.body.sections.push(Section { id: SEC_TXS, items: vec![item.to_vec()] });
        let roots = body_roots(&block.block.body, |_, wire| -> Result<B32, Reject> {
            let tx = SignedTx::decode_admitted(wire, r)?;
            assert_eq!(tx.network_id, r.network_id);
            assert_eq!(tx.encode().unwrap(), wire);
            Ok(tx.tx_leaf(&tx.tx_id().unwrap()))
        })
        .unwrap();
        block.block.header.body_root = roots.body_root;
        block.block.header.body_bytes = block.block.body.encoded_len() as u32;
        sign_proposal(&mut block);
        let result = frame::build_block(&c.parent(), &block.block, &roots, &c.inputs()).unwrap();
        (block, result)
    }

    fn witness(&self, order: &Order, free: Option<Reject>) -> (Diff, u64) {
        let c = &self.first;
        let (parent, inputs) = (c.parent(), c.inputs());
        let step = frame::slot_step(&parent, self.next(), &inputs).unwrap();
        let test = NextSlot::new(&parent, &step, &inputs).unwrap().unwrap();
        let mut prefix = c.state.fork();
        prefix.apply(test.state(&parent).unwrap().diff()).unwrap();
        let check = |view: &dyn StateView| {
            let mut writes = Overlay::new(view);
            let mut work = 0;
            let outcome = test.tx(&mut writes, &parent, &inputs, &order.bytes, false, &mut work).unwrap();
            if let Some(reject) = free {
                assert_eq!(outcome.unwrap_err(), reject);
                assert!(writes.diff().is_empty());
                assert_eq!(work, 0);
            } else {
                outcome.unwrap();
                let prior = writes.diff().clone();
                let mut again = 0;
                let replay =
                    test.tx(&mut writes, &parent, &inputs, &order.bytes, false, &mut again).unwrap().unwrap_err();
                assert_eq!(replay, Reject::header(codes::NONCE, 7));
                assert_eq!(again, 0);
                assert_eq!(writes.diff(), &prior);
            }
            (writes.into_diff(), work)
        };
        let (diff, work, keys, bytes) = receipt::replay(&prefix, check);
        let scheduled = SignedTx::decode_admitted(&order.bytes, self.rules()).unwrap();
        assert_eq!((scheduled.tx_id().unwrap(), scheduled.op_type), (order.id, order.code));
        let status = free.map_or(order.expected, |e| e.code);
        println!(
            "{}_ITEM|{}|{:04X}|{}|{:04X}|{}|{}",
            self.label(),
            self.next(),
            order.code,
            scheduled.op_version,
            status,
            keys,
            bytes
        );
        (diff, work)
    }

    pub(super) fn reject(&self, item: Order, why: Reject) -> Owned {
        let before = self.first.state.roots();
        let (diff, work) = self.witness(&item, Some(why));
        assert!(diff.is_empty() && work == 0);
        let (proposal, draft) = self.draft(&item.bytes);
        let Invalid::Tx { reject, .. } = invalid_of(draft) else { panic!("expected an admission refusal") };
        assert_eq!(reject, why);
        let c = &self.second;
        let copy = match_bytes(&proposal.block.encode(), &self.rules().network_id, &c.sched, &Keyed).unwrap();
        let invalid = invalid_of(frame::apply_block(&c.parent(), &copy, self.next(), &c.inputs()).unwrap());
        assert_eq!(invalid.reject(), Some(why));
        assert_eq!(self.first.state.roots(), before);
        assert_eq!(c.state.roots(), before);
        println!(
            "{}_DENIED|{}|{:04X}|2|{:04X}|0|{work}|{}|{}|{}|{}",
            self.label(),
            self.next(),
            item.code,
            why.code,
            hex(&item.id),
            why.detail,
            self.rules().version,
            c.height + 1
        );
        proposal
    }

    pub(super) fn pay(&mut self, order: Order, debit: u128) -> B32 {
        let tx = SignedTx::decode_admitted(&order.bytes, self.rules()).unwrap();
        let principal = tx.header.principal;
        let namespace = if order.code == life::MANDATE { ZERO32 } else { addr(order.signer) };
        let before = self.cash(principal);
        let (diff, work) = self.witness(&order, None);
        let (mut block, draft) = self.draft(&order.bytes);
        let result = verdict(draft);
        let records: Vec<_> = diff.iter().filter(|(k, _)| k.starts_with(&[0xe1, 0x7c])).collect();
        let writes_mandate = order.code == life::MANDATE && order.expected == codes::OK;
        assert_eq!(records.len(), if writes_mandate { 2 } else { 0 });
        assert_eq!(result.prepared.diff().keys().filter(|k| k.starts_with(&[0xe1, 0x7c])).count(), records.len());
        for (k, value) in records {
            assert!(value.is_some());
            assert_eq!(result.prepared.diff().get(k), Some(value));
        }
        block.header().state_commitment = result.commitment.hash();
        block.header().results_root = result.results_root;
        block.header().resources = result.field13.clone();
        sign_proposal(&mut block);
        let accepted = self.apply(&block);
        assert_eq!(result.results, accepted.results);
        let [row] = accepted.results.as_slice() else { panic!("expected one receipt") };
        let slot = self.first.slot;
        assert_eq!(
            (row.tx_id, row.code, row.ru_used),
            (order.id, order.expected, work),
            "{:04X} at {slot} returned {:04X}",
            order.code,
            row.code
        );
        assert!(work > 0 && row.fee_paid > 0);
        assert_eq!(self.cash(principal) + debit + row.fee_paid, before);
        assert_eq!(nonce::expected(&self.first.state, &principal, &namespace, 0).unwrap(), tx.header.nonce + 1);
        if order.code == life::MANDATE {
            self.fees += row.fee_paid;
            self.counts[usize::from(row.code != 0)] += 1;
        }
        let admitted = chain_tx::envelope::admit(&order.bytes, self.first.sched.rules_at(slot).unwrap()).unwrap();
        assert_eq!(admitted.tx_id, row.tx_id);
        let label = self.label();
        println!(
            "BLOCK_ACTION|{label}|{slot}|{:04X}|{}|{:04X}|{}|{}|{}|{}|{}",
            order.code,
            tx.op_version,
            row.code,
            row.fee_paid,
            work,
            hex(&row.tx_id),
            hex(&self.first.root),
            block.block.header.rule_version
        );
        println!("MANDATE_HEIGHT|{label}|{slot}|{}|{}", self.first.height, hex(&row.tx_id));
        order.id
    }
}
