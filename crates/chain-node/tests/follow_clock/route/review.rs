//! Replay each review request using only its state witness.
//! The full proposal and the receiving node check the same signed bytes
//! separately, with the block's own votes and signed reveal.
use super::*;
use chain_block::frame::{judge::NextSlot, Invalid};
use chain_state::state::{Diff, Overlay, Recorder, StateView};
use chain_tx::{champion_governance::finding, codes};

impl Chain {
    fn compact_finding(&self, bytes: &[u8], want: &TxResult) -> Diff {
        let slot = self.next_slot();
        assert!(self.system(slot).is_empty());
        let parent = self.parent();
        let inputs = Inputs {
            sched: self.sched(),
            tdh: &self.days.lists,
            rosters: &Rosters(self.node().store()),
            bls: self.node().bls(),
            secp: &Native,
            start: self.node().start(),
        };
        let step = slot_step(&parent, slot, &inputs).unwrap();
        let check = NextSlot::new(&parent, &step, &inputs).unwrap().unwrap();
        let mut prefix = self.state().fork();
        prefix.apply(check.state(&parent).unwrap().diff()).unwrap();
        let run = |state: &dyn StateView| -> Diff {
            let mut writes = Overlay::new(state);
            let mut work = 0;
            check.tx(&mut writes, &parent, &inputs, bytes, false, &mut work).unwrap().unwrap();
            assert_eq!(work, want.ru_used);
            let after = writes.diff().clone();
            let again = check.tx(&mut writes, &parent, &inputs, bytes, false, &mut work).unwrap();
            assert_eq!(again, Err(codes::Reject::header(codes::NONCE, 7)));
            assert_eq!(work, want.ru_used);
            assert_eq!(writes.diff(), &after);
            writes.into_diff()
        };
        let accesses = Recorder::new(&prefix);
        let full = run(&accesses);
        let mut keys = accesses.keys();
        keys.extend(full.keys().cloned());
        let (app, registrations) = prefix.roots();
        let encoded = prefix.witness(&keys).encode_witness();
        let mut compact = State::decode_witness(&encoded, &app, &registrations).unwrap();
        let checked = run(&compact);
        assert_eq!(checked, full);
        compact.apply(&checked).unwrap();
        prefix.apply(&full).unwrap();
        assert_eq!(compact.roots(), prefix.roots());
        println!("REVIEW_WITNESS|{}|{}|{}|{}", slot, keys.len(), encoded.len(), want.ru_used);
        // Check the actual volunteer, ticket, verdict and penalty rows
        // against the block. Votes and unrelated settlement have their
        // own writes outside these families.
        checked
            .into_iter()
            .filter(|(k, _)| matches!(k.as_slice(), [0xe1, 0x67..=0x69 | 0x6e | 0x6f, ..] | [0x14, 0x16, ..]))
            .collect()
    }

    pub(in super::super) fn submit_finding(&mut self, bytes: Vec<u8>, expected: u16) -> TxResult {
        let answer = self.preview(&bytes);
        assert_eq!(answer.code, expected, "at slot {}, detail {:08X}", self.next_slot(), answer.detail);
        let effects = self.compact_finding(&bytes, &answer);
        let receipt = self.submit(bytes.clone());
        assert_eq!(receipt, answer);
        assert_eq!(effects.is_empty(), expected != codes::OK);
        for (key, value) in effects {
            assert_eq!(self.state().get(&key).unwrap(), value);
        }
        let root = self.root();
        let Invalid::Tx { item: 0, reject } = self.sibling(&bytes, None).unwrap_err() else {
            panic!("the duplicate review must fail before charging");
        };
        assert_eq!(reject, codes::Reject::header(codes::NONCE, 7));
        assert_eq!(self.root(), root);
        receipt
    }

    pub(in super::super) fn finalize_finding(&mut self, key: &[u8], receipt: TxResult) {
        self.finalize_item(key, receipt, (finding::CODE, 1), "REVIEW_FINAL");
    }
}
