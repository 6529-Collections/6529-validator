//! Accepted histories supplied by ordered executor tests. The writer saves
//! immutable snapshots; retrieval always goes through the real recovery API.
use super::*;
use std::collections::BTreeMap;

struct Entry {
    state: State,
    header: SignedBlockHeader,
    fields: StateCommitment,
    txs: Vec<Vec<u8>>,
    held: Arc<HeldLists>,
    before: Option<(State, Arc<HeldLists>)>,
}

#[derive(Default)]
pub(crate) struct Fixture(BTreeMap<u64, Entry>);

impl Fixture {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn record(
        &mut self,
        state: &State,
        header: SignedBlockHeader,
        fields: StateCommitment,
        txs: Vec<Vec<u8>>,
        held: Arc<HeldLists>,
        before: Option<(&State, Arc<HeldLists>)>,
    ) {
        assert_eq!(header.height, fields.height);
        assert_eq!(header.state_commitment, fields.hash());
        assert_eq!(state.roots(), (fields.app_state_root, fields.registration_root));
        if let Some(previous) = header.height.checked_sub(1).and_then(|h| self.0.get(&h)) {
            assert_eq!(previous.header.block_root(), header.parent_root);
            assert!(previous.fields.native_time < fields.native_time);
        }
        if let Some(next) = header.height.checked_add(1).and_then(|h| self.0.get(&h)) {
            assert_eq!(header.block_root(), next.header.parent_root);
            assert!(fields.native_time < next.fields.native_time);
        }
        let at = header.height;
        let entry =
            Entry { state: state.fork(), header, fields, txs, held, before: before.map(|(s, h)| (s.fork(), h)) };
        assert!(self.0.insert(at, entry).is_none());
    }

    pub(crate) fn bind<'a>(&'a self, schedule: &'a Schedule, height: u64, slot: u64) -> Recovery<'a> {
        let previous = self.0.get(&height.checked_sub(1).unwrap()).unwrap();
        recover(
            &previous.state,
            &previous.header.block_root(),
            height,
            schedule.slot_start_ms(slot).unwrap(),
            schedule,
            self,
        )
        .unwrap()
        .unwrap()
    }
}

impl ArchiveSource for Fixture {
    fn snapshot(&self, height: u64) -> Option<(&State, &SignedBlockHeader, &StateCommitment)> {
        self.0.get(&height).map(|x| (&x.state, &x.header, &x.fields))
    }
    fn txs(&self, height: u64) -> Option<&[Vec<u8>]> {
        Some(&self.0.get(&height)?.txs)
    }
    fn crossing(&self, close_ms: u64) -> Option<u64> {
        self.0.iter().find(|(_, x)| x.fields.native_time >= close_ms).map(|(h, _)| *h)
    }
    fn before_txs(&self, height: u64) -> Option<&State> {
        Some(&self.0.get(&height)?.before.as_ref()?.0)
    }
    fn held(&self, height: u64, before_txs: bool) -> Option<Arc<HeldLists>> {
        let entry = self.0.get(&height)?;
        let source = if before_txs { &entry.before.as_ref()?.1 } else { &entry.held };
        Some(Arc::clone(source))
    }
}
