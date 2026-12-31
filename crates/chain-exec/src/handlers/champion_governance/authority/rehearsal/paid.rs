use super::*;
use crate::{count_service, ordered};
use chain_state::{state::Overlay, Diff};
use std::sync::Arc;

impl Lab {
    pub(crate) fn voted() -> Self {
        use chain_tx::{ids, wave_ops as wo};
        let mut lab = Self::genesis(true);
        let op = Op::GroupCreate(wo::GroupCreate {
            visibility: 1,
            predicate_mode: 2,
            includes: vec![wo::Member { kind: 1, value: [44; 32] }],
            ..Default::default()
        });
        let group = ids::object_id(&lab.send([46; 32], op), 0, ids::kind::GROUP);
        lab.ballot = Some(
            crate::handlers::champion_lifecycle::vote_terms::Terms::registered(
                group,
                1,
                1,
                Some(2 * u64::from(lab.p.rules.slot_ms)),
                Some(500),
                true,
                true,
            )
            .unwrap(),
        );
        lab.enrol([&[1, 85, 18, 32][..], &[9; 32]].concat(), false);
        let body = lab.appointment();
        let bytes = lab.wrapper(body);
        let out = lab.submit(&bytes);
        assert_eq!(out.code, 0, "{:04x} detail {:08x}", out.code, out.detail);
        lab.finalize();
        lab
    }

    pub(crate) fn mask(&self) -> Vec<u8> {
        appointment::bits(&self.setup.as_ref().unwrap().0)
    }

    pub(crate) fn endorse(&self, tx: &mut SignedTx) {
        tx.signatures.push(self.setup.as_ref().unwrap().1.entry(&tx.tx_id().unwrap()));
    }

    fn row(&self, h: u64) -> Option<&Row> {
        self.blocks.iter().find(|r| r.point.height == h)
    }

    pub(super) fn ordered(
        &self,
        v: &dyn StateView,
        env: &Env<'_>,
        a: &Admitted,
        co: &[[u8; 20]],
        step: &FeeStep<'_>,
    ) -> TxOutcome {
        let parent = self.blocks.last().unwrap();
        let t = step.champion_position().and_then(|p| p.timeline());
        let run = |t: &Timeline<'_>| {
            let numbered = ordered::Numbered::full(&self.s, parent.point.height).unwrap();
            let mut lease = ordered::history::Lease::bind(
                t,
                &parent.point.root,
                parent.point.height,
                self.now,
                &self.s,
                self.clock,
                Some(&numbered),
            )
            .unwrap();
            let mut opening = ordered::with_batch(&mut lease).unwrap();
            let txs = list_root("6529.BodySection.v1", &[a.tx.tx_leaf(&a.tx_id)]);
            let body =
                list_root("6529.BodyRoot.v1", &[Abi::tagged("6529.BodySectionLeaf.v1").uint(6).bytes32(&txs).hash()]);
            let context = Abi::tagged("6529.PrivateChampionContext.v1")
                .bytes32(&parent.point.root)
                .uint(self.slot().into())
                .bytes32(&body)
                .hash();
            let empty = Diff::new();
            let overlay = Overlay::new(v);
            let recovery = count_service::recover(&self.s, &parent.point.root, self.height, self.now, self.clock, self)
                .unwrap()
                .unwrap();
            let frame = ordered::Frame {
                base: &self.s,
                parent: parent.point.root,
                parent_height: parent.point.height,
                from: parent.header.slot,
                to: self.slot(),
                body,
                txs,
                context,
                item: 0,
                schedule: self.clock,
                slots: &empty,
                system: &empty,
                votes: &empty,
                auth: &empty,
                faults: &empty,
                ran: &crate::system::SystemRun::default(),
                items_work: 0,
                archive: Some(&recovery),
                entry: overlay.diff(),
                prior: &[],
                prior_ru: 0,
            };
            tx::execute_ordered_in(&overlay, env, self, a, co, &[], step, &mut opening, frame, Some(t)).unwrap()
        };
        if let Some(t) = t {
            run(t)
        } else {
            self.timeline(run)
        }
    }
}

impl count_service::ArchiveSource for Lab {
    fn snapshot(&self, h: u64) -> Option<(&State, &SignedBlockHeader, &StateCommitment)> {
        let r = self.row(h)?;
        Some((&r.state, &r.header, &r.fields))
    }
    fn txs(&self, h: u64) -> Option<&[Vec<u8>]> {
        let r = self.row(h)?;
        Some(r.tx.as_ref().map_or(&[][..], |(bytes, _)| std::slice::from_ref(bytes)))
    }
    fn crossing(&self, close_ms: u64) -> Option<u64> {
        self.blocks.iter().find(|r| r.point.time_ms >= close_ms).map(|r| r.point.height)
    }
    fn before_txs(&self, h: u64) -> Option<&State> {
        self.row(h)?;
        Some(&self.row(h.checked_sub(1)?)?.state)
    }
    fn held(&self, h: u64, _: bool) -> Option<Arc<HeldLists>> {
        self.row(h)?;
        Some(self.lists.clone())
    }
}

#[test]
fn paid_setup() {
    let lab = Lab::voted();
    assert_eq!(lab.height, 120);
    ordered::Numbered::full(&lab.s, lab.height - 1).unwrap();
    assert_eq!(lab.mask().len(), 1);
}
