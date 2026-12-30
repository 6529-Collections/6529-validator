//! The test proposer takes its own snapshots from the same local branch
//! as the selected parent. The receiving engine must recover the opening
//! and the exact close prefix again, using its own store.
use super::*;
use chain_exec::{
    count_service::{
        self,
        clock::{Ballot, Next},
        ArchiveSource, Recovery,
    },
    tdh::{current_day, HeldLists},
    Block, EntryOrdinal, Env, EpochClock, Params,
};
use chain_state::StateCommitment;
use chain_tx::{
    block::SignedBlockHeader,
    champion_governance::VOTE,
    champion_lifecycle::{voted, ACT},
    envelope::admit,
};

struct Accepted<'a, 'b> {
    branch: &'a history::Bundle<'b>,
    lists: &'a HeldLists,
}

impl ArchiveSource for Accepted<'_, '_> {
    fn snapshot(&self, h: u64) -> Option<(&State, &SignedBlockHeader, &StateCommitment)> {
        let (s, header, fields) = self.branch.snapshot(h)?;
        (h == header.height
            && h == fields.height
            && !s.is_witness()
            && header.try_encode().is_ok()
            && header.state_commitment == fields.hash()
            && s.roots() == (fields.app_state_root, fields.registration_root))
            .then_some((s, header, fields))
    }
    fn txs(&self, h: u64) -> Option<&[Vec<u8>]> {
        self.branch.txs(h)
    }
    fn crossing(&self, ms: u64) -> Option<u64> {
        self.branch.crossing(ms)
    }
    fn before_txs(&self, h: u64) -> Option<&State> {
        self.branch.before_transactions(h)
    }
    fn held(&self, h: u64, before: bool) -> Option<Arc<HeldLists>> {
        let s = if before { self.before_txs(h)? } else { self.snapshot(h)?.0 };
        let roots = current_day(s).ok()??;
        if self.lists.roots(roots.day)? != roots {
            return None;
        }
        let mut day = self.lists.clone();
        day.retain(|n, root| n == roots.day && *root == roots.wallet_root);
        Some(Arc::new(day))
    }
}

impl Chain {
    pub(in super::super) fn refuse(&self, bytes: &[u8], expected: u16) {
        let why = self.sibling(bytes, None).unwrap_err();
        let chain_block::frame::Invalid::Tx { item: 0, reject } = why else {
            panic!("expected an invalid transaction, got {why:?}")
        };
        assert_eq!(reject.code, expected);
        println!("BALLOT_INVALID|{}|{:04X}|{}", self.next_slot(), reject.code, reject.detail);
    }

    fn prepare_close(&self, source: &Accepted<'_, '_>, rosters: &dyn RosterStore, h: u64) {
        assert!(h <= self.height());
        let inputs = Inputs {
            sched: self.sched(),
            tdh: &self.days.lists,
            rosters,
            bls: self.node().bls(),
            secp: &Native,
            start: self.node().start(),
        };
        source.branch.replay_before_transactions(h, self.node().store(), &inputs).unwrap();
        assert!(source.before_txs(h).is_some());
    }

    pub(super) fn count_archive<R>(
        &self,
        slot: u64,
        b: &history::Bundle<'_>,
        rosters: &dyn RosterStore,
        txs: &[Vec<u8>],
        f: impl FnOnce(Option<&Recovery<'_>>) -> R,
    ) -> R {
        if !super::super::draft::imports::profile(self.sched().rules_at(slot).unwrap()) {
            return f(None);
        }
        let txs: Vec<_> = txs.iter().map(|bytes| admit(bytes, self.sched().rules_at(slot).unwrap()).unwrap()).collect();
        if !txs.iter().any(|a| match (a.tx.op_type, a.tx.op_version) {
            (VOTE, 2) => true,
            (ACT, voted::VERSION) => voted::parse(&a.tx.body).is_ok_and(|b| b.phase == voted::PAY),
            _ => false,
        }) {
            return f(None);
        }
        let source = Accepted { branch: b, lists: &self.days.lists };
        let p = self.parent();
        let at = self.sched().slot_start_ms(slot).unwrap();
        let need = count_service::required_crossings(p.state, p.height + 1, at, self.sched(), &source, &txs).unwrap();
        for h in need {
            self.prepare_close(&source, rosters, h);
        }
        let recovery =
            count_service::recover(p.state, &p.root, p.height + 1, at, self.sched(), &source).unwrap().unwrap();
        f(Some(&recovery))
    }

    pub(in super::super) fn at_height(&self, h: u64) -> u64 {
        self.history(self.next_slot(), |_, _, b| {
            let (_, header, fields) = b.snapshot(h).unwrap();
            assert_eq!(header.state_commitment, fields.hash());
            assert_eq!(header.height, h);
            assert_eq!(self.sched().slot_start_ms(header.slot), Some(fields.native_time));
            fields.native_time
        })
    }

    pub(in super::super) fn progress(&self, q: &Ballot, probe: &[u8]) -> Next {
        self.history(self.next_slot(), |_, r, b| {
            let source = Accepted { branch: b, lists: &self.days.lists };
            let crossing = source.crossing(q.closes()).unwrap();
            assert_eq!(source.snapshot(crossing).unwrap().2.native_time, q.closes());
            self.prepare_close(&source, r, crossing);
            let p = self.parent();
            let at = self.next_ms();
            let recovery =
                count_service::recover(p.state, &p.root, p.height + 1, at, self.sched(), &source).unwrap().unwrap();
            let params = Params {
                rules: self.next_rules().clone(),
                epochs: EpochClock::of(self.sched()).unwrap(),
                activation_day: (self.sched().slot_start_ms(0).unwrap() / DAY) as u32,
            };
            let env = Env {
                block: Block { height: p.height + 1, time_ms: at },
                params: &params,
                tdh: &self.days.lists,
                entry_ordinal: &EntryOrdinal::new(),
            };
            q.next(p.state, &env, r, probe, &recovery)
        })
    }
}
