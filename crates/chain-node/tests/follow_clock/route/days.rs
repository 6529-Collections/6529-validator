//! Signed daily agreement from the same synthetic validator roster.
use super::*;
use chain_exec::{
    attest::{day_root, TdhAttest},
    consensus::{committees, slot::Committed, Cx8},
    daily::TdhDailyApply,
    settle::EveryHolder,
    tdh::HeldLists,
    typed::{self, Checkpoint, Roster},
};
use chain_node::engine::daily::{GivenDays, OwnDay};
use chain_state::{keys, records};
use chain_tx::consensus::{ChainCheckpoint, ChainVote, VoteItem};

pub(super) struct Days {
    pub lists: HeldLists,
    external: GivenDays,
}

impl Days {
    pub fn new(s: &Schedule) -> Self {
        let first = (s.slot_start_ms(0).unwrap() / DAY) as u32;
        // Both original and replaying nodes need the next morning's
        // signed daily input when a refused follow waits for a new post.
        Self::through(s, first + s.entries().len() as u32 + 2, None)
    }

    fn through(s: &Schedule, last: u32, change: Option<u32>) -> Self {
        let mut lists = HeldLists::new();
        let mut external = GivenDays::new();
        let first = (s.slot_start_ms(0).unwrap() / DAY) as u32;
        for day in first..=last {
            let mut data = genesis::lists_for(s);
            if change.is_some_and(|start| day >= start) {
                let row = data.leaves.iter_mut().find(|l| l.wallet == wallet(55).address()).unwrap();
                assert_eq!((row.wallet_tdh, row.identity_tdh, row.wallet_count), (10_000, 10_000, 1));
                row.wallet_tdh = 1;
                row.identity_tdh = 1;
            }
            let total_tdh = data.leaves.iter().map(|l| l.wallet_tdh).sum();
            let d = lists.insert_lists(day, data.clone()).unwrap();
            let item = TdhDailyApply {
                cycle_day: day,
                wallet_root: d.wallet_root,
                wallet_count: d.wallet_count,
                changes_root: d.changes_root,
                pairs_root: d.pairs_root,
                actors_root: d.actors_root,
                total_tdh,
                ..Default::default()
            };
            external.give(day, OwnDay { item, lists: data });
        }
        Self { lists, external }
    }
    pub fn given_from(&self, day: u32) -> GivenDays {
        use chain_node::engine::daily::Daily;
        let mut result = GivenDays::new();
        let mut now = day;
        while let Some(row) = self.external.day(now) {
            result.give(now, OwnDay { item: row.item, lists: row.lists.clone() });
            now += 1;
        }
        result
    }
    pub fn given(&self) -> GivenDays {
        self.external.clone()
    }
}

fn signed(pubkeys: impl Iterator<Item = [u8; 48]>, message: &B32) -> [u8; 96] {
    use blst::min_pk::{AggregateSignature, Signature};
    let signatures: Vec<_> = pubkeys.map(|p| Signature::from_bytes(&sign(owner(&p), message)).unwrap()).collect();
    AggregateSignature::aggregate(&signatures.iter().collect::<Vec<_>>(), true).unwrap().to_signature().compress()
}

impl Chain {
    // Only extend the ordinary daily inputs available at restart. The
    // attestation, application, roster fix and vote checks stay the same.
    pub(in super::super) fn plan_renewal(&mut self, changed: bool) {
        let day = self.sched().cycle_day(self.slot()).unwrap() as u32;
        let start = changed.then_some(day + 24);
        self.days = Days::through(self.sched(), day + 31, start);
        self.cold();
    }

    pub(super) fn seats(&self, day: u32) -> (B32, &[chain_exec::consensus::RosterEntry]) {
        let roster = typed::get::<Roster, _>(self.state(), &keys::roster(day)).unwrap();
        let rows = self.node().store().roster(day, &roster.roster_root).unwrap();
        (roster.roster_root, rows)
    }

    pub(super) fn system(&self, slot: u64) -> Vec<Vec<u8>> {
        use chain_node::engine::daily::Daily;
        if slot % SLOTS != 300 {
            return vec![];
        }
        let day = self.sched().cycle_day(slot).unwrap() as u32;
        let own = self.days.external.day(day).unwrap();
        let mut items = Vec::new();
        if self.sched().rules_at(slot).unwrap().tdh_agree_mode() == 1 {
            let (_, roster) = self.seats(day);
            let mut a = TdhAttest {
                day,
                round: day,
                day_root: day_root(&own.item),
                history_root: [0; 32],
                history_count: 0,
                source_class: 1,
                signers: chain_block::testing::signer_bits(roster.len(), &(0..roster.len()).collect::<Vec<_>>()),
                aggregate: [0; 96],
            };
            a.aggregate = signed(roster.iter().map(|e| e.pubkey), &a.digest(&NET));
            items.push(a.system_item());
        }
        items.push(own.item.system_item());
        items
    }

    pub(super) fn votes(&self, slot: u64) -> Vec<VoteItem> {
        let voted = self.slot();
        if voted == 0 || voted + 1 != slot {
            return vec![];
        }
        let s = self.state();
        let live = chain_node::engine::lists::Rosters(self.node().store());
        let committed = Committed::new(s, &live);
        let cx = Cx8 {
            slot,
            parent_slot: voted,
            parent_root: self.root(),
            sched: self.sched(),
            names: &EveryHolder,
            bls: self.node().bls(),
            rosters: &committed,
        };
        let duties = committees::of_slot(s, &cx, voted).unwrap();
        assert_eq!(duties.members.len(), 1);
        let members = &duties.members[0];
        if members.is_empty() {
            return vec![];
        }
        let epoch = self.sched().epoch(voted).unwrap();
        let ck = keys::checkpoint(epoch);
        let root = if records::exists(s, &ck).unwrap() {
            typed::get::<Checkpoint, _>(s, &ck).unwrap().root
        } else {
            self.root()
        };
        let (roster_root, rows) = self.seats(self.sched().cycle_day(voted).unwrap() as u32);
        let vote = ChainVote {
            slot: voted,
            head: self.root(),
            source: self.finality().curr_justified,
            target: ChainCheckpoint { epoch, root },
            roster_root,
        };
        let signature = signed(members.iter().map(|&i| rows[i as usize].pubkey), &vote.digest(&NET));
        vec![VoteItem { vote, committees: 1, counts: vec![1; members.len()], signature }]
    }
}
