//! The end of a block (CHAIN-SPEC 2.8 step 5, 5.1 step 5, the network
//! draft A), in its order: the fee shares and award weights (7.3,
//! `awards::block_end`), the fee market (6.2, `fees::end_of_block`), the
//! RANDAO records (4.5, `consensus::randao::block_end`), and the
//! transaction history (2.6), which writes no record: `txHistoryAcc` is a
//! list root whose frontier the node keeps beside the state, as for
//! `tdhExportAcc` (5.3): `history_acc` is it empty, chain-tx's `ListAcc`,
//! and `history_leaf` gives the block's leaf. The frame then computes the
//! two tree roots and the StateCommitment.

use chain_state::state::StateWrite;
use chain_tx::hash::{Abi, ListAcc, B32, ZERO32};

use crate::awards::{self, Clock, Earned, End, Invalid, Vote};
use crate::consensus::{randao, votes, Cx8};
use crate::error::ExecError;
use crate::fees::{self, FeeRules, ResourceUse};
use chain_econ::awards::VoteWindow;

/// What the end of a block reads besides state and its section 8 context.
pub struct EndOfBlock<'a> {
    /// Header field 6, the proposer's key, which 2.8 step 2 checked
    /// (`randao::check_header`).
    pub proposer_key: B32,
    /// The votes the block's VOTES first included (`votes::apply`), in
    /// its order.
    pub first: &'a [votes::First],
    /// `W_s` of the block's own slot, the last of slot processing's
    /// weights (`consensus::slot::run`).
    pub slot_weight: u64,
    /// The fee rules in force at the block's slot.
    pub fee_rules: &'a FeeRules,
    /// The fee resources of the parent's rule set, whose FeeMarket
    /// records may exist.
    pub parent_resources: &'a [u8],
    /// The base fees the block's transactions paid (`fees::base_fees_of`
    /// after slot processing: the parent's FeeMarket, or the floors a
    /// switch step in the block wrote, 3.6, 6.2).
    pub base: &'a [(u8, u128)],
    /// Each resource's metered use (`FeeRules::block_use`).
    pub used: &'a [(u8, u64)],
    /// The mix after the block's reveal (`randao::check_header`).
    pub mix: B32,
}

/// What the end of a block gives the frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ended {
    /// 7.3's credits, `(keyId, amount)`, in the votes' order.
    pub credits: Vec<(B32, u128)>,
    /// Header field 13: each resource's use and the base fee paid.
    pub field13: Vec<ResourceUse>,
    /// What each award weight earned (`awards::Earned`): the proposer's
    /// block, and one entry per vote of `EndOfBlock::first`, in its order.
    /// For the node's awards archive; no record holds it.
    pub earned: Earned,
}

fn gap() -> ExecError {
    ExecError::Invariant("a slot past the rule schedule")
}

/// The end of the block at `cx.slot` (above). 7.3 credits each vote under
/// the account whose authorization names its key in the block's one
/// reading of the names, after its VOTES, AUTH and FAULTS sections (5.1
/// step 3; `cx.names`, the reading its tips took), none when no account
/// names it, and the proposer
/// key's block under its own. A block whose votes break 7.3's fee-share
/// rule is invalid (`awards::Invalid`), with nothing written.
pub fn end_of_block(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    e: &EndOfBlock<'_>,
) -> Result<Result<Ended, Invalid>, ExecError> {
    // A schedule from slot 0, the anchor's, gives every slot an epoch and
    // a day, so the clock below is total.
    if cx.sched.entries().first().map(|x| x.activation_slot) != Some(0) {
        return Err(ExecError::Invariant("a rule schedule that does not start at slot 0"));
    }
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
    let epoch = |x: u64| cx.sched.epoch(x).unwrap_or(u64::MAX);
    let day_of = |x: u64| cx.sched.cycle_day(x).and_then(|d| u32::try_from(d).ok()).unwrap_or(u32::MAX);
    let clock = Clock {
        window: VoteWindow { inclusion_epochs: u64::from(rules.vote_inclusion_epochs), epoch: &epoch },
        day_of: &day_of,
        issuance_start_day: rules.issuance_start_day,
    };
    let account = |key: &B32| -> Result<B32, ExecError> { Ok(cx.names.namer(key)?.unwrap_or(ZERO32)) };
    let mut votes = Vec::with_capacity(e.first.len());
    for f in e.first {
        votes.push(Vote { slot: f.slot, key_id: f.key_id, account: account(&f.key_id)?, weight: u128::from(f.w) });
    }
    let end = End {
        slot: cx.slot,
        proposer: (account(&e.proposer_key)?, e.proposer_key),
        weight: u128::from(e.slot_weight),
        votes: &votes,
    };
    let accrued = match awards::block_end(s, &clock, &end, &rules.currency_asset)? {
        Ok(a) => a,
        Err(why) => return Ok(Err(why)),
    };
    let gap_slots = cx.slot.checked_sub(cx.parent_slot).ok_or_else(gap)?;
    let field13 = fees::end_of_block(s, e.fee_rules, e.parent_resources, e.base, e.used, gap_slots)?;
    randao::block_end(s, cx, &e.mix)?;
    Ok(Ok(Ended { credits: accrued.credits, field13, earned: accrued.earned }))
}

/// `txHistoryAcc`'s root class (2.6).
pub const HISTORY_CLASS: &str = "6529.TxHistory.v2";

/// `txHistoryAcc` (2.6), empty: `ROOT("6529.TxHistory.v2", leaves)`, one
/// leaf a block from height 1 (`history_leaf`), which the node keeps
/// beside the state as its frontier (`ListAcc::frontier`).
pub fn history_acc() -> ListAcc {
    ListAcc::new(HISTORY_CLASS)
}

/// The block's transaction history leaf (2.6): `H("6529.TxHistoryLeaf.v2",
/// uint64 height, uint64 nativeTime, bytes32 contextHash, bytes32
/// txSectionRoot, uint32 txCount)`, `contextHash` the keccak256 of the
/// BlockContext's CE bytes and `txSectionRoot` the TXS section's root, or
/// the empty section's.
pub fn history_leaf(height: u64, native_time: u64, context_hash: &B32, tx_section_root: &B32, tx_count: u32) -> B32 {
    Abi::tagged("6529.TxHistoryLeaf.v2")
        .uint(height.into())
        .uint(native_time.into())
        .bytes32(context_hash)
        .bytes32(tx_section_root)
        .uint(tx_count.into())
        .hash()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::fixture::{roster, sched, state, Marked, N0};
    use crate::consensus::{committees, RosterLists};
    use crate::typed::{self, FeeMarket, FeeShare, FeeShares, KeyDay, RandaoState};
    use chain_state::{keys, records, State};
    use std::collections::BTreeMap;

    fn with<T>(names: &BTreeMap<B32, B32>, f: impl FnOnce(&Cx8<'_>) -> T) -> T {
        let (sc, r) = (sched(2), roster());
        f(&Cx8 { slot: 3, parent_slot: 2, parent_root: [0; 32], sched: &sc, names, bls: &Marked, rosters: &r })
    }

    #[test]
    fn the_end_of_a_block_runs_in_its_order() {
        // A block at slot 3 (day N0) whose VOTES first included slot 2's
        // members: each named key earns its weight for day N0 and the
        // proposer key one block; the block's FeeShare opens with W_3;
        // FeeMarket takes the floors; RANDAO takes the block's mix. Slot
        // 2's first member no account names, so it earns nothing.
        let fee_rules = FeeRules::v1();
        let s0 = state();
        let r = roster();
        let members = with(&BTreeMap::new(), |cx| committees::of_slot(&s0, cx, 2).unwrap().members.concat());
        let entry = |i: u32| r.entry(N0, i).unwrap();
        let first: Vec<votes::First> = members
            .iter()
            .map(|&i| votes::First {
                slot: 2,
                key_id: entry(i).key_id,
                account: entry(i).account,
                w: entry(i).weight,
                index: i,
                weight: entry(i).weight,
            })
            .collect();
        let proposer = entry(0).key_id;
        let mut names: BTreeMap<B32, B32> = first[1..].iter().map(|f| (f.key_id, f.account)).collect();
        names.insert(proposer, entry(0).account);
        let w3 = with(&names, |cx| committees::slot_weight(&s0, cx, 3)).unwrap();
        let base = fees::base_fees_of(&s0, &fee_rules).unwrap();
        let used = fee_rules.block_use(&[], 0);
        let e = EndOfBlock {
            proposer_key: proposer,
            first: &first,
            slot_weight: w3,
            fee_rules: &fee_rules,
            parent_resources: &[],
            base: &base,
            used: &used,
            mix: [0x55; 32],
        };
        let mut s = s0.copy_full();
        let ended = with(&names, |cx| end_of_block(&mut s, cx, &e)).unwrap().unwrap();
        assert_eq!(ended.credits, vec![], "slot 2 has no FeeShare");
        assert_eq!(ended.field13.len(), 2);
        // What each weight earned, in `first`'s order: the unnamed key
        // nothing, each named voter for its own account, and the
        // proposer's block for its own.
        let mut votes = vec![None];
        votes.extend(first[1..].iter().map(|f| Some(f.account)));
        assert_eq!(ended.earned, Earned { proposer: Some(entry(0).account), votes });
        let kd = |s: &State, key: &B32| typed::get::<KeyDay, _>(s, &keys::key_day(N0, key)).unwrap();
        assert!(!records::exists(&s, &keys::key_day(N0, &first[0].key_id)).unwrap(), "an unnamed key");
        for f in &first[1..] {
            let got = kd(&s, &f.key_id);
            assert_eq!((got.account, got.votes), (f.account, u128::from(f.w)));
        }
        assert_eq!(
            (kd(&s, &proposer).blocks, kd(&s, &proposer).votes),
            (1, 0),
            "the proposer is not a voter of slot 2"
        );
        let share = typed::get::<FeeShare, _>(&s, &keys::fee_share(3)).unwrap();
        assert_eq!(share.total_weight, u128::from(w3));
        assert_eq!(typed::get::<FeeShares, _>(&s, &keys::fee_shares()).unwrap().newest_slot, 3);
        for (id, fee) in &base {
            assert_eq!(typed::get::<FeeMarket, _>(&s, &keys::fee_market(*id)).unwrap().base_fee, *fee);
        }
        let st = typed::get::<RandaoState, _>(&s, &keys::randao_state()).unwrap();
        assert_eq!((st.mix, st.last_epoch), ([0x55; 32], 1));
        // A vote for the block's own slot breaks 7.3's rule: invalid, and
        // nothing written, the fee market and RANDAO included.
        let mut bad = first.clone();
        bad[1].slot = 3;
        let e = EndOfBlock { first: &bad, ..e };
        let mut s = s0.copy_full();
        let got = with(&names, |cx| end_of_block(&mut s, cx, &e)).unwrap();
        assert!(matches!(got, Err(Invalid::Votes(_))), "{got:?}");
        assert_eq!(s.roots(), s0.roots());
    }

    #[test]
    fn the_fee_shares_pay_in_the_currency_of_the_blocks_rules() {
        // 3.6, 7.3: under rule values whose currency is $6529, slot 2's
        // FeeShare is paid from FEE_POOL's $6529 into each voter's bucket's
        // FEE_ACCRUAL in $6529.
        use chain_state::keys::HolderKind;
        use chain_tx::hash::B32 as Id;
        let real = chain_tx::ids::asset_6529();
        let mut rules = sched(2).rules_at(0).unwrap().clone();
        rules.currency_asset = real;
        let t0 = u64::from(N0) * chain_tx::rules::DAY_MS;
        let sc = chain_tx::schedule::Schedule::new_l(
            vec![chain_tx::schedule::Entry::new(1, rules.params(), 0, t0)],
            crate::consensus::fixture::NID,
        );
        let r = roster();
        let names = BTreeMap::new();
        let cx = |names: &BTreeMap<Id, Id>| {
            let f = |cx: &Cx8<'_>| -> (Vec<u32>, u64) {
                (
                    committees::of_slot(&state(), cx, 2).unwrap().members.concat(),
                    committees::slot_weight(&state(), cx, 2).unwrap(),
                )
            };
            f(&Cx8 { slot: 3, parent_slot: 2, parent_root: [0; 32], sched: &sc, names, bls: &Marked, rosters: &r })
        };
        let (members, w2) = cx(&names);
        let entry = |i: u32| r.entry(N0, i).unwrap();
        let first: Vec<votes::First> = members
            .iter()
            .map(|&i| votes::First {
                slot: 2,
                key_id: entry(i).key_id,
                account: entry(i).account,
                w: entry(i).weight,
                index: i,
                weight: entry(i).weight,
            })
            .collect();
        let names: BTreeMap<Id, Id> = first.iter().map(|f| (f.key_id, f.account)).collect();
        let mut s = state();
        let amount = 10u128.pow(18);
        typed::put(
            &mut s,
            &keys::fee_share(2),
            &FeeShare { amount, total_weight: u128::from(w2), paid: 0, next_slot: 0 },
        )
        .unwrap();
        typed::put(&mut s, &keys::fee_shares(), &FeeShares { oldest_slot: 2, newest_slot: 2, unassigned: 0 }).unwrap();
        crate::money::credit(&mut s, HolderKind::System, &fees::fee_pool(), &real, amount).unwrap();
        let fee_rules = FeeRules::v1();
        let base = fees::base_fees_of(&s, &fee_rules).unwrap();
        let used = fee_rules.block_use(&[], 0);
        let e = EndOfBlock {
            proposer_key: entry(0).key_id,
            first: &first,
            slot_weight: w2,
            fee_rules: &fee_rules,
            parent_resources: &[],
            base: &base,
            used: &used,
            mix: [0x55; 32],
        };
        let cx8 =
            Cx8 { slot: 3, parent_slot: 2, parent_root: [0; 32], sched: &sc, names: &names, bls: &Marked, rosters: &r };
        let ended = end_of_block(&mut s, &cx8, &e).unwrap().unwrap();
        let paid: u128 = ended.credits.iter().map(|c| c.1).sum();
        assert!(paid > 0 && ended.credits.len() == first.len());
        let f0 = &first[0];
        let b = crate::money::key_bucket(&f0.account, &f0.key_id);
        let held = |asset: &Id| crate::money::balance(&s, HolderKind::FeeAccrual, &b, asset).unwrap();
        assert_eq!((held(&real), held(&chain_tx::ids::asset_fake6529())), (ended.credits[0].1, 0));
    }

    #[test]
    fn a_history_leaf_binds_each_field() {
        let leaf = |h, t, c: u8, r: u8, n| history_leaf(h, t, &[c; 32], &[r; 32], n);
        let a = leaf(1, 2, 3, 4, 5);
        for b in
            [leaf(2, 2, 3, 4, 5), leaf(1, 3, 3, 4, 5), leaf(1, 2, 4, 4, 5), leaf(1, 2, 3, 5, 5), leaf(1, 2, 3, 4, 6)]
        {
            assert_ne!(a, b);
        }
    }
}
