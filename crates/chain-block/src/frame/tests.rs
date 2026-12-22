//! The frame's tests, on the test chain (`crate::testing`): each block
//! built as its proposer builds it, encoded, and judged from its bytes as
//! any node judges it, `copy::match_bytes` then `apply_block` with the
//! node's clock at the block's slot.

use chain_exec::consensus::lapse::{RenewalRecord, Renewer};
use chain_exec::consensus::roster::SAFETY_RAISING;
use chain_exec::consensus::{randao, Refused, RosterEntry};
use chain_exec::daily::{self, TdhDailyApply};
use chain_exec::end::HISTORY_CLASS;
use chain_exec::money;
use chain_exec::settle::EveryHolder;
use chain_exec::typed::{
    self, AwardDay, Checkpoint, FaultDay, FaultRaise, FeeMarket, FeeShare, KeyAuth, LapseBits, LapseSweep,
    Participation, RandaoState, Roster, SettleCursorRecord, ValidatorAuth,
};
use chain_state::keys::HolderKind;
use chain_state::{keys, records, BlockOverlay};
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{decode_fault_item, encode_fault_item, validator_key_id, Authorization, VoteItem};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, keccak256, list_root, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids::asset_fake6529;
use chain_tx::ops::{BalanceTransfer, IdentityCreate, Op, RECIPIENT_ADDRESS};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{schedule_root, Entry, Schedule};
use chain_tx::testing::Wallet;

use super::*;
use crate::codec::{DecodeError, Section, SEC_VOTES};
use crate::copy::match_bytes;
use crate::roots::{empty_section_root, proposal_digest};
use crate::validity::Invalid as Rule;

use crate::testing::*;

// ---------------------------------------------------------- the tests

/// The logs' clock with rule versions 2, 3 and 4 from N0 + 1, N0 + 2 and
/// N0 + 3 (slots 4, 8 and 12), keeping every value but rule version 4's
/// backupDelayMs, 15,000 (8.2), and voteInclusionEpochs 1 from rule
/// version 3: its window rule holds (1 + 0 + 1) epochs of 12 hours within
/// a day. Epoch 6 is slots 12 and 13.
fn backup_chain() -> Chain {
    let e =
        |version: u32, day: u64, params: Vec<(u16, Vec<u8>)>| Entry::new(version, params, 4 * day, T0 + day * DAY_MS);
    let v3 = vec![(0x0404, vec![0, 1]), (0x040C, vec![0, 0]), (0x090C, vec![0, 1])];
    let v4 = vec![(0x0105, 15_000u32.to_be_bytes().to_vec())];
    Chain::new(sched(vec![e(2, 1, vec![]), e(3, 2, v3), e(4, 3, v4)]))
}

#[test]
fn a_backup_block_is_checked_under_its_key_and_counts_for_its_maker() {
    // 2.8 and 8.2 from rule version 4, at slot 13, epoch 6's second slot:
    // field 6 names the slot's backup. The copy check verifies field 14
    // under the backup's key, the block is valid, its maker is the backup
    // with rank 1, and the block counts for the backup's key, not the
    // proposer's (7.2). Must fail: field 14 checked under the proposer's
    // key (every backup block a bad copy), or the drawn proposer kept as
    // the block's maker.
    let mut c = backup_chain();
    c.apply(&c.build(1, Body::default()));
    assert_eq!(c.backup(12), None, "an epoch's first slot has no backup");
    let (p, b) = (c.proposer(13), c.backup(13).expect("slot 13's backup"));
    assert_ne!(p.account, b.account);
    let blk = c.build_by(13, Body::default(), b);
    assert_eq!(blk.block.header.proposer_key_id, b.key_id);
    let m = match_bytes(&blk.block.encode(), &NID, &c.sched, &Keyed).unwrap();
    let step = match c.slot_step(13) {
        Gate::Ready(s) => s,
        other => panic!("{other:?}"),
    };
    let checked = check_copy(&step, &m, &NID, &Keyed).unwrap().unwrap();
    assert_eq!((checked.signer(), checked.rank()), (b.key_id, randao::RANK_BACKUP));
    // Field 6 the backup's, field 14 the proposer's: a bad copy.
    let forged = blk.with(|x| x.signer = p.pubkey);
    let mf = match_bytes(&forged.block.encode(), &NID, &c.sched, &Keyed).unwrap();
    assert!(matches!(check_copy(&step, &mf, &NID, &Keyed).unwrap(), Err(BadCopy::Signature)));
    let a = verdict(execute(&c.parent(), step, checked, &c.inputs()).unwrap());
    assert_eq!((a.proposer, a.rank), (b, randao::RANK_BACKUP));
    let day = N0 + 3;
    let a = c.apply(&blk);
    assert_eq!((a.proposer, a.rank), (b, randao::RANK_BACKUP));
    let kd = key_day(&c.state, day, &b.key_id).expect("the backup's block");
    assert_eq!((kd.account, kd.blocks), (b.account, 1));
    assert!(key_day(&c.state, day, &p.key_id).is_none_or(|k| k.blocks == 0), "none for the proposer");
    // The next slot's proposer block: rank 0, its maker the proposer.
    let p15 = c.proposer(15);
    let next = c.apply(&c.build(15, Body::default()));
    assert_eq!((next.proposer, next.rank), (p15, randao::RANK_PROPOSER));
}

#[test]
fn a_backup_block_is_refused_before_rule_version_4_and_at_an_epochs_first_slot() {
    // At slot 9, rule version 3's, and slot 12, epoch 6's first, no slot
    // has a backup: a block by another account's key is checked under the
    // proposer's key, a bad copy, its root unmarked. Run as its maker
    // runs it, unsigned, its field 6 is 0x2C0B. Must fail: a backup under
    // rule version 3 or at a first slot.
    let mut c = backup_chain();
    c.apply(&c.build(1, Body::default()));
    for slot in [9, 12] {
        assert_eq!(c.backup(slot), None, "slot {slot}");
        let p = c.proposer(slot);
        let other = *c.list(N0).iter().find(|x| x.account != p.account).unwrap();
        let blk = c.draft_by(slot, Body::default(), other);
        assert!(matches!(c.judge(&blk), Verdict::BadCopy(BadCopy::Signature)), "slot {slot}");
        assert_eq!(invalid_of(c.run_draft(&blk)), Invalid::NotProposer, "slot {slot}");
    }
}

#[test]
fn an_empty_block_runs_slot_processing_its_end_and_its_commitment() {
    // 5.1 on the first block, at slot 1 (06:00 of N0): slot processing
    // writes Checkpoint[0] and weighs slot 1 into the day; the end of the
    // block gives the proposer key its block, opens FeeShare[1] with W_1,
    // keeps the fee market at its floors and writes the RANDAO records;
    // 2.6 then commits the roots and the list roots beside them. Day N0 +
    // 1's roster is not fixed until 12:00, so the next roster fields are
    // zero.
    let mut c = Chain::logs();
    let anchor = c.root;
    let mut b = c.build(1, Body::default());
    let p = c.proposer(1);
    let a = c.apply(&b);
    let s = &c.state;
    let time = T0 + SLOT_MS;

    assert_eq!(a.slot.checkpoints, [0]);
    assert!(a.fixes.is_empty());
    assert_eq!(typed::get::<Checkpoint, _>(s, &keys::checkpoint(0)).unwrap().root, anchor);
    let w1 = a.slot.weights[0].1;
    assert_eq!(a.slot.weights, [(1, w1)]);
    assert!(w1 > 0);
    assert_eq!(typed::get::<AwardDay, _>(s, &keys::award_day(N0)).unwrap().vote_total, u128::from(w1));
    assert_eq!(a.proposer, p);
    let kd = key_day(s, N0, &p.key_id).expect("the proposer's block");
    assert_eq!((kd.account, kd.blocks, kd.votes), (p.account, 1, 0));
    assert_eq!(typed::get::<FeeShare, _>(s, &keys::fee_share(1)).unwrap().total_weight, u128::from(w1));
    for (id, r) in &rules().fee_resources {
        assert_eq!(typed::get::<FeeMarket, _>(s, &keys::fee_market(*id)).unwrap().base_fee, r.min_base_fee);
    }
    let mix = randao::next_mix(&c.anchor_mix, &b.block.header.randao_reveal);
    let st = typed::get::<RandaoState, _>(s, &keys::randao_state()).unwrap();
    assert_eq!(st, RandaoState { mix, last_epoch: 0, oldest_epoch: 0, genesis_mix: c.anchor_mix });

    let leaf = end::history_leaf(1, time, &keccak256(b.context()), &empty_section_root(), 0);
    let want = StateCommitment {
        network_id: NID,
        rule_version: 1,
        height: 1,
        native_time: time,
        epoch: 0,
        app_state_root: s.roots().0,
        registration_root: s.roots().1,
        tdh_accounting_root: ZERO32,
        tdh_export_hash: ZERO32,
        tdh_export_acc: daily::export_acc().root(),
        eth_input_root: ZERO32,
        roster_root: c.roster_root(N0),
        next_roster_root: ZERO32,
        next_roster_height: 0,
        outbox_root: ZERO32,
        tx_history_acc: list_root(HISTORY_CLASS, &[leaf]),
        rule_schedule_root: schedule_root(&c.sched.entries()[..1]),
    };
    assert_eq!(a.commitment, want);
    assert_eq!(b.header().state_commitment, want.hash());
    assert_eq!(a.results_root, list_root("6529.TxResults.v1", &[]));
    assert!(a.results.is_empty() && a.tdh.is_empty() && a.votes.first.is_empty() && a.auth.is_empty());
}

#[test]
fn a_block_after_a_gap_runs_each_slot_it_passes_and_its_fix() {
    // 5.1 step 1 over a gap: the block at slot 3 after slot 1 writes
    // Checkpoint[1], runs epoch 1's processing at slot 2 with day N0 + 1's
    // roster fix (12:00), and weighs slots 2 and 3. The fix's roster is
    // returned for the node to keep, and the commitment names it as the
    // next day's, from slot 4. Its history holds both blocks' leaves.
    let mut c = Chain::logs();
    let mut b1 = c.build(1, Body::default());
    c.apply(&b1);
    let mut b3 = c.build(3, Body::default());
    let a = c.apply(&b3);
    assert_eq!(a.slot.checkpoints, [1]);
    assert_eq!(a.slot.epochs.iter().map(|e| e.0).collect::<Vec<_>>(), [1]);
    assert_eq!(a.slot.weights.iter().map(|w| w.0).collect::<Vec<_>>(), [2, 3]);
    assert_eq!(a.fixes.iter().map(|f| f.day).collect::<Vec<_>>(), [N0 + 1]);
    assert_eq!((a.commitment.next_roster_root, a.commitment.next_roster_height), (c.roster_root(N0 + 1), 4));
    assert_eq!(a.fixes[0].record.roster_root, c.roster_root(N0 + 1));
    assert_eq!(typed::get::<Checkpoint, _>(&c.state, &keys::checkpoint(1)).unwrap().root, b1.root());
    let leaves = [
        end::history_leaf(1, T0 + SLOT_MS, &keccak256(b1.context()), &empty_section_root(), 0),
        end::history_leaf(2, T0 + 3 * SLOT_MS, &keccak256(b3.context()), &empty_section_root(), 0),
    ];
    assert_eq!(a.commitment.tx_history_acc, list_root(HISTORY_CLASS, &leaves));
    assert_eq!((a.commitment.height, a.commitment.epoch), (2, 1));
    assert_eq!(c.beside.history.len(), 2);
}

#[test]
fn a_roster_fixed_in_a_gap_is_read_later_in_the_same_block() {
    // A block at slot 5 (06:00 of N0 + 1) after slot 1 fixes N0 + 1's
    // roster at slot 2 and then reads it: the committees and proposer of
    // slots 4 and 5 are N0 + 1's, which the node does not hold yet. The
    // frame reads the fix's list (`WithFixed`), so the block runs.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    assert!(!c.lists.holds(N0 + 1));
    let b5 = c.build(5, Body::default());
    let a = c.apply(&b5);
    assert_eq!(a.fixes.iter().map(|f| f.day).collect::<Vec<_>>(), [N0 + 1]);
    assert_eq!(a.commitment.roster_root, c.roster_root(N0 + 1));
    assert!(c.lists.holds(N0 + 1));
}

#[test]
fn a_block_reads_the_list_under_its_days_roster_record() {
    // 8.1: a block reads the list the node keeps under the rosterRoot of
    // the day's Roster record in its parent's state (`slot::Committed`).
    // Another fork's list of day N0, the same keys and W with one weight
    // moved, kept under its own root, is never read: beside the node's
    // list the block runs as it does alone, and in its place the block
    // stops. So does the node's list one entry short of the record's keys.
    // In `apply_block` both stop at slot processing's first read of N0
    // (slot 1's committees), through `process_slots`' Committed; `execute`
    // given the short list, after a slot step made with the node's lists,
    // stops at its own.
    const NO_LIST: ExecError = ExecError::Invariant("no roster list under the day's Roster record's rosterRoot");
    const SHORT: ExecError = ExecError::Invariant("a roster list whose length is not its Roster record's keys");
    let c = Chain::logs();
    let b = c.build(1, Body::default());
    let m = match_bytes(&b.block.encode(), &NID, &c.sched, &Keyed).unwrap();
    let with_lists = |lists: &Held| {
        let inputs = Inputs { rosters: lists, ..c.inputs() };
        apply_block(&c.parent(), &m, 1, &inputs)
    };
    let alone = verdict(with_lists(&c.lists).unwrap());
    let (root, other) = (c.roster_root(N0), [0xF0; 32]);
    let mut fork = c.list(N0).to_vec();
    fork[0].weight += 1;
    fork[1].weight -= 1;
    let mut both = c.lists.clone();
    both.0.insert((N0, other), fork.clone());
    let beside = verdict(with_lists(&both).unwrap());
    assert_eq!(beside.commitment.hash(), alone.commitment.hash(), "the other fork's list is not read");
    let mut fork_only = c.lists.clone();
    fork_only.0.remove(&(N0, root));
    fork_only.0.insert((N0, other), fork);
    assert_eq!(with_lists(&fork_only).err(), Some(NO_LIST), "only another fork's list");
    let mut short = c.lists.clone();
    short.0.get_mut(&(N0, root)).unwrap().pop();
    assert_eq!(with_lists(&short).err(), Some(SHORT), "one entry short");
    let step = match c.slot_step(1) {
        Gate::Ready(s) => s,
        other => panic!("{other:?}"),
    };
    let checked = check_copy(&step, &m, &NID, &Keyed).unwrap().unwrap();
    let inputs = Inputs { rosters: &short, ..c.inputs() };
    assert_eq!(execute(&c.parent(), step, checked, &inputs).err(), Some(SHORT), "execute's own check");
}

#[test]
fn a_raise_of_a_day_past_the_fault_window_runs_in_a_block() {
    // 8.1 and 8.5 at the block: the retention keeps a day's Roster record
    // past the fault window while its class-S raise is under way, and the
    // raise reads that day's list through the frame's `Committed`. Four
    // active keys of day N0, past a third of its W - F (fix8c: only an
    // active entry weighs on its FaultDay), vote twice for slot 1, and
    // the block at slot 5 makes N0 class S. From slot 4 the clock's
    // systemWorkBps is 1 (`test_clock`), so each block runs one unit of the
    // raise, its first: at slot 6, and after a gap at day N0 +
    // faultWindowDays + 2. The next block reads N0's list from below its
    // `day - faultWindowDays - 1`: judged from its bytes it is valid, and
    // its unit raises the next key.
    let window = u32::from(rules().fault_window_days);
    let mut c = Chain::new(test_clock(1));
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let list = c.list(N0).to_vec();
    let mut faulted: Vec<u32> = (0..list.len() as u32).collect();
    faulted.sort_by_key(|&i| std::cmp::Reverse(list[i as usize].weight));
    faulted.truncate(4);
    faulted.sort_unstable();
    let rec = typed::get::<Roster, _>(&c.state, &keys::roster(N0)).unwrap();
    assert!(faulted.iter().all(|&i| list[i as usize].active), "the anchor's entries are active");
    let weight: u64 = faulted.iter().map(|&i| list[i as usize].weight).sum();
    assert!(3 * weight > rec.w - rec.f, "past a third of W - F");
    // The tripwire of move 2's codec, which has landed: the vectors'
    // kind-1 evidence decodes and encodes back to its bytes, the codec
    // `double_vote` builds by.
    let theirs = crate::spec_vectors::vectors()["8"]["faults"]["doubleVote"]["evidence"].clone();
    let theirs = crate::spec_vectors::bytes(&theirs);
    assert_eq!(u16::from_be_bytes([theirs[0], theirs[1]]), 1, "kind 1");
    let decoded = decode_fault_item(&theirs).expect("the vectors' kind-1 evidence decodes");
    assert_eq!(encode_fault_item(&decoded).unwrap(), theirs);
    let faults = faulted.iter().map(|&i| double_vote(i, &list[i as usize], list.len())).collect();
    let b5 = c.build(5, Body { faults, ..Body::default() });
    c.apply(&b5);
    let raise = |c: &Chain| typed::get::<FaultRaise, _>(&c.state, &keys::fault_raise()).unwrap();
    assert_eq!(raise(&c), FaultRaise { day: N0, next: 0 });
    for (k, slot) in [6, 4 * u64::from(window + 2) + 1].into_iter().enumerate() {
        let b = c.build(slot, Body::default());
        let units = c.apply(&b).system.raise;
        assert_eq!(units.iter().map(|u| (u.day, u.index)).collect::<Vec<_>>(), [(N0, faulted[k])], "slot {slot}");
    }
    let slot = c.slot + 1;
    let day = c.sched.cycle_day(slot).unwrap() as u32;
    assert!(N0 < day - window - 1, "N0 is below the block's window");
    let fd = typed::get::<FaultDay, _>(&c.state, &keys::fault_day(N0)).unwrap();
    assert_eq!(fd.safety, SAFETY_RAISING);
    assert!(records::exists(&c.state, &keys::roster(N0)).unwrap(), "the retention kept N0's record");
    assert_eq!(raise(&c), FaultRaise { day: N0, next: faulted[1] + 1 });
    let b = c.build(slot, Body::default());
    let units = c.apply(&b).system.raise;
    assert_eq!(units.iter().map(|u| (u.day, u.index)).collect::<Vec<_>>(), [(N0, faulted[2])]);
    assert_eq!(raise(&c), FaultRaise { day: N0, next: faulted[2] + 1 });
}

#[test]
fn votes_run_through_votes_apply_and_earn_at_the_end() {
    // 5.1 step 3 and 7.3: the block at slot 2 includes slot 1's committee
    // 0. Each member is first included, its Participation bit set, and
    // each named member earns its weight for day N0 at the block's end.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let vote = c.vote(1, 0, b1.root());
    let n = vote.counts.len();
    let b2 = c.build(2, Body { votes: vec![vote.clone()], ..Body::default() });
    let a = c.apply(&b2);
    assert!(n > 0);
    assert_eq!(a.votes.first.len(), n);
    for f in &a.votes.first {
        let w = c.list(N0).iter().find(|e| e.key_id == f.key_id).unwrap().weight;
        assert_eq!((f.slot, f.w), (1, w));
        assert_eq!(key_day(&c.state, N0, &f.key_id).unwrap().votes, u128::from(w), "a named voter earns its weight");
    }
    let bits = typed::get::<Participation, _>(&c.state, &keys::participation(0)).unwrap().bits;
    assert_eq!(bits.iter().map(|b| b.count_ones()).sum::<u32>() as usize, n);

    // The same vote again in a later block is no first inclusion.
    let b3 = c.build(3, Body { votes: vec![vote], ..Body::default() });
    assert!(c.apply(&b3).votes.first.is_empty());
}

#[test]
fn a_vote_votes_apply_refuses_makes_the_block_invalid() {
    // 8.3: a vote for slot 0 (0x0414) and one whose signature is not over
    // its counts (0x2C0A, field 4) each make the block invalid; the
    // parent's state is left as it was.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let good = c.build(2, Body { votes: vec![c.vote(1, 0, b1.root())], ..Body::default() });
    let before = c.state.copy_full();
    let vote_with = |f: &dyn Fn(&mut VoteItem)| {
        good.with(|b| {
            let item = &mut b.section(SEC_VOTES)[0];
            let mut v = VoteItem::decode(item).unwrap();
            f(&mut v);
            *item = v.encode().unwrap();
        })
    };
    let zero = vote_with(&|v| v.vote.slot = 0);
    let want = Refused { item: 0, reject: Reject::field(codes::VOTE_SLOT_ZERO, 1, 0) };
    assert_eq!(invalid_of(c.judge(&zero)), Invalid::Votes(want));
    let forged = vote_with(&|v| v.counts[0] = 2);
    let want = Refused { item: 0, reject: Reject::field(codes::VOTE_SIGNATURE, 4, 0) };
    assert_eq!(invalid_of(c.judge(&forged)), Invalid::Votes(want));
    assert_eq!(c.state, before);
}

#[test]
fn the_rules_in_their_order() {
    // 2.8 against a block that passes every rule but the one changed: the
    // clock and field 3 before slot processing; the copy check's step 4
    // after it; field 5 the caller's; the header fields that read no
    // state, field 6 and the reveal, the container rules and the
    // BlockContext, and fields 8, 10 and 13.
    let c = Chain::logs();
    let b = c.build(1, Body::default());
    assert!(matches!(c.judge(&b), Verdict::Valid(_)));
    let p = c.proposer(1);
    let other = c.list(N0).iter().find(|e| e.key_id != p.key_id).copied().unwrap();
    let rule = |x: &Owned| invalid_of(c.judge(x));

    // The clock: a slot not yet begun is held, before any check.
    assert!(matches!(c.judge_at(&b, 0), Verdict::Held));
    assert!(matches!(c.judge_at(&b.with(|x| x.header().signature[0] ^= 1), 0), Verdict::Held));
    // Copy step 4's slot rule before the signature and slot processing:
    // a slot not above the parent's is invalid (0x0415, field 3), even
    // with a bad signature. Field 5 names another parent than the one
    // given, the caller's error; then `validity::check_header`.
    let at_parent = Invalid::SlotNotAboveParent(Reject::header(codes::SLOT_NOT_ABOVE_PARENT, 3));
    let low = b.with(|x| x.header().slot = 0);
    assert_eq!(rule(&low), at_parent);
    let mut unsigned = low.clone();
    unsigned.header().signature[0] ^= 1;
    assert_eq!(rule(&unsigned), at_parent);
    assert_eq!(at_parent.reject(), Some(Reject::header(codes::SLOT_NOT_ABOVE_PARENT, 3)));
    let elsewhere = b.with(|x| x.header().parent_root[0] ^= 1);
    let m = match_bytes(&elsewhere.block.encode(), &NID, &c.sched, &Keyed).unwrap();
    assert!(matches!(apply_block(&c.parent(), &m, 1, &c.inputs()), Err(ExecError::Invariant(_))));
    assert_eq!(rule(&b.with(|x| x.header().height = 2)), Invalid::Block(Rule::Height));
    // Copy step 1: rule version 1 frames body encoding 1 only. A header
    // whose field 12 differs from the body's encoding is a bad copy, and
    // so is one whose header and body agree on 2.
    let two = b.with(|x| x.header().body_encoding = 2);
    let mut bytes = two.block.encode();
    let differ = match_bytes(&bytes, &NID, &c.sched, &Keyed).err();
    assert_eq!(differ, Some(BadCopy::Decode(DecodeError::BodyEncodingMismatch)));
    bytes[4 + two.block.header.encoded_len() + 3] = 2;
    let both = match_bytes(&bytes, &NID, &c.sched, &Keyed).err();
    assert_eq!(both, Some(BadCopy::Decode(DecodeError::BodyEncoding)));
    // Copy check step 4: another key's signature, or one that does not
    // decode, is a bad copy, never an invalid block.
    let mut by_other = b.clone();
    let digest = proposal_digest(&NID, 1, &b.root());
    by_other.header().signature = sign(&digest, &[(&other.pubkey, 1)]);
    assert!(matches!(c.judge(&by_other), Verdict::BadCopy(BadCopy::Signature)));
    let mut undecodable = b.clone();
    undecodable.header().signature[95] = 0xFF;
    assert!(matches!(c.judge(&undecodable), Verdict::BadCopy(BadCopy::SignatureEncoding)));
    // Step 2's section 8 part: field 6 names another key, signed by the
    // slot's proposer (0x2C0B); a reveal over another epoch.
    let named = b.with(|x| x.header().proposer_key_id = other.key_id);
    assert_eq!(rule(&named), Invalid::NotProposer);
    assert_eq!(Invalid::NotProposer.reject(), Some(Reject::header(codes::NOT_PROPOSER, 6)));
    let reveal = sign(&randao::digest(&NID, 1), &[(&p.pubkey, 1)]);
    assert_eq!(rule(&b.with(|x| x.header().randao_reveal = reveal)), Invalid::Reveal);
    // The size is step 2's last rule, after fields 6 and 7 (2.8 at
    // the reference and draft A): a Block above blockMaxBytes is
    // 0x2C0B with field 6 naming another key, 0x2C0C with a reveal over
    // another epoch, and too large with both right.
    let max = c.sched.rules_at(1).unwrap().block_max_bytes as usize;
    let big = |x: &mut Owned| x.block.body.sections.push(Section { id: 7, items: vec![vec![0; max]] });
    assert_eq!(rule(&b.with(big)), Invalid::Block(Rule::TooLarge));
    assert_eq!(rule(&named.with(big)), Invalid::NotProposer);
    assert_eq!(rule(&b.with(|x| x.header().randao_reveal = reveal).with(big)), Invalid::Reveal);
    // Step 3: a closed section; a BlockContext a millisecond off (0x0410).
    let closed = b.with(|x| x.block.body.sections.push(Section { id: 7, items: vec![vec![0]] }));
    assert_eq!(rule(&closed), Invalid::Block(Rule::SectionClosed { id: 7 }));
    let context = b.with(|x| x.context()[15] ^= 1);
    assert_eq!(rule(&context), Invalid::Block(Rule::Context));
    assert_eq!(Invalid::Block(Rule::Context).reject(), Some(Reject::new(codes::SYSTEM_TX_MISMATCH)));
    // Step 6: fields 8, 10 and 13's values; field 13's shape is step 2's.
    assert_eq!(rule(&b.with(|x| x.header().state_commitment[0] ^= 1)), Invalid::Block(Rule::StateCommitment));
    assert_eq!(rule(&b.with(|x| x.header().results_root[0] ^= 1)), Invalid::Block(Rule::ResultsRoot));
    let fee = Invalid::Block(Rule::Resources { entry: 2, base_fee: true });
    assert_eq!(rule(&b.with(|x| x.header().resources[1].base_fee += 1)), fee);
    let used = Invalid::Block(Rule::Resources { entry: 1, base_fee: false });
    assert_eq!(rule(&b.with(|x| x.header().resources[0].used += 1)), used);
    assert_eq!(rule(&b.with(|x| x.header().resources.truncate(1))), Invalid::Block(Rule::ResourceShape));
    // draft B's codes through the frame's verdict: 0x0416 for field 4 and
    // field 13, 0x0417 for fields 8 and 10.
    let field = |code, n| Some(Reject::header(code, n));
    assert_eq!(Invalid::Block(Rule::Height).reject(), field(codes::HEADER_FIELD_RULE, 4));
    assert_eq!(Invalid::Block(Rule::StateCommitment).reject(), field(codes::EXECUTION_MISMATCH, 8));
    assert_eq!(Invalid::Block(Rule::ResultsRoot).reject(), field(codes::EXECUTION_MISMATCH, 10));
    let item = |i| Some(Reject { code: codes::HEADER_FIELD_RULE, detail: codes::detail(codes::HEADER_FIELD + 13, i) });
    assert_eq!((fee.reject(), used.reject()), (item(0x8002), item(1)));
    assert_eq!(Invalid::Block(Rule::ResourceShape).reject(), item(0));
    // Field 13's shape is step 2's, after field 11 and
    // before field 6: a field 13 one entry short beside field 6 naming
    // another key, or beside a BlockContext a millisecond off, is 0x0416
    // naming field 13 with item 0, and execution never runs.
    let shape = Invalid::Block(Rule::ResourceShape);
    assert_eq!(rule(&named.with(|x| x.header().resources.truncate(1))), shape);
    assert_eq!(rule(&context.with(|x| x.header().resources.truncate(1))), shape);
    assert_eq!(shape.reject(), Some(Reject::header(codes::HEADER_FIELD_RULE, 13)));
    // Each rule before the next: a bad signature beside a bad height or
    // field 6 is a bad copy, the copy check coming first; a bad height
    // beside field 6 is the height; field 6 beside a bad context is
    // 0x2C0B.
    for x in [&named, &b.with(|x| x.header().height = 2)] {
        let mut both = x.clone();
        both.header().signature[0] ^= 1;
        assert!(matches!(c.judge(&both), Verdict::BadCopy(BadCopy::Signature)));
    }
    assert_eq!(rule(&named.with(|x| x.header().height = 2)), Invalid::Block(Rule::Height));
    assert_eq!(rule(&named.with(|x| x.context()[15] ^= 1)), Invalid::NotProposer);
}

#[test]
fn copies_of_one_slot_share_its_slot_processing() {
    // The three calls a node makes: `process_slots` once for the slot,
    // `check_copy` for each copy (a bad one is dropped, a good one may be
    // forwarded), and `execute` for the good one, which gives the same
    // verdict as `apply_block`. A slot step of another slot stops.
    let c = Chain::logs();
    let good = c.build(1, Body::default());
    let mut bad = good.clone();
    bad.header().signature[0] ^= 1;
    let step = match c.slot_step(1) {
        Gate::Ready(s) => s,
        other => panic!("{other:?}"),
    };
    assert_eq!(step.slot(), 1);
    let m_bad = match_bytes(&bad.block.encode(), &NID, &c.sched, &Keyed).unwrap();
    assert!(matches!(check_copy(&step, &m_bad, &NID, &Keyed).unwrap(), Err(BadCopy::Signature)));
    let m = match_bytes(&good.block.encode(), &NID, &c.sched, &Keyed).unwrap();
    let checked = check_copy(&step, &m, &NID, &Keyed).unwrap().unwrap();
    let a = verdict(execute(&c.parent(), step, checked, &c.inputs()).unwrap());
    let again = verdict(apply_block(&c.parent(), &m, 1, &c.inputs()).unwrap());
    assert_eq!((a.commitment.hash(), a.prepared.roots()), (again.commitment.hash(), again.prepared.roots()));
    let later = match c.slot_step(2) {
        Gate::Ready(s) => s,
        other => panic!("{other:?}"),
    };
    assert!(check_copy(&later, &m, &NID, &Keyed).is_err());
}

/// A valid block's roster fixes, each day with its record and list.
fn fixes_of(a: &Applied) -> Vec<(u32, Roster, Vec<RosterEntry>)> {
    a.fixes.iter().map(|f| (f.day, f.record.clone(), f.entries.clone())).collect()
}

/// A gated copy's slot step: `Cached::Ready`'s.
fn ready(c: Cached) -> Box<SlotStep> {
    match c {
        Cached::Ready(s) => s,
        other => panic!("not ready: {other:?}"),
    }
}

/// The block at `slot` on the chain's head from its cached step, as a node
/// with the cache checks it with the clock at `now_slot`: the field 5
/// check, the gate and the slot rule (`process_slots_cached`), the copy
/// check against the step they give, then `execute`.
fn judge_cached(c: &Chain, b: &Owned, ahead: StepAhead, now_slot: u64) -> Verdict {
    let m = match_bytes(&b.block.encode(), &NID, &c.sched, &Keyed).unwrap();
    let step = ready(process_slots_cached(&c.parent(), &m.block().header, now_slot, ahead).unwrap());
    let checked = check_copy(&step, &m, &NID, &Keyed).unwrap().unwrap();
    execute(&c.parent(), step, checked, &c.inputs()).unwrap()
}

#[test]
fn a_fix_slot_step_computed_ahead_checks_its_block_as_in_block() {
    // 8.1's slot processing ahead of its block, written from vector
    // `gapAdvanceIncremental`'s `fixSlot` case on this file's chain, not
    // from the vector's data, which gives only the roots of the world
    // chain-exec's tests build. Block 1 is the head, and slot 2 (12:00 of
    // N0) is the fix slot of N0 + 1. Its step comes from block 1's state
    // alone (`slot_step`), before the slot begins and before any child.
    // The child carries slot 1's first committee's vote, an AUTH item (an
    // account that names no key, allowed on the anchor's day) and a FAULTS
    // item (a double vote of slot 1). Checked from the cache it leaves what
    // its check with slot processing in it leaves: the commitment, both
    // trees' roots, the roster fix, the results, field 13 and what slot
    // processing did. So the body changes nothing the cached part gave.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let ahead = slot_step(&c.parent(), 2, &c.inputs()).unwrap();
    assert_eq!(ahead.ran().fixes.iter().map(|f| f.day).collect::<Vec<_>>(), [N0 + 1]);
    let p = c.proposer(2);
    let list = c.list(N0).to_vec();
    let leaver = list.iter().find(|e| e.account != p.account).unwrap();
    let (i, faulter) =
        list.iter().enumerate().find(|(_, e)| e.account != p.account && e.account != leaver.account).unwrap();
    let body = Body {
        votes: vec![c.vote(1, 0, b1.root())],
        auth: vec![authorization(&holder_of(leaver), 2, &[])],
        faults: vec![double_vote(i as u32, faulter, list.len())],
        ..Body::default()
    };
    let b2 = c.build(2, body);
    let cached = verdict(judge_cached(&c, &b2, ahead, 2));
    let in_block = verdict(c.judge(&b2));
    assert_eq!((cached.auth.len(), cached.faults.faults().len()), (1, 1));
    assert_eq!(cached.commitment, in_block.commitment);
    assert_eq!(cached.prepared.roots(), in_block.prepared.roots());
    assert_eq!(fixes_of(&cached), fixes_of(&in_block));
    assert_eq!((cached.results_root, &cached.field13), (in_block.results_root, &in_block.field13));
    assert_eq!(cached.slot, in_block.slot);
}

#[test]
fn the_cached_path_keeps_the_clock_and_the_slot_rule() {
    // A cached step is no `SlotStep`: a copy gets one only through
    // `process_slots_cached`. Before its slot the copy is held, and at a
    // slot not above the parent's it is invalid (0x0415), each handing the
    // step back for the slot's other copies; a copy naming another parent
    // stops before either, and so does a step of another slot. The
    // handed-back step then checks the copy when its slot begins.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let b2 = c.build(2, Body::default());
    let ahead = slot_step(&c.parent(), 2, &c.inputs()).unwrap();
    let ahead = match process_slots_cached(&c.parent(), &b2.block.header, 1, ahead).unwrap() {
        Cached::Held(s) => s,
        other => panic!("{other:?}"),
    };
    let low = b2.with(|x| x.header().slot = 1);
    let ahead = match process_slots_cached(&c.parent(), &low.block.header, 2, ahead).unwrap() {
        Cached::Invalid(why, s) => {
            assert_eq!(why.reject(), Some(Reject::header(codes::SLOT_NOT_ABOVE_PARENT, 3)));
            s
        }
        other => panic!("{other:?}"),
    };
    let elsewhere = low.with(|x| x.header().parent_root[0] ^= 1);
    assert!(process_slots_cached(&c.parent(), &elsewhere.block.header, 2, ahead.clone()).is_err());
    let later = slot_step(&c.parent(), 3, &c.inputs()).unwrap();
    assert!(process_slots_cached(&c.parent(), &b2.block.header, 2, later).is_err(), "a step of another slot");
    assert!(matches!(judge_cached(&c, &b2, ahead, 2), Verdict::Valid(_)));
}

/// Two forks whose heads are both at slot 2 on block 1: one with slot 1's
/// vote, one empty. Their roots differ, their slots don't.
fn sibling_heads() -> (Chain, Chain) {
    let mut ca = Chain::logs();
    let mut cb = Chain::logs();
    let b1 = ca.build(1, Body::default());
    ca.apply(&b1);
    cb.apply(&b1);
    let b2a = ca.build(2, Body { votes: vec![ca.vote(1, 0, b1.root())], ..Body::default() });
    let b2b = cb.build(2, Body::default());
    ca.apply(&b2a);
    cb.apply(&b2b);
    assert_ne!(ca.root, cb.root);
    assert_eq!(ca.slot, cb.slot);
    (ca, cb)
}

#[test]
fn a_step_of_another_fork_never_runs_a_block() {
    // Steps are the parent's alone. A cached step of a sibling fork, whose
    // head is at the same slot, stops at `process_slots_cached`, and so
    // does one of the anchor's for a child of block 1; a gated step of the
    // sibling stops at `check_copy`. A copy checked against the anchor's
    // slot-2 step and executed with block 1's stops at `execute`, so it is
    // never judged on a parent that isn't its own.
    let (ca, cb) = sibling_heads();
    let b3 = ca.build(3, Body::default());
    let m = match_bytes(&b3.block.encode(), &NID, &ca.sched, &Keyed).unwrap();
    let theirs = slot_step(&cb.parent(), 3, &cb.inputs()).unwrap();
    assert!(process_slots_cached(&ca.parent(), &m.block().header, 3, theirs).is_err(), "a sibling's cached step");
    let gated = match cb.slot_step(3) {
        Gate::Ready(s) => s,
        other => panic!("{other:?}"),
    };
    assert!(check_copy(&gated, &m, &NID, &Keyed).is_err(), "a sibling's gated step");

    let c0 = Chain::logs();
    let mut c1 = Chain::logs();
    let b1 = c1.build(1, Body::default());
    c1.apply(&b1);
    let b2 = c1.build(2, Body::default());
    let anchors = slot_step(&c0.parent(), 2, &c0.inputs()).unwrap();
    assert!(process_slots_cached(&c1.parent(), &b2.block.header, 2, anchors).is_err(), "the anchor's cached step");
    let on_anchor = c0.build(2, Body::default());
    let m = match_bytes(&on_anchor.block.encode(), &NID, &c0.sched, &Keyed).unwrap();
    let a_step = match c0.slot_step(2) {
        Gate::Ready(s) => s,
        other => panic!("{other:?}"),
    };
    let checked = check_copy(&a_step, &m, &NID, &Keyed).unwrap().unwrap();
    let b_step = match c1.slot_step(2) {
        Gate::Ready(s) => s,
        other => panic!("{other:?}"),
    };
    let r = execute(&c1.parent(), b_step, checked, &c1.inputs());
    assert!(r.is_err(), "executed on another fork's step: {r:?}");
}

#[test]
fn a_step_ahead_gates_its_copy_on_the_parent_it_was_computed_on() {
    // process_slots_ahead: the step's own parent stands for the one
    // process_slots_cached is given, so its copy goes through the same gate
    // with no parent state; a copy naming another parent stops.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let ahead = slot_step(&c.parent(), 2, &c.inputs()).unwrap();
    let b2 = c.build(2, Body::default());
    let theirs = |now| process_slots_cached(&c.parent(), &b2.block.header, now, ahead.clone()).unwrap();
    let ours = |now| process_slots_ahead(&b2.block.header, now, ahead.clone()).unwrap();
    assert!(matches!((ours(1), theirs(1)), (Cached::Held(_), Cached::Held(_))));
    let (Cached::Ready(a), Cached::Ready(b)) = (ours(2), theirs(2)) else { panic!("ready") };
    assert_eq!((a.slot(), a.proposer()), (b.slot(), b.proposer()));
    let low = b2.with(|b| b.header().slot = 1);
    assert!(matches!(process_slots_ahead(&low.block.header, 2, ahead.clone()).unwrap(), Cached::Invalid(..)));
    let elsewhere = b2.with(|b| b.header().parent_root = [3; 32]);
    assert!(process_slots_ahead(&elsewhere.block.header, 2, ahead.clone()).is_err());
}

#[test]
fn a_fix_slot_proposer_with_no_cache_computes_the_fix_first() {
    // 8.1: a proposer of the fix slot whose cache is missing computes the
    // fix at once, before it builds (`build_block`); one with the cache
    // builds on it (`build_block_from`). Both give the same block. On the
    // cache the slot rule still holds: a block at a slot not above the
    // parent's is invalid (0x0415). A step of another slot stops.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let draft = c.draft(2, Body::default());
    let roots = draft.body_roots();
    let alone = verdict(build_block(&c.parent(), &draft.block, &roots, &c.inputs()).unwrap());
    let ahead = slot_step(&c.parent(), 2, &c.inputs()).unwrap();
    let from = verdict(build_block_from(&c.parent(), ahead.clone(), &draft.block, &roots, &c.inputs()).unwrap());
    assert_eq!(alone.fixes.iter().map(|f| f.day).collect::<Vec<_>>(), [N0 + 1]);
    assert_eq!((&from.commitment, from.prepared.roots()), (&alone.commitment, alone.prepared.roots()));
    assert_eq!((fixes_of(&from), &from.field13), (fixes_of(&alone), &alone.field13));
    let mut low = draft.clone();
    low.header().slot = 1;
    let got = invalid_of(build_block_from(&c.parent(), ahead, &low.block, &roots, &c.inputs()).unwrap());
    assert_eq!(got, Invalid::SlotNotAboveParent(Reject::header(codes::SLOT_NOT_ABOVE_PARENT, 3)));
    let other = slot_step(&c.parent(), 3, &c.inputs()).unwrap();
    assert!(build_block_from(&c.parent(), other, &draft.block, &roots, &c.inputs()).is_err());
}

#[test]
fn a_gap_advanced_ahead_checks_its_first_block_as_in_block() {
    // 8.1's background advance through a gap: block 1 is the head, and
    // the node advances its state to the last slots of N0, N0 + 1 and N0 +
    // 2 as each day passes, the fixes of N0 + 1, N0 + 2 and N0 + 3 running
    // then, each at its day's fix slot. The first block after the gap, at
    // slot 13 (06:00 of N0 + 3), checked from the advance runs only its own
    // part, slots 12 and 13 with no fix, and leaves what its check with
    // slot processing in it leaves. An advance backwards, a step before
    // the slot advanced to, or another parent's advance stops.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let days = |r: &SlotRan| r.fixes.iter().map(|f| f.day).collect::<Vec<_>>();
    let mut gap = ahead(&c.parent(), 3, &c.inputs()).unwrap();
    assert_eq!(days(gap.ran()), [N0 + 1]);
    gap.advance(&c.parent(), 7, &c.inputs()).unwrap();
    assert_eq!(days(gap.ran()), [N0 + 1, N0 + 2]);
    gap.advance(&c.parent(), 11, &c.inputs()).unwrap();
    assert_eq!((gap.to(), days(gap.ran())), (11, vec![N0 + 1, N0 + 2, N0 + 3]));
    assert!(gap.clone().advance(&c.parent(), 11, &c.inputs()).is_err());
    assert!(gap.clone().into_step(&c.parent(), 10, &c.inputs()).is_err());
    let b = c.build(13, Body::default());
    let step = gap.into_step(&c.parent(), 13, &c.inputs()).unwrap();
    assert_eq!(days(step.ran()), [N0 + 1, N0 + 2, N0 + 3], "the block's own part adds no fix");
    let cached = verdict(judge_cached(&c, &b, step, 13));
    let in_block = verdict(c.judge(&b));
    assert_eq!(cached.fixes.iter().map(|f| f.day).collect::<Vec<_>>(), [N0 + 1, N0 + 2, N0 + 3]);
    assert_eq!((&cached.commitment, cached.prepared.roots()), (&in_block.commitment, in_block.prepared.roots()));
    assert_eq!(fixes_of(&cached), fixes_of(&in_block));
    c.apply(&b);
    let theirs = ahead(&c.parent(), 15, &c.inputs()).unwrap();
    c.apply(&c.build(14, Body::default()));
    assert!(theirs.into_step(&c.parent(), 15, &c.inputs()).is_err());
}

#[test]
fn a_fix_stays_off_the_system_budget() {
    // 8.3: the roster fix is node work outside every RU budget, and system
    // work has the whole system budget beside it. From slot 4 the clock's
    // budget is 180,000 RU (`test_clock`, systemWorkBps 90). A class-S
    // raise is pending when the block at slot 6, the fix slot of N0 + 2,
    // runs its fix. The settle and the raise still run until the whole
    // budget is used, as with no fix: the raise's last unit starts below
    // it, and the raise goes on. Charged the fix, which alone is more than
    // the settle leaves, they would stop sooner.
    let mut c = Chain::new(test_clock(90));
    let budget = c.sched.rules_at(6).unwrap().system_work_ru();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let list = c.list(N0).to_vec();
    let faults = (0..4u32).map(|i| double_vote(i, &list[i as usize], list.len())).collect();
    let b5 = c.build(5, Body { faults, ..Body::default() });
    c.apply(&b5);
    assert!(records::exists(&c.state, &keys::fault_raise()).unwrap(), "a raise pending");
    let b6 = c.build(6, Body::default());
    let a = c.apply(&b6);
    // Slot processing's work is the fix's alone under rule version 1, which
    // has no activation.
    let fix = a.slot_work;
    assert_eq!((a.slot.seat_refs, fix), (None, a.fixes.iter().map(|f| f.work).sum::<u64>()));
    let (settle, units) = (a.system.settle.chunks.work, &a.system.raise);
    let used = settle + a.system.raise_work;
    assert_eq!(a.fixes.iter().map(|f| f.day).collect::<Vec<_>>(), [N0 + 2]);
    assert!(fix > budget - settle, "the fix alone is more than the settle leaves");
    assert!(units.len() >= 2, "{units:?}");
    assert!(used >= budget && used - units.last().unwrap().work < budget, "system work stops at the whole budget");
    assert!(records::exists(&c.state, &keys::fault_raise()).unwrap(), "the raise goes on");
}

#[test]
fn a_block_that_leaves_8_1s_invariant_broken_stops() {
    // 8.1's invariant after every block (`consensus::invariant::check`),
    // which the frame checks in debug builds as chain-exec's assertion
    // does, on the block's own state. The parent holds it; the block at
    // slot 1 runs on a slot step whose writes lost a listed account's
    // AccountKeys record, and reads none, so its state breaks the
    // invariant and the block stops.
    if !cfg!(debug_assertions) {
        return;
    }
    let c = Chain::logs();
    let draft = c.draft(1, Body::default());
    let account = c.list(N0)[0].account;
    let mut step = slot_step(&c.parent(), 1, &c.inputs()).unwrap().0;
    let mut o = BlockOverlay::new(&c.state);
    o.absorb(step.diff);
    records::remove(&mut o, &keys::account_keys(&account)).unwrap();
    step.diff = o.into_diff();
    assert_eq!(invariant::check(&c.state), Ok(()), "the parent holds it");
    let stale = ExecError::Invariant("8.1's invariant: a stale AccountKeys record");
    let roots = draft.body_roots();
    assert_eq!(build_block_from(&c.parent(), StepAhead(step), &draft.block, &roots, &c.inputs()).err(), Some(stale));
}

#[test]
fn a_block_that_leaves_7_4s_linear_invariant_broken_stops() {
    // The frame's check after every block is `check_with` on the block's
    // schedule and slot: 7.4's linear-vesting invariant under the rule set
    // in force there, beside 8.1's. Under vestRule 1 no VestEntries record
    // may exist; the block at slot 1 runs on a slot step whose writes
    // added one, and 8.1's check alone would pass it, so the block stops
    // on 7.4's.
    if !cfg!(debug_assertions) {
        return;
    }
    let c = Chain::logs();
    let draft = c.draft(1, Body::default());
    let account = c.list(N0)[0].account;
    let mut step = slot_step(&c.parent(), 1, &c.inputs()).unwrap().0;
    let mut o = BlockOverlay::new(&c.state);
    o.absorb(step.diff);
    let one =
        chain_exec::typed::VestEntries { entries: vec![chain_econ::linear::VestEntry { day: N0, part: 1, left: 1 }] };
    chain_exec::typed::put(&mut o, &keys::vest_entries(&account, &account), &one).unwrap();
    step.diff = o.into_diff();
    let mut full = chain_state::Overlay::new(&c.state);
    full.absorb(step.diff.clone());
    assert_eq!(invariant::check(&full), Ok(()), "8.1's alone passes it");
    let broken = ExecError::Invariant("7.4's invariant: VestEntries or ForfeitEntries under vestRule 1");
    let roots = draft.body_roots();
    assert_eq!(build_block_from(&c.parent(), StepAhead(step), &draft.block, &roots, &c.inputs()).err(), Some(broken));
}

/// An IDENTITY_CREATE by `w` at `nonce`, valid from slot `slot`'s start
/// for a minute: a new identity, no handle, its tip at `tip_per_ru`.
fn identity_create(w: &Wallet, nonce: u64, slot: u64, tip_per_ru: u128) -> Vec<u8> {
    let op = Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: vec![] });
    let at = T0 + slot * SLOT_MS;
    let h = TxHeader {
        rule_version: 1,
        principal: ZERO32,
        key_type: 1,
        key_id: w.key_id(),
        nonce,
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_fee: 5 * ONE,
        max_work: 400_000,
        tip_per_ru,
        ..TxHeader::default()
    };
    let (op_type, body) = (op.code(), op.to_value());
    let mut tx = SignedTx { network_id: NID, header: h, op_type, op_version: 1, body, signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    tx.encode().unwrap()
}

#[test]
fn tip_at_binding_the_names_are_read_once_after_faults() {
    // 6.4 and 7.3 through the frame's own block order, the case of vector
    // 8 `tipAtBinding`: the names are read once a block, after FAULTS, and
    // that reading holds for every tip of the block's TXS and for its end.
    // The vector's figures are chain-exec's, which replays them in its
    // section 8 world, whose blocks are labelled stand-ins with callback
    // TXS; this test holds the frame's real blocks, matched from their
    // bytes and judged by `apply_block`, to the same outcome, on rule set
    // L, where IDENTITY_CREATE runs.
    //
    // Block 1 applies TDH day N0. The binding block is at slot s of day
    // N0, its proposer key K in a committee of a slot v of the day from s
    // on. Its TXS pays a tip, then IDENTITY_CREATE by the wallet of K's
    // address account X binds that wallet to a new identity Y, then pays a
    // second tip. Under rule set L an address account signs IDENTITY_CREATE
    // with principal zero and no BALANCE_TRANSFER, so each tip comes with
    // an IDENTITY_CREATE of another wallet, which its address account pays. Every tip goes to (X, K), none to (Y, K), and the
    // block's weight to K's KeyDay of N0, which names X. From the next
    // block Y names K: K's vote for slot v, whose block took base fees,
    // included in the block after it, is paid its fee share in (Y, K), and
    // its weight joins X's KeyDay.
    let mut c = Chain::new_l();
    for i in [1, 2, 4] {
        money::credit(
            &mut c.state,
            HolderKind::Address,
            &address_word(&wallet(i).address()),
            &asset_fake6529(),
            10 * ONE,
        )
        .unwrap();
    }
    let item = tdh_day_of(&mut c, N0);
    let b1 = c.build(1, Body { system: vec![item.system_item()], ..Body::default() });
    c.apply(&b1);
    let committee_of = |c: &Chain, key: &B32, v: u64| {
        let committed = c.committed();
        let cx = c.cx(c.slot + 1, &committed);
        let i = c.list(N0).iter().position(|e| e.key_id == *key).unwrap() as u32;
        committees::of_slot(&c.state, &cx, v).unwrap().members.iter().position(|m| m.contains(&i))
    };
    let pick = (2..4u64).find_map(|s| {
        let k = c.proposer(s);
        (s..4).find_map(|v| committee_of(&c, &k.key_id, v).map(|q| (s, v, q)))
    });
    let (slot, slot_v, committee) = pick.expect("a binding slot and a vote slot of day N0");
    let k = c.proposer(slot);
    let x_wallet = holder_of(&k);
    money::credit(&mut c.state, HolderKind::Address, &k.account, &asset_fake6529(), 10 * ONE).unwrap();
    let bind = identity_create(&x_wallet, 0, slot, 1_000_000_000);
    let txs = vec![
        identity_create(&wallet(1), 0, slot, 1_000_000_000),
        bind.clone(),
        identity_create(&wallet(2), 0, slot, 2_000_000_000),
    ];
    let b = c.build(slot, Body { txs, ..Body::default() });
    let pool_before = balance(&c, HolderKind::System, &fees::fee_pool());
    let a = c.apply(&b);
    assert!(a.results.iter().all(|r| r.code == 0), "{:?}", a.results);
    let y = chain_tx::ids::object_id(
        &SignedTx::decode_admitted(&bind, c.sched.rules_at(slot).unwrap()).unwrap().tx_id().unwrap(),
        0,
        chain_tx::ids::kind::PRINCIPAL,
    );
    let bucket = |c: &Chain, account: &B32| balance(c, HolderKind::FeeAccrual, &money::key_bucket(account, &k.key_id));
    let paid: u128 = a.results.iter().map(|r| r.fee_paid).sum();
    let pool = balance(&c, HolderKind::System, &fees::fee_pool()) - pool_before;
    assert!(bucket(&c, &k.account) > 0, "the tips");
    assert_eq!(bucket(&c, &k.account) + pool, paid, "every tip in (X, K), base fees in FEE_POOL");
    assert_eq!(bucket(&c, &y), 0, "no tip in (Y, K)");
    let day = (c.sched.slot_start_ms(slot).unwrap() / DAY_MS) as u32;
    let kd = key_day(&c.state, day, &k.key_id).unwrap();
    assert_eq!((kd.account, kd.blocks, kd.votes), (k.account, 1, 0), "the block's weight in X's KeyDay, no vote yet");
    let committed = c.committed();
    let named = Named { view: &c.state, rosters: &committed, day, through_bindings: true };
    assert_eq!(named.namer(&k.key_id).unwrap(), Some(y), "from the next block Y names K");

    // The block of slot v: its base fees from field 13, each resource's use
    // at its base fee, which are what its transactions paid less the tips.
    let base_fees = |a: &Applied| a.field13.iter().map(|r| u128::from(r.used) * r.base_fee).sum::<u128>();
    assert_eq!(base_fees(&a), pool, "field 13's base fees are what FEE_POOL took");
    let x_tips = bucket(&c, &k.account);
    let (mut head, mut at_v) = (b.root(), a);
    if slot_v > slot {
        let fee = c.build(slot_v, Body { txs: vec![identity_create(&wallet(4), 0, slot_v, 0)], ..Body::default() });
        at_v = c.apply(&fee);
        head = fee.root();
    }
    let vote = c.vote(slot_v, committee, head);
    let bv = c.build(slot_v + 1, Body { votes: vec![vote], ..Body::default() });
    let av = c.apply(&bv);
    // 7.3: the vote takes floor(amount x w / W_s) of slot v's FeeShare,
    // which opened with that block's base fees (no fee before it), w the
    // key's weight in the vote and W_s slot v's committee weight.
    let w = av.votes.first.iter().find(|f| f.key_id == k.key_id).expect("K's vote first included").w;
    let w_s = *at_v.slot.weights.last().expect("slot v's weight");
    assert_eq!(w_s.0, slot_v);
    let share: u128 = av.credits.iter().filter(|(kid, _)| *kid == k.key_id).map(|(_, x)| *x).sum();
    assert!(share > 0, "K's vote is paid its fee share: {:?}", av.credits);
    assert_eq!(share, base_fees(&at_v) * u128::from(w) / u128::from(w_s.1), "7.3's share");
    assert_eq!(bucket(&c, &y), share, "in (Y, K)");
    assert_eq!(bucket(&c, &k.account), x_tips, "and nothing more in (X, K)");
    let kd = key_day(&c.state, day, &k.key_id).unwrap();
    assert_eq!((kd.account, kd.blocks, kd.votes), (k.account, 1, u128::from(w)), "its weight joins X's KeyDay");
}

#[test]
fn a_gap_past_the_lease_advanced_day_by_day_checks_its_block_as_in_block() {
    // 8.1 step 1 across a long gap: the leases run 7 days, and a 10-day gap
    // advanced a day at a time, each day's fix with its leases frozen at
    // the parent's time, leaves for the block at slot 41 what its check
    // with slot processing in it leaves.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let mut gap = ahead(&c.parent(), 3, &c.inputs()).unwrap();
    for d in 1..10u64 {
        gap.advance(&c.parent(), 4 * d + 3, &c.inputs()).unwrap();
    }
    let b = c.build(41, Body::default());
    let step = gap.into_step(&c.parent(), 41, &c.inputs()).unwrap();
    let cached = verdict(judge_cached(&c, &b, step, 41));
    let in_block = verdict(c.judge(&b));
    assert_eq!(cached.fixes.len(), 10);
    assert_eq!(fixes_of(&cached), fixes_of(&in_block));
    assert_eq!((&cached.commitment, cached.prepared.roots()), (&in_block.commitment, in_block.prepared.roots()));
}

#[test]
fn the_gap_step_comes_from_the_advance() {
    // The step a gap block takes from the advance is the advance's: a day
    // advanced to its last slot draws that day's last epoch slot by slot,
    // where one run from the parent adds it whole (`SlotRan::whole`). So
    // it holds fewer whole epochs than the block's own run, with the same
    // state.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let mut gap = ahead(&c.parent(), 3, &c.inputs()).unwrap();
    gap.advance(&c.parent(), 7, &c.inputs()).unwrap();
    gap.advance(&c.parent(), 11, &c.inputs()).unwrap();
    let b = c.build(13, Body::default());
    let step = gap.into_step(&c.parent(), 13, &c.inputs()).unwrap();
    let cached = verdict(judge_cached(&c, &b, step, 13));
    let in_block = verdict(c.judge(&b));
    assert!(
        cached.slot.whole.len() < in_block.slot.whole.len(),
        "{:?} vs {:?}",
        cached.slot.whole,
        in_block.slot.whole
    );
    assert_eq!((&cached.commitment, cached.prepared.roots()), (&in_block.commitment, in_block.prepared.roots()));
}

#[test]
fn the_advance_freezes_leases_at_the_parents_time() {
    // 8.1 step 1: the anchor's leases run 7 days. The head is at slot 27
    // (18:00 of N0 + 6), and the advance's first fix, at slot 30 (12:00 of
    // N0 + 7), runs past the leases' end, but its lease time is the
    // parent's: the block at slot 33 checked from the advance leaves what
    // its check with slot processing in it leaves.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let b27 = c.build(27, Body::default());
    c.apply(&b27);
    let gap = ahead(&c.parent(), 31, &c.inputs()).unwrap();
    let b = c.build(33, Body::default());
    let step = gap.into_step(&c.parent(), 33, &c.inputs()).unwrap();
    let cached = verdict(judge_cached(&c, &b, step, 33));
    let in_block = verdict(c.judge(&b));
    assert_eq!((&cached.commitment, cached.prepared.roots()), (&in_block.commitment, in_block.prepared.roots()));
}

#[test]
fn a_failed_advance_leaves_the_ahead_as_it_was() {
    // A node that lacks an input, here day N0 + 1's roster list, which the
    // fix of N0 + 2 at slot 6 reads after epoch 3's processing, gets an
    // error from the advance part way through, and the Ahead stays as it
    // was: its slot and what it ran. Once the node holds the list, the same
    // Ahead advances, and the block after the gap checks from it as in
    // block.
    let mut c = Chain::logs();
    for slot in [1, 2, 3] {
        let b = c.build(slot, Body::default());
        c.apply(&b);
    }
    let mut partial = c.lists.clone();
    partial.0.retain(|(day, _), _| *day != N0 + 1);
    let bare = Inputs { rosters: &partial, ..c.inputs() };
    let mut gap = ahead(&c.parent(), 5, &c.inputs()).unwrap();
    let before = gap.clone();
    let failed = gap.advance(&c.parent(), 7, &bare).err();
    let missing = ExecError::Invariant("no roster list under the day's Roster record's rosterRoot");
    assert_eq!(failed, Some(missing));
    assert_eq!((gap.to(), gap.ran()), (before.to(), before.ran()));
    gap.advance(&c.parent(), 7, &c.inputs()).unwrap();
    let b = c.build(9, Body::default());
    let step = gap.into_step(&c.parent(), 9, &c.inputs()).unwrap();
    let cached = verdict(judge_cached(&c, &b, step, 9));
    let in_block = verdict(c.judge(&b));
    assert_eq!(fixes_of(&cached), fixes_of(&in_block));
    assert_eq!((&cached.commitment, cached.prepared.roots()), (&in_block.commitment, in_block.prepared.roots()));
}

#[test]
fn a_block_checked_after_its_vote_deadline_is_valid() {
    // 8.1 and 8.3: the frame's one clock rule is the gate, a slot not yet
    // begun. A gap block, at slot 9 (06:00 of N0 + 2) after slot 1 with the
    // fixes of N0 + 1 and N0 + 2 in it, checked a year after its slot, long
    // past its vote deadline, gets the verdict it gets at its slot, with
    // slot processing in the check or from the cache.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let b = c.build(9, Body::default());
    let year = 9 + 4 * 365;
    let on_time = verdict(c.judge_at(&b, 9));
    let late = verdict(c.judge_at(&b, year));
    let cached = verdict(judge_cached(&c, &b, slot_step(&c.parent(), 9, &c.inputs()).unwrap(), year));
    assert_eq!(on_time.fixes.iter().map(|f| f.day).collect::<Vec<_>>(), [N0 + 1, N0 + 2]);
    for a in [&late, &cached] {
        assert_eq!((&a.commitment, a.prepared.roots()), (&on_time.commitment, on_time.prepared.roots()));
        assert_eq!(fixes_of(a), fixes_of(&on_time));
    }
}

/// A chain on `test_clock(1)` at slot 4, whose state has a lapse pass
/// under way planted (8.1): marks for accounts `a` and `b`, below them
/// the voter and the renewer, and the top mark `c`, which block 5's one
/// sweep step, at the clock's tiny system budget, takes. `a` holds a key
/// of slot 4's committee 0 and `b` none. With `plant` false the state has
/// no pass under way. Returns the chain, the head and `a`, `b`, `c`.
fn renewal_chain(plant: bool) -> (Chain, B32, [(u32, Wallet); 3]) {
    let mut c = Chain::new(test_clock(1));
    // An AUTH item that names keys needs its account's TDH (8.1 check 9):
    // day N0 gives each validator's wallet its genesis weight.
    let mut leaves: Vec<chain_exec::tdh::TdhLeaf> = (0..6u8)
        .map(|i| {
            let tdh = 100 + 10 * u64::from(i);
            let wallet = validator(i).address();
            chain_exec::tdh::TdhLeaf {
                wallet,
                cid: [0xC0 + i; 32],
                identity_tdh: tdh,
                wallet_tdh: tdh,
                wallet_count: 1,
            }
        })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    let lists = chain_exec::tdh::Lists { leaves, ..chain_exec::tdh::Lists::default() };
    let d = c.tdh.insert_lists(N0, lists).unwrap();
    let item = TdhDailyApply {
        cycle_day: N0,
        wallet_root: d.wallet_root,
        wallet_count: d.wallet_count,
        changes_root: d.changes_root,
        pairs_root: d.pairs_root,
        actors_root: d.actors_root,
        total_tdh: 750,
        ..TdhDailyApply::default()
    };
    let b1 = c.build(1, Body { system: vec![item.system_item()], ..Body::default() });
    c.apply(&b1);
    let b4 = c.build(4, Body::default());
    c.apply(&b4);
    let head = c.root;
    let day = (c.sched.slot_start_ms(4).unwrap() / DAY_MS) as u32;
    let committed = c.committed();
    let cx = c.cx(5, &committed);
    let members = chain_exec::consensus::committees::of_slot(&c.state, &cx, 4).unwrap().members[0].clone();
    let voters: Vec<B32> = members.iter().map(|&i| c.list(day)[i as usize].account).collect();
    let index = |w: &Wallet| {
        let va = typed::get::<ValidatorAuth, _>(&c.state, &keys::validator_auth(&address_word(&w.address()))).unwrap();
        va.candidate_at - 1
    };
    let mut all: Vec<(u32, Wallet)> = (0..6).map(validator).map(|w| (index(&w), w)).collect();
    all.sort_by_key(|(i, _)| *i);
    let in_committee = |w: &Wallet| voters.contains(&address_word(&w.address()));
    let a = all.iter().find(|(_, w)| in_committee(w)).unwrap().clone();
    let b = all.iter().find(|(_, w)| !in_committee(w)).unwrap().clone();
    let top = all.iter().rev().find(|(i, _)| *i != a.0 && *i != b.0).unwrap().clone();
    assert!(top.0 > a.0.max(b.0), "the sweep's step takes the top mark");
    if plant {
        let n = all.len() as u32;
        let mut bits = vec![0u8; 1];
        for (i, _) in [&a, &b, &top] {
            bits[0] |= 1 << i;
        }
        let lease_at_ms = c.sched.slot_start_ms(4).unwrap();
        typed::put(&mut c.state, &keys::lapse_sweep(), &LapseSweep { lease_at_ms, next: n }).unwrap();
        typed::put(&mut c.state, &keys::lapse_bits(0), &LapseBits { bits }).unwrap();
    }
    (c, head, [a, b, top])
}

#[test]
fn a_blocks_renewals_read_once_across_votes_and_auth() {
    // 8.1's renewal rule (the reference, vector renewalBlock): a
    // renewal clears its own mark, and its reads of LapseSweep and the
    // mark's chunk are the block's state work, VOTES' and AUTH's together,
    // not an item's. Block 5 carries a counted vote by `a`'s key and two
    // AUTH items, `b`'s, which clears its mark, and the unmarked top
    // account's renewal. VOTES runs first, so the vote reads both records
    // first and AUTH reads them again for nothing; with no vote AUTH reads
    // them first. Either way the block's renewal work is two reads at rule
    // version 1's read price, 7,400 RU, and one chunk is written; each AUTH
    // item's own work is the one it has with no pass under way.
    let read = chain_exec::prices::Prices::of(&rules()).read();
    for vote in [true, false] {
        let run = |plant: bool| {
            let (mut c, head, [a, b, top]) = renewal_chain(plant);
            let votes = if vote { vec![c.vote(4, 0, head)] } else { vec![] };
            let auth = vec![authorization(&b.1, 2, &own_keys(&b.1)), authorization(&top.1, 2, &own_keys(&top.1))];
            let blk = c.build(5, Body { votes, auth, ..Body::default() });
            let applied = c.apply(&blk);
            (applied, c, a)
        };
        let (got, c, a) = run(true);
        let by = if vote { Renewer::Vote } else { Renewer::Auth };
        assert_eq!(got.renewals.read(), [(RenewalRecord::LapseSweep, by), (RenewalRecord::LapseBits(0), by)]);
        assert_eq!((got.renewal_work, got.renewals.chunks_written()), (2 * read, 1), "vote {vote}");
        assert_eq!(got.renewal_work, 7_400);
        if vote {
            let w = got.votes.first.iter().find(|f| f.account == address_word(&a.1.address())).unwrap().w;
            assert!(w > 0, "the vote counts, so it renews");
        }
        let marks = typed::get::<LapseBits, _>(&c.state, &keys::lapse_bits(0)).unwrap().bits;
        let left = if vote { 0 } else { 1u8 << a.0 };
        assert_eq!(marks.first().copied().unwrap_or(0), left, "vote {vote}: the marks left");
        let (base, _, _) = run(false);
        let work = |x: &Applied| x.auth.iter().map(|i| i.work).collect::<Vec<_>>();
        assert_eq!(work(&got), work(&base), "vote {vote}: no item's own work changes");
        // With no pass under way a renewal reads LapseSweep alone, once.
        assert_eq!(base.renewals.read(), [(RenewalRecord::LapseSweep, by)]);
        assert_eq!((base.renewal_work, base.renewals.chunks_written()), (read, 0));
    }
    // At launch the meter's bound is LapseSweep and 10 chunks, 11 records,
    // 40,700 RU at rule version 1's read price; 3.2's commit rule counts the
    // chunks a block's renewals can write among its system records.
    let launch = Rules::v1(NID);
    let records = 1 + u64::from(chain_exec::consensus::lapse::chunks(&launch));
    assert_eq!((records, records * chain_exec::prices::Prices::of(&launch).read()), (11, 40_700));
    assert_eq!(launch.system_commit_records().1.renewal_marks, launch.lapse_chunks());
    assert!(launch.commit_rule_holds());
}

/// The two keys the genesis roster gives validator `w`.
fn own_keys(w: &Wallet) -> Vec<[u8; 48]> {
    let i = (0..6u8).find(|&i| validator(i).address() == w.address()).unwrap();
    vec![[0x10 + 2 * i; 48], [0x11 + 2 * i; 48]]
}

/// The draft at `slot` with the AUTH items `auth`, run as its proposer
/// would run it.
fn with_auth(c: &Chain, slot: u64, auth: Vec<Authorization>) -> Verdict {
    c.run_draft(&c.draft(slot, Body { auth, ..Body::default() }))
}

#[test]
fn the_naming_is_read_after_auth() {
    // 7.3: the naming the block's end uses is read after AUTH. An AUTH by
    // the proposer's own account that names no key (8.1: allowed the
    // anchor's day, with no TDH) drops its keys, so the proposer's key is
    // named by no account and its block earns nothing; without it the
    // proposer earns its block.
    let mut c = Chain::logs();
    let p = c.proposer(1);
    let drop = authorization(&holder_of(&p), 2, &[]);
    let b = c.build(1, Body { auth: vec![drop], ..Body::default() });
    let a = c.apply(&b);
    assert_eq!((a.auth.len(), a.auth[0].dropped.len()), (1, 2));
    assert_eq!(typed::get::<KeyAuth, _>(&c.state, &keys::key_auth(&p.key_id)).unwrap().status, KeyAuth::DROPPED);
    assert_eq!(key_day(&c.state, N0, &p.key_id), None, "an unnamed proposer earns no block");

    let mut c = Chain::logs();
    let b = c.build(1, Body::default());
    c.apply(&b);
    assert_eq!(key_day(&c.state, N0, &p.key_id).unwrap().blocks, 1);
}

#[test]
fn an_auth_refusal_makes_the_block_invalid_and_returns_no_writes() {
    // 8.1 check 7: an authorization whose version is not above the
    // account's (1, the anchor's) makes the block invalid (0x2C14, field
    // 3). The AUTH item before it applies alone in a valid block, whose
    // writes drop w0's keys; beside the refused item the verdict is
    // invalid and carries no writes at all, so the first item's are gone.
    let c = Chain::logs();
    let (w0, w1) = (validator(0), validator(1));
    let k0 = validator_key_id(&[0x10; 48]);
    let alone = verdict(with_auth(&c, 1, vec![authorization(&w0, 2, &[])]));
    assert!(alone.prepared.diff().contains_key(&keys::key_auth(&k0)), "the first item's writes");
    let got = with_auth(&c, 1, vec![authorization(&w0, 2, &[]), authorization(&w1, 1, &[])]);
    let want = Refused { item: 1, reject: Reject::field(codes::AUTH_VERSION, 3, 0) };
    assert_eq!(invalid_of(got), Invalid::Auth(want));
}

#[test]
fn a_naming_read_out_of_place_stops() {
    // 7.2 places the naming's reads: in the settle's units and once after
    // FAULTS. Every other section 8 call, VOTES, AUTH and FAULTS among
    // them, gets the context `unnamed` gives, whose naming stops the block
    // if read; the naming's two places get the naming they are given. The
    // blocks above with VOTES and AUTH items run, so neither reads it.
    let c = Chain::logs();
    let committed = c.committed();
    let at = At { slot: 1, parent_slot: 0, parent_root: c.root, sched: &c.sched, bls: &Keyed, rosters: &committed };
    let unnamed = at.unnamed();
    assert!(matches!(unnamed.names.namer(&[1; 32]), Err(ExecError::Invariant(_))));
    assert!(unnamed.names.names(&[2; 32], &[1; 32]).is_err());
    assert_eq!(at.cx(&EveryHolder).names.namer(&[1; 32]), Ok(None));
    assert_eq!(unnamed.parent_root, c.root);
}

#[test]
fn the_codes_of_an_invalid_block() {
    // P61's codes where it gives one: an item's code, 0x2C0C for the
    // reveal, 7.3's two codes at the end (which VOTES refuses first in a
    // block: its checks 1 and 2), and none for a vote set 7.3's fee
    // shares refuse.
    let r = Reject::field(codes::AUTH_KEYS, 7, 1);
    assert_eq!(Invalid::Auth(Refused { item: 0, reject: r }).reject(), Some(r));
    assert_eq!(Invalid::Tx { item: 3, reject: r }.reject(), Some(r));
    assert_eq!(Invalid::System { item: None, reject: r }.reject(), Some(r));
    assert_eq!(Invalid::Reveal.reject(), Some(Reject::header(codes::RANDAO_REVEAL, 7)));
    assert_eq!(Invalid::End(awards::Invalid::VoteSlotZero).reject(), Some(Reject::field(codes::VOTE_SLOT_ZERO, 1, 0)));
    assert_eq!(
        Invalid::End(awards::Invalid::VoteDayClosed).reject(),
        Some(Reject::field(codes::VOTE_DAY_CLOSED, 1, 0))
    );
    assert_eq!(Invalid::End(awards::Invalid::Votes(chain_econ::Error::BadEncoding)).reject(), None);
}

#[test]
fn a_schedule_entry_enters_at_the_first_block_from_its_slot() {
    // 3.3: entry 1 activates at slot 4, the start of N0 + 1, and raises
    // the RU floor. The block at slot 3 commits entry 0 alone and pays the
    // old floor; the next block, at slot 5, passes slot 4 in its gap,
    // commits both entries and pays the new floor (6.2).
    let mut r1 = rules();
    r1.fee_resources[1].1.min_base_fee *= 2;
    let e1 = Entry::new(1, r1.params(), 4, T0 + DAY_MS);
    let mut c = Chain::new(sched(vec![e1]));
    let b3 = c.build(3, Body::default());
    let a3 = c.apply(&b3);
    let floor = rules().fee_resources[1].1.min_base_fee;
    assert_eq!(a3.commitment.rule_schedule_root, schedule_root(&c.sched.entries()[..1]));
    assert_eq!(a3.field13[1].base_fee, floor);
    let b5 = c.build(5, Body::default());
    let a5 = c.apply(&b5);
    assert_eq!(a5.commitment.rule_schedule_root, schedule_root(c.sched.entries()));
    assert_eq!(a5.field13[1].base_fee, 2 * floor);
    assert_eq!(a5.slot.weights.iter().map(|w| w.0).collect::<Vec<_>>(), [4, 5]);
    assert_eq!(typed::get::<FeeMarket, _>(&c.state, &keys::fee_market(2)).unwrap().base_fee, 2 * floor);
}

#[test]
fn the_base_fee_is_feemarket_as_slot_processing_leaves_it() {
    // 6.2: a block's base fee is FeeMarket as it stands when its
    // transactions run, after slot processing. Seen from the block, the
    // record the parent left and the one after slot processing are one
    // here (no step of rule version 1's slot processing writes it), and
    // a raised floor applies at once: a record below the floor pays the
    // floor.
    let mut c = Chain::logs();
    let floor = rules().fee_resources[0].1.min_base_fee;
    typed::put(&mut c.state, &keys::fee_market(1), &FeeMarket { base_fee: floor / 2 }).unwrap();
    let b = c.build(1, Body::default());
    assert_eq!(c.apply(&b).field13[0].base_fee, floor);
}

/// Day `day`'s lists held, one wallet, and its TDH_DAILY_APPLY. The first
/// day applied lists no change (5.3), and nor does this list.
#[test]
fn a_system_item_applies_its_day_and_feeds_the_export_roots() {
    // 5.3 in 5.1 step 2: the first day at 06:00 of N0 applies;
    // tdhExportHash becomes its cycle root and tdhExportAcc lists it, and
    // the block returns the item for 2.8 step 7.
    let mut c = Chain::logs();
    let item = tdh_day_of(&mut c, N0);
    let b = c.build(1, Body { system: vec![item.system_item()], ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(a.tdh, [item]);
    let price = c.sched.rules_at(1).unwrap().prices().tdh_apply();
    assert_eq!(a.system_items_work, price, "the item draws on the system budget, at the rule set's price");
    let root = item.daily_cycle_root();
    let mut acc = daily::export_acc();
    acc.push(root);
    assert_eq!((a.commitment.tdh_export_hash, a.commitment.tdh_export_acc), (root, acc.root()));
    assert_eq!(c.beside.tdh_export, acc);
}

#[test]
fn a_system_item_the_rules_refuse_makes_the_block_invalid() {
    // 5.3: two days in one block (0x0412, the section's rule, before
    // either applies), and an item of another kind, which the container
    // rules refuse (0x0410 for item 0 of section 2).
    let mut c = Chain::logs();
    let item = tdh_day_of(&mut c, N0);
    let next = TdhDailyApply { cycle_day: N0 + 1, ..item };
    let got =
        c.run_draft(&c.draft(1, Body { system: vec![item.system_item(), next.system_item()], ..Body::default() }));
    assert_eq!(invalid_of(got), Invalid::System { item: None, reject: Reject::new(codes::TDH_APPLY_INVALID) });
    let mut other = item.system_item();
    other[1] = 2;
    let got = c.run_draft(&c.draft(1, Body { system: vec![other], ..Body::default() }));
    let want = Rule::Item { section: SEC_SYSTEM, index: 0, reject: Reject::new(codes::SYSTEM_TX_MISMATCH) };
    assert_eq!(invalid_of(got), Invalid::Block(want));
}

#[test]
fn section_5s_tdh_apply_rules_in_blocks() {
    // `vectors.json` "5" `tdhApplyRules`, each case as a block on rule
    // version 1's clock (30-second slots) from T0, after a block that
    // applies day N0 at 02:00 when the case's `tdhCycleCurrent` is N0.
    // A case whose time is not a slot start (01:59:59.999) runs at the slot
    // before it, 01:59:30, written from 5.3's text: still before 02:00.
    // Code 0 is a valid block; 0x0412 an invalid one, from the section's
    // one-day rule.
    use crate::spec_vectors::vectors;
    let v = vectors();
    let cases = v["5"]["tdhApplyRules"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let v1 = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let mut c = Chain::new(v1.clone());
        let at = |ms: u64| (ms - T0) / 30_000;
        if case["tdhCycleCurrent"].as_u64().unwrap() == u64::from(N0) {
            let first = tdh_day_of(&mut c, N0);
            let b = c.build(at(T0 + 7_200_000), Body { system: vec![first.system_item()], ..Body::default() });
            c.apply(&b);
        }
        let days: Vec<u32> = case["cycleDays"].as_array().unwrap().iter().map(|d| d.as_u64().unwrap() as u32).collect();
        let system = days.iter().map(|d| tdh_day_of(&mut c, *d).system_item()).collect();
        let got = c.run_draft(&c.draft(at(case["blockTimeMs"].as_u64().unwrap()), Body { system, ..Body::default() }));
        match case["code"].as_str().unwrap() {
            "0x0000" => assert!(matches!(got, Verdict::Valid(_)), "{name}: {got:?}"),
            "0x0412" => match invalid_of(got) {
                Invalid::System { reject, .. } => assert_eq!(reject.code, codes::TDH_APPLY_INVALID, "{name}"),
                other => panic!("{name}: {other:?}"),
            },
            other => panic!("{name}: a code the test does not know, {other}"),
        }
    }
}

#[test]
fn section_2s_history_and_export_roots() {
    // 2.6 on blocks 1 to 3 of `vectors.json` "2": txHistoryAcc over the
    // three blocks' leaves, kept beside the state as a frontier; and
    // tdhExportAcc before any day is applied, the empty list's root.
    use crate::spec_vectors::{b32, bytes, vectors};
    let v = vectors();
    let s2 = &v["2"];
    let mut acc = end::history_acc();
    for name in ["block1", "block2", "block3"] {
        let b = &s2[name];
        let f = &b["stateCommitmentFields"];
        let txs = b["sectionRoots"].get("6").map_or(empty_section_root(), b32);
        acc.push(end::history_leaf(
            f["height"].as_u64().unwrap(),
            f["nativeTime"].as_u64().unwrap(),
            &keccak256(&bytes(&b["contextCe"])),
            &txs,
            b["results"].as_array().unwrap().len() as u32,
        ));
        assert_eq!(acc.root(), b32(&f["txHistoryAcc"]), "{name}");
        assert_eq!(daily::export_acc().root(), b32(&f["tdhExportAcc"]), "{name}");
    }
}

#[test]
fn a_rule_sets_fee_resources_are_section_6s() {
    // 3.2's feeResource keys of rule version 1, as section 6 takes them.
    assert_eq!(fee_rules_of(&Rules::v1(NID)).unwrap(), FeeRules::v1());
    let mut r = Rules::v1(NID);
    r.fee_resources[1].1.change_denominator = 0;
    assert!(fee_rules_of(&r).is_err(), "a rule set that breaks 3.2 stops");
}

// ------------------------------------------------------- transactions

const ONE: u128 = 1_000_000_000_000_000_000;

fn wallet(i: u8) -> Wallet {
    Wallet::from_seed(&[b'w', i])
}

impl Chain {
    /// Wallet 1's address account holding 100 $fake6529, in the anchor's
    /// state. Rule version 1 runs address accounts and BALANCE_TRANSFER
    /// alone (1.3).
    fn funded() -> Chain {
        let mut c = Chain::logs();
        money::credit(
            &mut c.state,
            HolderKind::Address,
            &address_word(&wallet(1).address()),
            &asset_fake6529(),
            100 * ONE,
        )
        .unwrap();
        c
    }
}

/// A BALANCE_TRANSFER of `amount` from `from`'s address account to the
/// address `to`, at nonce `nonce`, valid from slot `slot`'s start for a
/// minute, with a tip.
fn pay(from: &Wallet, to: [u8; 20], amount: u128, nonce: u64, slot: u64) -> Vec<u8> {
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: asset_fake6529(),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&to),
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

/// Wallet 1 pays wallet 3 one $fake6529 at `nonce`.
fn pay_w3(nonce: u64, slot: u64) -> Vec<u8> {
    pay(&wallet(1), wallet(3).address(), ONE, nonce, slot)
}

fn address_balance(c: &Chain, w: &Wallet) -> u128 {
    money::balance(&c.state, HolderKind::Address, &address_word(&w.address()), &asset_fake6529()).unwrap()
}

fn balance(c: &Chain, kind: HolderKind, holder: &B32) -> u128 {
    money::balance(&c.state, kind, holder, &asset_fake6529()).unwrap()
}

#[test]
fn transactions_run_in_order_and_pay_as_section_6_says() {
    // 5.1 step 4 and 6.3-6.4: two transfers of wallet 1's address
    // account, each at its position; their results, the credit to wallet
    // 3's address at once, base fees in FEE_POOL, tips in the proposer
    // key's bucket, and field 13's use: TXS's bytes and the RU charged.
    let mut c = Chain::funded();
    let txs = vec![pay_w3(0, 1), pay_w3(1, 1)];
    let bytes: u64 = txs.iter().map(|t| t.len() as u64).sum();
    let b = c.build(1, Body { txs, ..Body::default() });
    let p = c.proposer(1);
    let a = c.apply(&b);
    assert_eq!(a.results.len(), 2);
    assert!(a.results.iter().all(|r| r.code == 0 && r.fee_paid > 0 && r.ru_used > 0), "{:?}", a.results);
    let paid: u128 = a.results.iter().map(|r| r.fee_paid).sum();
    assert_eq!(address_balance(&c, &wallet(3)), 2 * ONE);
    assert_eq!(address_balance(&c, &wallet(1)), 98 * ONE - paid);
    let tips = balance(&c, HolderKind::FeeAccrual, &money::key_bucket(&p.account, &p.key_id));
    let pool = balance(&c, HolderKind::System, &fees::fee_pool());
    assert!(tips > 0);
    assert_eq!(pool + tips, paid, "base fees to FEE_POOL, tips to the proposer key");
    let ru: u64 = a.results.iter().map(|r| r.ru_used).sum();
    assert_eq!((a.field13[0].used, a.field13[1].used), (bytes, ru));
    assert_eq!(a.results_root, results_root(&a.results));
}

#[test]
fn a_list_in_txs_reads_the_days_roster_list() {
    // Champion key creation's CHAMPION_LIST in a block's TXS: its handler's
    // check 4 reads the sender's entry from day N0 + 1's roster list, the one
    // the block's sections read. The list by the holder of entry 2 runs,
    // and writes ChampionListLast for window 0 and day N0 + 1 with entry 2's
    // bit in ceil(keys / 8) bytes. With no roster lists there the read
    // would stop the block.
    let index = 2u32;
    let (mut c, w) = Chain::listing(index);
    let n = c.list(N0 + 1).len();
    let b = c.build(4, Body { txs: vec![list_tx(&w, index, 4)], ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(a.results.len(), 1);
    assert_eq!(a.results[0].code, 0, "{:?}", a.results);
    let mut sent = vec![0u8; n.div_ceil(8)];
    sent[(index / 8) as usize] |= 1 << (index % 8);
    let lk = keys::champion_list_last(&LIST_CHAMPION);
    let last = typed::get::<typed::ChampionListLast, _>(&c.state, &lk).unwrap();
    assert_eq!(last, typed::ChampionListLast { window: 0, day: N0 + 1, sent });
}

#[test]
fn the_fee_market_steps_by_the_gap_since_the_parent() {
    // 6.2 at the end of the block: T = min(targetPerSlot x gap,
    // maxPerBlock), the gap counted from the parent's slot. From a bytes
    // base fee above its floor, one transfer at slot 1 (gap 1) and at slot
    // 2 (gap 2) after the anchor pay the same base fee and leave the next
    // block different ones, each 6.2's step for its gap.
    let r = rules();
    let id = r.fee_resources[0].0;
    let res = fee_rules_of(&r).unwrap().resources()[0].1;
    let b0 = 10 * res.min_base_fee;
    let mut next = Vec::new();
    for gap in [1u64, 2] {
        let mut c = Chain::funded();
        typed::put(&mut c.state, &keys::fee_market(id), &FeeMarket { base_fee: b0 }).unwrap();
        let b = c.build(gap, Body { txs: vec![pay_w3(0, gap)], ..Body::default() });
        let a = c.apply(&b);
        assert_eq!(a.field13[0].base_fee, b0, "the base fee the parent left");
        let after = typed::get::<FeeMarket, _>(&c.state, &keys::fee_market(id)).unwrap().base_fee;
        assert_eq!(after, res.next_base_fee(id, b0, a.field13[0].used, gap).unwrap(), "gap {gap}");
        next.push(after);
    }
    assert_ne!(next[0], next[1]);
}

/// The logs' clock with rule versions 2, 3 and 4 from N0 + 1 to N0 + 3,
/// as `backup_chain` has them, then rule version 5's entry from N0 + 4
/// (slot 16) as this release builds it (`rule_entry`), its fee floors 100
/// times lower (P61 3.2), with wallet 1's address account holding 100
/// $fake6529.
fn floors_chain() -> Chain {
    use chain_tx::schedule::{rule_entry, rule_v5_fee_params};
    let e =
        |version: u32, day: u64, params: Vec<(u16, Vec<u8>)>| Entry::new(version, params, 4 * day, T0 + day * DAY_MS);
    let v3 = vec![(0x0404, vec![0, 1]), (0x040C, vec![0, 0]), (0x090C, vec![0, 1])];
    let v4 = vec![(0x0105, 15_000u32.to_be_bytes().to_vec())];
    let to4 = vec![e(2, 1, vec![]), e(3, 2, v3), e(4, 3, v4)];
    let v5 = rule_entry(&sched(to4.clone()), 5, Some(N0 + 4)).unwrap();
    assert_eq!((v5.activation_slot, v5.activation_time_ms), (16, T0 + 4 * DAY_MS));
    assert!(rule_v5_fee_params().iter().all(|p| v5.params.contains(p)), "rule version 5's entry carries the floors");
    let mut c = Chain::new(sched([to4, vec![v5]].concat()));
    money::credit(&mut c.state, HolderKind::Address, &address_word(&wallet(1).address()), &asset_fake6529(), 100 * ONE)
        .unwrap();
    c
}

/// FEE_POOL's balance: the base fees paid so far (6.4).
fn fee_pool(c: &Chain) -> u128 {
    balance(c, HolderKind::System, &fees::fee_pool())
}

#[test]
fn rule_version_5s_fee_floors_price_its_blocks() {
    // P61 3.2 and 6.2. Under rule version 4 a block pays rule version 1's
    // floors: with FeeMarket planted below them, a transfer at slot 14
    // pays them, and its block leaves FeeMarket at them. Rule version 5's
    // first block, at slot 16, still pays FeeMarket as the parent left it,
    // the old floors: a lower floor lowers no fee by itself. Each block
    // below its target then lowers the fee by an eighth at most, and below
    // the old floor, down to the new one; from the old floors, 35 empty
    // blocks reach the new floors and 34 don't. A block whose FeeMarket is
    // below the floor pays the floor, under rule version 5 the new one: a
    // transfer at slot 18 pays 1.6e12 a byte and 1.6e10 an RU, 100 times
    // less than at slot 14. Must fail: rule version 5 pricing a block at
    // the old floors, or at the new ones from its first block.
    use chain_tx::rules::RULE_V5_FEE_RESOURCES;
    let mut c = floors_chain();
    let (v4, v5) = (c.sched.rules_at(14).unwrap().clone(), c.sched.rules_at(16).unwrap().clone());
    assert_eq!((v4.version, v5.version), (4, 5));
    let old: Vec<u128> = v4.fee_resources.iter().map(|(_, r)| r.min_base_fee).collect();
    let new: Vec<u128> = v5.fee_resources.iter().map(|(_, r)| r.min_base_fee).collect();
    assert_eq!(old, [160_000_000_000_000, 1_600_000_000_000]);
    assert_eq!(v5.fee_resources, RULE_V5_FEE_RESOURCES);
    assert_eq!(new, [1_600_000_000_000, 16_000_000_000]);
    let market = |c: &Chain| -> Vec<u128> {
        v5.fee_resources
            .iter()
            .map(|(id, _)| typed::get::<FeeMarket, _>(&c.state, &keys::fee_market(*id)).unwrap().base_fee)
            .collect()
    };
    let plant_low = |c: &mut Chain| {
        for (id, _) in &v5.fee_resources {
            typed::put(&mut c.state, &keys::fee_market(*id), &FeeMarket { base_fee: 1 }).unwrap();
        }
    };
    // The base fees a block's one transaction paid, by FEE_POOL's balance,
    // and what its bytes and RU give at `fees`.
    let paid_at = |a: &Applied, tx: &[u8], fees: &[u128]| {
        assert_eq!(a.results[0].code, 0, "{:?}", a.results);
        tx.len() as u128 * fees[0] + u128::from(a.results[0].ru_used) * fees[1]
    };
    c.apply(&c.build(1, Body::default()));

    // Rule version 4, slot 14: the old floors.
    plant_low(&mut c);
    let tx = pay_w3(0, 14);
    let pool = fee_pool(&c);
    let a14 = c.apply(&c.build(14, Body { txs: vec![tx.clone()], ..Body::default() }));
    assert_eq!(a14.field13.iter().map(|r| r.base_fee).collect::<Vec<_>>(), old);
    assert_eq!(fee_pool(&c) - pool, paid_at(&a14, &tx, &old));
    assert_eq!(market(&c), old, "below its target, a block under rule version 4 stays at the old floors");

    // Rule version 5's first block, slot 16 (a gap of 2), then slot 17:
    // the old fees, falling by an eighth a block.
    let fr5 = fee_rules_of(&v5).unwrap();
    let mut b = old.clone();
    for (slot, gap) in [(16u64, 2u64), (17, 1)] {
        let a = c.apply(&c.build(slot, Body::default()));
        assert_eq!(a.field13.iter().map(|r| r.base_fee).collect::<Vec<_>>(), b, "slot {slot}");
        for (i, (id, res)) in fr5.resources().iter().enumerate() {
            let next = res.next_base_fee(*id, b[i], 0, gap).unwrap();
            assert_eq!(next, b[i] - b[i] / 8);
            b[i] = next;
        }
        assert_eq!(market(&c), b, "slot {slot}");
    }
    assert!(b.iter().zip(&old).all(|(x, o)| x < o), "below the old floors");
    // 35 empty blocks from the old floors reach the new ones, 34 don't.
    for (i, (id, res)) in fr5.resources().iter().enumerate() {
        let steps = std::iter::successors(Some(old[i]), |x| Some(res.next_base_fee(*id, *x, 0, 1).unwrap()));
        let reached = steps.take(40).position(|x| x == new[i]);
        assert_eq!(reached, Some(35), "resource {id}");
    }

    // Slot 18, FeeMarket below the floor: the new floors, 100 times less.
    plant_low(&mut c);
    let tx = pay_w3(1, 18);
    let pool = fee_pool(&c);
    let a18 = c.apply(&c.build(18, Body { txs: vec![tx.clone()], ..Body::default() }));
    assert_eq!(a18.field13.iter().map(|r| r.base_fee).collect::<Vec<_>>(), new);
    assert_eq!(fee_pool(&c) - pool, paid_at(&a18, &tx, &new));
    assert_eq!(market(&c), new, "and the next block's FeeMarket");
}

#[test]
fn each_transaction_is_admitted_at_its_position() {
    // 1.5 steps 8 and 9 run against the state so far: wallet 1's nonce 1
    // before its nonce 0 is not admissible, so the block is invalid; after
    // a block with nonce 0, nonce 1 alone is.
    let mut c = Chain::funded();
    let got = c.run_draft(&c.draft(1, Body { txs: vec![pay_w3(1, 1), pay_w3(0, 1)], ..Body::default() }));
    assert!(matches!(invalid_of(got), Invalid::Tx { item: 0, .. }));
    let b1 = c.build(1, Body { txs: vec![pay_w3(0, 1)], ..Body::default() });
    c.apply(&b1);
    let b2 = c.build(2, Body { txs: vec![pay_w3(1, 2)], ..Body::default() });
    assert_eq!(c.apply(&b2).results[0].code, 0);
}

#[test]
fn a_tip_goes_to_the_key_the_naming_after_auth_names() {
    // 7.3's one reading after FAULTS holds for TXS's tips: with the
    // proposer's keys dropped by the block's AUTH, its tip joins FEE_POOL
    // (`awards::credit_tip` for no account); without, its bucket has it.
    let p = Chain::logs().proposer(1);
    let bucket = money::key_bucket(&p.account, &p.key_id);
    for drop in [false, true] {
        let mut c = Chain::funded();
        let auth = if drop { vec![authorization(&holder_of(&p), 2, &[])] } else { vec![] };
        let b = c.build(1, Body { auth, txs: vec![pay_w3(0, 1)], ..Body::default() });
        let a = c.apply(&b);
        let tips = balance(&c, HolderKind::FeeAccrual, &bucket);
        let pool = balance(&c, HolderKind::System, &fees::fee_pool());
        assert_eq!(tips + pool, a.results[0].fee_paid);
        assert_eq!(tips == 0, drop, "drop {drop}: tips {tips}");
    }
}

#[test]
fn a_key_its_own_blocks_faults_bar_earns_no_tip() {
    // 5.1 step 3: the naming is read after FAULTS, not between AUTH and
    // FAULTS. Under faultExclusionFrom 2 (option (c), a valid rule value)
    // a proven fault bars its key: its KeyAuth turns BARRED, and the namer
    // reads only NAMED. Block 2's FAULTS proves its own proposer key's
    // double vote of slot 1, which bars the key, so the block's tip joins
    // FEE_POOL as with no naming; without the item the key's bucket has
    // it. A naming read before FAULTS would still name the key.
    // systemWorkBps rises until the schedule check takes the rule set.
    let mut r = rules();
    r.fault_exclusion_from = 2;
    let ok = |r: &Rules| Schedule::new(vec![Entry::new(1, r.params(), 0, T0)], NID).check().is_empty();
    while !ok(&r) {
        assert!(r.system_work_bps < 10_000, "no systemWorkBps passes");
        r.system_work_bps += 100;
    }
    for fault in [false, true] {
        let mut c = Chain::new(Schedule::new(vec![Entry::new(1, r.params(), 0, T0)], NID));
        money::credit(
            &mut c.state,
            HolderKind::Address,
            &address_word(&wallet(1).address()),
            &asset_fake6529(),
            100 * ONE,
        )
        .unwrap();
        let b1 = c.build(1, Body::default());
        c.apply(&b1);
        let p = c.proposer(2);
        let list = c.list(N0).to_vec();
        let i = list.iter().position(|e| e.key_id == p.key_id).unwrap();
        let faults = if fault { vec![double_vote(i as u32, &list[i], list.len())] } else { vec![] };
        let b = c.build(2, Body { faults, txs: vec![pay_w3(0, 2)], ..Body::default() });
        let a = c.apply(&b);
        assert_eq!(a.faults.faults().len(), usize::from(fault));
        let bucket = money::key_bucket(&p.account, &p.key_id);
        let tips = balance(&c, HolderKind::FeeAccrual, &bucket);
        let pool = balance(&c, HolderKind::System, &fees::fee_pool());
        assert_eq!(tips + pool, a.results[0].fee_paid, "fault {fault}");
        assert_eq!(tips == 0, fault, "fault {fault}: tips {tips}");
    }
}

/// The logs' chain with an empty block in each slot from 1 to `to`.
fn empty_blocks_to(to: u64) -> Chain {
    let mut c = Chain::logs();
    for slot in 1..=to {
        let b = c.build(slot, Body::default());
        c.apply(&b);
    }
    c
}

#[test]
fn a_transaction_spends_what_the_blocks_system_work_released() {
    // 5.1's order: system work before TXS. On the logs' clock, day N0 +
    // 1's settle starts at slot 10 (12:00 of N0 + 2) and runs whole in
    // that block's system work, and its releases are the first: each goes
    // to the validator's address account (7.5). A validator's transfer in
    // that block spends its release, and the block is valid. At slot 9,
    // before the settle, the same address holds nothing, so the same
    // transfer cannot reserve its fee: that block is invalid (6.3).
    let mut probe = empty_blocks_to(9);
    let b10 = probe.build(10, Body::default());
    probe.apply(&b10);
    let (i, released) = (0..6u8)
        .map(|i| (i, address_balance(&probe, &validator(i))))
        .find(|(_, x)| *x > 0)
        .expect("a release at slot 10");
    let v = validator(i);
    let to = wallet(3).address();

    let mut c = empty_blocks_to(8);
    assert_eq!(address_balance(&c, &v), 0);
    let before = c.run_draft(&c.draft(9, Body { txs: vec![pay(&v, to, ONE, 0, 9)], ..Body::default() }));
    assert!(matches!(invalid_of(before), Invalid::Tx { item: 0, .. }), "no release yet");
    let b9 = c.build(9, Body::default());
    c.apply(&b9);
    let b = c.build(10, Body { txs: vec![pay(&v, to, ONE, 0, 10)], ..Body::default() });
    let a = c.apply(&b);
    assert!(a.system.settle.started.is_some());
    assert_eq!(a.results[0].code, 0, "{:?}", a.results);
    assert_eq!(address_balance(&c, &v), released - ONE - a.results[0].fee_paid);
    assert_eq!(address_balance(&c, &wallet(3)), ONE);
}

// ------------------------------------------------- the VOTES section's view

/// `with_votes_view` on the chain's head for a block at `slot` with no
/// SYSTEM items: what `votes::apply` gives on that view for `items`.
fn votes_in_view(c: &Chain, slot: u64, items: &[VoteItem]) -> Result<VotesRan, Refused> {
    let step = slot_step(&c.parent(), slot, &c.inputs()).unwrap();
    with_votes_view(&c.parent(), &step, &[], &c.inputs(), |view, cx| {
        let rules = cx.sched.rules_at(cx.slot).unwrap();
        votes::apply(&mut Overlay::new(view), cx, items, &mut Renewals::for_block(rules)).unwrap()
    })
    .unwrap()
    .unwrap()
}

#[test]
fn the_votes_view_is_the_one_the_blocks_votes_run_on() {
    // with_votes_view gives the state and context `run` gives VOTES (5.1
    // steps 1 to 3): the votes a block at slot 2 runs come out of the view
    // the same, first inclusions and weights alike, and the view leaves
    // the step and the chain as they were.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let vote = c.vote(1, 0, b1.root());
    let before = c.state.copy_full();
    let viewed = votes_in_view(&c, 2, std::slice::from_ref(&vote)).unwrap();
    assert!(!viewed.first.is_empty());
    assert_eq!(c.state, before);
    let a = c.apply(&c.build(2, Body { votes: vec![vote], ..Body::default() }));
    assert_eq!(viewed, a.votes);
}

#[test]
fn the_votes_view_holds_the_blocks_system_work() {
    // VOTES reads the state after the block's system work (5.1): on the
    // logs' clock day N0 + 1's settle starts in slot 10's system work
    // (12:00 of N0 + 2), so the view's SettleCursor holds that day's start,
    // which check 2 reads, while the parent's state after the slot step
    // alone does not. A vote of slot 9 runs in the view as in the block.
    let mut c = Chain::logs();
    for slot in 1..=9 {
        let b = c.build(slot, Body::default());
        c.apply(&b);
    }
    let step = slot_step(&c.parent(), 10, &c.inputs()).unwrap();
    let viewed = with_votes_view(&c.parent(), &step, &[], &c.inputs(), |view, _| awards::cursor(view).unwrap())
        .unwrap()
        .unwrap();
    let mut after_step = Overlay::new(&c.state);
    after_step.absorb(step.0.diff.clone());
    let before = awards::cursor(&after_step).unwrap();
    let rules = c.sched.rules_at(10).unwrap();
    let closed = |r: &SettleCursorRecord| {
        chain_econ::daily::SettleCursor::from(r.clone()).day_closed(N0 + 1, rules.issuance_start_day)
    };
    assert!(!closed(&before), "{before:?}");
    assert!(closed(&viewed), "{viewed:?}");

    let vote = c.vote(9, 0, c.root);
    let in_view = votes_in_view(&c, 10, std::slice::from_ref(&vote)).unwrap();
    let a = c.apply(&c.build(10, Body { votes: vec![vote], ..Body::default() }));
    assert!(a.system.settle.started.is_some());
    assert_eq!(in_view, a.votes);
}

#[test]
fn the_votes_view_refuses_what_the_block_refuses_and_stops_on_another_parent() {
    // A SYSTEM item the block would refuse is the view's refusal, the same
    // one: day N0 + 1's TDH at slot 2, before that day has ended (5.3). A
    // step of another parent stops.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    let step = slot_step(&c.parent(), 1, &c.inputs()).unwrap();
    c.apply(&b1);
    let on_other = with_votes_view(&c.parent(), &step, &[], &c.inputs(), |_, _| ());
    assert!(matches!(on_other, Err(ExecError::Invariant(_))));
    let item = tdh_day_of(&mut c, N0 + 1).system_item();
    let step = slot_step(&c.parent(), 2, &c.inputs()).unwrap();
    let early = with_votes_view(&c.parent(), &step, std::slice::from_ref(&item), &c.inputs(), |_, _| ()).unwrap();
    let built = c.run_draft(&c.draft(2, Body { system: vec![item], ..Body::default() }));
    let why = invalid_of(built);
    assert!(matches!(why, Invalid::System { .. }), "{why:?}");
    assert_eq!(early, Err(why));
}

#[test]
fn the_faults_view_holds_the_blocks_votes() {
    // with_faults_view runs the block's VOTES and AUTH before it lends the
    // overlay (5.1 step 3, FAULTS after AUTH): slot 1's vote has set its
    // members' Participation bits there, which the votes view doesn't
    // hold yet, as the block sets them. What the closure writes stays in
    // the view, and the chain is as it was.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let vote = c.vote(1, 0, b1.root());
    let step = slot_step(&c.parent(), 2, &c.inputs()).unwrap();
    let pk = keys::participation(c.sched.epoch(1).unwrap());
    let held = with_votes_view(&c.parent(), &step, &[], &c.inputs(), |v, _| records::exists(v, &pk).unwrap());
    assert_eq!(held.unwrap(), Ok(false));
    let before = c.state.copy_full();
    let bits = with_faults_view(&c.parent(), &step, &[], std::slice::from_ref(&vote), &[], &c.inputs(), |s, _| {
        let bits = typed::get::<Participation, _>(&*s, &pk).unwrap().bits;
        s.delete(&pk).unwrap();
        bits
    })
    .unwrap()
    .unwrap();
    assert_eq!(c.state, before);
    c.apply(&c.build(2, Body { votes: vec![vote], ..Body::default() }));
    assert_eq!(bits, typed::get::<Participation, _>(&c.state, &pk).unwrap().bits);
}

#[test]
fn the_faults_view_runs_votes_before_auth_as_the_block_does() {
    // 5.1 step 3 runs VOTES, then AUTH, on one renewal meter. With a VOTES
    // item and an AUTH item both refused, the block's verdict is VOTES'
    // refusal, and so is the view's; AUTH's refusal alone is AUTH's. A view
    // that ran AUTH first would give AUTH's refusal where the block gives
    // VOTES'.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let mut bad_vote = c.vote(1, 0, b1.root());
    bad_vote.signature[40] ^= 1;
    // An authorization not above the account's authVersion (1, the
    // anchor's): 8.1 check 7.
    let stale = authorization(&validator(1), 1, &[]);
    let auth_bytes = vec![chain_tx::consensus::encode_auth_item(&stale).unwrap()];
    let step = slot_step(&c.parent(), 2, &c.inputs()).unwrap();
    let view = |votes: &[VoteItem], auth: &[Vec<u8>]| {
        with_faults_view(&c.parent(), &step, &[], votes, auth, &c.inputs(), |_, _| ()).unwrap()
    };
    let both =
        c.run_draft(&c.draft(2, Body { votes: vec![bad_vote.clone()], auth: vec![stale.clone()], ..Body::default() }));
    let why = invalid_of(both);
    assert!(matches!(why, Invalid::Votes(_)), "the block: VOTES first, {why:?}");
    assert_eq!(view(std::slice::from_ref(&bad_vote), &auth_bytes), Err(why));
    let auth_alone = invalid_of(c.run_draft(&c.draft(2, Body { auth: vec![stale], ..Body::default() })));
    assert!(matches!(auth_alone, Invalid::Auth(_)), "{auth_alone:?}");
    assert_eq!(view(&[], &auth_bytes), Err(auth_alone));
}

#[test]
fn the_faults_view_refuses_what_the_block_refuses() {
    // A VOTES item the block refuses, its signature's key sum off, is the
    // view's refusal, the same one; an AUTH item that doesn't decode is
    // the container rule's, before VOTES runs.
    let mut c = Chain::logs();
    let b1 = c.build(1, Body::default());
    c.apply(&b1);
    let mut bad = c.vote(1, 0, b1.root());
    bad.signature[40] ^= 1;
    let step = slot_step(&c.parent(), 2, &c.inputs()).unwrap();
    let got = with_faults_view(&c.parent(), &step, &[], std::slice::from_ref(&bad), &[], &c.inputs(), |_, _| ());
    let built = c.run_draft(&c.draft(2, Body { votes: vec![bad.clone()], ..Body::default() }));
    let why = invalid_of(built);
    assert!(matches!(why, Invalid::Votes(_)), "{why:?}");
    assert_eq!(got.unwrap(), Err(why));
    let junk = with_faults_view(&c.parent(), &step, &[], &[bad], &[vec![0, 1, 2]], &c.inputs(), |_, _| ());
    assert!(matches!(junk, Ok(Err(Invalid::Block(Rule::Item { section: SEC_AUTH, index: 0, .. })))), "{junk:?}");
}

// ------------------- rc.18's core: the start check's domain and seats, AUTH's kinds

/// Validator 0's daily grant join (kind 2) at authVersion 2 of its own two
/// keys, its grant and proofs in the test chain's registry domain, and its
/// rejoin (kind 3) on `day` by its first key, as a block's AUTH section
/// carries them.
fn join_items(day: u32) -> Vec<Vec<u8>> {
    use chain_tx::consensus::{encode_grant_item, encode_rejoin_item, rejoin_digest, GrantAuthorization, Rejoin};
    let w = validator(0);
    let (k0, k1) = ([0x10; 48], [0x11; 48]);
    let g = GrantAuthorization::of(&grant(&w, 2, &[k0, k1])).unwrap();
    let account = address_word(&w.address());
    let signature = sign(&rejoin_digest(&NID, &account, day), &[(&k0, 1)]);
    let rejoin = Rejoin { account, key_id: validator_key_id(&k0), day, signature };
    vec![encode_grant_item(&g).unwrap(), encode_rejoin_item(&rejoin)]
}

/// `c`'s draft at `slot` whose AUTH section holds `items` alone, signed.
fn with_auth_items(c: &Chain, slot: u64, items: Vec<Vec<u8>>) -> Owned {
    c.draft(slot, Body::default()).with(|b| {
        b.block.body.sections.push(Section { id: SEC_AUTH, items });
    })
}

/// The logs' clock with rule version 2's entry from slot 4, day N0 + 1,
/// on $fake6529: the join rules run from there.
fn join_rules() -> Schedule {
    sched(vec![Entry::new(chain_tx::rules::JOIN_RULE_VERSION, vec![], 4, T0 + DAY_MS)])
}

#[test]
fn auth_kinds_2_and_3_are_refused_under_rule_version_1() {
    // 8.1: kinds 2 and 3 decode only while the join rules run, rule
    // version 2 or more on $fake6529. Under rule version 1 each is 2.4's
    // container rule, 0x2C10 AUTH_KIND, at its place, before any check: as
    // rc.16 refused them.
    let mut c = Chain::logs();
    c.apply(&c.build(1, Body::default()));
    for (i, item) in join_items(N0).into_iter().enumerate() {
        let why = invalid_of(c.run_draft(&with_auth_items(&c, 2, vec![item])));
        let want = Rule::Item { section: SEC_AUTH, index: 0, reject: Reject::new(codes::AUTH_KIND) };
        assert_eq!(why, Invalid::Block(want), "kind {}", i + 2);
    }
}

#[test]
fn auth_kinds_2_and_3_reach_their_checks_under_the_join_rules() {
    // From rule version 2's first slot the section reads kinds 2 and 3
    // (`decode_auth_item_under` under the block's rules), and AUTH runs
    // each (`auth::apply_items`). With no TDH day applied the grant join
    // passes its signature and proofs, in the start check's domain, and
    // fails check 9 (0x2C16 AUTH_NO_TDH); the rejoin passes its day and key
    // and is not due, its account still a candidate (0x2C1F, field 1). The
    // proposer's faults view gives each the block's refusal.
    let mut c = Chain::new(join_rules());
    c.apply(&c.build(1, Body::default()));
    c.apply(&c.build(5, Body::default()));
    let want = [codes::AUTH_NO_TDH, codes::REJOIN_NOT_DUE];
    for (item, code) in join_items(N0 + 1).into_iter().zip(want) {
        let why = invalid_of(c.run_draft(&with_auth_items(&c, 6, vec![item.clone()])));
        let Invalid::Auth(r) = why else { panic!("{code:#06x}: {why:?}") };
        assert_eq!((r.item, r.reject.code), (0, code), "{:?}", r.reject);
        let step = slot_step(&c.parent(), 6, &c.inputs()).unwrap();
        let view = with_faults_view(&c.parent(), &step, &[], &[], &[item], &c.inputs(), |_, _| ()).unwrap();
        assert_eq!(view, Err(why));
    }
}

#[test]
fn a_grant_join_applies_and_the_faults_view_takes_it() {
    // B: with TDH day N0 applied, each genesis wallet holding TDH, validator
    // 0's grant join at authVersion 2 applies from rule version 2's first
    // slot: the account's ValidatorAuth takes the grant's version and
    // AuthSource the grant's join. The proposer's faults view runs it as
    // the block does.
    let mut c = Chain::new(join_rules());
    let day = tdh_day_with(&mut c, N0, tdh_lists_of(&validator_wallets(), 100));
    c.apply(&c.build(1, Body { system: vec![day.system_item()], ..Body::default() }));
    c.apply(&c.build(5, Body::default()));
    let grant = join_items(N0 + 1).swap_remove(0);
    let step = slot_step(&c.parent(), 6, &c.inputs()).unwrap();
    let view = with_faults_view(&c.parent(), &step, &[], &[], std::slice::from_ref(&grant), &c.inputs(), |_, _| ());
    assert_eq!(view.unwrap(), Ok(()));
    let draft = with_auth_items(&c, 6, vec![grant]);
    let ran = verdict(c.run_draft(&draft));
    let a = c.apply(&draft.with(|b| {
        let h = b.header();
        (h.state_commitment, h.results_root, h.resources) = (ran.commitment.hash(), ran.results_root, ran.field13);
    }));
    let account = address_word(&validator(0).address());
    assert_eq!(a.auth.iter().map(|x| x.account).collect::<Vec<_>>(), [account]);
    let va = typed::get::<ValidatorAuth, _>(&c.state, &keys::validator_auth(&account)).unwrap();
    assert_eq!(va.auth_version, 2);
    let source = typed::AuthSource::read(&c.state, &account).unwrap().expect("a join's AuthSource");
    assert_eq!((source.source, source.auth_version), (typed::AuthSource::GRANT, 2));
}

#[test]
fn rule_version_12s_activation_reads_every_listed_wallet_once_in_a_gap() {
    // The fence's activation (P61 "Identity validator seat: rule version
    // 12"): at the first slot whose rule set runs the validator seat, slot
    // 4 inside the gap to slot 5, before its fix, it reads the list's
    // length and writes the cursor; its work joins the block's
    // slot-processing work. The next block whose slot processing runs no
    // fix, and that is not the block before one, takes one chunk outside
    // the budget: the cursor and RosterScan, the six
    // genesis accounts' entries and their wallets' records read, none
    // written, since none has rules of its own, and the cursor deleted.
    // No rule set before it runs either.
    let seat = join_rules().map_rule_sets(|r| match r.version >= chain_tx::rules::JOIN_RULE_VERSION {
        true => r.clone().into_control_preview(0).with_seat(),
        false => r.clone(),
    });
    let mut c = Chain::new(seat);
    let a1 = c.apply(&c.build(1, Body::default()));
    assert_eq!(a1.slot.fences, None);
    let a5 = c.apply(&c.build(5, Body::default()));
    let f = a5.slot.fences.expect("the activation ran at one of the block's slots");
    assert_eq!((f.slot, f.read, f.written), (4, 1, 1), "RosterScan read, the cursor written");
    assert!(f.work > 0);
    let refs = a5.slot.seat_refs.map_or(0, |r| r.work);
    let fixes: u64 = a5.fixes.iter().map(|f| f.work).sum();
    assert_eq!(a5.slot_work, fixes + refs + f.work);
    let (mut chunks, mut slot) = (vec![a5.system.fences], 5);
    while records::exists(&c.state, &keys::fence_scan()).unwrap() {
        slot += 1;
        assert!(slot <= 9, "the chunk ran within four blocks");
        chunks.push(c.apply(&c.build(slot, Body::default())).system.fences);
    }
    chunks.retain(|f| *f != (0, 0));
    assert_eq!(chunks, [(14, 1)], "one chunk: two, six entries and six records read; the cursor deleted");
    let mut old = Chain::new(join_rules());
    old.apply(&old.build(1, Body::default()));
    assert_eq!(old.apply(&old.build(5, Body::default())).slot.fences, None, "rule version 11's");
}

#[test]
fn rule_version_2s_activation_writes_the_start_checks_seats() {
    // C: slot processing takes the start check's genesis seats (8.1). At
    // the first slot of rule version 2, slot 4 inside the gap to slot 5,
    // the activation reads each of the six genesis accounts and writes
    // AuthSource for each still at T0; its work joins the fixes' in the
    // block's slot-processing work (`SlotRan::work`, 8.3). Under rule
    // version 1 there is none.
    let mut c = Chain::new(join_rules());
    let a1 = c.apply(&c.build(1, Body::default()));
    assert_eq!(a1.slot.seat_refs, None);
    let a5 = c.apply(&c.build(5, Body::default()));
    let refs = a5.slot.seat_refs.expect("the activation ran at one of the block's slots");
    assert_eq!((refs.slot, refs.read, refs.written), (4, 6, 6));
    assert!(refs.work > 0);
    let fixes: u64 = a5.fixes.iter().map(|f| f.work).sum();
    assert_eq!(a5.slot_work, fixes + refs.work);
    let seats = c.start.seats.seats();
    assert_eq!(seats.len(), 6);
    for (account, _, auth_version) in seats {
        assert_eq!(*auth_version, 1, "the roster file's authVersion");
        let k = keys::auth_source(account);
        assert!(records::exists(&c.state, &k).unwrap(), "AuthSource of a genesis account");
    }
}

#[test]
fn a_kind_1_is_checked_in_the_chains_registry_domain() {
    // E: from rc.18 a kind 1's check 4 runs under the start check's
    // registry domain, the network family's (8.1). On a chain of another
    // family than the main one, an authorization signed in that family's
    // domain applies, and one in the main family's is refused at check 4
    // (0x0201, field 9), as rc.16's main salt is; the main family's chain
    // refuses the other family's.
    let other = [0x5d; 32];
    let main = chain_tx::consensus::registry_domain();
    let w = validator(0);
    let mut devnet = Chain::new_in(sched(vec![]), &other);
    assert_eq!(devnet.start.domain.domain(), &other);
    devnet.apply(&devnet.build(1, Body::default()));
    let mut chain = Chain::logs();
    chain.apply(&chain.build(1, Body::default()));
    let check_4 = |c: &Chain, a: Authorization| {
        let why = invalid_of(c.run_draft(&c.draft(2, Body { auth: vec![a], ..Body::default() })));
        let Invalid::Auth(r) = why else { panic!("{why:?}") };
        (r.reject.code, r.reject.detail >> 16)
    };
    let theirs = authorization_in(&other, &w, 2, &[]);
    verdict(devnet.run_draft(&devnet.draft(2, Body { auth: vec![theirs.clone()], ..Body::default() })));
    assert_eq!(check_4(&devnet, authorization_in(&main, &w, 2, &[])), (codes::BAD_SIGNATURE, 9));
    assert_eq!(check_4(&chain, theirs), (codes::BAD_SIGNATURE, 9));
    verdict(chain.run_draft(&chain.draft(2, Body { auth: vec![authorization(&w, 2, &[])], ..Body::default() })));
}

// ------------------------------------------------------- fee sponsors

/// A chain whose rule set opens fee modes 1 and 2 (P61 "Fee sponsors"):
/// wallet 1, the sponsor, holding 100 $fake6529, wallet 2 5 and wallet 3
/// one; wallet 1's allowance for wallet 2's transfers, which pays no
/// failure, and one for wallet 5's, which pays failures, each holding 10.
/// Returns the two allowances' IDs.
fn sponsored_chain() -> (Chain, B32, B32) {
    let sched = sched(vec![]).map_rule_sets(|r| chain_tx::sponsor::opened(r.clone(), true));
    let mut c = Chain::new(sched);
    for (w, x) in [(1, 100 * ONE), (2, 5 * ONE), (3, ONE)] {
        let holder = address_word(&wallet(w).address());
        money::credit(&mut c.state, HolderKind::Address, &holder, &asset_fake6529(), x).unwrap();
    }
    let allowance = |c: &mut Chain, id: B32, beneficiary: u8, flags: u8, fail_cap: u128| {
        let al = typed::SponsorAllowance {
            sponsor: wallet(1).address(),
            asset_id: asset_fake6529(),
            beneficiaries: vec![chain_tx::wave_ops::Member {
                kind: chain_tx::sponsor::member::ADDRESS,
                value: wallet(beneficiary).key_id(),
            }],
            ops: vec![chain_tx::ops::code::BALANCE_TRANSFER],
            per_action_cap: ONE,
            per_beneficiary_cap: 0,
            total_cap: 10 * ONE,
            per_beneficiary_day_cap: 0,
            per_beneficiary_day_fail_cap: fail_cap,
            flags,
            expires_at: T0 + 30 * DAY_MS,
        };
        typed::put(&mut c.state, &keys::sponsor_allowance(&id), &al).unwrap();
        money::credit(&mut c.state, HolderKind::Escrow, &id, &asset_fake6529(), 10 * ONE).unwrap();
    };
    let (bare, covering) = ([0xa1; 32], [0xa2; 32]);
    allowance(&mut c, bare, 2, 0, 0);
    allowance(&mut c, covering, 5, chain_tx::sponsor::flags::COVERS_FAILURES, ONE);
    (c, bare, covering)
}

/// A BALANCE_TRANSFER of `amount` from `from`'s address account to wallet
/// 4's address at `nonce`, at slot 1, in fee mode `mode` with `sponsor_ref`;
/// in mode 2 wallet 1 signs the approval.
fn sponsored(from: &Wallet, amount: u128, nonce: u64, mode: u8, sponsor_ref: B32) -> Vec<u8> {
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: asset_fake6529(),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&wallet(4).address()),
        memo: ZERO32,
    });
    let at = T0 + SLOT_MS;
    let h = TxHeader {
        rule_version: 1,
        principal: ZERO32,
        key_type: 1,
        key_id: from.key_id(),
        nonce,
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: mode,
        sponsor_ref,
        max_fee: ONE,
        max_work: 400_000,
        ..TxHeader::default()
    };
    let (op_type, body) = (op.code(), op.to_value());
    let mut tx = SignedTx { network_id: NID, header: h, op_type, op_version: 1, body, signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![from.entry(&id)];
    if mode == 2 {
        let digest = chain_tx::sponsor::approval_digest(&NID, &id, ONE);
        let sig = wallet(1).sign(&digest).to_vec();
        let role = chain_tx::header::ROLE_SPONSOR;
        tx.signatures.push(chain_tx::header::SigEntry { role, key_type: 1, sig, proof: vec![] });
    }
    tx.encode().unwrap()
}

#[test]
fn fee_payers_name_the_sponsor_that_paid_and_change_no_root() {
    // A mode-1 transfer the allowance pays, a mode-1 failure its second
    // payer pays, a mode-2 transfer, a mode-3 one, a mode-1 failure an
    // allowance with COVERS_FAILURES pays and a mode-2 failure, through the
    // propose path (`build_block`) and the apply path (`apply_block`); then
    // the same block with no fee_payers kept: every result, root and the
    // block itself the same.
    let (c, id, covering) = sponsored_chain();
    let sponsor = address_word(&wallet(1).address());
    let body = || Body {
        txs: vec![
            sponsored(&wallet(2), ONE / 10, 0, 1, id),
            sponsored(&wallet(2), 50 * ONE, 1, 1, id),
            sponsored(&wallet(3), ONE / 10, 0, 2, sponsor),
            sponsored(&wallet(1), ONE / 10, 0, 3, ZERO32),
            sponsored(&wallet(5), 50 * ONE, 0, 1, covering),
            sponsored(&wallet(3), 50 * ONE, 1, 2, sponsor),
        ],
        ..Body::default()
    };
    let b = c.build(1, body());
    let proposed = verdict(c.run_draft(&b));
    let applied = verdict(c.judge(&b));
    let codes_of = |a: &Applied| a.results.iter().map(|r| r.code).collect::<Vec<_>>();
    let failed = codes::INSUFFICIENT_BALANCE;
    assert_eq!(codes_of(&applied), [codes::OK, failed, codes::OK, codes::OK, failed, failed]);
    let w1 = wallet(1).address();
    let want = vec![
        (0, FeePayer { mode: 1, sponsor: w1, allowance_id: Some(id) }),
        (2, FeePayer { mode: 2, sponsor: w1, allowance_id: None }),
        (4, FeePayer { mode: 1, sponsor: w1, allowance_id: Some(covering) }),
        (5, FeePayer { mode: 2, sponsor: w1, allowance_id: None }),
    ];
    assert_eq!((&proposed.fee_payers, &applied.fee_payers), (&want, &want));
    NO_FEE_PAYERS.with(|x| x.set(true));
    let b2 = c.build(1, body());
    let proposed2 = verdict(c.run_draft(&b2));
    let applied2 = verdict(c.judge(&b2));
    NO_FEE_PAYERS.with(|x| x.set(false));
    assert!(proposed2.fee_payers.is_empty() && applied2.fee_payers.is_empty());
    assert_eq!(b2.root(), b.root(), "the block root");
    for (x, y) in [(&proposed, &proposed2), (&applied, &applied2), (&proposed, &applied)] {
        assert_eq!((x.results_root, &x.results, &x.field13), (y.results_root, &y.results, &y.field13));
        assert_eq!(x.commitment.hash(), y.commitment.hash(), "the state commitment");
    }
}

// ------------------------------------------- kind 4 at principal zero

/// A POLICY_CANCEL of kind 4 that `w` signs for its own address account,
/// principal zero, valid for a minute from slot `slot`'s start.
fn cancel_control_at_zero(w: &Wallet, slot: u64) -> Vec<u8> {
    let cancel = chain_tx::ops::PolicyCancel { kind: chain_tx::ops::CANCEL_CONTROL, proposal_id: [0x7c; 32] };
    let op = Op::PolicyCancel(cancel);
    let at = T0 + slot * SLOT_MS;
    let h = TxHeader {
        rule_version: 1,
        principal: ZERO32,
        key_type: 1,
        key_id: w.key_id(),
        nonce: 0,
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 3_000_000,
        ..TxHeader::default()
    };
    let (op_type, body) = (op.code(), op.to_value());
    let mut tx = SignedTx { network_id: NID, header: h, op_type, op_version: 1, body, signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    tx.encode().unwrap()
}

/// Wallets 1 and 2 hold 100 $fake6529 each, and wallet 2 has rules of its
/// own: its key alone meets its POLICY rule, which is its STOP rule, as it
/// has no STOP rule of its own (`WalletPolicy::stop_class`).
fn fund_and_rule(c: &mut Chain) {
    use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_WALLET};
    for i in [1, 2] {
        let holder = address_word(&wallet(i).address());
        money::credit(&mut c.state, HolderKind::Address, &holder, &asset_fake6529(), 100 * ONE).unwrap();
    }
    let w = wallet(2).address();
    let alone = || vec![PolicyNode::new(node::MEMBER, vec![], vec![0])];
    let members = vec![PolicyMember { kind: MEMBER_WALLET, id: address_word(&w) }];
    let rules = vec![(class::MONEY, alone()), (class::POLICY, alone())];
    let policy = chain_tx::wallet_rules::WalletPolicy::from_rules(members, rules, ONE, 7);
    chain_exec::wallet::put(&mut c.state, &w, &chain_exec::wallet::WalletRecord::first(policy), false).unwrap();
}

#[test]
fn a_block_with_a_kind_4_cancel_at_principal_zero_is_invalid_never_a_stop() {
    // P61 1.40, "The definition", and 5.5's step 6 table (the network
    // draft C): step 6 refuses a kind 4 POLICY_CANCEL at principal zero,
    // 0x010D naming field 1, under every rule set that accepts kind 4, and a
    // rule set that doesn't refuses any kind 4. So the pool refuses one, and
    // a block that carries one is invalid at its item, as its proposer builds
    // it and as a node that receives it runs it: never a stop, which halts a
    // node. Signed by each of the two ways to the wallet handler, a wallet
    // with no rules and one whose key meets its STOP rule, at rule versions
    // 10, 11 and 12: each row's definition and registry on the logs' clock.
    let refused = Reject::field(codes::FIELD_RULE, 1, 0);
    let mut wrong = Vec::new();
    for v in [10u32, 11, 12] {
        let sched = sched(vec![]).map_rule_sets(move |r| {
            let mut r = Rules { version: v, ..r.clone() };
            r.define(chain_tx::versions::definition(v).expect("a row of the table"));
            r
        });
        let mut c = Chain::new(sched);
        let rules = c.sched.rules_at(1).unwrap();
        assert_eq!((rules.version, rules.control_rule()), (v, v >= 11), "rule version {v}: the control rule from 11");
        fund_and_rule(&mut c);
        for (who, w) in [("a wallet with no rules", 1), ("a wallet whose key meets its STOP rule", 2)] {
            let tx = cancel_control_at_zero(&wallet(w), 1);
            // The pool: the next slot's check of the one transaction.
            let (p, inp) = (c.parent(), c.inputs());
            let step = slot_step(&p, 1, &inp).unwrap();
            let n = judge::NextSlot::new(&p, &step, &inp).unwrap().unwrap();
            let mut o = n.state(&p).unwrap();
            match n.tx(&mut o, &p, &inp, &tx, false, &mut 0) {
                Ok(Err(r)) if r == refused => {}
                Err(e) => wrong.push(format!("rule version {v}, {who}, the pool: a stop: {e}")),
                Ok(other) => wrong.push(format!("rule version {v}, {who}, the pool: {other:?}")),
            }
            // A block that carries it.
            let b = c.draft(1, Body { txs: vec![tx], ..Body::default() });
            let built = build_block(&p, &b.block, &b.body_roots(), &inp);
            let m = match_bytes(&b.block.encode(), &NID, &c.sched, &Keyed).expect("its bytes match its roots");
            let received = apply_block(&p, &m, 1, &inp);
            for (how, got) in [("built", built), ("received", received)] {
                match got {
                    Ok(Verdict::Invalid(Invalid::Tx { item: 0, reject })) if reject == refused => {}
                    Err(e) => wrong.push(format!("rule version {v}, {who}, {how}: a stop, which halts the node: {e}")),
                    Ok(other) => wrong.push(format!("rule version {v}, {who}, {how}: {other:?}")),
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `op` by key wallet `by` at principal zero, nonce 0, at slot 1, under a
/// header at the approvals' rule version (`approvals::RULE_VERSION`).
fn at_the_approvals_rule_version(by: &Wallet, op: Op, max_work: u64) -> Vec<u8> {
    let at = T0 + SLOT_MS;
    let h = TxHeader {
        rule_version: chain_tx::approvals::RULE_VERSION,
        principal: ZERO32,
        key_type: 1,
        key_id: by.key_id(),
        nonce: 0,
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work,
        ..TxHeader::default()
    };
    let (op_type, body) = (op.code(), op.to_value());
    let mut tx = SignedTx { network_id: NID, header: h, op_type, op_version: 1, body, signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![by.entry(&id)];
    tx.encode().unwrap()
}

#[test]
fn one_block_both_ways_the_first_transaction_sets_the_way() {
    // The one way to sign (rule version 18): an address signs by key or by
    // approval, never both, and in one block the first transaction for it
    // sets its way. X's APPROVAL_PROVE, then X's own transfer by key: the
    // pool refuses the transfer 0x021A at its entry 0 once the proof is in
    // its state, and a block that carries both is invalid at the transfer,
    // built or received, never a stop. The other order: the transfer marks
    // X a key signer, and the proof after it fails 0x2128 inside a valid
    // block. A block with the proof alone is valid and leaves X an
    // approval signer.
    use chain_exec::approvals::{side_of, Side};
    use chain_exec::typed::{put, EthAccount, EthHeader, EthSlot};
    use chain_tx::approvals::{self as ap, ApprovalProve, APPROVALS_CONTRACT};
    const H: u64 = 12_310_560;
    const B: u64 = 12_310_550;
    const G: u64 = 12_310_549;
    const FACTS: u64 = (4 << 24) | 0x0060_8060;
    let open = |r: &Rules| ap::opened(Rules { version: ap::RULE_VERSION, ..r.clone() }, APPROVALS_CONTRACT);
    let sched = sched(vec![]).map_rule_sets(open);
    let (prover, x) = (wallet(1), wallet(3));
    let id = [0x11; 32];
    let change = ap::change_id(1, &id);
    let fresh = || {
        let mut c = Chain::new(sched.clone());
        for w in [&prover, &x] {
            let holder = address_word(&w.address());
            money::credit(&mut c.state, HolderKind::Address, &holder, &asset_fake6529(), 100 * ONE).unwrap();
        }
        let header = EthHeader { timestamp: ap::APPROVAL_FACTS_UNTIL - 1, ..EthHeader::default() };
        put(&mut c.state, &keys::eth_header(H), &header).unwrap();
        let slot = keys::eth_slot(H, &APPROVALS_CONTRACT, &ap::prove_slot(&x.address(), &NID, &change));
        put(&mut c.state, &slot, &EthSlot { proven: 1, word: ap::word(B, FACTS), expires_ms: u64::MAX }).unwrap();
        let account = EthAccount { exists: 1, code_hash: [0x77; 32], expires_ms: u64::MAX, ..EthAccount::default() };
        put(&mut c.state, &keys::eth_account(G, &x.address()), &account).unwrap();
        c
    };
    let prove = ApprovalProve { wallet: x.address(), kind: 1, id, number: H, code_at: G };
    let proof = at_the_approvals_rule_version(&prover, Op::ApprovalProve(prove), 400_000);
    let send = BalanceTransfer {
        asset_id: asset_fake6529(),
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&[0x5e; 20]),
        memo: [0; 32],
    };
    let by_key = at_the_approvals_rule_version(&x, Op::BalanceTransfer(send), 3_000_000);
    let refused = Reject::signatures(codes::KEY_ON_APPROVAL_WALLET, 1);
    // The proof first: the pool, then a block that carries both.
    let c = fresh();
    let (p, inp) = (c.parent(), c.inputs());
    let step = slot_step(&p, 1, &inp).unwrap();
    let n = judge::NextSlot::new(&p, &step, &inp).unwrap().unwrap();
    let mut o = n.state(&p).unwrap();
    assert_eq!(n.tx(&mut o, &p, &inp, &proof, false, &mut 0).unwrap(), Ok(()), "the proof");
    assert_eq!(n.tx(&mut o, &p, &inp, &by_key, false, &mut 0).unwrap(), Err(refused), "the key after it");
    let b = c.draft(1, Body { txs: vec![proof.clone(), by_key.clone()], ..Body::default() });
    let built = build_block(&p, &b.block, &b.body_roots(), &inp);
    let m = match_bytes(&b.block.encode(), &NID, &c.sched, &Keyed).expect("its bytes match its roots");
    let received = apply_block(&p, &m, 1, &inp);
    for (how, got) in [("built", built), ("received", received)] {
        let got = got.unwrap_or_else(|e| panic!("{how}: a stop, which halts the node: {e}"));
        assert_eq!(invalid_of(got), Invalid::Tx { item: 1, reject: refused }, "{how}");
    }
    // The key first: a valid block, the proof failing inside it.
    let mut c = fresh();
    let b = c.build(1, Body { txs: vec![by_key.clone(), proof.clone()], ..Body::default() });
    let got: Vec<(u16, u32)> = c.apply(&b).results.iter().map(|r| (r.code, r.detail)).collect();
    assert_eq!(got, vec![(0, 0), (codes::APPROVER_SIGNS_BY_KEY, 1 << 16)]);
    assert_eq!(side_of(&c.state, &x.address()), Ok(Some(Side::Key)));
    // The proof alone.
    let mut c = fresh();
    let b = c.build(1, Body { txs: vec![proof], ..Body::default() });
    assert_eq!(c.apply(&b).results[0].code, 0);
    assert_eq!(side_of(&c.state, &x.address()), Ok(Some(Side::Approval)));
}
