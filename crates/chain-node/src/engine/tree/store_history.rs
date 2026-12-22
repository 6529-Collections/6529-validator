//! Borrow the post-state of the selected, accepted head for store replay.
//! The caller supplies the root selected by fork choice. Merely holding a
//! valid sibling never makes it the head. A base without its Held record
//! cannot supply the original header and execution commitment here.

use super::{Held, Tree};
use chain_exec::handlers::standing::follow::{
    retained::{
        branch::{Accepted, Branch, Record},
        Archive,
    },
    Checkpoint, History, Refusal,
};
use chain_state::{State, StateProof};
use chain_tx::{
    block::HEADER_VERSION,
    hash::{B32, ZERO32},
    schedule::Schedule,
};

/// Call after a successful head change. The borrow prevents the tree
/// changing underneath capture. This never builds a state, promotes a
/// block, changes the archive or grants any transaction permission.
pub fn selected<'a>(tree: &'a Tree, expected: &B32) -> Option<Accepted<'a>> {
    if *expected == ZERO32 || tree.head() != *expected {
        return None;
    }
    held_state(tree, expected, tree.head_state())
}

fn held_state<'a>(tree: &'a Tree, expected: &B32, state: &'a State) -> Option<Accepted<'a>> {
    let held = tree.get(expected)?;
    check_held(held, expected, state.roots()).ok()?;
    Some(Accepted { header: &held.header, fields: &held.applied.commitment, state })
}

fn check_held(held: &Held, expected: &B32, roots: (B32, B32)) -> Result<(), Refusal> {
    let record = &held.record;
    let header = &held.header;
    let fields = &held.applied.commitment;
    if record.root != *expected
        || record.parent != header.parent_root
        || record.slot != header.slot
        || record.height != header.height
        || header.try_encode().is_err()
        || header.block_root() != *expected
        || header.network_id != fields.network_id
        || header.rule_version != fields.rule_version
        || header.height != fields.height
        || header.state_commitment != fields.hash()
        || header.results_root != held.applied.results_root
        || header.resources != held.applied.field13
        || roots != (fields.app_state_root, fields.registration_root)
    {
        return Err(Refusal::Block);
    }
    Ok(())
}

fn selected_path(tree: &Tree, expected: &B32, join: &B32, height: u64) -> Result<Vec<B32>, Refusal> {
    if join == expected || !tree.holds(join) || selected(tree, expected).is_none() {
        return Err(Refusal::Block);
    }
    let mut path = Vec::new();
    let mut root = *expected;
    while root != *join {
        let block = tree.get(&root).ok_or(Refusal::Block)?;
        if block.record.root != root || path.len() >= tree.len() || block.record.height <= height {
            return Err(Refusal::Block);
        }
        path.push(root);
        root = block.record.parent;
    }
    Ok(path)
}

/// Keep proofs for exact keys from `first` through the selected head.
/// Both ends must still be held. Each pair names a block root and key.
/// A request for a pruned block or a sibling fails the whole capture.
///
/// Check the selected path once, then walk one prepared tree per requested
/// proof. A proof is evidence of state only. An operation that needs a
/// committee, a signed wake or a prior receipt must still verify them.
pub fn retained_archive<'s>(
    tree: &Tree,
    first: &B32,
    expected: &B32,
    schedule: &'s Schedule,
    requests: &[(B32, &[u8])],
) -> Result<(Archive<'s>, Checkpoint), Refusal> {
    let base = tree.base();
    let mut root = tree.get(first).ok_or(Refusal::Block)?.record.parent;
    let (mut height, mut slot, mut roots) = if root == base.root {
        (base.height, base.slot, base.state.roots())
    } else {
        let parent = tree.get(&root).ok_or(Refusal::Block)?;
        let roots = parent.applied.prepared.roots();
        check_held(parent, &root, roots)?;
        (parent.record.height, parent.record.slot, roots)
    };
    let path = selected_path(tree, expected, &root, height)?;
    if path.last() != Some(first) {
        return Err(Refusal::Block);
    }
    let mut archive = Archive::new(schedule)?;
    let mut tip = None;
    for id in path.into_iter().rev() {
        let held = tree.get(&id).ok_or(Refusal::Block)?;
        let prepared = &held.applied.prepared;
        let header = &held.header;
        if header.parent_root != root
            || height.checked_add(1) != Some(header.height)
            || header.slot <= slot
            || prepared.over_roots() != roots
        {
            return Err(Refusal::Block);
        }
        roots = prepared.roots();
        check_held(held, &id, roots)?;
        let point = archive.append(header, &held.applied.commitment)?;
        (root, height, slot) = (id, point.height, header.slot);
        tip = Some(point);
    }
    let tip = tip.ok_or(Refusal::Block)?;
    for &(id, key) in requests {
        let held = tree.get(&id).ok_or(Refusal::Block)?;
        let at = archive.view(tip)?.checkpoint(&tip.root, held.record.height).ok_or(Refusal::Block)?;
        if at.root != id {
            return Err(Refusal::Block);
        }
        let proof = held.applied.prepared.prove(key).map_err(|_| Refusal::Block)?;
        if proof.state_key != key {
            return Err(Refusal::Block);
        }
        // Archive::retain checks this proof against that selected height
        // before making the record or its proved absence available.
        archive.retain(StateProof {
            header_version: HEADER_VERSION,
            header_fields_hash: held.header.fields_hash(),
            fields: held.applied.commitment.clone(),
            proof,
        })?;
    }
    Ok((archive, tip))
}

/// Capture a complete selected suffix from post-states the node already
/// has during replay. A state is borrowed for one call only. On any gap,
/// disagreement or failed proof, discard just this attempted suffix.
pub fn selected_suffix(
    tree: &Tree,
    expected: &B32,
    branch: &mut Branch<'_>,
    start: Checkpoint,
    records: &[Record],
    replay: impl FnOnce(&mut dyn FnMut(B32, &State) -> Result<(), Refusal>) -> Result<(), Refusal>,
) -> Result<Checkpoint, Refusal> {
    branch.view(start)?;
    if records.is_empty() {
        return Err(Refusal::Block);
    }
    let path = selected_path(tree, expected, &start.root, start.height)?;
    let mut pending = Suffix { branch, start, complete: false };
    let mut tip = Ok(start);
    let mut next = path.into_iter().rev();
    let supplied = replay(&mut |root, state| {
        let step = (|| {
            let previous = tip?;
            if next.next() != Some(root) {
                return Err(Refusal::Block);
            }
            let block = held_state(tree, &root, state).ok_or(Refusal::Block)?;
            if block.header.parent_root != previous.root {
                return Err(Refusal::Block);
            }
            let point = pending.branch.append(block)?;
            for record in records {
                pending.branch.retain(block, *record)?;
            }
            Ok(point)
        })();
        tip = step;
        step.map(|_| ())
    });
    let tip = tip?;
    supplied?;
    if next.next().is_some() || tip.root != *expected {
        return Err(Refusal::Block);
    }
    pending.complete = true;
    Ok(tip)
}

// Only appends and records at new heights are allowed through this guard.
// The starting checkpoint remains present for the lifetime of the borrow.
struct Suffix<'a, 's> {
    branch: &'a mut Branch<'s>,
    start: Checkpoint,
    complete: bool,
}

impl Drop for Suffix<'_, '_> {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.branch.rewind(self.start);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::tree::{Base, Checkpoints, Moved},
        store::BlockRecord,
    };
    use chain_block::frame::{Applied, Beside};
    use chain_exec::consensus::RosterEntry;
    use chain_state::{keys, records, Overlay, StateCommitment};
    use chain_tx::{
        block::SignedBlockHeader,
        schedule::{decode_schedule_file, schedule_root},
        schema::Value,
    };

    const NETWORK: B32 = [1; 32];
    const BASE: B32 = [50; 32];
    const CHAMPION: B32 = [17; 32];

    fn fixture() -> (Tree, Schedule) {
        let mut rows = decode_schedule_file(include_bytes!("../../../release/schedule.bin")).unwrap();
        rows.retain(|e| e.rule_version <= 18);
        let slot = rows.last().unwrap().activation_slot;
        let schedule = Schedule::new(rows, NETWORK);
        let base = Base { root: BASE, slot, height: 100, beside: Beside::default(), state: State::new() };
        (Tree::new(base), schedule)
    }

    // An already accepted state transition is the input under test. These
    // synthetic records never enter the node's block admission path.
    fn child(tree: &Tree, schedule: &Schedule, tag: u8) -> Held {
        let base = tree.base();
        child_of(&base.state, &base.root, base.slot, base.height, schedule, tag)
    }

    fn child_of(state: &State, parent: &B32, prior_slot: u64, prior_height: u64, schedule: &Schedule, tag: u8) -> Held {
        let slot = prior_slot + 1;
        let height = prior_height + 1;
        let mut overlay = Overlay::new(state);
        let mut row = records::zero_value(keys::family::CHAMPION).unwrap();
        row[0] = Value::b32(&[tag; 32]);
        records::write(&mut overlay, &keys::champion(&CHAMPION), row).unwrap();
        let prepared = overlay.prepare().unwrap();
        let (app_state_root, registration_root) = prepared.roots();
        let commitment = StateCommitment {
            network_id: NETWORK,
            rule_version: schedule.rules_at(slot).unwrap().version,
            height,
            native_time: schedule.slot_start_ms(slot).unwrap(),
            epoch: schedule.epoch(slot).unwrap(),
            app_state_root,
            registration_root,
            rule_schedule_root: schedule_root(schedule.activated(slot)),
            ..StateCommitment::default()
        };
        let header = SignedBlockHeader {
            network_id: NETWORK,
            rule_version: commitment.rule_version,
            slot,
            height,
            parent_root: *parent,
            proposer_key_id: [31; 32],
            randao_reveal: [0; 96],
            state_commitment: commitment.hash(),
            body_root: [tag; 32],
            results_root: [21; 32],
            body_bytes: 2_048,
            body_encoding: chain_block::codec::BODY_ENCODING,
            resources: vec![],
            signature: [0; 96],
        };
        let record = BlockRecord {
            root: header.block_root(),
            parent: *parent,
            slot,
            height,
            day: (commitment.native_time / 86_400_000) as u32,
            beside: Beside::default(),
        };
        let proposer = RosterEntry {
            key_id: header.proposer_key_id,
            pubkey: [0; 48],
            account: [33; 32],
            weight: 1,
            first: false,
            active: true,
        };
        let applied = Box::new(Applied {
            before_txs: None,
            verified_lists: Vec::new(),
            prepared,
            commitment,
            beside: Beside::default(),
            proposer,
            rank: 0,
            results: vec![],
            tx_writes: vec![],
            fills: vec![],
            fee_payers: vec![],
            results_root: header.results_root,
            field13: vec![],
            slot: Default::default(),
            slot_work: 0,
            fixes: vec![],
            system: Default::default(),
            system_items_work: 0,
            votes: Default::default(),
            auth: vec![],
            renewals: Default::default(),
            renewal_work: 0,
            faults: Default::default(),
            marks: vec![],
            credits: vec![],
            tdh: vec![],
            attests: vec![],
        });
        Held { record, header, applied, checkpoints: Checkpoints::default(), arrival_ms: 0, proven: vec![] }
    }

    #[test]
    fn capture_the_selected_child_without_waiting_for_finality_or_rebuilding() {
        let (mut tree, schedule) = fixture();
        assert!(selected(&tree, &BASE).is_none());
        let block = child(&tree, &schedule, 5);
        let root = block.record.root;
        tree.insert(block).unwrap();
        assert!(selected(&tree, &root).is_none());
        assert_eq!(tree.set_head(&root).unwrap(), Moved::Forward { blocks: 1 });
        assert_eq!(tree.base().root, BASE);
        let before = tree.rebuilds();
        let accepted = selected(&tree, &root).unwrap();
        assert!(std::ptr::eq(accepted.state, tree.head_state()));
        assert!(std::ptr::eq(accepted.fields, &tree.get(&root).unwrap().applied.commitment));
        let mut branch = Branch::new(&schedule).unwrap();
        let tip = branch.append(accepted).unwrap();
        branch.retain(accepted, Record::Champion(CHAMPION)).unwrap();
        let proof = branch.view(tip).unwrap().proof(&tip, &keys::champion(&CHAMPION)).unwrap();
        assert!(proof.proof.value.is_some());
        assert!(proof.verify(&root).is_ok());
        assert_eq!(tree.rebuilds(), before);
        tree.finalize(&root).unwrap();
        assert!(selected(&tree, &root).is_none());
        assert!(proof.verify(&root).is_ok());
    }

    #[test]
    fn same_height_sibling_only_becomes_readable_after_head_selection() {
        let (mut tree, schedule) = fixture();
        let a = child(&tree, &schedule, 5);
        let b = child(&tree, &schedule, 6);
        let (left, right) = (a.record.root, b.record.root);
        tree.insert(a).unwrap();
        tree.insert(b).unwrap();
        tree.set_head(&left).unwrap();
        assert!(selected(&tree, &right).is_none());
        let a_input = selected(&tree, &left).unwrap();
        let a_roots = a_input.state.roots();
        let mut previous = Branch::new(&schedule).unwrap();
        let old = previous.append(a_input).unwrap();
        previous.retain(a_input, Record::Champion(CHAMPION)).unwrap();
        let key = keys::champion(&CHAMPION);
        let proof = previous.view(old).unwrap().proof(&old, &key).unwrap();
        tree.set_head(&right).unwrap();
        assert!(tree.holds(&left));
        assert!(selected(&tree, &left).is_none());
        let b_input = selected(&tree, &right).unwrap();
        assert_ne!(a_roots, b_input.state.roots());
        assert!(previous.append(b_input).is_err());
        assert!(previous.retain(b_input, Record::Champion(CHAMPION)).is_err());
        let mut replacement = Branch::new(&schedule).unwrap();
        let new = replacement.append(b_input).unwrap();
        assert_eq!(old.height, new.height);
        assert_ne!(old.root, new.root);
        assert!(previous.view(new).is_err());
        assert!(replacement.view(old).is_err());
        replacement.retain(b_input, Record::Champion(CHAMPION)).unwrap();
        let fresh = replacement.view(new).unwrap().proof(&new, &key).unwrap();
        assert!(proof.verify(&left).is_ok() && proof.verify(&right).is_err());
        assert!(fresh.verify(&right).is_ok() && fresh.verify(&left).is_err());
        assert_ne!(proof.proof.value, fresh.proof.value);
    }

    #[test]
    fn root_header_commitment_or_post_state_mismatch_is_unavailable() {
        for i in 0..11 {
            let (mut tree, schedule) = fixture();
            let mut h = child(&tree, &schedule, 5);
            match i {
                0 => h.header.body_root[0] ^= 1,
                1 => h.record.height += 1,
                2 => h.record.slot += 1,
                3 => h.applied.commitment.registration_root[0] ^= 1,
                4 => h.applied.commitment.app_state_root[0] ^= 1,
                5 => h.applied.commitment.height += 1,
                6 => h.applied.commitment.network_id[0] ^= 1,
                7 => h.applied.commitment.rule_version += 1,
                8 => h.applied.results_root[0] ^= 1,
                9 => h.record.root[0] ^= 1,
                _ => {
                    h.header.parent_root[0] ^= 1;
                    h.record.root = h.header.block_root();
                }
            }
            if (3..=7).contains(&i) {
                h.header.state_commitment = h.applied.commitment.hash();
                h.record.root = h.header.block_root();
            }
            let root = h.record.root;
            tree.insert(h).unwrap();
            tree.set_head(&root).unwrap();
            assert!(selected(&tree, &root).is_none(), "{i}");
        }
    }

    fn seed<'s>(tree: &mut Tree, schedule: &'s Schedule) -> (Branch<'s>, Checkpoint) {
        let seed = child(tree, schedule, 51);
        let root = seed.record.root;
        tree.insert(seed).unwrap();
        tree.set_head(&root).unwrap();
        let held = selected(tree, &root).unwrap();
        let mut branch = Branch::new(schedule).unwrap();
        let start = branch.append(held).unwrap();
        branch.retain(held, Record::Champion(CHAMPION)).unwrap();
        (branch, start)
    }

    fn extend(tree: &mut Tree, schedule: &Schedule, tag: u8, damaged: bool) -> B32 {
        let parent = tree.get(&tree.head()).unwrap();
        let mut next =
            child_of(tree.head_state(), &parent.record.root, parent.record.slot, parent.record.height, schedule, tag);
        if damaged {
            next.applied.results_root[0] ^= 1;
        }
        let root = next.record.root;
        tree.insert(next).unwrap();
        assert!(tree.follow(&root).unwrap());
        root
    }

    // Independent synthetic replay. Reuse a single state as each synthetic
    // transition becomes available. No per-height state snapshot is kept.
    fn replay_state(tree: &Tree, root: &B32, state: &mut State) {
        state.commit(tree.get(root).unwrap().applied.prepared.clone()).unwrap();
    }

    const REQUESTED: [Record; 1] = [Record::Champion(CHAMPION)];

    #[test]
    fn every_intermediate_proof_uses_that_blocks_state() {
        let (mut tree, s) = fixture();
        let (mut archive, start) = seed(&mut tree, &s);
        let mid = extend(&mut tree, &s, 52, false);
        let last = extend(&mut tree, &s, 53, false);
        let before = tree.rebuilds();
        let mut state = State::new();
        replay_state(&tree, &start.root, &mut state);
        // The prior checkpoint can join at the base after pruning.
        tree.finalize(&start.root).unwrap();
        assert!(tree.get(&start.root).is_none());
        let end = selected_suffix(&tree, &last, &mut archive, start, &REQUESTED, |emit| {
            for id in [mid, last] {
                replay_state(&tree, &id, &mut state);
                emit(id, &state)?;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!((end.root, end.height), (last, start.height + 2));
        let view = archive.view(end).unwrap();
        let key = keys::champion(&CHAMPION);
        let middle = view.checkpoint(&end.root, start.height + 1).unwrap();
        assert_eq!(middle.root, mid);
        let left = view.proof(&middle, &key).unwrap();
        let right = view.proof(&end, &key).unwrap();
        assert_ne!(left.proof.value, right.proof.value);
        assert!(left.verify(&mid).is_ok() && left.verify(&last).is_err());
        assert!(right.verify(&last).is_ok() && right.verify(&mid).is_err());
        assert_eq!(tree.rebuilds(), before);
    }

    #[test]
    fn gaps_duplicates_wrong_roots_and_failed_producers_never_publish_a_prefix() {
        let (mut tree, s) = fixture();
        let (mut archive, start) = seed(&mut tree, &s);
        let mid = extend(&mut tree, &s, 52, false);
        let last = extend(&mut tree, &s, 53, false);
        assert!(selected_suffix(&tree, &mid, &mut archive, start, &REQUESTED, |_| panic!()).is_err());
        assert!(selected_suffix(&tree, &last, &mut archive, start, &[], |_| panic!()).is_err());
        for mode in 0..6 {
            let result = selected_suffix(&tree, &last, &mut archive, start, &REQUESTED, |emit| {
                let mut state = State::new();
                replay_state(&tree, &start.root, &mut state);
                replay_state(&tree, &mid, &mut state);
                emit(mid, &state)?;
                match mode {
                    0 => return Ok(()),
                    1 => return emit(mid, &state),
                    2 => return emit(last, &state),
                    3 => {
                        // Ignoring a failure and retrying within this same
                        // capture cannot turn it into a complete replay.
                        let _ = emit(mid, &state);
                    }
                    _ => {}
                }
                replay_state(&tree, &last, &mut state);
                emit(last, &state)?;
                if mode == 3 {
                    return Ok(());
                }
                if mode == 4 {
                    return emit(last, &state);
                }
                Err(Refusal::Block)
            });
            assert_eq!(result, Err(Refusal::Block));
            let view = archive.view(start).unwrap();
            assert!(view.checkpoint(&start.root, start.height + 1).is_none());
            assert!(view.proof(&start, &keys::champion(&CHAMPION)).unwrap().verify(&start.root).is_ok());
        }
    }

    #[test]
    fn unavailable_authority_never_leaves_partial_record_proofs() {
        let (mut tree, s) = fixture();
        let (mut archive, start) = seed(&mut tree, &s);
        let last = extend(&mut tree, &s, 52, false);
        let records = [REQUESTED[0], Record::Freeze(CHAMPION)];
        let result = selected_suffix(&tree, &last, &mut archive, start, &records, |emit| emit(last, tree.head_state()));
        assert_eq!(result, Err(Refusal::Unavailable(chain_exec::handlers::standing::follow::Need::Freeze)));
        assert!(archive.view(start).is_ok());
        let end = selected_suffix(&tree, &last, &mut archive, start, &REQUESTED, |emit| emit(last, tree.head_state()))
            .unwrap();
        assert!(archive.view(end).is_ok());
    }

    #[test]
    fn a_valid_tip_never_covers_a_mismatched_intermediate_result() {
        let (mut tree, s) = fixture();
        let (mut archive, start) = seed(&mut tree, &s);
        let mid = extend(&mut tree, &s, 52, true);
        let last = extend(&mut tree, &s, 53, false);
        assert!(selected(&tree, &last).is_some());
        let result = selected_suffix(&tree, &last, &mut archive, start, &REQUESTED, |emit| {
            let mut state = State::new();
            for id in [start.root, mid, last] {
                replay_state(&tree, &id, &mut state);
                if id != start.root {
                    emit(id, &state)?;
                }
            }
            Ok(())
        });
        assert_eq!(result, Err(Refusal::Block));
        assert!(archive.view(start).is_ok());
    }

    #[test]
    fn a_sibling_needs_a_rewind_to_the_selected_join() {
        let (mut tree, s) = fixture();
        let (mut archive, start) = seed(&mut tree, &s);
        let left = extend(&mut tree, &s, 52, false);
        let stale =
            selected_suffix(&tree, &left, &mut archive, start, &REQUESTED, |emit| emit(left, tree.head_state()))
                .unwrap();
        tree.set_head(&start.root).unwrap();
        let right = extend(&mut tree, &s, 53, false);
        assert!(tree.holds(&left));
        assert!(selected_suffix(&tree, &left, &mut archive, stale, &REQUESTED, |_| panic!()).is_err());
        assert!(selected_suffix(&tree, &right, &mut archive, stale, &REQUESTED, |_| panic!()).is_err());
        archive.rewind(start).unwrap();
        let fresh =
            selected_suffix(&tree, &right, &mut archive, start, &REQUESTED, |emit| emit(right, tree.head_state()))
                .unwrap();
        assert_eq!(stale.height, fresh.height);
        assert_ne!(stale.root, fresh.root);
        assert!(archive.view(stale).is_err());
        let view = archive.view(fresh).unwrap();
        assert!(view.proof(&stale, &keys::champion(&CHAMPION)).is_none());
    }

    #[test]
    fn held_post_states_match_the_original_proofs_without_replaying_the_chain() {
        let (mut tree, s) = fixture();
        let (_, start) = seed(&mut tree, &s);
        let key = keys::champion(&CHAMPION);
        let mix = keys::randao_mix(7);
        let first = selected(&tree, &start.root).unwrap();
        let origin = Archive::witness(first.header, first.fields, first.state, &key).unwrap();
        let mid = extend(&mut tree, &s, 52, false);
        let next = selected(&tree, &mid).unwrap();
        let middle = Archive::witness(next.header, next.fields, next.state, &key).unwrap();
        let last = extend(&mut tree, &s, 53, false);
        let end = selected(&tree, &last).unwrap();
        let latest = Archive::witness(end.header, end.fields, end.state, &key).unwrap();
        let before = tree.rebuilds();
        let (archive, tip) = retained_archive(
            &tree,
            &start.root,
            &last,
            &s,
            &[(last, &key), (mid, &key), (start.root, &key), (mid, &mix), (mid, &key)],
        )
        .unwrap();
        let view = archive.view(tip).unwrap();
        let point = view.checkpoint(&last, start.height + 1).unwrap();
        assert_eq!(point.root, mid);
        assert_eq!(view.proof(&start, &key), Some(origin));
        assert_eq!(view.proof(&point, &key), Some(middle));
        assert_eq!(view.proof(&tip, &key), Some(latest));
        let absent = view.proof(&point, &mix).unwrap();
        assert_eq!(absent.proof.value, None);
        absent.verify(&mid).unwrap();
        assert!(view.proof(&tip, &mix).is_none());
        assert_eq!(tree.rebuilds(), before);
        assert_eq!(tree.head(), last);
    }

    #[test]
    fn archived_requests_cannot_cross_a_sibling_at_the_same_height() {
        let (mut tree, s) = fixture();
        let (_, start) = seed(&mut tree, &s);
        let key = keys::champion(&CHAMPION);
        let old = extend(&mut tree, &s, 52, false);
        let (prior, left) = retained_archive(&tree, &old, &old, &s, &[(old, &key)]).unwrap();
        tree.set_head(&start.root).unwrap();
        let new = extend(&mut tree, &s, 53, false);
        assert!(tree.holds(&old));
        assert!(retained_archive(&tree, &old, &old, &s, &[(old, &key)]).is_err());
        assert!(retained_archive(&tree, &old, &new, &s, &[(new, &key)]).is_err());
        assert!(retained_archive(&tree, &new, &new, &s, &[(new, &key), (old, &key)]).is_err());
        let (current, right) = retained_archive(&tree, &new, &new, &s, &[(new, &key)]).unwrap();
        assert_eq!(left.height, right.height);
        assert_ne!(left.root, right.root);
        assert!(current.view(left).is_err());
        let stale = prior.view(left).unwrap().proof(&left, &key).unwrap();
        let fresh = current.view(right).unwrap().proof(&right, &key).unwrap();
        assert!(stale.verify(&old).is_ok() && stale.verify(&new).is_err());
        assert!(fresh.verify(&new).is_ok() && fresh.verify(&old).is_err());
        assert_ne!(stale.proof.value, fresh.proof.value);
    }

    #[test]
    fn a_short_capture_stays_inside_the_retained_interval() {
        let (mut tree, s) = fixture();
        let (_, start) = seed(&mut tree, &s);
        let mid = extend(&mut tree, &s, 52, false);
        let last = extend(&mut tree, &s, 53, false);
        let key = keys::champion(&CHAMPION);
        assert!(retained_archive(&tree, &mid, &last, &s, &[(start.root, &key)]).is_err());
        assert!(retained_archive(&tree, &mid, &last, &s, &[(mid, &key), (last, &[])]).is_err());
        let (old, at) = retained_archive(&tree, &mid, &last, &s, &[(mid, &key)]).unwrap();
        assert!(old.view(at).unwrap().checkpoint(&last, start.height).is_none());
        tree.finalize(&mid).unwrap();
        assert!(tree.holds(&mid) && tree.get(&mid).is_none());
        assert!(retained_archive(&tree, &mid, &last, &s, &[(last, &key)]).is_err());
        assert!(retained_archive(&tree, &last, &last, &s, &[(mid, &key)]).is_err());
        let (fresh, end) = retained_archive(&tree, &last, &last, &s, &[(last, &key)]).unwrap();
        assert_eq!(at, end);
        assert!(fresh.view(end).unwrap().proof(&end, &key).is_some());
        let view = old.view(at).unwrap();
        let checkpoint = view.checkpoint(&last, start.height + 1).unwrap();
        view.proof(&checkpoint, &key).unwrap().verify(&mid).unwrap();
    }

    #[test]
    fn an_intermediate_result_or_schedule_mismatch_rejects_the_whole_window() {
        let (mut tree, s) = fixture();
        let (_, start) = seed(&mut tree, &s);
        let key = keys::champion(&CHAMPION);
        let mut rows = decode_schedule_file(include_bytes!("../../../release/schedule.bin")).unwrap();
        rows.retain(|e| e.rule_version <= 18);
        let foreign = Schedule::new(rows, [2; 32]);
        assert!(retained_archive(&tree, &start.root, &start.root, &foreign, &[(start.root, &key)]).is_err());
        extend(&mut tree, &s, 52, true);
        let last = extend(&mut tree, &s, 53, false);
        assert!(selected(&tree, &last).is_some());
        assert!(retained_archive(&tree, &start.root, &last, &s, &[(last, &key)]).is_err());
    }

    #[test]
    fn a_hidden_prepared_value_cannot_be_reported_as_absent() {
        let (source, s) = fixture();
        let prior = source.base();
        let mut state = State::new();
        let key = keys::champion(&CHAMPION);
        let hidden = keys::champion(&[99; 32]);
        for record in [&key, &hidden] {
            let mut row = records::zero_value(keys::family::CHAMPION).unwrap();
            row[0] = Value::b32(&[49; 32]);
            records::write(&mut state, record, row).unwrap();
        }
        let witness = state.witness(&std::collections::BTreeSet::from([key.clone()]));
        assert_eq!(witness.roots(), state.roots());
        assert!(state.prove(&hidden).unwrap().value.is_some());
        assert!(witness.prove(&hidden).is_err());
        let mut tree = Tree::new(Base {
            root: prior.root,
            slot: prior.slot,
            height: prior.height,
            beside: Beside::default(),
            state: witness,
        });
        let (_, start) = seed(&mut tree, &s);
        let id = start.root;
        assert!(retained_archive(&tree, &id, &id, &s, &[(id, &key), (id, &hidden)]).is_err());
        let (archive, tip) = retained_archive(&tree, &id, &id, &s, &[(id, &key)]).unwrap();
        assert!(archive.view(tip).unwrap().proof(&tip, &hidden).is_none());
        assert!(archive.view(tip).unwrap().proof(&tip, &key).unwrap().proof.value.is_some());
    }
}
