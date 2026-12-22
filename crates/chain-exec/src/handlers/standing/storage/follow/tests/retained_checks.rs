//! Each synthetic chain has a separate trusted parent. Header signatures
//! and the validity of the synthetic blocks are outside these checks.

use super::super::retained::{Archive, CertifiedReplay, Inclusion};
use super::*;
use chain_state::{keys::KeyBuilder, StateWrite};
use chain_tx::{
    block::SignedBlockHeader,
    champion_keys::CHAMPION_TERM_MS,
    envelope::SignedTx,
    hash::keccak256_parts,
    schedule::{decode_schedule_file, schedule_root, Entry, Schedule},
};

mod carried_checks;

const ROLE: B32 = [31; 32];
const ROSTER: B32 = [32; 32];
const BASE: u64 = 1_000;

fn schedule() -> Schedule {
    // Use the carried history through rule 18 and only the existing
    // private rehearsal for rule 19, as chain-tx's schedule tests do.
    let mut rows =
        decode_schedule_file(include_bytes!("../../../../../../../chain-node/release/schedule.bin")).unwrap();
    rows.retain(|row| row.rule_version <= 18);
    let last = rows.last().unwrap();
    assert_eq!(last.rule_version, 18);
    let prior = Schedule::new(rows.clone(), NETWORK);
    let step = prior.rules_at(last.activation_slot).unwrap().slot_ms;
    rows.push(Entry::new(
        19,
        chain_tx::versions::row19_params(),
        last.activation_slot + DAY / u64::from(step),
        last.activation_time_ms + DAY,
    ));
    let schedule = Schedule::rule19_devnet(rows, NETWORK);
    assert!(schedule.check().is_empty());
    schedule
}

struct Block {
    header: SignedBlockHeader,
    fields: StateCommitment,
}

impl Block {
    fn new(s: &Schedule, time: u64, previous: Option<Checkpoint>, state: &State) -> Self {
        let slot = s.slot_at_ms(time).unwrap();
        assert_eq!(s.slot_start_ms(slot), Some(time));
        let rules = s.rules_at(slot).unwrap();
        let height = previous.map_or(BASE, |parent| parent.height + 1);
        let (app_state_root, registration_root) = state.roots();
        let fields = StateCommitment {
            network_id: NETWORK,
            rule_version: rules.version,
            height,
            native_time: time,
            epoch: s.epoch(slot).unwrap(),
            app_state_root,
            registration_root,
            roster_root: ROSTER,
            rule_schedule_root: schedule_root(s.activated(slot)),
            ..StateCommitment::default()
        };
        let header = SignedBlockHeader {
            network_id: NETWORK,
            rule_version: rules.version,
            slot,
            height,
            parent_root: previous.map_or([34; 32], |parent| parent.root),
            proposer_key_id: [35; 32],
            randao_reveal: [0; 96],
            state_commitment: fields.hash(),
            body_root: [36; 32],
            results_root: [37; 32],
            body_bytes: 2_048,
            body_encoding: 0,
            resources: vec![],
            signature: [0; 96],
        };
        Self { header, fields }
    }

    fn commit(&self, archive: &mut Archive<'_>, state: &State, keys: &[Vec<u8>]) -> Checkpoint {
        let at = archive.append(&self.header, &self.fields).unwrap();
        for key in keys {
            let proof = Archive::witness(&self.header, &self.fields, state, key).unwrap();
            archive.retain(proof).unwrap();
        }
        at
    }
}

#[test]
fn activation_is_historical_and_the_tip_is_independent() {
    let s = schedule();
    let last = s.entries().last().unwrap();
    let time = last.activation_time_ms;
    let step = u64::from(s.rules_at(last.activation_slot - 1).unwrap().slot_ms);
    let mut db = Archive::new(&s).unwrap();
    let empty = State::new();
    let parent = Block::new(&s, time - step, None, &empty).commit(&mut db, &empty, &[]);
    assert_eq!(parent.rule_version, 18);
    let mut block = Block::new(&s, time, Some(parent), &empty);
    let original = block.fields.clone();
    block.fields.rule_schedule_root = schedule_root(s.activated(last.activation_slot - 1));
    block.header.state_commitment = block.fields.hash();
    assert_eq!(db.append(&block.header, &block.fields), Err(Refusal::Unavailable(Need::RuleVersion)));
    block.fields = original;
    block.header.state_commitment = block.fields.hash();
    block.header.rule_version = 18;
    assert_eq!(db.append(&block.header, &block.fields), Err(Refusal::Unavailable(Need::RuleVersion)));
    block.header.rule_version = 19;
    for index in 0..3 {
        let mut changed = block.fields.clone();
        match index {
            0 => changed.native_time += 1,
            1 => changed.epoch += 1,
            _ => changed.network_id = [99; 32],
        }
        let mut other = block.header.clone();
        other.state_commitment = changed.hash();
        assert_eq!(db.append(&other, &changed), Err(Refusal::Block));
    }
    let tip = block.commit(&mut db, &empty, &[]);
    assert_eq!(tip.rule_version, 19);
    let view = db.view(tip).unwrap();
    assert_eq!(view.checkpoint(&tip.root, parent.height), Some(parent));
    assert!(view.checkpoint(&parent.root, parent.height).is_none());
    assert_eq!(view.preview_committee(&parent, &CHAMPION), Err(Refusal::Unavailable(Need::Appointment)));
    assert!(db.view(parent).is_err());
    assert!(db.view(Checkpoint { time_ms: time - 1, ..tip }).is_err());
}

#[test]
fn a_same_height_sibling_cannot_lend_a_witness() {
    let s = schedule();
    let mut db = Archive::new(&s).unwrap();
    let state = created();
    let key = state_keys::st_store(&id());
    let mut a = Block::new(&s, FIRST, None, &state);
    let tip = a.commit(&mut db, &state, std::slice::from_ref(&key));
    let proof = db.view(tip).unwrap().proof(&tip, &key).unwrap();
    db.retain(proof.clone()).unwrap();
    a.header.body_root[0] ^= 1;
    let sibling = Checkpoint { root: a.header.block_root(), ..tip };
    assert!(db.view(sibling).is_err());
    assert!(db.view(tip).unwrap().proof(&sibling, &key).is_none());
    let different = Archive::witness(&a.header, &a.fields, &state, &key).unwrap();
    assert_eq!(db.retain(different), Err(Refusal::Block));
    assert!(Archive::witness(&a.header, &a.fields, &State::new(), &key).is_err());
    let mut damaged = proof.clone();
    damaged.proof.value.as_mut().unwrap()[6] ^= 1;
    assert_eq!(db.retain(damaged), Err(Refusal::Block));
    let mut next = Block::new(&s, FIRST + SLOT, Some(sibling), &state);
    assert_eq!(db.append(&next.header, &next.fields), Err(Refusal::Block));
    next.header.parent_root = tip.root;
    next.fields.height += 1;
    next.header.height += 1;
    next.header.state_commitment = next.fields.hash();
    assert_eq!(db.append(&next.header, &next.fields), Err(Refusal::Block));
    assert_eq!(db.view(tip).unwrap().proof(&tip, &key), Some(proof));
}

fn put(state: &mut State, key: &[u8], value: &[u8]) {
    state.set(key, [&key[..2], &[0, 1], value].concat()).unwrap();
}

fn committee(s: &Schedule, when: u64, term: u32, revision: u32) -> (State, Vec<Vec<u8>>) {
    let day = (when / DAY) as u32;
    let mut state = State::new();
    let mut keys = vec![
        KeyBuilder::new(0xe163).b32(&CHAMPION).build(),
        state_keys::champion_release(&CHAMPION),
        state_keys::champion_term_key(&CHAMPION, term),
        state_keys::roster(day),
    ];
    let members = [[41; 32], [42; 32], [43; 32], [44; 32], [45; 32]];
    let mut row = term.to_be_bytes().to_vec();
    row.extend(revision.to_be_bytes());
    row.extend(day.to_be_bytes());
    row.extend(ROLE);
    row.extend([revision as u8; 32]);
    row.push(members.len() as u8);
    for member in members {
        row.extend(member);
    }
    put(&mut state, &keys[0], &row);
    let released = FIRST - DAY;
    let slot = s.slot_at_ms(released).unwrap();
    records::write(&mut state, &keys[1], vec![Uint(slot.into()), Uint(released.into())]).unwrap();
    records::write(
        &mut state,
        &keys[2],
        vec![Value::b32(&ROLE), Value::b32(&[revision as u8 + 20; 32]), Uint(when.into())],
    )
    .unwrap();
    records::write(
        &mut state,
        &keys[3],
        vec![Value::b32(&ROSTER), Value::b32(&[33; 32]), Uint(5), Uint(5), Uint(5), Uint(5), Uint(0), Uint(0)],
    )
    .unwrap();
    let digest = keccak256_parts(&[b"6529/champion/reshare/v1", &NETWORK, &CHAMPION, &row]);
    let tally = KeyBuilder::new(0xe164).b32(&digest).build();
    put(&mut state, &tally, &[3]);
    keys.push(tally);
    for (i, member) in members.iter().enumerate() {
        let key = KeyBuilder::new(0xe165).b32(&CHAMPION).u32(term).u32(revision).u32(day).b32(member).build();
        if i < 3 {
            put(&mut state, &key, &digest);
        }
        keys.push(key);
    }
    (state, keys)
}

#[test]
fn the_old_committee_survives_a_new_term_without_becoming_a_bls_key() {
    let s = schedule();
    let mut db = Archive::new(&s).unwrap();
    let old = {
        let (state, keys) = committee(&s, FIRST, 0, 1);
        Block::new(&s, FIRST, None, &state).commit(&mut db, &state, &keys)
    };
    let later = FIRST + CHAMPION_TERM_MS;
    let (state, keys) = committee(&s, later, 1, 2);
    let tip = Block::new(&s, later, Some(old), &state).commit(&mut db, &state, &keys);
    let view = db.view(tip).unwrap();
    let a = view.preview_committee(&old, &CHAMPION).unwrap();
    let b = view.preview_committee(&tip, &CHAMPION).unwrap();
    assert_eq!((a.term, a.revision, a.grant), (0, 1, [21; 32]));
    assert_eq!((b.term, b.revision, b.grant), (1, 2, [22; 32]));
    assert_eq!(a.session_key, b.session_key);
    assert_ne!(a.commitments, b.commitments);
    assert!(view.certified_appointment(&tip.root, &CHAMPION, old.height).is_none());
    assert!(view.certified_appointment(&tip.root, &CHAMPION, tip.height).is_none());
    assert!(view.original(&tip.root, &CHAMPION, 9).is_none());
    assert!(view.proof(&tip, &state_keys::champion_term_key(&CHAMPION, 0)).is_none());
    assert_eq!(view.height_at_or_before(&tip.root, later - 1), Some(old.height));
    assert_eq!(view.height_at_or_before(&tip.root, later), Some(tip.height));
}

#[test]
fn a_partial_committee_never_counts_an_unproved_non_vote() {
    let s = schedule();
    let (state, keys) = committee(&s, FIRST, 0, 1);
    let block = Block::new(&s, FIRST, None, &state);
    for missing in 0..keys.len() {
        let mut db = Archive::new(&s).unwrap();
        let mut kept = keys.clone();
        kept.remove(missing);
        let tip = block.commit(&mut db, &state, &kept);
        assert_eq!(
            db.view(tip).unwrap().preview_committee(&tip, &CHAMPION),
            Err(Refusal::Unavailable(Need::Appointment))
        );
    }
    for (index, bytes) in [(4, vec![2]), (5, vec![81; 32]), (9, vec![0; 31])] {
        let mut db = Archive::new(&s).unwrap();
        let (mut state, keys) = committee(&s, FIRST, 0, 1);
        put(&mut state, &keys[index], &bytes);
        let tip = Block::new(&s, FIRST, None, &state).commit(&mut db, &state, &keys);
        assert_eq!(db.view(tip).unwrap().preview_committee(&tip, &CHAMPION), Err(Refusal::Committee));
    }
}

fn freeze(intervals: [u64; 4], key: &[u8]) -> State {
    let mut state = State::new();
    let mut row = [0; 288];
    for (chunk, value) in row.chunks_exact_mut(8).zip(intervals) {
        chunk.copy_from_slice(&value.to_be_bytes());
    }
    put(&mut state, key, &row);
    state
}

#[test]
fn the_original_freeze_is_still_visible_after_two_rotations() {
    let s = schedule();
    let mut db = Archive::new(&s).unwrap();
    let key = KeyBuilder::new(0xe160).b32(&CHAMPION).build();
    let end = FIRST + MINUTE;
    let first = freeze([FIRST, end + SLOT, 0, 0], &key);
    let at = Block::new(&s, FIRST, None, &first).commit(&mut db, &first, std::slice::from_ref(&key));
    let later = freeze([end + 4 * SLOT, end + 5 * SLOT, end + 2 * SLOT, end + 3 * SLOT], &key);
    let tip = Block::new(&s, FIRST + DAY, Some(at), &later).commit(&mut db, &later, std::slice::from_ref(&key));
    let view = db.view(tip).unwrap();
    assert_eq!(view.preview_frozen_at(&CHAMPION, end), Ok(true));
    assert_eq!(view.preview_frozen_at(&CHAMPION, end + SLOT), Ok(false));
    assert_eq!(view.preview_frozen_at(&CHAMPION, tip.time_ms), Ok(false));
    for time in [FIRST - 1, tip.time_ms + 1] {
        assert_eq!(view.preview_frozen_at(&CHAMPION, time), Err(Refusal::Unavailable(Need::Freeze)));
    }
    let execution = Execution {
        network: NETWORK,
        rule_version: 19,
        height: tip.height + 1,
        time_ms: tip.time_ms + SLOT,
        current: &later,
        history: &view,
        parent: Some(tip),
        bls: &Verifier,
    };
    let ledger = Ledger::open(&execution).unwrap();
    assert_eq!(Canonical.freeze(&ledger, &CHAMPION, end), Err(Refusal::Unavailable(Need::Freeze)));
}

#[test]
fn a_proved_absence_differs_from_no_frozen_interval_history() {
    let s = schedule();
    let mut db = Archive::new(&s).unwrap();
    let key = KeyBuilder::new(0xe160).b32(&CHAMPION).build();
    let empty = State::new();
    let block = Block::new(&s, FIRST, None, &empty);
    let at = block.commit(&mut db, &empty, &[]);
    assert_eq!(db.view(at).unwrap().preview_frozen_at(&CHAMPION, FIRST), Err(Refusal::Unavailable(Need::Freeze)));
    db.retain(Archive::witness(&block.header, &block.fields, &empty, &key).unwrap()).unwrap();
    assert_eq!(db.view(at).unwrap().preview_frozen_at(&CHAMPION, FIRST), Ok(false));
}

struct Replay {
    at: Checkpoint,
    posted: Checkpoint,
    parent: Checkpoint,
    event: Original,
    appointment: Appointment,
}

impl CertifiedReplay for Replay {
    fn first(&self, parent: &Checkpoint, champion: &B32, wake: u64) -> Option<(B32, Original)> {
        if self.parent != *parent || self.event.champion != *champion || self.event.wake != wake {
            return None;
        }
        Some((self.posted.root, self.event))
    }

    fn appointment(&self, parent: &Checkpoint, at: &Checkpoint, champion: &B32) -> Option<(B32, Appointment)> {
        if self.parent != *parent || self.event.champion != *champion {
            return None;
        }
        if at.height == self.at.height {
            return Some((self.at.root, self.appointment));
        }
        if at.height == self.posted.height {
            return Some((self.posted.root, self.appointment));
        }
        None
    }
}

#[test]
fn historical_certificates_do_not_override_a_same_block_move() {
    let s = schedule();
    let mut db = Archive::new(&s).unwrap();
    let scenario = Case::new(1);
    let when = FIRST + DAY;
    let key = state_keys::st_store(&id());
    let held = std::slice::from_ref(&key);
    let state = created();
    let birth = Block::new(&s, FIRST - 2 * DAY, None, &state).commit(&mut db, &state, held);
    let later = &scenario.current;
    let at = Block::new(&s, when, Some(birth), later).commit(&mut db, later, held);
    let posted = Block::new(&s, when + MINUTE, Some(at), later).commit(&mut db, later, held);
    let parent = Block::new(&s, when + DAY, Some(posted), later).commit(&mut db, later, held);
    let mut replay = Replay {
        at,
        posted,
        parent,
        event: Original {
            start_height: at.height,
            start_root: at.root,
            post_height: posted.height,
            ..scenario.original.unwrap()
        },
        appointment: Appointment {
            first_height: at.height,
            end_height: parent.height,
            ..scenario.appointment.unwrap()
        },
    };
    let b = body(1, "canonical");
    let leaf = wire::parse(&b).unwrap();
    let check = |current: &State, evidence: &Replay| {
        let view = db.view(parent).unwrap().with_replay(evidence);
        let execution = Execution {
            network: NETWORK,
            rule_version: 19,
            height: parent.height + 1,
            time_ms: parent.time_ms + SLOT,
            current,
            history: &view,
            parent: Some(parent),
            bls: &Verifier,
        };
        let ledger = Ledger::open(&execution)?;
        let movement = store::current(&ledger, &leaf)?;
        let origin = ledger.original(&leaf)?;
        let appointment = ledger.appointment(&leaf, &origin)?;
        store::unchanged(&ledger, &leaf, &movement, birth, &origin)?;
        Ok::<_, Refusal>(appointment)
    };
    assert_eq!(check(later, &replay), Ok(replay.appointment));
    let mut changed = State::new();
    let mut row = next();
    let mut other = first();
    other.root = [71; 32];
    row[5] = dated(&other, FIRST);
    set_store(&mut changed, row);
    assert_eq!(check(&changed, &replay), Err(Refusal::Stale));
    // No creation receipt was supplied. The whole public read must stop.
    let slot = s.slot_at_ms(parent.time_ms).unwrap();
    let view = db.view(parent).unwrap().with_replay(&replay);
    assert_eq!(view.read(slot + 1, later, &Verifier, &id(), &b), Err(Refusal::Unavailable(Need::Registration)));
    assert_eq!(view.read(slot, later, &Verifier, &id(), &b), Err(Refusal::Block));
    replay.posted.root[0] ^= 1;
    assert_eq!(check(later, &replay), Err(Refusal::Unavailable(Need::Original)));
    replay.posted = posted;
    replay.at.root[0] ^= 1;
    assert_eq!(check(later, &replay), Err(Refusal::Unavailable(Need::Appointment)));
    replay.at = at;
    replay.appointment.end_height = posted.height;
    assert_eq!(check(later, &replay), Err(Refusal::Unavailable(Need::Appointment)));
    replay.parent.root[0] ^= 1;
    assert_eq!(check(later, &replay), Err(Refusal::Unavailable(Need::Original)));
}

fn create(follow: bool) -> SignedTx {
    let value = first();
    let (owner, last, wake) = if follow { (CHAMPION, [11; 32], 8) } else { (ZERO32, ZERO32, 0) };
    SignedTx {
        network_id: NETWORK,
        header: TxHeader { rule_version: 19, key_type: 1, principal: CHAMPION, ..TxHeader::default() },
        op_type: standing::CREATE,
        op_version: 1,
        body: Struct(vec![
            Bytes(value.cid.to_vec()),
            Value::b32(&value.root),
            Uint(value.size.into()),
            Uint(1),
            Uint(0),
            Value::b32(&owner),
            Value::b32(&last),
            Uint(wake),
        ]),
        signatures: Vec::new(),
    }
}

// Only the committed roots and receipt are tested. There is no signature
// or real admission in this fixture.
fn include(block: &mut Block, tx: &SignedTx, result_code: u16) -> (B32, B32, B32) {
    let transaction = tx.tx_id().unwrap();
    let others = [[81; 32], [82; 32]];
    let section = list_root("6529.BodySection.v1", &[others[0], others[1], tx.tx_leaf(&transaction)]);
    let represented = Abi::tagged("6529.BodySectionLeaf.v1").uint(6).bytes32(&section).hash();
    let earlier = Abi::tagged("6529.BodySectionLeaf.v1").uint(2).bytes32(&[39; 32]).hash();
    block.header.body_root = list_root("6529.BodyRoot.v1", &[earlier, represented]);
    let before = [[83; 32], [84; 32]];
    let receipt =
        Abi::tagged("6529.TxResult.v1").bytes32(&transaction).uint(result_code.into()).uint(0).uint(25).uint(42).hash();
    block.header.results_root = list_root("6529.TxResults.v1", &[before[0], before[1], receipt]);
    (list_top(&others), list_top(&before), earlier)
}

#[test]
fn a_direct_creation_requires_the_same_ordinal_and_a_successful_receipt() {
    let s = schedule();
    let empty = State::new();
    for (follow, code) in [(false, 0), (false, 0x010d), (true, 0)] {
        let mut db = Archive::new(&s).unwrap();
        let mut block = Block::new(&s, FIRST, None, &empty);
        let tx = create(follow);
        let (transaction, result, section) = include(&mut block, &tx, code);
        let anchor = block.commit(&mut db, &empty, &[]);
        let raw = tx.encode().unwrap();
        let id = object_id(&tx.tx_id().unwrap(), 0, state_keys::family::STORE);
        let proof = Inclusion {
            index: 2,
            count: 3,
            transaction: &transaction,
            result: &result,
            fee_paid: 25,
            ru_used: 42,
            section_index: 1,
            section_count: 2,
            section: &section,
        };
        let header = &block.header;
        if follow || code != 0 {
            // Nonzero follow fields are still refused by the creation rule.
            assert_eq!(db.keep_creation(header, &raw, proof), Err(Refusal::Registration));
            assert!(db.view(anchor).unwrap().accepted_creation(&anchor.root, &id).is_none());
            continue;
        }
        assert_eq!(db.keep_creation(header, &raw, proof), Ok(id));
        let expected = Creation {
            transaction: tx.tx_id().unwrap(),
            height: anchor.height,
            controller: CHAMPION,
            first: first(),
            open_to_all: false,
            leaf: ZERO32,
            wake: 0,
        };
        let view = db.view(anchor).unwrap();
        assert_eq!(view.accepted_creation(&anchor.root, &id), Some(expected.clone()));
        assert!(view.accepted_creation(&[9; 32], &id).is_none());
        for wrong in [
            Inclusion { index: 1, ..proof },
            Inclusion { count: 4, ..proof },
            Inclusion { transaction: &result, ..proof },
            Inclusion { result: &transaction, ..proof },
            Inclusion { section: &result, ..proof },
            Inclusion { section_index: 0, ..proof },
            Inclusion { section_count: 1, ..proof },
            Inclusion { fee_paid: 26, ..proof },
            Inclusion { ru_used: 43, ..proof },
        ] {
            assert_eq!(db.keep_creation(header, &raw, wrong), Err(Refusal::Registration));
        }
        let mut fork = header.clone();
        fork.results_root[0] ^= 1;
        assert_eq!(db.keep_creation(&fork, &raw, proof), Err(Refusal::Block));
        let mut trailing = raw;
        trailing.push(0);
        assert_eq!(db.keep_creation(header, &trailing, proof), Err(Refusal::Registration));
        assert_eq!(db.view(anchor).unwrap().accepted_creation(&anchor.root, &id), Some(expected));
    }
}
