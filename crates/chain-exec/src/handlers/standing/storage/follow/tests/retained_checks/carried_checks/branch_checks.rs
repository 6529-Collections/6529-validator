//! Replay exact post-states and inner action positions on synthetic branches.
//! No signature or appointment is created here. The only signed wake comes
//! from the existing historical vector in the parent tests.

use super::super::super::super::retained::{
    branch::{Accepted, Branch, Incoming, Record},
    confirmed::{self, AcceptedAction, AcceptedHistory, Outcome, Receipt},
};
use super::*;

fn accepted<'a>(block: &'a Block, state: &'a State) -> Accepted<'a> {
    Accepted { header: &block.header, fields: &block.fields, state }
}

struct Facts {
    selected: Option<Position>,
    approval: AcceptedAction,
    receipt: Receipt,
    term: confirmed::Appointment,
}

impl AcceptedHistory for Facts {
    fn selected(&self, height: u64, tx: u32, action: u32) -> Option<&Position> {
        self.selected.as_ref().filter(|p| (p.block.height, p.transaction_index, p.action_index) == (height, tx, action))
    }

    fn action(&self, _: &Position) -> Option<&AcceptedAction> {
        Some(&self.approval)
    }

    fn receipt(&self, _: &Position) -> Option<&Receipt> {
        Some(&self.receipt)
    }

    fn appointment(&self, _: &Position, _: &B32) -> Option<&confirmed::Appointment> {
        Some(&self.term)
    }
}

struct Chain<'s> {
    branch: Branch<'s>,
    first: Block,
    before: State,
    after: State,
    birth: Block,
    at: Position,
    case: Case,
}

impl<'s> Chain<'s> {
    fn new(schedule: &'s Schedule) -> Self {
        let mut branch = Branch::new(schedule).unwrap();
        let mut before = State::new();
        principal(&mut before, 5);
        let mut fields = records::zero_value(state_keys::family::CHAMPION).unwrap();
        // An all-zero 0x1401 row is a deletion. Retain a legacy founder without a committee key.
        fields[0] = Value::b32(&[77; 32]);
        records::write(&mut before, &state_keys::champion(&CHAMPION), fields).unwrap();
        let first = Block::new(schedule, BIRTH - SLOT, None, &before);
        let parent = branch.append(accepted(&first, &before)).unwrap();

        // Another operation earlier in this same block took number 1.
        // The selected inner action starts at the resulting roots.
        let other = [58; 32];
        assert_eq!(crate::numbers::assign(&mut before, NUMBER, &ZERO32, &other, parent.height + 1), Ok(1));
        let (application, registration) = before.roots();
        assert_ne!(first.fields.app_state_root, application);
        let mut after = before.fork();
        set_store(&mut after, initial());
        assert_eq!(crate::numbers::assign(&mut after, NUMBER, &ZERO32, &id(), parent.height + 1), Ok(2));
        let mut birth = Block::new(schedule, BIRTH, Some(parent), &after);
        let section = list_root("6529.BodySection.v1", &[TX_LEAF]);
        let item = Abi::tagged("6529.BodySectionLeaf.v1").uint(6).bytes32(&section).hash();
        birth.header.body_root = list_root("6529.BodyRoot.v1", &[item]);
        let result = Abi::tagged("6529.TxResult.v1").bytes32(&CARRIER).uint(0).uint(0).uint(5).uint(6).hash();
        birth.header.results_root = list_root("6529.TxResults.v1", &[result]);
        let block = branch.append(accepted(&birth, &after)).unwrap();
        let at = Position { parent, block, transaction_index: 0, action_index: 1, application, registration };
        Self { branch, first, before, after, birth, at, case: Case::new(0) }
    }

    fn source(&self) -> Facts {
        let position = self.at;
        let committee = self.case.public_key;
        let revision = self.case.appointment.unwrap().revision;
        let approval = AcceptedAction {
            position,
            carrier: 0x1103,
            carrier_id: CARRIER,
            leaf: TX_LEAF,
            champion: CHAMPION,
            key_type: 16,
            committee,
            revision,
            operation: (standing::CREATE, 1),
            body: create(true).body,
        };
        let receipt = Receipt {
            position,
            carrier_id: CARRIER,
            leaf: TX_LEAF,
            champion: CHAMPION,
            operation: approval.operation,
            body: approval.body.clone(),
            outcome: Outcome::Committed(TRANSACTION),
        };
        let term = confirmed::Appointment { position, champion: CHAMPION, committee, revision };
        Facts { selected: Some(position), approval, receipt, term }
    }

    fn creation(&mut self, source: &Facts) -> Check<B32> {
        let block = accepted(&self.birth, &self.after);
        let input = Carried { header: &self.birth.header, before: &self.before, action_index: 1, proof: proof() };
        self.branch.stage_fixture(block, input, source, &Verifier, self.case.public_key)
    }

    fn advance(&mut self, schedule: &Schedule, from: Checkpoint, time: u64) -> Checkpoint {
        let block = Block::new(schedule, time, Some(from), &self.after);
        let input = accepted(&block, &self.after);
        let tip = self.branch.append(input).unwrap();
        self.branch.retain(input, Record::Store(id())).unwrap();
        self.branch.retain(input, Record::Champion(CHAMPION)).unwrap();
        tip
    }

    fn history(&mut self, schedule: &Schedule) -> Replay {
        let source = self.source();
        self.creation(&source).unwrap();
        let at = self.advance(schedule, self.at.block, FIRST);
        let posted = self.advance(schedule, at, FIRST + MINUTE);
        let parent = self.advance(schedule, posted, FIRST + DAY);
        Replay {
            at,
            posted,
            parent,
            event: Original {
                start_height: at.height,
                start_root: at.root,
                post_height: posted.height,
                ..self.case.original.unwrap()
            },
            appointment: Appointment {
                first_height: self.at.block.height,
                end_height: parent.height,
                ..self.case.appointment.unwrap()
            },
        }
    }

    fn seal(&mut self, s: &Schedule, replay: &Replay) -> Check<()> {
        let b = body(0, "canonical");
        let input = Incoming {
            parent: replay.parent,
            slot: s.slot_at_ms(replay.parent.time_ms).unwrap() + 1,
            current: &self.after,
            replay,
            body: &b,
            bls: &Verifier,
        };
        self.branch.certify_fixture(input, &self.case)
    }
}

#[test]
fn legacy_champion_and_proved_absence_do_not_supply_authority() {
    let s = schedule();
    let mut c = Chain::new(&s);
    let block = accepted(&c.birth, &c.after);
    assert_eq!(c.branch.retain(block, Record::Champion(CHAMPION)), Ok(()));
    let key = state_keys::champion(&CHAMPION);
    let tip = c.at.block;
    let view = c.branch.view(tip).unwrap();
    let old = view.proof(&tip, &key).unwrap();
    assert!(old.verify(&tip.root).is_ok());
    assert!(old.proof.value.is_some());
    let anchor = Record::Anchor { minute: 5, poster: [13; 32] };
    assert_eq!(c.branch.retain(block, anchor), Ok(()));
    let anchor_key = authority::anchor_key(5, &[13; 32]).unwrap();
    let view = c.branch.view(tip).unwrap();
    let missing = view.proof(&tip, &anchor_key).unwrap();
    assert!(missing.verify(&tip.root).is_ok());
    assert!(missing.proof.value.is_none());
    assert_eq!(c.branch.retain(block, Record::Freeze(CHAMPION)), Err(Refusal::Unavailable(Need::Freeze)));
    let source = c.source();
    let input = Carried { header: &c.birth.header, before: &c.before, action_index: 1, proof: proof() };
    assert_eq!(
        c.branch.retain_creation(block, input, &source, &Verifier),
        Err(Refusal::Unavailable(Need::CommitteeKey))
    );
    assert!(c.branch.executed(&c.at).is_none());
    let view = c.branch.view(tip).unwrap();
    assert!(view.accepted_creation(&tip.root, &id()).is_none());
    assert!(view.proof(&tip, &state_keys::st_store(&id())).is_none());
    assert!(view.proof(&tip, &key).is_some());
}

#[test]
fn a_matching_family_number_does_not_substitute_a_different_record_layout() {
    use Ty::{Bytes as Var, BytesN, Uint as U};
    let mut key = vec![("namespace", U(16)), ("window", U(32)), ("poster", BytesN(32)), ("keyIndex", U(16))];
    let mut value = vec![
        ("mode", U(8)),
        ("root", BytesN(32)),
        ("leafCount", U(32)),
        ("itemCount", U(64)),
        ("value", U(128)),
        ("listCid", Var(64)),
        ("postedAt", U(64)),
    ];
    assert!(authority::anchor_shape(&key, &value));
    key[1].1 = U(64);
    assert!(!authority::anchor_shape(&key, &value));
    key[1].1 = U(32);
    value.swap(2, 3);
    assert!(!authority::anchor_shape(&key, &value));
    value.swap(2, 3);
    value[5].1 = Var(128);
    assert!(!authority::anchor_shape(&key, &value));
    let freeze = vec![("championId", BytesN(32))];
    let mut intervals = vec![("sinceMs", U(64)), ("untilMs", U(64)), ("prevSinceMs", U(64)), ("prevUntilMs", U(64))];
    assert!(authority::freeze_shape(&freeze, &intervals));
    assert!(!authority::freeze_shape(&key, &intervals));
    intervals[0].0 = "frozenSinceMs";
    assert!(!authority::freeze_shape(&freeze, &intervals));
    intervals[0].0 = "sinceMs";
    intervals.pop();
    assert!(!authority::freeze_shape(&freeze, &intervals));
}

#[test]
fn a_state_from_another_position_cannot_be_captured_or_appended() {
    let s = schedule();
    let mut c = Chain::new(&s);
    let bad = accepted(&c.birth, &c.before);
    assert_eq!(c.branch.retain(bad, Record::Store(id())), Err(Refusal::Block));
    let next = Block::new(&s, FIRST, Some(c.at.block), &c.after);
    assert_eq!(c.branch.append(accepted(&next, &c.before)), Err(Refusal::Block));
    let view = c.branch.view(c.at.block).unwrap();
    assert!(view.proof(&c.at.block, &state_keys::st_store(&id())).is_none());
    let mut sibling = Block::new(&s, BIRTH, Some(c.at.parent), &c.after);
    sibling.header.body_root[0] ^= 1;
    assert_eq!(c.branch.retain(accepted(&sibling, &c.after), Record::Store(id())), Err(Refusal::Block));
    let absent = [90; 32];
    c.branch.retain(accepted(&c.birth, &c.after), Record::Store(absent)).unwrap();
    let witness = c.branch.view(c.at.block).unwrap().proof(&c.at.block, &state_keys::st_store(&absent)).unwrap();
    assert!(witness.verify(&c.at.block.root).is_ok());
    assert!(witness.proof.value.is_none());
}

#[test]
fn committed_inner_reads_use_the_actual_pre_action_roots_after_other_writes() {
    let s = schedule();
    let mut c = Chain::new(&s);
    let source = c.source();
    let before = c.before.roots();
    let after = c.after.roots();
    assert_eq!(c.creation(&source), Ok(id()));
    assert_eq!(c.creation(&source), Ok(id()));
    let key = state_keys::number_counter(NUMBER, &ZERO32);
    let proof = c.branch.before(&c.at, &key).unwrap();
    assert!(proof.verify(&c.at.application).is_ok());
    assert!(proof.verify(&c.first.fields.app_state_root).is_err());
    assert!(proof.verify(&after.0).is_err());
    let key = state_keys::st_store(&id());
    let empty = c.branch.before(&c.at, &key).unwrap();
    assert!(empty.value.is_none());
    assert_eq!(c.branch.executed(&c.at).unwrap().transaction, TRANSACTION);
    let tip = c.at.block;
    let view = c.branch.view(tip).unwrap();
    assert_eq!(view.accepted_creation(&tip.root, &id()).unwrap().height, tip.height);
    let key = state_keys::number_to_id(NUMBER, &ZERO32, 2);
    let assigned = view.proof(&tip, &key).unwrap();
    assert!(assigned.verify(&tip.root).is_ok());
    assert!(assigned.proof.value.is_some());
    assert_eq!(c.before.roots(), before);
    assert_eq!(c.after.roots(), after);
}

#[test]
fn rejected_or_unselected_inner_actions_cannot_seed_the_cache() {
    let s = schedule();
    let mut c = Chain::new(&s);
    for i in 0..10 {
        let mut source = c.source();
        match i {
            0 => source.selected = None,
            1 => source.selected.as_mut().unwrap().application = c.first.fields.app_state_root,
            2 => source.selected.as_mut().unwrap().registration[0] ^= 1,
            3 => source.approval.key_type = 2,
            4 => source.term.revision.term += 1,
            5 => source.receipt.outcome = Outcome::Held,
            6 => source.receipt.outcome = Outcome::Refused,
            7 => source.receipt.outcome = Outcome::Committed(CARRIER),
            8 => source.approval.position.block.root[0] ^= 1,
            _ => source.receipt.leaf[0] ^= 1,
        }
        assert!(c.creation(&source).is_err(), "{i}");
        assert!(c.branch.executed(&c.at).is_none());
        let view = c.branch.view(c.at.block).unwrap();
        assert!(view.accepted_creation(&c.at.block.root, &id()).is_none());
        assert!(view.proof(&c.at.block, &state_keys::principal(&CHAMPION)).is_none());
    }
}

#[test]
fn rollback_removes_action_proofs_and_refuses_sibling_data() {
    let s = schedule();
    let mut c = Chain::new(&s);
    let source = c.source();
    c.creation(&source).unwrap();
    let ancestor = c.at.parent;
    let old = c.at.block;
    let mut sibling = Block::new(&s, BIRTH, Some(ancestor), &c.after);
    sibling.header.results_root[0] ^= 1;
    let mut forged = ancestor;
    forged.root[0] ^= 1;
    assert_eq!(c.branch.rewind(forged), Err(Refusal::Block));
    assert!(c.branch.executed(&c.at).is_some());
    c.branch.rewind(ancestor).unwrap();
    assert!(c.branch.view(old).is_err());
    assert!(c.branch.executed(&c.at).is_none());
    assert!(c.branch.before(&c.at, &state_keys::champion(&CHAMPION)).is_none());
    let tip = c.branch.append(accepted(&sibling, &c.after)).unwrap();
    assert_eq!(tip.height, old.height);
    assert_ne!(tip.root, old.root);
    assert!(c.creation(&source).is_err());
    let view = c.branch.view(tip).unwrap();
    assert!(view.accepted_creation(&tip.root, &id()).is_none());
    assert!(view.proof(&old, &state_keys::st_store(&id())).is_none());
    assert!(view.proof(&tip, &state_keys::st_store(&id())).is_none());
}

#[test]
fn unregistered_key_prevents_wake_retention_even_with_a_replay_source() {
    let s = schedule();
    let mut c = Chain::new(&s);
    let replay = c.history(&s);
    let bytes = body(0, "canonical");
    let input = Incoming {
        parent: replay.parent,
        slot: s.slot_at_ms(replay.parent.time_ms).unwrap() + 1,
        current: &c.after,
        replay: &replay,
        body: &bytes,
        bls: &Verifier,
    };
    assert_eq!(c.branch.retain_wake(input), Err(Refusal::Unavailable(Need::CommitteeKey)));
    let view = c.branch.view(replay.parent).unwrap();
    assert!(view.original(&replay.parent.root, &CHAMPION, 9).is_none());
    assert!(view.certified_appointment(&replay.parent.root, &CHAMPION, replay.at.height).is_none());
}

#[test]
fn authenticated_wake_can_be_retained_at_its_post_and_rechecked_later() {
    let s = schedule();
    let mut c = Chain::new(&s);
    let source = c.source();
    c.creation(&source).unwrap();
    let at = c.advance(&s, c.at.block, FIRST);
    let posted = c.advance(&s, at, FIRST + MINUTE);
    let replay = Replay {
        at,
        posted,
        parent: posted,
        event: Original {
            start_height: at.height,
            start_root: at.root,
            post_height: posted.height,
            ..c.case.original.unwrap()
        },
        appointment: Appointment {
            first_height: c.at.block.height,
            end_height: posted.height + 1,
            ..c.case.appointment.unwrap()
        },
    };
    c.seal(&s, &replay).unwrap();
    let parent = c.advance(&s, posted, FIRST + DAY);
    let view = c.branch.view(parent).unwrap();
    assert_eq!(view.original(&parent.root, &CHAMPION, 9), Some(replay.event));
    assert_eq!(view.certified_appointment(&parent.root, &CHAMPION, at.height), Some(replay.appointment));
    assert_eq!(view.certified_appointment(&parent.root, &CHAMPION, posted.height), Some(replay.appointment));
    assert!(view.certified_appointment(&parent.root, &CHAMPION, c.at.block.height).is_none());
    assert!(view.original(&posted.root, &CHAMPION, 9).is_none());
    let bytes = body(0, "canonical");
    let execution = Execution {
        network: NETWORK,
        rule_version: 19,
        height: parent.height + 1,
        time_ms: parent.time_ms + SLOT,
        parent: Some(parent),
        current: &c.after,
        history: &view,
        bls: &Verifier,
    };
    let update = observe(&execution, &id(), &bytes, &c.case).unwrap();
    assert_eq!(update.wake, 9);
    assert_eq!(update.leaf, replay.event.leaf);
    assert_eq!(update.revision, replay.appointment.revision);
    assert_eq!(read(&execution, &id(), &bytes), Err(Refusal::Unavailable(Need::CommitteeKey)));
    let mut changed = c.after.fork();
    set_store(&mut changed, next());
    let later = Execution { current: &changed, ..execution };
    assert!(observe(&later, &id(), &bytes, &c.case).is_err());
}

#[test]
fn invalid_intervals_and_missing_historical_revisions_never_become_evidence() {
    let s = schedule();
    let mut c = Chain::new(&s);
    let mut replay = c.history(&s);
    let clean = replay.appointment;
    replay.appointment.end_height = replay.posted.height;
    assert!(c.seal(&s, &replay).is_err());
    replay.appointment = clean;
    replay.appointment.revision.term += 1;
    assert_eq!(c.seal(&s, &replay), Err(Refusal::Committee));
    replay.appointment = clean;
    replay.event.start_root[0] ^= 1;
    assert_eq!(c.seal(&s, &replay), Err(Refusal::Unavailable(Need::Original)));
    replay.event.start_root[0] ^= 1;
    let close = FIRST + MINUTE;
    c.case.retained = [close - 1, close + SLOT, 0, 0];
    assert_eq!(c.seal(&s, &replay), Err(Refusal::Unavailable(Need::Freeze)));
    c.case.live = c.case.retained;
    assert_eq!(c.seal(&s, &replay), Err(Refusal::Frozen));
    let view = c.branch.view(replay.parent).unwrap();
    assert!(view.original(&replay.parent.root, &CHAMPION, 9).is_none());
    assert!(view.certified_appointment(&replay.parent.root, &CHAMPION, replay.posted.height).is_none());
}

#[test]
fn a_later_claim_cannot_replace_the_first_authenticated_wake() {
    let s = schedule();
    let mut c = Chain::new(&s);
    let mut replay = c.history(&s);
    let initial = replay.event;
    c.seal(&s, &replay).unwrap();
    c.seal(&s, &replay).unwrap();
    replay.event.first_seen_ms += 1;
    assert_eq!(c.seal(&s, &replay), Err(Refusal::Link));
    replay.event = initial;
    replay.event.poster[0] ^= 1;
    assert_eq!(c.seal(&s, &replay), Err(Refusal::Anchor));
    let view = c.branch.view(replay.parent).unwrap();
    assert_eq!(view.original(&replay.parent.root, &CHAMPION, 9), Some(initial));
    assert!(view.original(&replay.parent.root, &CHAMPION, 10).is_none());
}

#[test]
fn an_orphaned_confirmation_is_dropped_even_when_its_post_survives() {
    let s = schedule();
    let mut c = Chain::new(&s);
    let replay = c.history(&s);
    c.seal(&s, &replay).unwrap();
    let old = replay.parent;
    let kept = replay.posted;
    c.branch.rewind(kept).unwrap();
    let mut sibling = Block::new(&s, old.time_ms, Some(kept), &c.after);
    sibling.header.body_root[0] ^= 1;
    let parent = c.branch.append(accepted(&sibling, &c.after)).unwrap();
    assert_eq!(parent.height, old.height);
    assert_ne!(parent.root, old.root);
    assert!(c.branch.view(old).is_err());
    let view = c.branch.view(parent).unwrap();
    assert!(view.original(&parent.root, &CHAMPION, 9).is_none());
    assert!(view.certified_appointment(&parent.root, &CHAMPION, kept.height).is_none());
    assert!(view.accepted_creation(&parent.root, &id()).is_some());
    assert!(c.branch.executed(&c.at).is_some());
    assert!(c.seal(&s, &replay).is_err());
    let fresh = Replay { parent, ..replay };
    c.seal(&s, &fresh).unwrap();
    assert_eq!(c.branch.view(parent).unwrap().original(&parent.root, &CHAMPION, 9), Some(fresh.event));
}

#[test]
fn a_refreshed_view_rechecks_the_original_minute_and_current_store() {
    let s = schedule();
    let mut chain = Chain::new(&s);
    let replay = chain.history(&s);
    chain.seal(&s, &replay).unwrap();
    let bytes = body(0, "canonical");
    let parent = replay.parent;
    let end = (u64::from(replay.event.minute) + 1) * MINUTE;
    assert_eq!(end, replay.posted.time_ms);
    assert!(parent.time_ms > end);

    // Every call reconstructs the view from the selected branch. Keep the
    // original evidence, and vary only what a fresh read observes.
    let check = |case: &Case, state: &State| {
        let view = chain.branch.view(parent).unwrap();
        assert_eq!(view.original(&parent.root, &CHAMPION, 9), Some(replay.event));
        let execution = Execution {
            network: NETWORK,
            rule_version: 19,
            height: parent.height + 1,
            time_ms: parent.time_ms + SLOT,
            parent: Some(parent),
            current: state,
            history: &view,
            bls: &Verifier,
        };
        observe(&execution, &id(), &bytes, case)
    };
    let expected = check(&chain.case, &chain.after).unwrap();
    assert_eq!(expected.minute, replay.event.minute);
    assert_eq!(expected.revision, replay.appointment.revision);

    let mut case = Case::new(0);
    case.retained = [end, end + 1, 0, 0];
    assert_eq!(check(&case, &chain.after), Err(Refusal::Unavailable(Need::Freeze)));
    case.live = case.retained;
    assert_eq!(check(&case, &chain.after), Err(Refusal::Frozen));
    case.list[0] ^= 1;
    assert_eq!(check(&case, &chain.after), Err(Refusal::Anchor));
    case.list[0] ^= 1;
    case.retained = [end - 1, end, 0, 0];
    case.live = case.retained;
    assert_eq!(check(&case, &chain.after).as_ref(), Ok(&expected));

    // Same parent, different pre-action state after an earlier operation.
    let mut moved = chain.after.fork();
    set_store(&mut moved, next());
    assert_eq!(check(&case, &moved), Err(Refusal::Link));
    assert_eq!(check(&case, &chain.after), Ok(expected));
}
