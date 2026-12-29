//! The fixture models post-execution evidence, not a new act envelope.
//! Only the pre-existing leaf vector carries a committee signature.

use super::super::super::super::Store;
use super::super::super::retained::{Carried, Executed, ExecutedActs, Position};
use super::*;
use chain_tx::schema::Ty;

mod branch_checks;
#[cfg(feature = "test-clock")]
mod charged;

const CARRIER: B32 = [67; 32];
const TX_LEAF: B32 = [68; 32];
const BIRTH: u64 = FIRST - 2 * DAY;

struct Acts {
    action: Option<Executed>,
    revision: Option<Revision>,
}

impl ExecutedActs for Acts {
    fn completed(&self, _: &Position) -> Option<Executed> {
        // Return the fixture unconditionally so the reader has to compare
        // the full context, even for a stale cached answer.
        self.action.clone()
    }

    fn revision(&self, _: &Position, _: &B32, _: &[u8; 48]) -> Option<Revision> {
        self.revision
    }
}

struct Scenario<'a> {
    archive: Archive<'a>,
    block: Block,
    before: State,
    after: State,
    at: Position,
    case: Case,
}

fn proof() -> Inclusion<'static> {
    Inclusion {
        index: 0,
        count: 1,
        transaction: &[],
        result: &[],
        fee_paid: 5,
        ru_used: 6,
        section_index: 0,
        section_count: 1,
        section: &[],
    }
}

fn keys_needed() -> [Vec<u8>; 4] {
    [
        state_keys::st_store(&id()),
        state_keys::principal(&CHAMPION),
        state_keys::id_to_number(NUMBER, &ZERO32, &id()),
        state_keys::number_to_id(NUMBER, &ZERO32, 1),
    ]
}

fn principal(s: &mut State, kind: u128) {
    let mut fields = records::zero_value(state_keys::family::PRINCIPAL).unwrap();
    fields[0] = Uint(kind);
    fields[1] = Uint(1);
    records::write(s, &state_keys::principal(&CHAMPION), fields).unwrap();
}

impl<'a> Scenario<'a> {
    fn new(schedule: &'a Schedule) -> Self {
        Self::make(schedule, &keys_needed(), |_| {}, |_| {})
    }

    fn make(
        schedule: &'a Schedule,
        keys: &[Vec<u8>],
        pre: impl FnOnce(&mut State),
        post: impl FnOnce(&mut State),
    ) -> Self {
        let mut archive = Archive::new(schedule).unwrap();
        let mut before = State::new();
        principal(&mut before, 5);
        let champion = records::zero_value(state_keys::family::CHAMPION).unwrap();
        records::write(&mut before, &state_keys::champion(&CHAMPION), champion).unwrap();
        records::write(
            &mut before,
            &state_keys::champion_term_key(&CHAMPION, 0),
            vec![Value::b32(&ROLE), Value::b32(&[27; 32]), Uint(BIRTH.into())],
        )
        .unwrap();
        let parent = Block::new(schedule, BIRTH - SLOT, None, &before).commit(&mut archive, &before, &[]);
        let mut after = before.fork();
        pre(&mut before);
        set_store(&mut after, initial());
        assert_eq!(crate::numbers::assign(&mut after, NUMBER, &ZERO32, &id(), parent.height + 1), Ok(1));
        post(&mut after);
        let mut block = Block::new(schedule, BIRTH, Some(parent), &after);
        let section = list_root("6529.BodySection.v1", &[TX_LEAF]);
        let item = Abi::tagged("6529.BodySectionLeaf.v1").uint(6).bytes32(&section).hash();
        block.header.body_root = list_root("6529.BodyRoot.v1", &[item]);
        let result = Abi::tagged("6529.TxResult.v1").bytes32(&CARRIER).uint(0).uint(0).uint(5).uint(6).hash();
        block.header.results_root = list_root("6529.TxResults.v1", &[result]);
        let point = block.commit(&mut archive, &after, keys);
        let (application, registration) = before.roots();
        let at = Position { parent, block: point, transaction_index: 0, action_index: 1, application, registration };
        Self { archive, block, before, after, at, case: Case::new(0) }
    }

    fn acts(&self) -> Acts {
        let revision = self.case.appointment.unwrap().revision;
        let action = Executed {
            position: self.at,
            carrier: 0x1103,
            carrier_id: CARRIER,
            carrier_leaf: TX_LEAF,
            operation: (standing::CREATE, 1),
            transaction: TRANSACTION,
            champion: CHAMPION,
            committee: self.case.public_key,
            revision,
            body: create(true).body,
        };
        Acts { action: Some(action), revision: Some(revision) }
    }

    fn fixture(&mut self, acts: &Acts) -> Check<B32> {
        let input = Carried { header: &self.block.header, before: &self.before, action_index: 1, proof: proof() };
        self.archive.capture_fixture(input, acts, &Verifier, self.case.public_key)
    }

    fn stored(&self) -> Option<Creation> {
        self.archive.view(self.at.block).unwrap().accepted_creation(&self.at.block.root, &id())
    }
}

fn field(acts: &mut Acts, index: usize, value: Value) {
    let Struct(fields) = &mut acts.action.as_mut().unwrap().body else { unreachable!() };
    fields[index] = value;
}

#[test]
fn normal_replay_stays_closed_with_only_a_founder_and_a_term_grant() {
    let s = schedule();
    let mut x = Scenario::new(&s);
    let before = x.before.roots();
    let after = x.after.roots();
    let acts = x.acts();
    let input = Carried { header: &x.block.header, before: &x.before, action_index: 1, proof: proof() };
    assert_eq!(
        x.archive.keep_champion_creation(input, &acts, &Verifier),
        Err(Refusal::Unavailable(Need::CommitteeKey))
    );
    let waiting = Acts { action: None, revision: acts.revision };
    assert_eq!(
        x.archive.keep_champion_creation(input, &waiting, &Verifier),
        Err(Refusal::Unavailable(Need::Registration))
    );
    assert_eq!(x.before.roots(), before);
    assert_eq!(x.after.roots(), after);
    assert!(x.stored().is_none());
}

#[test]
fn the_registered_named_key_has_exactly_48_bytes_and_no_alias() {
    let key = Case::new(0).public_key;
    let selected = authority::select_committee;
    let shape = vec![("keyId", Ty::BytesN(32)), ("committeeKey", Ty::Bytes(48)), ("commitments", Ty::BytesN(32))];
    let fields = vec![Value::b32(&ROLE), Bytes(key.to_vec()), Value::b32(&ROSTER)];
    assert_eq!(selected(&shape, &fields), Ok(key));
    let no = Err(Refusal::Unavailable(Need::CommitteeKey));
    for width in [0, 32, 47, 49, 96] {
        let mut values = fields.clone();
        values[1] = Bytes(vec![7; width]);
        assert_eq!(selected(&shape, &values), no);
    }
    let mut wrong = shape.clone();
    wrong[1] = ("key", Ty::Bytes(48));
    assert_eq!(selected(&wrong, &fields), no);
    wrong[1] = ("committeeKey", Ty::BytesN(32));
    assert_eq!(selected(&wrong, &fields), no);
    wrong[1] = ("committeeKey", Ty::Bytes(47));
    assert_eq!(selected(&wrong, &fields), no);
    let mut duplicate = shape.clone();
    duplicate[2] = ("committeeKey", Ty::Bytes(48));
    assert_eq!(selected(&duplicate, &fields), no);
    assert_eq!(selected(&shape, &fields[..2]), no);
}

#[test]
fn a_carried_creation_can_feed_the_first_real_signed_leaf_in_a_synthetic_history() {
    let s = schedule();
    let mut x = Scenario::new(&s);
    let before = x.before.roots();
    let after = x.after.roots();
    let acts = x.acts();
    assert_ne!(object_id(&CARRIER, 0, state_keys::family::STORE), id());
    assert_eq!(x.fixture(&acts), Ok(id()));
    assert_eq!(x.fixture(&acts), Ok(id()));
    let mut expected = x.case.creation.clone().unwrap();
    expected.height = x.at.block.height;
    assert_eq!(x.stored(), Some(expected));
    let keys = [state_keys::st_store(&id())];
    let at = Block::new(&s, FIRST, Some(x.at.block), &x.after).commit(&mut x.archive, &x.after, &keys);
    let posted = Block::new(&s, FIRST + MINUTE, Some(at), &x.after).commit(&mut x.archive, &x.after, &keys);
    let parent = Block::new(&s, FIRST + DAY, Some(posted), &x.after).commit(&mut x.archive, &x.after, &keys);
    let replay = Replay {
        at,
        posted,
        parent,
        event: Original {
            start_height: at.height,
            start_root: at.root,
            post_height: posted.height,
            ..x.case.original.unwrap()
        },
        appointment: Appointment {
            first_height: x.at.block.height,
            end_height: parent.height,
            ..x.case.appointment.unwrap()
        },
    };
    let view = x.archive.view(parent).unwrap().with_replay(&replay);
    let execution = Execution {
        network: NETWORK,
        rule_version: 19,
        height: parent.height + 1,
        time_ms: parent.time_ms + SLOT,
        current: &x.after,
        history: &view,
        parent: Some(parent),
        bls: &Verifier,
    };
    let b = body(0, "canonical");
    let result = observe(&execution, &id(), &b, &x.case).unwrap();
    assert_eq!(result.store, id());
    assert_eq!(result.version_sequence, 1);
    assert_eq!(result.wake, 9);
    assert_eq!(read(&execution, &id(), &b), Err(Refusal::Unavailable(Need::CommitteeKey)));
    assert_eq!(x.before.roots(), before);
    assert_eq!(x.after.roots(), after);
}

#[test]
fn a_held_or_different_action_cannot_be_replaced_with_outer_success() {
    let s = schedule();
    let mut x = Scenario::new(&s);
    for index in 0..15 {
        let mut acts = x.acts();
        let action = acts.action.as_mut().unwrap();
        match index {
            0 => acts.action = None,
            1 => action.carrier = standing::CREATE,
            2 => action.operation = (standing::MOVE, 1),
            3 => action.operation.1 = 2,
            4 => action.position.block.root[0] ^= 1,
            5 => action.position.parent.root[0] ^= 1,
            6 => action.position.application[0] ^= 1,
            7 => action.position.registration[0] ^= 1,
            8 => action.position.transaction_index = 1,
            9 => action.position.action_index = 0,
            10 => action.carrier_id[0] ^= 1,
            11 => action.carrier_leaf[0] ^= 1,
            12 => action.transaction = CARRIER,
            13 => action.champion = [28; 32],
            _ => action.transaction = ZERO32,
        }
        assert!(x.fixture(&acts).is_err(), "change {index}");
        assert!(x.stored().is_none());
    }
}

#[test]
fn a_new_term_with_the_same_key_cannot_approve_an_old_action() {
    let s = schedule();
    let mut x = Scenario::new(&s);
    for index in 0..6 {
        let mut acts = x.acts();
        let action = acts.action.as_mut().unwrap();
        match index {
            0 => acts.revision = None,
            1 => action.revision.term += 1,
            2 => action.revision.revision += 1,
            3 => action.revision.transcript[0] ^= 1,
            4 => action.revision.transcript = ZERO32,
            _ => action.committee[0] ^= 1,
        }
        assert!(x.fixture(&acts).is_err());
        assert!(x.stored().is_none());
    }
    let mut acts = x.acts();
    acts.action.as_mut().unwrap().committee = [0; 48];
    let input = Carried { header: &x.block.header, before: &x.before, action_index: 1, proof: proof() };
    assert_eq!(x.archive.capture_fixture(input, &acts, &Verifier, [0; 48]), Err(Refusal::Committee));
    assert!(x.stored().is_none());
}

#[test]
fn a_carried_body_must_reproduce_the_registered_initial_version() {
    let s = schedule();
    let mut x = Scenario::new(&s);
    for (index, value) in [
        (0, Bytes(vec![1; 37])),
        (1, Value::b32(&ZERO32)),
        (2, Uint(1)),
        (3, Uint(2)),
        (4, Uint(2)),
        (4, Uint(1)),
        (5, Value::b32(&ZERO32)),
        (5, Value::b32(&[9; 32])),
        (6, Value::b32(&ZERO32)),
        (6, Value::b32(&[13; 32])),
        (7, Uint(9)),
        (7, Uint(u128::MAX)),
    ] {
        let mut acts = x.acts();
        field(&mut acts, index, value);
        assert!(x.fixture(&acts).is_err(), "field {index}");
        assert!(x.stored().is_none());
    }
    let mut acts = x.acts();
    acts.action.as_mut().unwrap().body = create(false).body;
    assert_eq!(x.fixture(&acts), Err(Refusal::Registration));
    assert!(x.stored().is_none());
}

#[test]
fn an_unproved_registration_or_old_number_does_not_create_a_receipt() {
    let s = schedule();
    let keys = keys_needed();
    for i in 0..keys.len() {
        let mut subset = keys.to_vec();
        subset.remove(i);
        let mut x = Scenario::make(&s, &subset, |_| {}, |_| {});
        let acts = x.acts();
        assert_eq!(x.fixture(&acts), Err(Refusal::Unavailable(Need::Registration)));
        assert!(x.stored().is_none());
    }
    for i in 0..6 {
        let mut x = Scenario::make(
            &s,
            &keys,
            |pre| match i {
                0 => principal(pre, 1),
                1 => set_store(pre, initial()),
                2 => {
                    crate::numbers::assign(pre, NUMBER, &ZERO32, &id(), 1).unwrap();
                }
                3 => {
                    records::write(pre, &keys[3], vec![Value::b32(&[21; 32]), Uint(1)]).unwrap();
                }
                _ => {}
            },
            |post| match i {
                4 => principal(post, 1),
                5 => {
                    records::write(post, &keys[2], vec![Uint(1), Uint(3)]).unwrap();
                }
                _ => {}
            },
        );
        let before = x.before.roots();
        let after = x.after.roots();
        let acts = x.acts();
        assert!(x.fixture(&acts).is_err(), "case {i}");
        assert!(x.stored().is_none());
        assert_eq!(x.before.roots(), before);
        assert_eq!(x.after.roots(), after);
    }
}

#[test]
fn the_store_codec_survives_counter_updates_and_refuses_manual_move_or_deletion() {
    let s = schedule();
    let mut x = Scenario::make(
        &s,
        &keys_needed(),
        |_| {},
        |post| {
            let mut store = Store::load(post, &id()).unwrap().unwrap();
            store.refs = 3;
            store.holds = 2;
            store.openings = 17;
            store.save(post, &id()).unwrap();
        },
    );
    let acts = x.acts();
    assert_eq!(x.fixture(&acts), Ok(id()));
    let store = Store::load(&x.after, &id()).unwrap().unwrap();
    assert_eq!(store.following, Some(([11; 32], 8)));
    assert_eq!((store.refs, store.holds, store.openings), (3, 2, 17));
    let rule = |code| Err(crate::error::Fail::Rule(chain_tx::codes::Reject::new(code)));
    assert_eq!(store.manual_edit(&[3; 32]), rule(0x1004));
    assert_eq!(store.manual_edit(&CHAMPION), rule(0x2b23));
    let mut row = initial();
    row[8] = Uint(17);
    row[10] = Uint(3);
    row[11] = Uint(2);
    let key = state_keys::st_store(&id());
    assert_eq!(records::read(&x.after, &key).unwrap(), row);
}

#[test]
fn the_ordinary_store_codec_keeps_its_original_bytes_and_rejects_partial_links() {
    let mut state = State::new();
    let mut row = initial();
    row[3] = Value::b32(&ZERO32);
    row[12] = Value::b32(&ZERO32);
    row[13] = Uint(0);
    set_store(&mut state, row);
    let original = state.roots();
    let plain = Store::new(CHAMPION, 1, false, first(), (BIRTH / DAY) as u32);
    plain.save(&mut state, &id()).unwrap();
    assert_eq!(original, state.roots());
    let old = Store::load(&state, &id()).unwrap().unwrap();
    assert!(old.following.is_none());
    assert_eq!(old.manual_edit(&CHAMPION), Ok(()));
    for (i, v) in [
        (0, Value::b32(&ZERO32)),
        (1, Uint(2)),
        (3, Value::b32(&ZERO32)),
        (3, Value::b32(&[28; 32])),
        (12, Value::b32(&ZERO32)),
    ] {
        let mut fields = initial();
        fields[i] = v;
        set_store(&mut state, fields);
        assert!(Store::load(&state, &id()).is_err());
    }
}

#[test]
fn the_first_wake_may_have_sequence_zero_if_it_was_the_registered_link() {
    let s = schedule();
    let mut x = Scenario::make(
        &s,
        &keys_needed(),
        |_| {},
        |post| {
            let mut row = initial();
            row[13] = Uint(0);
            set_store(post, row);
        },
    );
    let mut acts = x.acts();
    field(&mut acts, 7, Uint(0));
    assert_eq!(x.fixture(&acts), Ok(id()));
    assert_eq!(x.stored().unwrap().wake, 0);
}
