//! The test history is separate from the registered chain reader. Both
//! cases use existing public signatures and their original list paths.

use super::{
    authority::{self, Canonical, Posted, Records},
    history::Origin,
    *,
};
use chain_state::{keys as state_keys, records, State, StateCommitment, StateProof};
use chain_tx::{
    hash::{list_root, list_top, unhex, unhex32},
    header::TxHeader,
    ids::object_id,
    rules::Rules,
    schema::Value::{self, Bytes, Struct, Uint},
    standing,
};
use keys::bls as crypto;
use serde_json::Value as Json;

mod retained_checks;

const NETWORK: B32 = [1; 32];
const CHAMPION: B32 = [2; 32];
const TRANSACTION: B32 = [70; 32];
const SLOT: u64 = 30_000;
const CREATED: u64 = 1_000;
const START: u64 = CREATED + 5_760;
const POST: u64 = START + 2;
const PARENT: u64 = POST + 2_882;
const FIRST: u64 = 30_000_000 * MINUTE;
const NUMBER: u8 = 15;

struct Verifier;

impl Bls for Verifier {
    fn decodes_pubkey(&self, k: &[u8; 48]) -> bool {
        crypto::PublicKey::from_bytes(k).is_ok()
    }

    fn decodes_signature(&self, s: &[u8; 96]) -> bool {
        crypto::Signature::from_bytes(s).is_ok()
    }

    fn verify_pop(&self, digest: &B32, key: &[u8; 48], proof: &[u8; 96]) -> bool {
        let Ok(k) = crypto::PublicKey::from_bytes(key) else {
            return false;
        };
        let Ok(p) = crypto::Signature::from_bytes(proof) else {
            return false;
        };
        k.verify_pop(digest, &p)
    }

    fn verify_counted(&self, digest: &B32, keys: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted {
        let Some(sum) = self.key_sum(None, keys) else {
            return Counted::Fails;
        };
        self.verify_sum(digest, &sum, sig)
    }

    fn key_sum(&self, start: Option<[u8; 48]>, keys: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        let mut decoded = Vec::new();
        for (key, count) in keys {
            decoded.push((crypto::PublicKey::from_bytes(&key[..]).ok()?, *count));
        }
        let refs: Vec<_> = decoded.iter().map(|(key, count)| (key, *count)).collect();
        crypto::key_sum(start, &refs)
    }

    fn verify_sum(&self, digest: &B32, sum: &[u8; 48], sig: &[u8; 96]) -> Counted {
        let Ok(signature) = crypto::Signature::from_bytes(sig) else {
            return Counted::Undecodable;
        };
        if crypto::verify_sum(digest, sum, &signature) {
            Counted::Verifies
        } else {
            Counted::Fails
        }
    }

    fn keep_roster(&self, _: &[[u8; 48]]) {}
    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

fn id() -> B32 {
    object_id(&TRANSACTION, 0, 0x0b13)
}

fn sample(i: usize) -> Json {
    let rows: Json = serde_json::from_slice(include_bytes!("vectors.json")).unwrap();
    rows[i].clone()
}

fn word(value: &Json) -> B32 {
    unhex32(value.as_str().unwrap()).unwrap()
}

fn body(i: usize, field: &str) -> Vec<u8> {
    let vector = sample(i);
    let mut raw = id().to_vec();
    for key in [field, "inclusionCE"] {
        let value = unhex(vector[key].as_str().unwrap()).unwrap();
        raw.extend((value.len() as u32).to_be_bytes());
        raw.extend(value);
    }
    raw
}

fn first() -> Version {
    let mut cid = [7; 36];
    cid[..4].copy_from_slice(&[1, 0x70, 0x12, 0x20]);
    Version { cid, root: [7; 32], size: 1 << 20 }
}

fn dated(version: &Version, time: u64) -> Value {
    Struct(vec![
        Bytes(version.cid.to_vec()),
        Value::b32(&version.root),
        Uint(version.size.into()),
        Uint((time / DAY).into()),
    ])
}

fn initial() -> Vec<Value> {
    let empty = Struct(vec![Bytes(Vec::new()), Value::b32(&ZERO32), Uint(0), Uint(0)]);
    let at = FIRST - 2 * DAY;
    vec![
        Value::b32(&CHAMPION),
        Uint(1),
        Uint(0),
        Value::b32(&CHAMPION),
        Uint(1),
        dated(&first(), at),
        empty.clone(),
        empty,
        Uint(0),
        Uint((at / DAY).into()),
        Uint(0),
        Uint(0),
        Value::b32(&[11; 32]),
        Uint(8),
    ]
}

fn next() -> Vec<Value> {
    let b = body(0, "canonical");
    let leaf = wire::parse(&b).unwrap();
    let mut row = initial();
    row[4] = Uint(2);
    row[6] = row[5].clone();
    row[5] = dated(&leaf.version, FIRST);
    row[9] = Uint((FIRST / DAY).into());
    row[12] = Value::b32(&leaf.hash);
    row[13] = Uint(leaf.wake.into());
    row
}

fn set_store(state: &mut State, row: Vec<Value>) {
    records::write(state, &state_keys::st_store(&id()), row).unwrap();
}

fn created() -> State {
    let mut state = State::new();
    set_store(&mut state, initial());
    let forward = state_keys::id_to_number(NUMBER, &ZERO32, &id());
    let reverse = state_keys::number_to_id(NUMBER, &ZERO32, 12);
    records::write(&mut state, &forward, vec![Uint(12), Uint(CREATED.into())]).unwrap();
    records::write(&mut state, &reverse, vec![Value::b32(&id()), Uint(CREATED.into())]).unwrap();
    let mut principal = records::zero_value(state_keys::family::PRINCIPAL).unwrap();
    principal[0] = Uint(5);
    principal[1] = Uint(1);
    records::write(&mut state, &state_keys::principal(&CHAMPION), principal).unwrap();
    state
}

struct Frame {
    height: u64,
    time: u64,
    state: State,
}

impl Frame {
    fn proof(&self, key: &[u8]) -> StateProof {
        let (app_state_root, registration_root) = self.state.roots();
        StateProof {
            header_version: 1,
            header_fields_hash: [94; 32],
            fields: StateCommitment {
                network_id: NETWORK,
                rule_version: 19,
                height: self.height,
                native_time: self.time,
                app_state_root,
                registration_root,
                ..StateCommitment::default()
            },
            proof: self.state.prove(key).unwrap(),
        }
    }

    fn checkpoint(&self) -> Checkpoint {
        let root = self.proof(&state_keys::st_store(&id())).block_root();
        Checkpoint {
            network: NETWORK,
            rule_version: 19,
            root,
            height: self.height,
            time_ms: self.time,
            slot_ms: SLOT as u32,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    Missing,
    WrongRoot,
    WrongState,
    WrongTime,
    WrongNetwork,
    WrongKey,
    WrongVersion,
    ForeignAncestor,
    ForeignRule,
    Gap,
}

struct Case {
    index: usize,
    creation: Option<Creation>,
    original: Option<Original>,
    appointment: Option<Appointment>,
    posting: Option<Appointment>,
    frames: Vec<Frame>,
    fault: Fault,
    current: State,
    public_key: [u8; 48],
    list: B32,
    count: u32,
    retained: [u64; 4],
    live: [u64; 4],
}

impl Case {
    fn new(index: usize) -> Self {
        let row = sample(index);
        let minute = row["window"].as_u64().unwrap() as u32;
        let time = u64::from(minute) * MINUTE;
        let version = if index == 0 { initial() } else { next() };
        let mut current = State::new();
        set_store(&mut current, version.clone());
        let mut frames = vec![Frame { height: CREATED, time: FIRST - 2 * DAY, state: created() }];
        for (height, at) in [(START, time), (POST, time + MINUTE), (PARENT, time + MINUTE + 2_882 * SLOT)] {
            let mut state = State::new();
            set_store(&mut state, version.clone());
            frames.push(Frame { height, time: at, state });
        }
        let revision = Revision {
            term: row["term"].as_u64().unwrap() as u32,
            revision: row["revision"].as_u64().unwrap() as u32,
            transcript: word(&row["transcript"]),
        };
        let public_key = unhex(row["publicKey"].as_str().unwrap()).unwrap().try_into().unwrap();
        let appointment = Appointment {
            champion: CHAMPION,
            revision,
            key: public_key,
            first_height: START - 10,
            end_height: POST + 20,
            first_wake: 9 + index as u64,
            end_wake: 10 + index as u64,
        };
        let receipt = &row["receipt"];
        let original = Original {
            champion: CHAMPION,
            wake: row["wakeSeq"].as_u64().unwrap(),
            previous: word(&row["previous"]),
            leaf: word(&row["leafHash"]),
            start_height: START,
            first_seen_ms: time,
            start_root: frames[1].checkpoint().root,
            revision,
            minute,
            poster: word(&receipt["poster"]),
            index: 2,
            post_height: POST,
        };
        let creation = Creation {
            transaction: TRANSACTION,
            height: CREATED,
            controller: CHAMPION,
            open_to_all: false,
            first: first(),
            leaf: [11; 32],
            wake: 8,
        };
        Self {
            index,
            frames,
            current,
            creation: Some(creation),
            original: Some(original),
            appointment: Some(appointment),
            posting: Some(appointment),
            fault: Fault::None,
            public_key,
            list: word(&receipt["root"]),
            count: receipt["leafCount"].as_u64().unwrap() as u32,
            retained: [0; 4],
            live: [0; 4],
        }
    }

    fn execution(&self) -> Execution<'_> {
        let parent = self.frames[3].checkpoint();
        Execution {
            network: NETWORK,
            rule_version: 19,
            height: PARENT + 1,
            time_ms: parent.time_ms + SLOT,
            parent: Some(parent),
            current: &self.current,
            history: self,
            bls: &Verifier,
        }
    }

    // Only the unit test can supply the three outstanding record families.
    fn check(&self) -> Check<Observation> {
        observe(&self.execution(), &id(), &body(self.index, "canonical"), self)
    }
}

impl History for Case {
    fn checkpoint(&self, parent: &B32, height: u64) -> Option<Checkpoint> {
        if *parent != self.frames[3].checkpoint().root || (height == START && self.fault == Fault::Gap) {
            return None;
        }
        let mut point = self.frames.iter().find(|f| f.height == height)?.checkpoint();
        if height == START {
            match self.fault {
                Fault::ForeignAncestor => point.network = [3; 32],
                Fault::ForeignRule => point.rule_version -= 1,
                _ => {}
            }
        }
        Some(point)
    }

    fn height_at_or_before(&self, parent: &B32, time: u64) -> Option<u64> {
        assert_eq!(parent, &self.frames[3].checkpoint().root);
        self.frames.iter().filter(|p| p.time <= time).map(|p| p.height).max()
    }

    fn proof(&self, point: &Checkpoint, key: &[u8]) -> Option<StateProof> {
        let frame = self.frames.iter().find(|f| f.height == point.height)?;
        let mut proof = frame.proof(key);
        if point.height == START {
            match self.fault {
                Fault::Missing => return None,
                Fault::WrongRoot => proof.header_fields_hash[0] ^= 1,
                Fault::WrongState => proof.proof.value.as_mut().unwrap()[8] ^= 1,
                Fault::WrongTime => proof.fields.native_time += 1,
                Fault::WrongNetwork => proof.fields.network_id = [9; 32],
                Fault::WrongKey => proof.proof.state_key = state_keys::st_store(&[72; 32]),
                Fault::WrongVersion => proof.fields.rule_version += 1,
                _ => {}
            }
        }
        Some(proof)
    }

    fn accepted_creation(&self, parent: &B32, store: &B32) -> Option<Creation> {
        assert_eq!(parent, &self.frames[3].checkpoint().root);
        assert_eq!(store, &id());
        self.creation.clone()
    }

    fn original(&self, parent: &B32, champion: &B32, wake: u64) -> Option<Original> {
        assert_eq!(parent, &self.frames[3].checkpoint().root);
        self.original.filter(|r| r.champion == *champion && r.wake == wake)
    }

    fn certified_appointment(&self, parent: &B32, champion: &B32, height: u64) -> Option<Appointment> {
        assert_eq!(parent, &self.frames[3].checkpoint().root);
        assert_eq!(champion, &CHAMPION);
        match height {
            START => self.appointment,
            POST => self.posting,
            _ => None,
        }
    }
}

impl Records for Case {
    fn committee_key(&self, _: &Ledger<'_>, _: &wire::Leaf<'_>, _: &Origin) -> Check<[u8; 48]> {
        Ok(self.public_key)
    }

    fn anchor(&self, _: &Ledger<'_>, _: &wire::Leaf<'_>, origin: &Origin) -> Check<Posted> {
        Ok(Posted { root: self.list, count: self.count, time_ms: origin.posted.time_ms })
    }

    fn freeze(&self, _: &Ledger<'_>, _: &B32, end: u64) -> Check<()> {
        authority::compare_freeze(authority::frozen(self.retained, end)?, authority::frozen(self.live, end)?)
    }
}

#[test]
fn registered_state_cannot_supply_the_required_authority() {
    let case = Case::new(0);
    let b = body(0, "canonical");
    let leaf = wire::parse(&b).unwrap();
    let execution = case.execution();
    let ledger = Ledger::open(&execution).unwrap();
    let origin = ledger.original(&leaf).unwrap();
    let end = (u64::from(leaf.minute) + 1) * MINUTE;
    assert_eq!(read(&execution, &id(), &b), Err(Refusal::Unavailable(Need::CommitteeKey)));
    assert_eq!(Canonical.committee_key(&ledger, &leaf, &origin), Err(Refusal::Unavailable(Need::CommitteeKey)));
    assert!(matches!(Canonical.anchor(&ledger, &leaf, &origin), Err(Refusal::Unavailable(Need::Anchor))));
    assert_eq!(Canonical.freeze(&ledger, &CHAMPION, end), Err(Refusal::Unavailable(Need::Freeze)));
    let anchor = records::family(0x1205).unwrap();
    assert!(authority::anchor_shape(anchor.key_fields(), anchor.value_fields()));
    assert!(records::family(0x140e).is_err());
    let champion = records::family(0x1401).unwrap();
    assert!(!champion.value_fields().iter().any(|(name, _)| *name == "committeeKey"));
    let term = records::family(0x1428).unwrap();
    let fields: Vec<_> = term.value_fields().iter().map(|(name, _)| *name).collect();
    assert_eq!(fields, ["keyId", "grantId", "timeMs"]);
    assert!(standing::fields(standing::FOLLOW).is_none());
    assert!(standing::op_work(standing::FOLLOW).is_none());
    assert!(standing::state_bytes(standing::FOLLOW).is_none());
}

#[test]
fn the_existing_creation_body_rejects_follow_fields() {
    // Isolate the body check from the activation schedule.
    let rules = Rules::v1(NETWORK);
    let header = TxHeader { rule_version: rules.version, key_type: 1, principal: CHAMPION, ..TxHeader::default() };
    let v = first();
    let fields = vec![
        Bytes(v.cid.to_vec()),
        Value::b32(&v.root),
        Uint(v.size.into()),
        Uint(1),
        Uint(0),
        Value::b32(&ZERO32),
        Value::b32(&ZERO32),
        Uint(0),
    ];
    let validate = |values| standing::check(standing::CREATE, &Struct(values), &header, &rules);
    validate(fields.clone()).unwrap();
    for (index, value) in [(5, Value::b32(&CHAMPION)), (6, Value::b32(&[11; 32])), (7, Uint(8))] {
        let mut attempt = fields.clone();
        attempt[index] = value;
        assert_eq!(validate(attempt).unwrap_err().code, 0x010d);
    }
}

#[test]
fn both_catalogue_signatures_verify_only_in_the_complete_fixture() {
    for i in 0..2 {
        let case = Case::new(i);
        let b = body(i, "canonical");
        let leaf = wire::parse(&b).unwrap();
        let digest =
            Abi::tagged("6529.AI.SignedLeaf.v1").bytes32(&NETWORK).bytes32(&CHAMPION).bytes32(&leaf.hash).hash();
        assert_eq!(digest, word(&sample(i)["signedOver"]));
        assert!(Verifier.decodes_signature(&leaf.signature));
        let before = case.current.roots();
        let result = case.check().unwrap();
        assert_eq!(result.store, id());
        assert_eq!(result.version_sequence, i as u32 + 1);
        assert_eq!(result.leaf, word(&sample(i)["leafHash"]));
        assert_eq!(result.revision.term, 7);
        assert_eq!(result.revision.revision, i as u32 + 1);
        assert_eq!(result.wake, 9 + i as u64);
        assert_eq!(result.minute, 30_000_000 + i as u32 * 1440);
        assert_eq!(case.check(), Ok(result));
        let wrong = body(i, "testSignature");
        assert_eq!(observe(&case.execution(), &id(), &wrong, &case), Err(Refusal::Committee));
        assert_eq!(case.current.roots(), before);
    }
}

#[test]
fn roots_are_independent_of_supplied_proofs_and_state_versions() {
    let case = Case::new(0);
    let mut execution = case.execution();
    let b = body(0, "canonical");
    execution.parent = None;
    assert_eq!(read(&execution, &id(), &b), Err(Refusal::Unavailable(Need::Parent)));
    let parent = case.execution().parent.unwrap();
    for bad in [
        Checkpoint { root: ZERO32, ..parent },
        Checkpoint { network: [31; 32], ..parent },
        Checkpoint { height: parent.height - 1, ..parent },
        Checkpoint { time_ms: execution.time_ms, ..parent },
        Checkpoint { slot_ms: 0, ..parent },
    ] {
        execution.parent = Some(bad);
        assert_eq!(read(&execution, &id(), &b), Err(Refusal::Block));
    }
    for version in [17, 18, 20, u32::MAX] {
        execution.parent = Some(Checkpoint { rule_version: version, ..parent });
        assert_eq!(read(&execution, &id(), &b), Err(Refusal::Unavailable(Need::RuleVersion)));
    }
    let mut case = Case::new(0);
    for fault in [
        Fault::WrongRoot,
        Fault::WrongState,
        Fault::WrongTime,
        Fault::WrongNetwork,
        Fault::WrongKey,
        Fault::ForeignAncestor,
    ] {
        case.fault = fault;
        assert_eq!(case.check(), Err(Refusal::Block));
    }
    for fault in [Fault::WrongVersion, Fault::ForeignRule] {
        case.fault = fault;
        assert_eq!(case.check(), Err(Refusal::Unavailable(Need::RuleVersion)));
    }
    for fault in [Fault::Gap, Fault::Missing] {
        case.fault = fault;
        assert_eq!(case.check(), Err(Refusal::Unavailable(Need::Start)));
    }
}

#[test]
fn a_proven_absence_is_not_a_missing_witness() {
    let mut case = Case::new(0);
    let key = state_keys::st_store(&[13; 32]);
    let lookup = |c: &Case| {
        let execution = c.execution();
        let ledger = Ledger::open(&execution).unwrap();
        let start = ledger.at(START, Need::Start).unwrap();
        ledger.proven(&start, &key, Need::Start)
    };
    assert_eq!(lookup(&case), Ok(None));
    case.fault = Fault::Missing;
    assert_eq!(lookup(&case), Err(Refusal::Unavailable(Need::Start)));
}

#[test]
fn the_receipt_must_name_the_store_created_at_that_height() {
    let mut case = Case::new(0);
    let creation = case.creation.take().unwrap();
    assert_eq!(case.check(), Err(Refusal::Unavailable(Need::Registration)));
    let mut altered = creation.clone();
    altered.first.root = [87; 32];
    for other in [
        Creation { transaction: [18; 32], ..creation.clone() },
        Creation { controller: [99; 32], ..creation.clone() },
        Creation { open_to_all: true, ..creation.clone() },
        Creation { leaf: [61; 32], ..creation.clone() },
        Creation { wake: 9, ..creation.clone() },
        altered,
    ] {
        case.creation = Some(other);
        assert_eq!(case.check(), Err(Refusal::Registration));
    }
    case.creation = Some(Creation { height: START, ..creation });
    assert_eq!(case.check(), Err(Refusal::Registration));
}

#[test]
fn number_and_reverse_mapping_both_belong_to_creation() {
    let mut case = Case::new(0);
    let forward = state_keys::id_to_number(NUMBER, &ZERO32, &id());
    let reverse = state_keys::number_to_id(NUMBER, &ZERO32, 12);
    for (k, fields) in [
        (forward, vec![Uint(12), Uint(START.into())]),
        (reverse.clone(), vec![Value::b32(&[21; 32]), Uint(CREATED.into())]),
        (reverse, vec![Value::b32(&id()), Uint(START.into())]),
    ] {
        case.frames[0].state = created();
        records::write(&mut case.frames[0].state, &k, fields).unwrap();
        assert_eq!(case.check(), Err(Refusal::Registration));
    }
    let mut no_numbers = State::new();
    set_store(&mut no_numbers, initial());
    case.frames[0].state = no_numbers;
    assert_eq!(case.check(), Err(Refusal::Unavailable(Need::Number)));
}

#[test]
fn a_founder_run_champion_flag_cannot_replace_the_required_principal_kind() {
    let mut case = Case::new(0);
    let key = state_keys::principal(&CHAMPION);
    let mut person = records::zero_value(state_keys::family::PRINCIPAL).unwrap();
    person[0] = Uint(1);
    person[1] = Uint(1);
    records::write(&mut case.frames[0].state, &key, person.clone()).unwrap();
    assert_eq!(case.check(), Err(Refusal::Registration));
    person.push(Uint(chain_tx::champions::PRINCIPAL_CHAMPION.into()));
    records::write_in(&mut case.frames[0].state, &key, 2, person).unwrap();
    assert_eq!(case.check(), Err(Refusal::Registration));
}

#[test]
fn initial_versions_are_checked_even_when_the_parent_moved() {
    let mut case = Case::new(1);
    for (index, value, error) in [
        (1, Uint(2), Refusal::NotFollowing),
        (3, Value::b32(&ZERO32), Refusal::NotFollowing),
        (4, Uint(2), Refusal::Store),
        (5, dated(&first(), FIRST - 3 * DAY), Refusal::Registration),
        (5, dated(&first(), FIRST - DAY), Refusal::Store),
        (6, dated(&first(), FIRST - 3 * DAY), Refusal::Store),
        (12, Value::b32(&ZERO32), Refusal::Store),
        (13, Uint(77), Refusal::Registration),
    ] {
        let mut row = initial();
        row[index] = value;
        set_store(&mut case.frames[0].state, row);
        assert_eq!(case.check(), Err(error));
    }
}

#[test]
fn a_move_after_the_wake_started_invalidates_an_otherwise_matching_leaf() {
    let mut case = Case::new(1);
    let mut earlier = next();
    earlier[4] = Uint(1);
    earlier[6] = earlier[7].clone();
    set_store(&mut case.frames[1].state, earlier);
    case.original.as_mut().unwrap().start_root = case.frames[1].checkpoint().root;
    assert_eq!(case.check(), Err(Refusal::Stale));
    // The actual pre-move snapshot rejects the result too.
    set_store(&mut case.frames[1].state, initial());
    case.original.as_mut().unwrap().start_root = case.frames[1].checkpoint().root;
    assert_eq!(case.check(), Err(Refusal::Stale));
    set_store(&mut case.frames[1].state, next());
    assert_eq!(case.check(), Err(Refusal::Block));
    case.original.as_mut().unwrap().start_root = case.frames[1].checkpoint().root;
    assert!(case.check().is_ok());
}

#[test]
fn an_earlier_transaction_in_the_block_can_invalidate_the_result() {
    let mut case = Case::new(1);
    let original = case.check().unwrap();
    let mut row = next();
    row[8] = Uint(19);
    row[10] = Uint(3);
    row[11] = Uint(1);
    set_store(&mut case.current, row.clone());
    assert_eq!(case.check(), Ok(original));
    let mut changed = first();
    changed.root = [17; 32];
    row[5] = dated(&changed, FIRST);
    set_store(&mut case.current, row);
    let before = case.current.roots();
    assert_eq!(case.check(), Err(Refusal::Stale));
    assert_eq!(case.current.roots(), before);
}

#[test]
fn exact_store_link_day_and_wake_order_are_required() {
    let mut case = Case::new(0);
    let raw = body(0, "canonical");
    assert_eq!(read(&case.execution(), &[19; 32], &raw), Err(Refusal::Store));
    for (index, value, reason) in [
        (1, Uint(7), Refusal::NotFollowing),
        (3, Value::b32(&ZERO32), Refusal::NotFollowing),
        (4, Uint(0), Refusal::Store),
        (5, dated(&first(), case.execution().time_ms), Refusal::TooSoon),
        (12, Value::b32(&[18; 32]), Refusal::Link),
        (13, Uint(9), Refusal::Link),
        (13, Uint(10), Refusal::Link),
    ] {
        let mut row = initial();
        row[index] = value;
        set_store(&mut case.current, row);
        assert_eq!(case.check(), Err(reason));
    }
}

#[test]
fn an_original_receipt_is_required_independently_of_the_signature() {
    let mut case = Case::new(0);
    let original = case.original.take().unwrap();
    assert_eq!(case.check(), Err(Refusal::Unavailable(Need::Original)));
    case.original = Some(Original { previous: [8; 32], ..original });
    assert_eq!(case.check(), Err(Refusal::Link));
    case.original = Some(Original { leaf: [89; 32], ..original });
    assert_eq!(case.check(), Err(Refusal::Link));
    for changed in [
        Original { minute: original.minute + 1, ..original },
        Original { poster: [41; 32], ..original },
        Original { index: 1, ..original },
    ] {
        case.original = Some(changed);
        assert_eq!(case.check(), Err(Refusal::Anchor));
    }
    case.original = Some(original);
    let mut reposted = body(0, "canonical");
    let unchanged = wire::parse(&reposted).unwrap().hash;
    reposted[456..460].copy_from_slice(&(original.minute + 1).to_be_bytes());
    assert_eq!(wire::parse(&reposted).unwrap().hash, unchanged);
    assert_eq!(observe(&case.execution(), &id(), &reposted, &case), Err(Refusal::Anchor));
}

#[test]
fn a_wake_can_start_before_the_minute_that_identifies_its_committee() {
    let mut case = Case::new(0);
    let mut state = State::new();
    set_store(&mut state, initial());
    let earlier = Frame { height: START - 1, time: FIRST - SLOT, state };
    let original =
        Original { start_height: earlier.height, start_root: earlier.checkpoint().root, ..case.original.unwrap() };
    case.frames.push(earlier);
    case.original = Some(original);
    assert!(case.check().is_ok());
    for first_seen_ms in [FIRST - 1, FIRST + MINUTE] {
        case.original = Some(Original { first_seen_ms, ..original });
        assert_eq!(case.check(), Err(Refusal::Unavailable(Need::Original)));
    }
}

#[test]
fn the_current_key_is_insufficient_without_both_historical_appointments() {
    let mut case = Case::new(0);
    let original = case.appointment.take().unwrap();
    assert_eq!(case.check(), Err(Refusal::Unavailable(Need::Appointment)));
    case.appointment = Some(original);
    case.posting = None;
    assert_eq!(case.check(), Err(Refusal::Unavailable(Need::Appointment)));
    let later = Case::new(1).posting.unwrap();
    assert_eq!(later.key, original.key);
    assert_ne!(later.revision, original.revision);
    case.posting = Some(later);
    assert_eq!(case.check(), Err(Refusal::Committee));
    for changed in [
        later,
        Appointment { first_height: START + 1, ..original },
        Appointment { first_wake: 10, ..original },
        Appointment { end_wake: 9, ..original },
        Appointment { end_height: POST, ..original },
        Appointment { champion: [9; 32], ..original },
        Appointment { key: [0; 48], ..original },
        Appointment { revision: Revision { term: 6, ..original.revision }, ..original },
        Appointment { revision: Revision { transcript: [11; 32], ..original.revision }, ..original },
    ] {
        case.appointment = Some(changed);
        case.posting = Some(changed);
        assert_eq!(case.check(), Err(Refusal::Committee));
    }
}

#[test]
fn the_key_the_historical_record_supplies_must_decode() {
    let mut case = Case::new(0);
    case.public_key = [0; 48];
    case.appointment.as_mut().unwrap().key = case.public_key;
    case.posting.as_mut().unwrap().key = case.public_key;
    assert_eq!(case.check(), Err(Refusal::Committee));
}

#[test]
fn window_uses_the_posting_schedule_and_expires_at_seven_days() {
    let case = Case::new(0);
    let execution = case.execution();
    let ledger = Ledger::open(&execution).unwrap();
    let bytes = body(0, "canonical");
    let leaf = wire::parse(&bytes).unwrap();
    let mut origin = ledger.original(&leaf).unwrap();
    let end = origin.posted.time_ms;
    let mut post = case.anchor(&ledger, &leaf, &origin).unwrap();
    assert_eq!(post.verify(&leaf, &origin, end + 7 * DAY - 1), Ok(end));
    assert_eq!(post.verify(&leaf, &origin, end + 7 * DAY), Err(Refusal::Unavailable(Need::Anchor)));
    assert_eq!(post.verify(&leaf, &origin, end - 1), Err(Refusal::Unavailable(Need::Anchor)));
    for slot in [15_000, 30_000] {
        origin.posted.slot_ms = slot;
        let close = end + 2 * u64::from(slot);
        for time in [end - 1, end, close - 1, close] {
            origin.posted.time_ms = time;
            post.time_ms = time;
            assert_eq!(post.verify(&leaf, &origin, close).is_ok(), (end..close).contains(&time));
        }
    }
    origin.posted.time_ms = end;
    assert_eq!(post.verify(&leaf, &origin, end + DAY), Err(Refusal::Anchor));
}

#[test]
fn the_record_at_the_minute_boundary_requires_adjacent_history() {
    let mut case = Case::new(0);
    let at = |c: &Case, ms| {
        let execution = c.execution();
        Ledger::open(&execution).unwrap().covering(ms, Need::Freeze)
    };
    assert_eq!(at(&case, FIRST + MINUTE).unwrap().height, POST);
    assert_eq!(at(&case, FIRST + SLOT), Err(Refusal::Unavailable(Need::Freeze)));
    case.frames[2].height = START + 1;
    assert_eq!(at(&case, FIRST + SLOT).unwrap().height, START);
    assert_eq!(at(&case, FIRST + MINUTE).unwrap().height, START + 1);
    assert_eq!(at(&case, case.execution().time_ms), Err(Refusal::Unavailable(Need::Freeze)));
}

#[test]
fn a_dropped_interval_cannot_certify_a_clear_minute() {
    let mut case = Case::new(0);
    let end = FIRST + MINUTE;
    case.retained = [end, end + 1, 0, 0];
    case.live = [end + 3, end + 4, end + 1, end + 2];
    assert_eq!(case.check(), Err(Refusal::Unavailable(Need::Freeze)));
    case.live = [end + 2, end + 3, end, end + 1];
    assert_eq!(case.check(), Err(Refusal::Frozen));
    case.retained = [end - SLOT, end, 0, 0];
    case.live = [end + 1, end + 2, end - SLOT, end];
    assert!(case.check().is_ok());
    case.live = [end + 1, end + 2, end - SLOT, end + 2];
    assert_eq!(case.check(), Err(Refusal::Unavailable(Need::Freeze)));
    case.live = [end + 5, end + 2, 0, 0];
    assert_eq!(case.check(), Err(Refusal::Unavailable(Need::Freeze)));
}

#[test]
fn the_anchor_is_checked_before_the_freeze() {
    let mut case = Case::new(0);
    case.retained = [FIRST, FIRST + DAY, 0, 0];
    case.live = case.retained;
    assert_eq!(case.check(), Err(Refusal::Frozen));
    case.count = 0;
    assert_eq!(case.check(), Err(Refusal::Anchor));
    case.count = 3;
    case.list = [6; 32];
    assert_eq!(case.check(), Err(Refusal::Anchor));
}

#[test]
fn incompatible_leaf_and_list_formats_are_refused() {
    let mut case = Case::new(0);
    let b = body(0, "canonical");
    let signature = &b[36..452];
    let mut alternate = signature[..72].to_vec();
    alternate.extend([3; 32]);
    alternate.extend(7u32.to_be_bytes());
    alternate.extend(7u32.to_be_bytes());
    alternate.extend(&signature[72..168]);
    alternate.extend(0u16.to_be_bytes());
    alternate.extend(&signature[168..312]);
    alternate.extend([4; 32]);
    alternate.extend([0; 3]);
    alternate.extend(&signature[316..]);
    let mut malformed = id().to_vec();
    malformed.extend((alternate.len() as u32).to_be_bytes());
    malformed.extend(alternate);
    malformed.extend(&b[452..]);
    assert!(wire::parse(&malformed).is_err());
    let leaf = wire::parse(&b).unwrap();
    let item = Abi::tagged("6529.AI.ChampionItem.v1").uint(1).bytes32(&leaf.hash).hash();
    case.list = list_root("6529.AI.ChampionRoots.v1", &[item]);
    assert_eq!(case.check(), Err(Refusal::Anchor));
}

#[test]
fn every_short_input_and_every_single_byte_change_is_refused() {
    for i in 0..2 {
        let case = Case::new(i);
        let execution = case.execution();
        let b = body(i, "canonical");
        assert_eq!(b.len(), 532);
        for j in 0..b.len() {
            assert!(wire::parse(&b[..j]).is_err());
            let mut changed = b.clone();
            changed[j] ^= 1;
            assert!(observe(&execution, &id(), &changed, &case).is_err(), "case {i}, byte {j}");
        }
        let mut trailing = b.clone();
        trailing.push(0);
        assert!(wire::parse(&trailing).is_err());
        for (offset, length) in [(32, 2493u32), (204, 65), (348, 2049), (352, 97), (452, 1069), (496, 33)] {
            let mut too_large = b.clone();
            too_large[offset..offset + 4].copy_from_slice(&length.to_be_bytes());
            assert!(wire::parse(&too_large).is_err());
        }
    }
}

#[test]
fn the_list_proof_handles_every_position_in_odd_and_even_lists() {
    for size in 1..=17 {
        let leaves: Vec<B32> = (1..=size).map(|k| [k; 32]).collect();
        let expected = list_root("6529.AI.ChampionRoot.v1", &leaves);
        let count = u32::from(size);
        for (i, item) in leaves.iter().enumerate() {
            let mut path = Vec::new();
            let mut width = 1;
            while width < leaves.len() {
                let sibling = ((i / width) ^ 1) * width;
                if sibling < leaves.len() {
                    path.extend(list_top(&leaves[sibling..leaves.len().min(sibling + width)]));
                }
                width *= 2;
            }
            let verify = |p: &[u8]| wire::root(*item, i as u32, count, p);
            assert_eq!(verify(&path), Ok(expected));
            if !path.is_empty() {
                assert!(verify(&path[32..]).is_err());
            }
            path.extend([7; 32]);
            assert!(verify(&path).is_err());
        }
        assert!(wire::root(leaves[0], count, count, &[]).is_err());
    }
    assert!(wire::root(ZERO32, 0, 0, &[]).is_err());
    assert!(wire::root([6; 32], 0, u32::MAX, &[8; 1024]).is_ok());
    assert!(wire::root([6; 32], 0, u32::MAX, &[8; 1056]).is_err());
}
