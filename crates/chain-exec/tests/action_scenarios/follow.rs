//! Two independent, already signed ST.6 wakes. Build real state proofs
//! for the retained execution records. The historical committee projection
//! is a synthetic prerequisite. No transaction supplies it.
use super::*;
use chain_exec::handlers::standing::follow::{Appointment, Checkpoint, Creation, History, Input, Original, Revision};
use chain_state::{state::StateWrite, StateCommitment, StateProof};
use chain_tx::{
    hash::{unhex, unhex32},
    standing::Version,
};
use serde_json::Value as Json;

const CH: B32 = [2; 32];
const CREATED: u64 = 1_000;
const TX: B32 = [70; 32];
const SLOT: u64 = 30_000;
const MIN: u64 = 60_000;
#[path = "notices.rs"]
mod notices;
fn id() -> B32 {
    ids::object_id(&TX, 0, keys::family::STORE)
}
fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}
fn word(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}
fn number(v: &Json) -> u64 {
    v.as_u64().unwrap()
}
fn sample(i: usize) -> Json {
    let rows: Json =
        serde_json::from_slice(include_bytes!("../../src/handlers/standing/storage/follow/vectors.json")).unwrap();
    rows[i].clone()
}
fn first() -> Version {
    let mut cid = [7; 36];
    cid[..4].copy_from_slice(&[1, 0x70, 0x12, 0x20]);
    Version { cid, root: [7; 32], size: 1 << 20 }
}
fn initial() -> Vec<Value> {
    let v = first();
    let at = u128::from(T / DAY - 2);
    let empty = S(vec![Value::Bytes(vec![]), z(), N(0), N(0)]);
    vec![
        b(CH),
        N(1),
        N(0),
        b(CH),
        N(1),
        S(vec![Value::Bytes(v.cid.to_vec()), b(v.root), N(v.size.into()), N(at)]),
        empty.clone(),
        empty,
        N(3),
        N(at),
        N(4),
        N(5),
        b([11; 32]),
        N(8),
    ]
}
fn origin() -> Run {
    let mut x = Run::new();
    records::write(&mut x.s, &keys::st_store(&id()), initial()).unwrap();
    let mut p = records::zero_value(keys::family::PRINCIPAL).unwrap();
    p[0] = N(5);
    p[1] = N(1);
    records::write(&mut x.s, &keys::principal(&CH), p).unwrap();
    records::write(&mut x.s, &keys::id_to_number(15, &ZERO32, &id()), vec![N(12), N(CREATED.into())]).unwrap();
    records::write(&mut x.s, &keys::number_to_id(15, &ZERO32, 12), vec![b(id()), N(CREATED.into())]).unwrap();
    x
}
struct Frame {
    height: u64,
    ms: u64,
    state: State,
}
impl Frame {
    fn proof(&self, key: &[u8]) -> StateProof {
        let (app_state_root, registration_root) = self.state.roots();
        StateProof {
            header_version: 1,
            header_fields_hash: [94; 32],
            fields: StateCommitment {
                network_id: actions::NET,
                rule_version: 20,
                height: self.height,
                native_time: self.ms,
                app_state_root,
                registration_root,
                ..StateCommitment::default()
            },
            proof: self.state.prove(key).unwrap(),
        }
    }
    fn at(&self) -> Checkpoint {
        Checkpoint {
            network: actions::NET,
            rule_version: 20,
            height: self.height,
            time_ms: self.ms,
            slot_ms: SLOT as u32,
            root: self.proof(&keys::st_store(&id())).block_root(),
        }
    }
}
struct Frames {
    frames: [Frame; 4],
    appointment: Appointment,
    receipt: Original,
    withheld: bool,
}
impl History for Frames {
    fn checkpoint(&self, parent: &B32, height: u64) -> Option<Checkpoint> {
        assert_eq!(parent, &self.frames[3].at().root);
        self.frames.iter().find(|f| f.height == height).map(Frame::at)
    }
    fn height_at_or_before(&self, parent: &B32, ms: u64) -> Option<u64> {
        assert_eq!(parent, &self.frames[3].at().root);
        self.frames.iter().filter(|f| f.ms <= ms).map(|f| f.height).max()
    }
    fn proof(&self, at: &Checkpoint, key: &[u8]) -> Option<StateProof> {
        if self.withheld && key.starts_with(&[0xe1, 0x4e]) {
            return None;
        }
        Some(self.frames.iter().find(|f| f.height == at.height)?.proof(key))
    }
    fn accepted_creation(&self, parent: &B32, store: &B32) -> Option<Creation> {
        assert_eq!(parent, &self.frames[3].at().root);
        assert_eq!(store, &id());
        Some(Creation {
            transaction: TX,
            height: CREATED,
            controller: CH,
            open_to_all: false,
            first: first(),
            leaf: [11; 32],
            wake: 8,
        })
    }
    fn original(&self, parent: &B32, champion: &B32, wake: u64) -> Option<Original> {
        assert_eq!(parent, &self.frames[3].at().root);
        (*champion == CH && self.receipt.wake == wake).then_some(self.receipt)
    }
    fn certified_appointment(&self, parent: &B32, champion: &B32, height: u64) -> Option<Appointment> {
        assert_eq!(parent, &self.frames[3].at().root);
        (*champion == CH && (self.appointment.first_height..self.appointment.end_height).contains(&height))
            .then_some(self.appointment)
    }
}

fn committee() -> Vec<u8> {
    [&[0xe1, 0x4e][..], &CH].concat()
}
fn branch(x: &mut Run, row: &Json) -> Frames {
    let minute = number(&row["window"]) as u32;
    let time = u64::from(minute) * MIN;
    let start = CREATED + (time - (T - 2 * DAY)) / SLOT;
    let wake = number(&row["wakeSeq"]);
    let revision = Revision {
        term: number(&row["term"]) as u32,
        revision: number(&row["revision"]) as u32,
        transcript: word(&row["transcript"]),
    };
    let key = bytes(&row["publicKey"]).try_into().unwrap();
    let appointment = Appointment {
        champion: CH,
        revision,
        key,
        first_height: start - 10,
        end_height: start + 12,
        first_wake: wake,
        end_wake: wake + 1,
    };
    let raw = [
        &[0xe1, 0x4e, 0, 1][..],
        &revision.term.to_be_bytes(),
        &revision.revision.to_be_bytes(),
        &revision.transcript,
        &key,
    ]
    .concat();
    x.s.set(&committee(), raw).unwrap();
    let began = Frame { height: start, ms: time, state: x.s.fork() };
    let event = &row["receipt"];
    let poster = word(&event["poster"]);
    let anchor = records::encode_key(0x1205, vec![N(3), N(minute.into()), b(poster), N(65535)]).unwrap();
    records::write(
        &mut x.s,
        &anchor,
        vec![
            N(2),
            b(word(&event["root"])),
            N(number(&event["leafCount"]).into()),
            N(0),
            N(0),
            Value::Bytes(vec![]),
            N((time + MIN).into()),
        ],
    )
    .unwrap();
    let receipt = Original {
        champion: CH,
        wake,
        previous: word(&row["previous"]),
        leaf: word(&row["leafHash"]),
        start_height: start,
        start_root: began.at().root,
        first_seen_ms: time,
        revision,
        minute,
        poster,
        index: 2,
        post_height: start + 2,
    };
    x.height = start + 4;
    x.now = time + 4 * SLOT;
    Frames {
        frames: [
            Frame { height: CREATED, ms: T - 2 * DAY, state: origin().s },
            began,
            Frame { height: start + 2, ms: time + MIN, state: x.s.fork() },
            Frame { height: start + 3, ms: time + 3 * SLOT, state: x.s.fork() },
        ],
        appointment,
        receipt,
        withheld: false,
    }
}

fn call(x: &mut Run, h: &Frames, row: &Json, expected: Option<u16>) {
    let input = Input { parent: h.frames[3].at(), history: h, verifier: &existing_verifier::KeysBls };
    let body = S(vec![b(id()), Value::Bytes(bytes(&row["canonical"])), Value::Bytes(bytes(&row["inclusionCE"]))]);
    x.request_using(1, person(1), (actions::FOLLOW, 1), body, expected, Some(&input));
}
#[test]
fn follow_advances_both_signed_public_wakes_and_preserves_obligations() {
    let mut x = origin();
    let read = |x: &Run| records::read(&x.s, &keys::st_store(&id())).unwrap();
    for i in 0..2 {
        let row = sample(i);
        let h = branch(&mut x, &row);
        let before = read(&x);
        call(&mut x, &h, &row, Some(0));
        let after = read(&x);
        assert_eq!(after[4], N(2 + i as u128));
        assert_eq!(&after[6..8], &before[5..7]);
        assert_eq!(after[8], N(0));
        assert_eq!(after[9], N((x.now / DAY).into()));
        assert_eq!(&after[10..12], &before[10..12]);
        assert_eq!(after[12], b(word(&row["leafHash"])));
        assert_eq!(after[13], N((9 + i) as u128));
    }
}

#[test]
fn follow_needs_its_history_and_current_authority() {
    for scenario in 0..9 {
        let mut x = origin();
        let mut row = sample(0);
        let mut h = branch(&mut x, &row);
        let freeze = |s: &mut State, at: u64| {
            let k = [&[0xe1, 0x60][..], &CH].concat();
            let v = [&[0xe1, 0x60, 0, 1][..], &at.to_be_bytes(), &(at + DAY).to_be_bytes(), &[0; 272]].concat();
            s.set(&k, v).unwrap();
        };
        let expected = match scenario {
            0 => {
                h.withheld = true;
                None
            }
            1 => {
                let k = committee();
                let mut v = h.frames[2].state.get(&k).unwrap().unwrap();
                *v.last_mut().unwrap() ^= 1;
                h.frames[2].state.set(&k, v).unwrap();
                Some(0x2b26)
            }
            2 => {
                row["canonical"] = row["testSignature"].clone();
                Some(0x2b26)
            }
            3 => {
                freeze(&mut x.s, T + MIN);
                Some(0x2b2e)
            }
            4 => {
                freeze(&mut h.frames[2].state, T + MIN);
                Some(0x2b2e)
            }
            5 => {
                let mut inclusion = bytes(&row["inclusionCE"]);
                *inclusion.last_mut().unwrap() ^= 1;
                row["inclusionCE"] = Json::String(format!(
                    "0x{}",
                    inclusion.iter().map(|v| format!("{v:02x}")).collect::<Vec<_>>().join("")
                ));
                freeze(&mut x.s, T + MIN);
                Some(0x2b25)
            }
            6 => {
                h.appointment.end_height = h.frames[2].height;
                None
            }
            7 => {
                let mut st = initial();
                st[5] = S(vec![Value::Bytes(first().cid.to_vec()), b(first().root), N(1 << 20), N((T / DAY).into())]);
                records::write(&mut x.s, &keys::st_store(&id()), st).unwrap();
                Some(0x2b1d)
            }
            _ => {
                h.receipt.start_root = [1; 32];
                None
            }
        };
        let k = keys::st_store(&id());
        let before = x.s.get(&k).unwrap();
        let roots = x.s.roots();
        call(&mut x, &h, &row, expected);
        assert_eq!(x.s.get(&k).unwrap(), before);
        if expected.is_none() {
            assert_eq!(x.s.roots(), roots)
        }
    }
}
