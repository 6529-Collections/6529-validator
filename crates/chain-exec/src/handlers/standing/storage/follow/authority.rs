//! Resolve only records the state registry knows how to decode. A retained
//! receipt names the record to prove. It cannot replace the record.

use super::{history::Origin, wire, Check, Ledger, Need, Refusal, B32, DAY, MINUTE, ZERO32};
use chain_state::{keys, records};
use chain_tx::schema::{Fields, Ty, Value};

const ANCHOR: u16 = 0x1205;
const FREEZE: u16 = 0x140e;
const CHAMPION_LIST: u128 = 3;
const BATCH: u128 = 2;

// Only the canonical reader uses this boundary outside the unit tests.
pub(super) trait Records {
    fn committee_key(&self, ledger: &Ledger<'_>, leaf: &wire::Leaf<'_>, origin: &Origin) -> Check<[u8; 48]>;
    fn anchor(&self, ledger: &Ledger<'_>, leaf: &wire::Leaf<'_>, origin: &Origin) -> Check<Posted>;
    fn freeze(&self, ledger: &Ledger<'_>, champion: &B32, end: u64) -> Check<()>;
}

pub(super) struct Canonical;

fn family(id: u16, name: &str, need: Need) -> Check<&'static records::FamilyDef> {
    let entry = records::family(id).map_err(|_| Refusal::Unavailable(need))?;
    if entry.name != name {
        return Err(Refusal::Unavailable(need));
    }
    Ok(entry)
}

// Only a registered Champion.committeeKey can name this BLS key. A
// session identifier or commitments root in a different record cannot.
pub(super) fn select_committee(shape: &Fields, fields: &[Value]) -> Check<[u8; 48]> {
    let missing = Refusal::Unavailable(Need::CommitteeKey);
    if fields.len() != shape.len() {
        return Err(missing);
    }
    let mut named = shape.iter().enumerate().filter(|(_, (name, _))| *name == "committeeKey");
    let Some((index, (_, Ty::Bytes(max)))) = named.next() else {
        return Err(missing);
    };
    if *max < 48 || named.next().is_some() {
        return Err(missing);
    }
    fields[index].as_bytes().and_then(|value| value.try_into().ok()).ok_or(missing)
}

fn committee_at(key: &[u8], bytes: &[u8]) -> Check<[u8; 48]> {
    let missing = Refusal::Unavailable(Need::CommitteeKey);
    let shape = records::family_at(key).map_err(|_| missing)?;
    if shape.id != keys::family::CHAMPION || shape.name != "Champion" {
        return Err(missing);
    }
    let fields = records::decode_value_at(key, bytes).map_err(|_| missing)?;
    select_committee(shape.value_fields(), &fields)
}

pub(super) fn prior_action_key(state: &chain_state::State, champion: &B32) -> Check<[u8; 48]> {
    use chain_state::StateView;
    let missing = Refusal::Unavailable(Need::CommitteeKey);
    let key = keys::champion(champion);
    let raw = state.get(&key).map_err(|_| missing)?.ok_or(missing)?;
    committee_at(&key, &raw)
}

fn witnessed_key(ledger: &Ledger<'_>, champion: &B32, at: &super::Checkpoint) -> Check<[u8; 48]> {
    let key = keys::champion(champion);
    let bytes = ledger.required(at, &key, Need::CommitteeKey)?;
    committee_at(&key, &bytes)
}

// The namespace-3 list is not interchangeable with a different record
// using the same family number. Check the types in ST.6 order as well.
pub(super) fn anchor_shape(key: &Fields, value: &Fields) -> bool {
    use Ty::{Bytes, BytesN, Uint};
    key.as_slice() == [("namespace", Uint(16)), ("window", Uint(32)), ("poster", BytesN(32)), ("keyIndex", Uint(16))]
        && value.as_slice()
            == [
                ("mode", Uint(8)),
                ("root", BytesN(32)),
                ("leafCount", Uint(32)),
                ("itemCount", Uint(64)),
                ("value", Uint(128)),
                ("listCid", Bytes(64)),
                ("postedAt", Uint(64)),
            ]
}

pub(super) fn anchor_key(minute: u32, poster: &B32) -> Check<Vec<u8>> {
    let shape = family(ANCHOR, "Anchor", Need::Anchor)?;
    if !anchor_shape(shape.key_fields(), shape.value_fields()) {
        return Err(Refusal::Unavailable(Need::Anchor));
    }
    let fields =
        vec![Value::Uint(CHAMPION_LIST), Value::Uint(minute.into()), Value::b32(poster), Value::Uint(u16::MAX.into())];
    records::encode_key(ANCHOR, fields).map_err(|_| Refusal::Unavailable(Need::Anchor))
}

pub(super) struct Posted {
    pub root: B32,
    pub count: u32,
    pub time_ms: u64,
}

impl Posted {
    fn decode(key: &[u8], raw: &[u8]) -> Check<Self> {
        let values = records::decode_value_at(key, raw).map_err(|_| Refusal::Anchor)?;
        let [mode, root, count, _, _, cid, time] = values.as_slice() else {
            return Err(Refusal::Anchor);
        };
        if mode.as_uint() != Some(BATCH) || cid.as_bytes().is_none_or(|v| v.len() > 64) {
            return Err(Refusal::Anchor);
        }
        Ok(Self {
            root: root.as_b32().ok_or(Refusal::Anchor)?,
            count: u32::try_from(count.as_uint().ok_or(Refusal::Anchor)?).map_err(|_| Refusal::Anchor)?,
            time_ms: u64::try_from(time.as_uint().ok_or(Refusal::Anchor)?).map_err(|_| Refusal::Anchor)?,
        })
    }

    pub fn verify(&self, leaf: &wire::Leaf<'_>, origin: &Origin, now: u64) -> Check<u64> {
        let end = (u64::from(leaf.minute) + 1) * MINUTE;
        let close = end + 2 * u64::from(origin.posted.slot_ms);
        if origin.start.time_ms >= end
            || self.time_ms != origin.posted.time_ms
            || !(end..close).contains(&self.time_ms)
            || self.root == ZERO32
            || wire::root(leaf.hash, leaf.index, self.count, leaf.path)? != self.root
        {
            return Err(Refusal::Anchor);
        }
        if now.checked_sub(self.time_ms).is_none_or(|age| age >= 7 * DAY) {
            return Err(Refusal::Unavailable(Need::Anchor));
        }
        Ok(end)
    }
}

pub(super) fn freeze_shape(key: &Fields, value: &Fields) -> bool {
    key.as_slice() == [("championId", Ty::BytesN(32))]
        && value.starts_with(&[
            ("sinceMs", Ty::Uint(64)),
            ("untilMs", Ty::Uint(64)),
            ("prevSinceMs", Ty::Uint(64)),
            ("prevUntilMs", Ty::Uint(64)),
        ])
}

pub(super) fn freeze_key(champion: &B32) -> Check<Vec<u8>> {
    let shape = family(FREEZE, "Freeze", Need::Freeze)?;
    if !freeze_shape(shape.key_fields(), shape.value_fields()) {
        return Err(Refusal::Unavailable(Need::Freeze));
    }
    records::encode_key(FREEZE, vec![Value::b32(champion)]).map_err(|_| Refusal::Unavailable(Need::Freeze))
}

pub(super) fn frozen(intervals: [u64; 4], at: u64) -> Check<bool> {
    let [start, end, earlier, until] = intervals;
    if start > end || earlier > until || until > start {
        return Err(Refusal::Unavailable(Need::Freeze));
    }
    Ok((start..end).contains(&at) || (earlier..until).contains(&at))
}

fn frozen_at(key: &[u8], bytes: Option<&[u8]>, end: u64) -> Check<bool> {
    let Some(raw) = bytes else {
        // Both callers have already checked the family. For a historical
        // lookup this branch requires a verified proof of absence.
        return Ok(false);
    };
    let missing = Refusal::Unavailable(Need::Freeze);
    let values = records::decode_value_at(key, raw).map_err(|_| missing)?;
    let mut times = [0; 4];
    let names = ["sinceMs", "untilMs", "prevSinceMs", "prevUntilMs"];
    for (time, name) in times.iter_mut().zip(names) {
        let v = records::field(FREEZE, &values, name).map_err(|_| missing)?;
        *time = u64::try_from(v.as_uint().ok_or(missing)?).map_err(|_| missing)?;
    }
    frozen(times, end)
}

pub(super) fn compare_freeze(retained: bool, current: bool) -> Check<()> {
    if retained != current {
        // A pair of recent intervals can lose a relevant older one. Neither
        // version alone resolves a conflict between the two states.
        return Err(Refusal::Unavailable(Need::Freeze));
    }
    if retained {
        return Err(Refusal::Frozen);
    }
    Ok(())
}

impl Records for Canonical {
    fn committee_key(&self, ledger: &Ledger<'_>, leaf: &wire::Leaf<'_>, origin: &Origin) -> Check<[u8; 48]> {
        let key = witnessed_key(ledger, &leaf.champion, &origin.signed)?;
        if witnessed_key(ledger, &leaf.champion, &origin.posted)? != key {
            return Err(Refusal::Committee);
        }
        Ok(key)
    }

    fn anchor(&self, ledger: &Ledger<'_>, leaf: &wire::Leaf<'_>, origin: &Origin) -> Check<Posted> {
        let key = anchor_key(leaf.minute, &leaf.poster)?;
        let posted = ledger.required(&origin.posted, &key, Need::Anchor)?;
        let current = ledger.current(&key, Need::Anchor)?.ok_or(Refusal::Unavailable(Need::Anchor))?;
        if current != posted {
            return Err(Refusal::Anchor);
        }
        Posted::decode(&key, &posted)
    }

    fn freeze(&self, ledger: &Ledger<'_>, champion: &B32, end: u64) -> Check<()> {
        let key = freeze_key(champion)?;
        let at = ledger.covering(end, Need::Freeze)?;
        let historical = ledger.proven(&at, &key, Need::Freeze)?;
        let current = ledger.current(&key, Need::Freeze)?;
        compare_freeze(frozen_at(&key, historical.as_deref(), end)?, frozen_at(&key, current.as_deref(), end)?)
    }
}
