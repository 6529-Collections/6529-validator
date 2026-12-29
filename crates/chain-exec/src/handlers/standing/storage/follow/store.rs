//! Check the store made by STORE_CREATE, its state when the wake began
//! and the state at the instant execution asks for the result.

use super::{
    history::{Checkpoint, Origin},
    wire, Check, Ledger, Need, Refusal, Version, B32, DAY, ZERO32,
};
use chain_state::{keys, records};
use chain_tx::{ids::object_id, schema::Value, standing};

const STORE_NUMBER: u8 = 15;
const DAEMON: u128 = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Dated {
    version: Version,
    day: u32,
}

fn version(value: &Value) -> Check<Option<Dated>> {
    let [cid, root, size, day] = value.as_struct().ok_or(Refusal::Store)? else {
        return Err(Refusal::Store);
    };
    let cid = cid.as_bytes().ok_or(Refusal::Store)?;
    let root = root.as_b32().ok_or(Refusal::Store)?;
    let size = u64::try_from(size.as_uint().ok_or(Refusal::Store)?).map_err(|_| Refusal::Store)?;
    let day = u32::try_from(day.as_uint().ok_or(Refusal::Store)?).map_err(|_| Refusal::Store)?;
    if cid.is_empty() && root == ZERO32 && size == 0 && day == 0 {
        return Ok(None);
    }
    let mut encoded = Vec::with_capacity(80);
    encoded.extend_from_slice(&(cid.len() as u32).to_be_bytes());
    encoded.extend_from_slice(cid);
    encoded.extend_from_slice(&root);
    encoded.extend_from_slice(&size.to_be_bytes());
    let version = standing::frozen(&encoded).map_err(|_| Refusal::Version)?;
    Ok(Some(Dated { version, day }))
}

// A holding can be added or a proof opened without moving the store.
// The counters do not identify the version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Movement {
    controller: B32,
    open: bool,
    pub sequence: u32,
    current: Dated,
    previous: Option<Dated>,
    older: Option<Dated>,
    leaf: B32,
    wake: u64,
}

fn movement(key: &[u8], bytes: &[u8], at: u64) -> Check<Movement> {
    let fields = records::decode_value_at(key, bytes).map_err(|_| Refusal::Store)?;
    let [owner, days, public, follows, sequence, cur, prev, prev2, _, _, _, _, leaf, wake] = fields.as_slice() else {
        return Err(Refusal::Store);
    };
    let controller = owner.as_b32().ok_or(Refusal::Store)?;
    if controller == ZERO32 || follows.as_b32() != Some(controller) || days.as_uint() != Some(1) {
        return Err(Refusal::NotFollowing);
    }
    let open = match public.as_uint() {
        Some(0) => false,
        Some(1) => true,
        _ => return Err(Refusal::Store),
    };
    let sequence = u32::try_from(sequence.as_uint().ok_or(Refusal::Store)?).map_err(|_| Refusal::Store)?;
    let current = version(cur)?.ok_or(Refusal::Store)?;
    let previous = version(prev)?;
    let older = version(prev2)?;
    let leaf = leaf.as_b32().ok_or(Refusal::Store)?;
    let wake = u64::try_from(wake.as_uint().ok_or(Refusal::Store)?).map_err(|_| Refusal::Store)?;
    if sequence == 0
        || leaf == ZERO32
        || u64::from(current.day) > at / DAY
        || (sequence >= 2) != previous.is_some()
        || (sequence >= 3) != older.is_some()
        || previous.as_ref().is_some_and(|v| v.day >= current.day)
        || previous.as_ref().zip(older.as_ref()).is_some_and(|(a, b)| b.day >= a.day)
    {
        return Err(Refusal::Store);
    }
    Ok(Movement { controller, open, sequence, current, previous, older, leaf, wake })
}

pub(super) fn current(ledger: &Ledger<'_>, leaf: &wire::Leaf<'_>) -> Check<Movement> {
    let key = keys::st_store(&leaf.store);
    let raw = ledger.current(&key, Need::Store)?.ok_or(Refusal::Store)?;
    before_move(leaf, &raw, ledger.execution.time_ms)
}

pub(super) fn before_move(leaf: &wire::Leaf<'_>, raw: &[u8], now: u64) -> Check<Movement> {
    let state = movement(&keys::st_store(&leaf.store), raw, now)?;
    if state.controller != leaf.champion {
        return Err(Refusal::Link);
    }
    let day = u32::try_from(now / DAY).map_err(|_| Refusal::Block)?;
    if state.current.day >= day {
        return Err(Refusal::TooSoon);
    }
    if state.wake >= leaf.wake || state.leaf != leaf.prior_store {
        return Err(Refusal::Link);
    }
    state.sequence.checked_add(1).ok_or(Refusal::Store)?;
    Ok(state)
}

fn at(ledger: &Ledger<'_>, point: &Checkpoint, store: &B32, need: Need) -> Check<Movement> {
    let key = keys::st_store(store);
    let raw = ledger.required(point, &key, need)?;
    movement(&key, &raw, point.time_ms)
}

fn number(ledger: &Ledger<'_>, point: &Checkpoint, store: &B32) -> Check<()> {
    let forward = keys::id_to_number(STORE_NUMBER, &ZERO32, store);
    let value = ledger.required(point, &forward, Need::Number)?;
    let fields = records::decode_value_at(&forward, &value).map_err(|_| Refusal::Registration)?;
    let [assigned, height] = fields.as_slice() else {
        return Err(Refusal::Registration);
    };
    let n = u64::try_from(assigned.as_uint().ok_or(Refusal::Registration)?).map_err(|_| Refusal::Registration)?;
    if n == 0 || height.as_uint() != Some(point.height.into()) {
        return Err(Refusal::Registration);
    }
    let reverse = keys::number_to_id(STORE_NUMBER, &ZERO32, n);
    let value = ledger.required(point, &reverse, Need::Number)?;
    let fields = records::decode_value_at(&reverse, &value).map_err(|_| Refusal::Registration)?;
    let [id, height] = fields.as_slice() else {
        return Err(Refusal::Registration);
    };
    if id.as_b32() != Some(*store) || height.as_uint() != Some(point.height.into()) {
        return Err(Refusal::Registration);
    }
    Ok(())
}

fn daemon(ledger: &Ledger<'_>, point: &Checkpoint, controller: &B32) -> Check<()> {
    let key = keys::principal(controller);
    let bytes = ledger.required(point, &key, Need::Principal)?;
    daemon_record(&key, &bytes)
}

pub(super) fn same_initial(key: &[u8], expected: &[u8], actual: &[u8], at: u64) -> Check<()> {
    if movement(key, expected, at)? != movement(key, actual, at)? {
        return Err(Refusal::Registration);
    }
    Ok(())
}

pub(super) fn daemon_record(key: &[u8], bytes: &[u8]) -> Check<()> {
    let fields = match records::schema_version_of(bytes) {
        Some(1) => records::decode_value_at(key, bytes),
        Some(2) => records::decode_value_in(keys::family::PRINCIPAL, bytes).map(|(_, fields)| fields),
        _ => return Err(Refusal::Unavailable(Need::RuleVersion)),
    }
    .map_err(|_| Refusal::Registration)?;
    // An account flag from the founder-run design cannot supply kind 5.
    if fields.first().and_then(Value::as_uint) != Some(DAEMON) {
        return Err(Refusal::Registration);
    }
    Ok(())
}

pub(super) fn registration(ledger: &Ledger<'_>, leaf: &wire::Leaf<'_>, current: &Movement) -> Check<Checkpoint> {
    let creation = ledger
        .execution
        .history
        .accepted_creation(&ledger.parent.root, &leaf.store)
        .ok_or(Refusal::Unavailable(Need::Registration))?;
    if creation.transaction == ZERO32
        || object_id(&creation.transaction, 0, keys::family::STORE) != leaf.store
        || creation.controller != leaf.champion
        || creation.open_to_all != current.open
    {
        return Err(Refusal::Registration);
    }
    let point = ledger.at(creation.height, Need::Registration)?;
    let initial = at(ledger, &point, &leaf.store, Need::Registration)?;
    if initial.sequence != 1
        || initial.controller != creation.controller
        || initial.open != creation.open_to_all
        || initial.leaf != creation.leaf
        || initial.wake != creation.wake
        || initial.current.version != creation.first
        || u64::from(initial.current.day) != point.time_ms / DAY
    {
        return Err(Refusal::Registration);
    }
    if current.sequence == 1 {
        if current != &initial {
            return Err(Refusal::Registration);
        }
    } else if current.wake <= initial.wake || current.current.day <= initial.current.day {
        return Err(Refusal::Registration);
    }
    number(ledger, &point, &leaf.store)?;
    daemon(ledger, &point, &creation.controller)?;
    Ok(point)
}

pub(super) fn unchanged(
    ledger: &Ledger<'_>,
    leaf: &wire::Leaf<'_>,
    current: &Movement,
    created: Checkpoint,
    origin: &Origin,
) -> Check<()> {
    if origin.start.height < created.height || origin.start.time_ms < created.time_ms {
        return Err(Refusal::Stale);
    }
    let began = at(ledger, &origin.start, &leaf.store, Need::Start)?;
    let parent = at(ledger, &ledger.parent, &leaf.store, Need::Parent)?;
    if began != parent || &parent != current {
        return Err(Refusal::Stale);
    }
    Ok(())
}
