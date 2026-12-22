//! A summary of the two principal-number maps and the complete principal
//! table. It says nothing about acceptance of a block. The journal must
//! select the actual parent separately, including on a fork or restart.
//!
//! Build once over the accepted predecessor. Extend only over verified
//! parent-relative writes. A cache miss cannot grant a transaction rights.
use crate::{numbers, typed, ExecError};
use chain_state::{keys, records, Diff, Prepared, State, StateScan, StateView};
use chain_tx::hash::{keccak256, B32, ZERO32};

const KIND: u8 = numbers::kind::PRINCIPAL;
const PAGE: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Numbered {
    roots: (B32, B32),
    height: u64,
    issued: u64,
    series: B32,
}

fn invalid() -> ExecError {
    ExecError::Invariant("principal numbering is not a dense append-only series")
}

fn count(state: &State) -> Result<u64, ExecError> {
    if state.is_witness() {
        return Err(invalid());
    }
    let key = keys::number_counter(KIND, &ZERO32);
    let rows = state.range(&key, None, 2).map_err(records::AccessError::State)?;
    if rows.len() != 1 || rows[0].0 != key {
        return Err(invalid());
    }
    let fields = records::read(state, &key)?;
    let next = records::uint(keys::family::NUMBER_COUNTER, &fields, "next").map_err(records::AccessError::Record)?;
    u64::try_from(next).ok().and_then(|n| n.checked_sub(1)).ok_or_else(invalid)
}

fn tables() -> [(Vec<u8>, usize, bool); 3] {
    [
        (keys::number_to_id(KIND, &ZERO32, 0), 8, false),
        (keys::id_to_number(KIND, &ZERO32, &ZERO32), 32, false),
        (keys::principal(&ZERO32), 32, true),
    ]
}

// Point lookups prove that every required row is present. Check cardinality
// too so that an extra mapping or an unnumbered principal cannot be hidden.
fn cardinality(state: &State, prefix: &[u8], width: usize, total: u64) -> Result<(), ExecError> {
    let mut cursor: Option<Vec<u8>> = None;
    let mut seen = 0u64;
    loop {
        let rows = state.range(prefix, cursor.as_deref(), PAGE).map_err(records::AccessError::State)?;
        let last = rows.len() < PAGE;
        for (key, _) in rows {
            if key.len() != prefix.len() + width
                || !key.starts_with(prefix)
                || cursor.as_ref().is_some_and(|previous| previous >= &key)
                || seen >= total
            {
                return Err(invalid());
            }
            cursor = Some(key);
            seen += 1;
        }
        if last {
            return if seen == total { Ok(()) } else { Err(invalid()) };
        }
    }
}

fn assigned(state: &State, family: u16, key: &[u8]) -> Result<u64, ExecError> {
    let fields = records::read(state, key)?;
    let value = records::uint(family, &fields, "assignedHeight").map_err(records::AccessError::Record)?;
    u64::try_from(value).map_err(|_| invalid())
}

fn created(state: &State, key: &[u8]) -> Result<u64, ExecError> {
    let p: typed::Principal = typed::get_present(state, key, "missing numbered principal")?;
    Ok(p.created_height)
}

fn extend(
    state: &State,
    mut series: B32,
    already: u64,
    issued: u64,
    min_height: u64,
    max_height: u64,
) -> Result<B32, ExecError> {
    let mut last = min_height;
    for index in already..issued {
        let n = index.checked_add(1).ok_or_else(invalid)?;
        let id = numbers::id_of(state, KIND, &ZERO32, n)?;
        let height = created(state, &keys::principal(&id))?;
        if id == ZERO32
            || height == 0
            || height < last
            || height > max_height
            || numbers::number_of(state, KIND, &ZERO32, &id)? != Some(n)
            || assigned(state, keys::family::NUMBER_TO_ID, &keys::number_to_id(KIND, &ZERO32, n))? != height
            || assigned(state, keys::family::ID_TO_NUMBER, &keys::id_to_number(KIND, &ZERO32, &id))? != height
        {
            return Err(invalid());
        }
        let mut input = b"6529/champion/numbered-row/v1".to_vec();
        input.extend(series);
        input.extend(n.to_be_bytes());
        input.extend(id);
        input.extend(height.to_be_bytes());
        series = keccak256(&input);
        last = height;
    }
    if series == ZERO32 {
        Err(invalid())
    } else {
        Ok(series)
    }
}

impl Numbered {
    /// Bootstrap at a full, independently chosen state. No unchecked
    /// checkpoint decoder or caller-supplied count, roots or series.
    pub fn full(state: &State, height: u64) -> Result<Self, ExecError> {
        let issued = count(state)?;
        for (key, suffix, _) in tables() {
            let prefix = key.get(..key.len().checked_sub(suffix).ok_or_else(invalid)?).ok_or_else(invalid)?;
            cardinality(state, prefix, suffix, issued)?;
        }
        let origin = keccak256(b"6529/champion/numbered-origin/v1");
        let series = extend(state, origin, 0, issued, 1, height)?;
        Ok(Self { roots: state.roots(), height, issued, series })
    }

    /// Root equality authenticates the tables, not a branch or authority.
    pub fn matches(&self, state: &State, height: u64) -> bool {
        !state.is_witness() && self.height == height && self.roots == state.roots()
    }

    /// Use this on a recovered block whose complete net writes are rebuilt
    /// from retained undo keys. Recompute BOTH roots, including unrelated
    /// writes. No such work is needed when an authenticated Prepared exists.
    pub fn next(&self, before: &State, after: &State, height: u64, diff: &Diff) -> Result<Self, ExecError> {
        if !self.matches(before, self.height) || self.height.checked_add(1) != Some(height) || after.is_witness() {
            return Err(invalid());
        }
        let delta = before.prepare(diff.clone()).map_err(records::AccessError::State)?;
        self.prepared(before, after, height, &delta)
    }

    /// On a live accepted edge examine only changed rows of these three
    /// tables and new numbers. Identical bytes are harmless. Existing
    /// principals can change status, but never their creation height.
    pub fn prepared(&self, before: &State, after: &State, height: u64, delta: &Prepared) -> Result<Self, ExecError> {
        if !self.matches(before, self.height)
            || self.height.checked_add(1) != Some(height)
            || !before.is_base_of(delta)
            || after.is_witness()
            || delta.roots() != after.roots()
        {
            return Err(invalid());
        }
        let issued = count(after)?;
        let added = issued.checked_sub(self.issued).ok_or_else(invalid)?;
        for (key, suffix, mutable) in tables() {
            let prefix = key.get(..key.len().checked_sub(suffix).ok_or_else(invalid)?).ok_or_else(invalid)?;
            let mut fresh = 0u64;
            for (k, value) in delta.diff().range(prefix.to_vec()..).take_while(|(k, _)| k.starts_with(prefix)) {
                if k.len() != key.len() || value.is_none() {
                    return Err(invalid());
                }
                match before.get(k).map_err(records::AccessError::State)? {
                    None => fresh = fresh.checked_add(1).ok_or_else(invalid)?,
                    Some(old) if value.as_ref() == Some(&old) => {}
                    Some(_) if mutable && created(before, k)? == created(after, k)? => {}
                    Some(_) => return Err(invalid()),
                }
            }
            if fresh != added {
                return Err(invalid());
            }
        }
        // All three exact cardinalities have been reconciled before the
        // counter can drive a loop, including for an oversized bad counter.
        let series = extend(after, self.series, self.issued, issued, height, height)?;
        Ok(Self { roots: after.roots(), height, issued, series })
    }

    pub(crate) fn summary(&self) -> (u64, B32) {
        (self.issued, self.series)
    }
}
