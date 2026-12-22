//! Early lifts need not wait for the shared day bucket. One pointer per
//! Champion is enough: the system queue reads the current interval again
//! before repairing a timer. A renewal does not move a heap in a vote.
use super::super::Freeze;
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Mark {
    pub(super) id: B32,
    pub(super) proposal: B32,
    pub(super) until: u64,
}

fn ends() -> Vec<u8> {
    KeyBuilder::new(PENDING).u8(9).build()
}
fn node(id: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING).u8(10).b32(id).build()
}

fn queue(s: &dyn StateWrite) -> Result<Option<(B32, B32)>, Fail> {
    let Some(data) = read_word::<64>(s, &ends())? else { return Ok(None) };
    let first = data[..32].try_into().map_err(|_| invariant())?;
    let last = data[32..].try_into().map_err(|_| invariant())?;
    if first == ZERO32 || last == ZERO32 {
        return Err(invariant());
    }
    Ok(Some((first, last)))
}

fn link(s: &dyn StateWrite, id: B32) -> Result<Option<(Mark, B32)>, Fail> {
    let Some(data) = read_word::<72>(s, &node(&id))? else { return Ok(None) };
    let next = data[..32].try_into().map_err(|_| invariant())?;
    let proposal = data[32..64].try_into().map_err(|_| invariant())?;
    let until = u64::from_be_bytes(data[64..].try_into().map_err(|_| invariant())?);
    if next == id || proposal == ZERO32 || until == 0 {
        return Err(invariant());
    }
    Ok(Some((Mark { id, proposal, until }, next)))
}

fn put(s: &mut dyn StateWrite, m: Mark, next: &B32) -> Result<(), Fail> {
    let mut buf = next.to_vec();
    buf.extend(m.proposal);
    buf.extend(m.until.to_be_bytes());
    write(s, &node(&m.id), &buf)
}

fn span(s: &mut dyn StateWrite, first: &B32, last: &B32) -> Result<(), Fail> {
    let mut buf = first.to_vec();
    buf.extend(last);
    write(s, &ends(), &buf)
}

pub(in crate::handlers::champion_governance) fn released(
    s: &mut dyn StateWrite,
    id: &B32,
    f: &Freeze,
    now: u64,
) -> Result<(), Fail> {
    if f.until == 0 || f.until > now || !held::present(s, id)? {
        return Ok(());
    }
    if f.proposal == ZERO32 || *id == ZERO32 {
        return Err(invariant());
    }
    let m = Mark { id: *id, proposal: f.proposal, until: f.until };
    if let Some((previous, next)) = link(s, *id)? {
        if previous != m {
            put(s, m, &next)?;
        }
        return Ok(());
    }
    let first = if let Some((first, last)) = queue(s)? {
        let (tail, next) = link(s, last)?.ok_or_else(invariant)?;
        if next != ZERO32 {
            return Err(invariant());
        }
        put(s, tail, id)?;
        first
    } else {
        *id
    };
    put(s, m, &ZERO32)?;
    span(s, &first, id)
}

#[cfg(test)]
pub(super) fn front(s: &dyn StateWrite) -> Result<Option<Mark>, Fail> {
    let Some((first, _)) = queue(s)? else { return Ok(None) };
    let (m, _) = link(s, first)?.ok_or_else(invariant)?;
    Ok(Some(m))
}

#[cfg(test)]
pub(super) fn pop(s: &mut dyn StateWrite, mark: Mark) -> Result<(), Fail> {
    let (first, last) = queue(s)?.ok_or_else(invariant)?;
    let (m, next) = link(s, first)?.ok_or_else(invariant)?;
    if m != mark || (first == last) != (next == ZERO32) {
        return Err(invariant());
    }
    if next == ZERO32 {
        remove(s, &ends())?;
    } else {
        span(s, &next, &last)?;
    }
    remove(s, &node(&first))
}

pub(super) fn marked(s: &dyn StateWrite, id: &B32, proposal: &B32, until: u64) -> Result<bool, Fail> {
    Ok(link(s, *id)?.is_some_and(|(m, _)| m.proposal == *proposal && m.until == until))
}
