//! Each decision has one identity and a place in execution order. Keep the
//! record from the first approval even when a subsequent term supersedes it.
use super::*;

fn revision(champion: &B32, n: u32) -> Vec<u8> {
    KeyBuilder::new(HISTORY).b32(champion).u32(n).build()
}

// A 64-seat result is 7,166 payload bytes. State proofs limit each
// value to 4,096 including its four-byte family and version. At 4,000
// the cut never coincides with an exact record length (510 + n*104).
const FIRST: usize = 4_000;
fn continuation(id: &B32, rev: u32) -> Vec<u8> {
    KeyBuilder::new(HISTORY).b32(id).u32(rev).u8(1).build()
}

pub(super) fn store(s: &mut dyn StateWrite, record: &Record) -> Result<(), Fail> {
    let d = &record.result;
    let bytes = record.bytes();
    let (first, rest) = bytes.split_at(FIRST.min(bytes.len()));
    if !rest.is_empty() {
        write(s, &continuation(&d.champion, d.revision), rest)?;
    }
    write(s, &revision(&d.champion, d.revision), first)
}

fn latest(champion: &B32) -> Vec<u8> {
    KeyBuilder::new(LATEST).b32(champion).build()
}

impl Record {
    pub(super) fn check_shape(&self) -> Result<(), Fail> {
        let d = &self.result;
        require(
            d.champion != ZERO32
                && d.network != ZERO32
                && d.source != ZERO32
                && d.roster_root != ZERO32
                && d.group_key != ZERO32
                && d.commitments != ZERO32
                && d.key_id == chain_tx::ids::key_id(2, &d.group_key)
                && ![d.key_id, d.grant_id, d.authority, d.transcript].contains(&ZERO32),
            codes::FIELD_RULE,
        )?;
        require(d.term.checked_add(1) == Some(d.revision), codes::TERM_CLOSED)?;
        // Use the frozen P61 draw's width for its threshold and floor.
        // The current eligible roster is a different set at a later day.
        require(
            (4..=130).contains(&d.draw_seats)
                && d.threshold == d.draw_seats * 2 / 3 + 1
                && (d.threshold..=d.draw_seats).contains(&d.floor)
                && (d.threshold == d.draw_seats || d.floor > d.threshold),
            codes::LIST_SENDER,
        )?;
        if self.members.is_empty() {
            return require(term_bill(d) && d.at.height > 0 && d.at.ordinal == 0, codes::FIELD_RULE);
        }
        let n = self.members.len();
        require((3..=64).contains(&n), codes::LIST_SENDER)?;
        for (i, m) in self.members.iter().enumerate() {
            let prior = &self.members[..i];
            require(
                m.validator != ZERO32
                    && m.account != ZERO32
                    && m.operator != ZERO32
                    && m.weight > 0
                    && prior.last().is_none_or(|p| p.validator < m.validator)
                    && prior.iter().all(|p| p.account != m.account && p.operator != m.operator),
                codes::LIST_SENDER,
            )?;
        }
        require(
            matches_bill(d) && d.bill.amount > 0 && d.revision > 0 && d.at.height > 0 && d.at.ordinal == 0,
            codes::FIELD_RULE,
        )
    }

    pub(super) fn check_transition(&self, previous: Option<&Record>) -> Result<(), Fail> {
        self.check_shape()?;
        let d = &self.result;
        let Some(previous) = previous else {
            return require(d.term == 0 && d.revision == 1, codes::TERM_CLOSED);
        };
        let was = &previous.result;
        // A term change must be authorized independently. Neither
        // continuing membership nor an old grant approves the new key.
        require(was.term.checked_add(1) == Some(d.term), codes::TERM_CLOSED)?;
        require(
            d.champion == was.champion
                && d.network == was.network
                && was.revision.checked_add(1) == Some(d.revision)
                && d.at.height > was.at.height
                && d.day >= was.day
                && d.group_key != was.group_key
                && d.key_id != was.key_id
                && d.grant_id != was.grant_id
                && d.transcript != was.transcript
                && d.commitments != was.commitments
                && d.source != was.source,
            codes::FIELD_RULE,
        )
    }
}

#[cfg(test)]
fn same_owner(a: &roster::Seat, b: &roster::Seat) -> bool {
    a.validator == b.validator && a.account == b.account && a.operator == b.operator
}

pub(crate) fn previous<V: chain_state::state::StateView + ?Sized>(
    s: &V,
    id: &B32,
    revision: u32,
) -> Result<Option<(Committee, Vec<roster::Seat>)>, Fail> {
    Ok(load(s, id, revision)?.map(|v| (v.result, v.members)))
}

fn load<V: chain_state::state::StateView + ?Sized>(s: &V, id: &B32, rev: u32) -> Result<Option<Record>, Fail> {
    let extra = read(s, &continuation(id, rev))?;
    let Some(mut bytes) = read(s, &revision(id, rev))? else {
        return if extra.is_some() { Err(invariant()) } else { Ok(None) };
    };
    if bytes.len() > FIRST || (bytes.len() == FIRST) != extra.is_some() {
        return Err(invariant());
    }
    if let Some(tail) = extra {
        if tail.is_empty() || tail.len() > 3166 {
            return Err(invariant());
        }
        bytes.extend(tail);
    }
    let record = Record::parse(&bytes)?;
    if record.result.champion != *id || record.result.revision != rev || rev == 0 || record.check_shape().is_err() {
        return Err(invariant());
    }
    Ok(Some(record))
}

fn tip(s: &dyn StateWrite, id: &B32) -> Result<Option<u32>, Fail> {
    Ok(read_word(s, &latest(id))?.map(u32::from_be_bytes))
}

pub(super) fn matches_bill(d: &Committee) -> bool {
    let b = &d.bill;
    b.op == wire::RESHARE
        && b.term == d.term
        && b.revision == d.revision
        && b.subject == d.source
        && b.champion == d.champion
        && b.budget != ZERO32
        && b.quote != ZERO32
}

/// The change uses the Champion's own approved resource budget once.
/// Returning an existing receipt never marks a later position as approved.
#[cfg(test)]
pub(crate) fn install(s: &mut dyn StateWrite, cx: &Cx<'_>, d: &Committee) -> Result<Point, Fail> {
    joint(cx)?;
    require(
        d.network == cx.params.rules.network_id && d.source != ZERO32 && d.champion != ZERO32 && matches_bill(d),
        codes::FIELD_RULE,
    )?;
    let id = &d.champion;
    let head = tip(s, id)?;
    if let Some(old) = load(s, id, d.revision)? {
        if head.is_none_or(|h| h < d.revision) {
            return Err(invariant());
        }
        require(old.result == *d && d.at.height <= cx.block.height, codes::ALREADY_EXISTS)?;
        return Ok(old.result.at);
    }
    require(d.at.height == cx.block.height && matches_bill(d), codes::FIELD_RULE)?;
    let previous = head.map(|n| load(s, id, n)?.ok_or_else(invariant)).transpose()?;
    let seats = roster::select(s, cx, id)?;
    require(seats.day == d.day && seats.term == d.term && seats.root == d.roster_root, codes::LIST_SENDER)?;
    let owners = roster::owners(s, &seats)?;
    require(!owners.contains(id) && owners.len() == seats.members.len(), 0x310a)?;
    require(previous.as_ref().is_none_or(|r| !r.members.is_empty()), codes::TERM_CLOSED)?;
    let record = Record { result: *d, members: seats.members.clone() };
    record.check_transition(previous.as_ref())?;
    authority::verify_committee(s, cx, d, &seats)?;
    atomic(s, |s| {
        fees::charge(s, cx, &d.bill)?;
        store(s, &record)?;
        write(s, &latest(id), &d.revision.to_be_bytes())?;
        Ok(d.at)
    })
}

pub(super) fn historical(s: &dyn StateWrite, r: &Request) -> Result<Record, Fail> {
    let record = load(s, &r.champion, r.revision)?.ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))?;
    let d = &record.result;
    require(
        d.network == r.network
            && d.at == r.authority_at
            && d.at < r.at
            && d.term == r.term
            && d.source == r.committee_source
            && d.roster_root == r.roster_root,
        codes::TERM_CLOSED,
    )?;
    if let Some(next) = r.revision.checked_add(1) {
        if let Some(later) = load(s, &r.champion, next)? {
            require(r.at < later.result.at, codes::TERM_CLOSED)?;
        }
    }
    Ok(record)
}

#[cfg(test)]
pub(super) fn admission(s: &dyn StateWrite, cx: &Cx<'_>, a: &Action, ballot: Option<&Ballot>) -> Result<(), Fail> {
    let r = &a.request;
    require(
        r.network == cx.params.rules.network_id
            && r.at.height == cx.block.height
            && r.source != ZERO32
            && r.digest != ZERO32
            && r.champion != ZERO32
            && r.version != 0,
        codes::FIELD_RULE,
    )?;
    require(tip(s, &r.champion)? == Some(r.revision), codes::TERM_CLOSED)?;
    let record = historical(s, r)?;
    require(matches_bill(&record.result) && !record.members.is_empty(), codes::TERM_CLOSED)?;
    let current = roster::select(s, cx, &r.champion)?;
    require(
        record.result.term == current.term
            && record.result.day <= current.day
            && (record.result.day != current.day
                || (record.result.roster_root == current.root && record.members == current.members))
            && record.members.iter().all(|seat| current.members.iter().any(|n| same_owner(seat, n))),
        codes::TERM_CLOSED,
    )?;
    let selected =
        roster::Selection { day: record.result.day, term: r.term, root: r.roster_root, members: record.members };
    let owners = roster::owners(s, &selected)?;
    require(
        owners.len() == selected.members.len()
            && r.runner != r.auditor
            && r.runner != ZERO32
            && r.auditor != ZERO32
            && !owners.iter().any(|owner| *owner == r.runner || *owner == r.auditor || *owner == r.champion),
        0x310a,
    )?;
    authority::verify_act(s, cx, a, &record.result, ballot)
}

// Only a separate V3 receipt may omit the retired second election.
// Its budget ceiling is bound by the independently endorsed statement.
fn term_bill(d: &Committee) -> bool {
    let b = &d.bill;
    b.op == wire::RESHARE
        && b.term == d.term
        && b.revision == d.revision
        && b.subject == d.source
        && b.champion == d.champion
        && b.budget == ZERO32
        && b.quote == ZERO32
        && b.amount != 0
}

pub(super) fn new_term(s: &dyn StateWrite, d: &Committee) -> Result<(), Fail> {
    require(term_bill(d), codes::FIELD_RULE)?;
    let id = &d.champion;
    require(load(s, id, d.revision)?.is_none(), codes::ALREADY_EXISTS)?;
    let parent = tip(s, id)?.map(|rev| load(s, id, rev)?.ok_or_else(invariant)).transpose()?;
    require(parent.as_ref().is_none_or(|r| r.members.is_empty()), codes::TERM_CLOSED)?;
    let next = Record { result: *d, members: Vec::new() };
    next.check_transition(parent.as_ref())
}

pub(super) fn term_at(s: &dyn StateWrite, r: &Request, original: &Committee) -> Result<(), Fail> {
    require(tip(s, &r.champion)? == Some(r.revision), codes::TERM_CLOSED)?;
    let found = historical(s, r)?;
    require(found.members.is_empty() && found.result == *original, codes::TERM_CLOSED)
}

/// The action must still refer to the parent-approved term at this exact
/// transaction, even if an earlier item replaced or revoked it.
pub(crate) fn installed_term(s: &dyn StateWrite, d: &Committee) -> Result<(), Fail> {
    require(tip(s, &d.champion)? == Some(d.revision), codes::TERM_CLOSED)?;
    let same = load(s, &d.champion, d.revision)?.is_some_and(|record| record.members.is_empty() && record.result == *d);
    require(same, codes::TERM_CLOSED)
}

pub(super) fn put_term(s: &mut dyn StateWrite, d: &Committee) -> Result<(), Fail> {
    new_term(s, d)?;
    store(s, &Record { result: *d, members: Vec::new() })?;
    write(s, &latest(&d.champion), &d.revision.to_be_bytes())
}
