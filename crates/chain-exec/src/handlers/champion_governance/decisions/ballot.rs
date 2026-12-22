//! The vote body contains a digest and a numbered choice. The accepted
//! action supplies immutable timing, choices and the complete electorate.
use super::*;
use crate::typed::{self, Principal};
use chain_state::keys;

pub use counted::with_batch;
pub use counted::{count_service, voted_funding_quote};
pub(crate) use counted::{vote_at, voted};
pub(super) mod counted;
pub(crate) use counted::validate_session;

fn key(digest: &B32) -> Vec<u8> {
    KeyBuilder::new(BINDING).b32(digest).build()
}

fn binding(s: &dyn StateWrite, digest: &B32) -> Result<Option<Binding>, Fail> {
    read(s, &key(digest))?.as_deref().map(Binding::parse).transpose()
}

#[cfg(test)]
fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, p: &Proposal) -> Result<(), Fail> {
    joint(cx)?;
    let b = &p.ballot;
    require(p.source != ZERO32 && p.version > 0 && b.opens == cx.block.time_ms, codes::FIELD_RULE)?;
    require(!frozen(s, &b.champion, b.opens)?, 0x3108)?;
    require(binding(s, &b.digest)?.is_none(), codes::ALREADY_EXISTS)?;
    let item = Binding {
        champion: b.champion,
        version: p.version,
        source: p.source,
        op: p.op,
        opens: b.opens,
        closes: b.closes,
        expires: b.expires,
    };
    atomic(s, |s| {
        voting::open_vote(s, b)?;
        write(s, &key(&b.digest), &item.bytes())
    })
}

/// The charter and mandate producers check their own decision rules.
/// This does not make a public vote sufficient proof of either change.
#[cfg(test)]
pub(crate) fn open(s: &mut dyn StateWrite, cx: &Cx<'_>, p: &Proposal) -> Result<(), Fail> {
    require(matches!(p.op, lifecycle::CONSTITUTION | lifecycle::MANDATE), codes::UNKNOWN_OP)?;
    create(s, cx, p)
}

#[cfg(test)]
pub(super) fn check(r: &Request, p: &Proposal) -> Result<(), Fail> {
    let b = &p.ballot;
    require(
        p.op == lifecycle::ACT
            && p.source == r.source
            && p.version == r.version
            && b.champion == r.champion
            && b.digest == r.digest
            && b.expires <= r.expires,
        codes::FIELD_RULE,
    )
}

// Called by the act producer after authenticating its entire proposal.
#[cfg(test)]
pub(super) fn open_act(s: &mut dyn StateWrite, cx: &Cx<'_>, r: &Request, p: &Proposal) -> Result<(), Fail> {
    check(r, p)?;
    create(s, cx, p)
}

#[cfg(test)]
pub(crate) fn vote(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Value) -> Result<(), Fail> {
    joint(cx)?;
    let (digest, _) = wire::vote(body)?;
    let item = binding(s, &digest)?.ok_or_else(|| Fail::field(codes::NOT_FOUND, 1))?;
    require(item.opens <= cx.block.time_ms && cx.block.time_ms < item.closes, 0x3120)?;
    let crate::Signer::Wallet { address } = cx.signer else { return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0)) };
    let voter = &cx.header.principal;
    let who = typed::get::<Principal, _>(s, &keys::principal(voter))?;
    require(
        who.status == Principal::ACTIVE
            && who.kind == Principal::PERSON
            && !who.is_champion()
            && who.anchor == *address
            && crate::money::bound_to(s, address)? == Some(*voter),
        codes::KEY_NOT_BOUND,
    )?;
    atomic(s, |s| voting::run(s, cx, wire::VOTE, body))
}

#[cfg(test)]
pub(crate) fn winner(
    s: &dyn StateWrite,
    id: &B32,
    digest: &B32,
    version: u32,
    op: u16,
    now: u64,
) -> Result<Option<B32>, Fail> {
    let Some(item) = binding(s, digest)? else { return Ok(None) };
    if item.champion != *id || item.version != version || item.op != op || now < item.closes || now >= item.expires {
        return Ok(None);
    }
    voting::winner(s, id, digest, now)
}

#[cfg(test)]
pub(super) fn selected(s: &dyn StateWrite, r: &Request, due: u64, now: u64) -> Result<Option<B32>, Fail> {
    let item = binding(s, &r.digest)?.ok_or_else(invariant)?;
    if item.source != r.source
        || item.closes != due
        || item.version != r.version
        || item.champion != r.champion
        || item.op != lifecycle::ACT
        || item.expires > r.expires
    {
        return Err(invariant());
    }
    winner(s, &r.champion, &r.digest, r.version, lifecycle::ACT, now)
}
