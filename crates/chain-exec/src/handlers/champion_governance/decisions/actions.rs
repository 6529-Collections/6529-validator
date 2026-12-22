//! Private ACT v2 preimage. Recover the proposed payment from the accepted
//! body and prior appointment. Recovery is not authorization: the caller
//! still checks the live key, service verdicts, committee endorsement,
//! mandate, price, balances, spend windows and replay controls.
#[cfg(test)]
use super::super::p61;
use super::super::{budget::Charge, Ballot};
#[cfg(test)]
use super::{act_rows, decision_bytes, immutable, ingress};
use super::{payment, Action, Payment, Point, Proposal, Request, APPLY};
use crate::{
    error::Fail,
    handlers::{champion_lifecycle::amendments, Cx},
};
use chain_state::state::{StateView, StateWrite};
use chain_tx::{
    champion_lifecycle as lifecycle,
    champions::DAY_MS,
    codes,
    hash::{keccak256_parts, B32, ZERO32},
};

fn unavailable() -> Fail {
    Fail::field(codes::NOT_RELEASED, 0)
}

#[cfg(test)]
const FORMAT: u8 = 1;
const DIRECT_BYTES: usize = 170;
#[cfg(test)]
const MAX_VOTERS: usize = 64;
#[cfg(test)]
const MAX_BYTES: usize = DIRECT_BYTES + 27 + 49 * MAX_VOTERS;

fn malformed() -> Fail {
    Fail::field(codes::FIELD_RULE, 5)
}

fn take<const N: usize>(s: &mut &[u8]) -> Result<[u8; N], Fail> {
    let (head, rest) = s.split_at_checked(N).ok_or_else(malformed)?;
    *s = rest;
    head.try_into().map_err(|_| malformed())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Price {
    budget: B32,
    quote: B32,
    amount: u128,
}

impl Price {
    fn decode(s: &mut &[u8]) -> Result<Self, Fail> {
        Ok(Self { budget: take(s)?, quote: take(s)?, amount: u128::from_be_bytes(take(s)?) })
    }
    fn write(&self, out: &mut Vec<u8>) {
        out.extend(self.budget);
        out.extend(self.quote);
        out.extend(self.amount.to_be_bytes());
    }
    #[cfg(test)]
    fn active(&self) -> bool {
        self.budget != ZERO32 && self.quote != ZERO32 && self.amount > 0
    }
    fn unused(&self) -> bool {
        self.budget == ZERO32 && self.quote == ZERO32 && self.amount == 0
    }
    fn from_bill(b: &Charge) -> Self {
        Self { budget: b.budget, quote: b.quote, amount: b.amount }
    }
    fn bill(&self, r: &Request, op: u16) -> Charge {
        Charge {
            champion: r.champion,
            budget: self.budget,
            quote: self.quote,
            op,
            term: r.term,
            revision: r.revision,
            subject: r.digest,
            amount: self.amount,
        }
    }
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
struct Election {
    mode: u8,
    opens: u64,
    closes: u64,
    expires: u64,
    quorum_bps: u16,
    voters: Vec<(B32, u128)>,
    recused: Vec<B32>,
}

#[cfg(test)]
impl Election {
    fn valid(&self) -> bool {
        matches!(self.mode, 1..=3)
            && self.opens < self.closes
            && self.closes < self.expires
            && (1..=10_000).contains(&self.quorum_bps)
            && (1..=MAX_VOTERS).contains(&self.voters.len())
            && self.recused.len() < self.voters.len()
            && self.voters.iter().all(|(id, w)| *id != ZERO32 && *w != 0)
            && self.voters.windows(2).all(|pair| pair[0].0 < pair[1].0)
            && self.recused.windows(2).all(|pair| pair[0] < pair[1])
            && self.recused.iter().all(|id| self.voters.binary_search_by_key(id, |pair| pair.0).is_ok())
            && self
                .voters
                .iter()
                .filter(|(id, _)| self.recused.binary_search(id).is_err())
                .try_fold(0u128, |n, (_, w)| n.checked_add(*w))
                .is_some()
    }
    fn decode(s: &mut &[u8], mode: u8) -> Result<Self, Fail> {
        let opens = u64::from_be_bytes(take(s)?);
        let closes = u64::from_be_bytes(take(s)?);
        let expires = u64::from_be_bytes(take(s)?);
        let quorum_bps = u16::from_be_bytes(take(s)?);
        let n = usize::from(take::<1>(s)?[0]);
        if !(1..=MAX_VOTERS).contains(&n) || s.len() != 49 * n {
            return Err(malformed());
        }
        let mut voters = Vec::with_capacity(n);
        let mut recused = Vec::new();
        for _ in 0..n {
            let id = take::<32>(s)?;
            let weight = u128::from_be_bytes(take(s)?);
            voters.push((id, weight));
            match take::<1>(s)?[0] {
                0 => {}
                1 => recused.push(id),
                _ => return Err(malformed()),
            }
        }
        Ok(Self { mode, opens, closes, expires, quorum_bps, voters, recused })
    }
    fn write(&self, out: &mut Vec<u8>) {
        out.push(self.mode);
        out.extend(self.opens.to_be_bytes());
        out.extend(self.closes.to_be_bytes());
        out.extend(self.expires.to_be_bytes());
        out.extend(self.quorum_bps.to_be_bytes());
        out.push(self.voters.len() as u8);
        for (id, weight) in &self.voters {
            out.extend(*id);
            out.extend(weight.to_be_bytes());
            out.push(u8::from(self.recused.binary_search(id).is_ok()));
        }
    }
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
struct Terms {
    term: u32,
    revision: u32,
    now: Price,
    later: Price,
    vote: Option<Election>,
}
#[cfg(test)]
impl Terms {
    fn valid(&self) -> bool {
        self.term.checked_add(1) == Some(self.revision)
            && self.now.active()
            && match &self.vote {
                None => self.later.unused(),
                Some(v) => {
                    self.later.active()
                        && self.later.budget == self.now.budget
                        && self.later.quote != self.now.quote
                        && v.valid()
                }
            }
    }
    fn decode(mut s: &[u8]) -> Result<Self, Fail> {
        if !(DIRECT_BYTES..=MAX_BYTES).contains(&s.len()) || take::<1>(&mut s)?[0] != FORMAT {
            return Err(malformed());
        }
        let term = u32::from_be_bytes(take(&mut s)?);
        let revision = u32::from_be_bytes(take(&mut s)?);
        let now = Price::decode(&mut s)?;
        let later = Price::decode(&mut s)?;
        let vote = match take::<1>(&mut s)?[0] {
            0 => None,
            mode => Some(Election::decode(&mut s, mode)?),
        };
        let value = Self { term, revision, now, later, vote };
        if !s.is_empty() || !value.valid() {
            return Err(malformed());
        }
        Ok(value)
    }
    fn encode(&self) -> Result<Vec<u8>, Fail> {
        if !self.valid() {
            return Err(malformed());
        }
        let mut out = Vec::with_capacity(DIRECT_BYTES);
        out.push(FORMAT);
        out.extend(self.term.to_be_bytes());
        out.extend(self.revision.to_be_bytes());
        self.now.write(&mut out);
        self.later.write(&mut out);
        match &self.vote {
            Some(v) => v.write(&mut out),
            None => out.push(0),
        }
        Ok(out)
    }
}

/// The fifth ACT field holds only what service verdicts and the fixed
/// committee record cannot reproduce. It never supplies authority.
#[cfg(test)]
pub(crate) fn preimage(a: &Action, ballot: Option<&Ballot>) -> Result<Vec<u8>, Fail> {
    let r = &a.request;
    if Price::from_bill(&a.charge).bill(r, lifecycle::ACT) != a.charge
        || Price::from_bill(&a.hold).bill(r, APPLY) != a.hold
        || ballot.is_some_and(|b| {
            b.champion != r.champion
                || b.digest != r.digest
                || b.expires > r.expires
                || b.voters.len() > MAX_VOTERS
                || b.recused.len() > MAX_VOTERS
                || match b.mode {
                    1 | 2 => !b.candidates.is_empty(),
                    3 => {
                        !(1..=8).contains(&b.candidates.len())
                            || b.candidates
                                .iter()
                                .enumerate()
                                .any(|(i, c)| *c == ZERO32 || b.candidates[..i].contains(c))
                    }
                    _ => true,
                }
        })
    {
        return Err(malformed());
    }
    payment::choices(a, ballot)?;
    let vote = ballot.map(|b| Election {
        mode: b.mode,
        opens: b.opens,
        closes: b.closes,
        expires: b.expires,
        quorum_bps: b.quorum_bps,
        voters: b.voters.clone(),
        recused: b.recused.clone(),
    });
    Terms {
        term: a.request.term,
        revision: a.request.revision,
        now: Price::from_bill(&a.charge),
        later: Price::from_bill(&a.hold),
        vote,
    }
    .encode()
}

/// The document is fixed before the Champion ID exists. The creation
/// receipt binds the founder, first charter and Champion ID. The dedicated
/// preimage is 194 bytes, with the payment kind and NONE byte explicit.
/// Neither an opaque old document nor a missing ballot conveys permission.
pub(crate) fn direct_document(
    network: &B32,
    founder: &B32,
    asset: &B32,
    recipient: &B32,
    per_act: u128,
    per_day: u128,
) -> Result<B32, Fail> {
    if [*network, *founder, *asset, *recipient].contains(&ZERO32) || per_act == 0 || per_act > per_day {
        return Err(malformed());
    }
    Ok(keccak256_parts(&[
        b"6529/champion/payment-policy/v1",
        network,
        founder,
        asset,
        &1u16.to_be_bytes(),
        &[0],
        recipient,
        &per_act.to_be_bytes(),
        &per_day.to_be_bytes(),
    ]))
}

// The current service roster has no voting mandate. No prior group,
// cycle, recusal, window or quorum proof exists for a ballot here.
fn check_policy(
    parent: &dyn StateView,
    current: &dyn StateView,
    a: &Action,
    ballot: Option<&Ballot>,
) -> Result<(), Fail> {
    if ballot.is_some() {
        return Err(unavailable());
    }
    let [payment] = a.payments.as_slice() else { return Err(malformed()) };
    let r = &a.request;
    let before = amendments::payment_terms(parent, &r.champion)?;
    let live = amendments::payment_terms(current, &r.champion)?;
    if before != live {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    let (protected, founder, life) = live;
    let terms = &life.rules;
    if protected != 1
        || r.version == 0
        || life.version != r.version
        || life.resigned
        || life.dissolved
        || !terms.valid()
        || life.charter != terms.commitment()
        || life.constitution != terms.constitution
        || founder == r.champion
        || payment.recipient == r.champion
        || payment.recipient != terms.recipient
        || payment.recipient == r.runner
        || payment.recipient == r.auditor
        || payment.amount == 0
        || payment.amount > terms.per_act
        || payment.amount > terms.per_day
        || !matches!((terms.kind, payment.mandate), (1, 0) | (4, 1..))
        || terms.document
            != direct_document(&r.network, &founder, &a.asset, &terms.recipient, terms.per_act, terms.per_day)?
    {
        return Err(unavailable());
    }
    // per_act and per_day cap principal. The separate economic approval,
    // aggregate inclusive cap and any kind-4 mandate remain mandatory.
    Ok(())
}

// Reconstruct a proposal for comparison only. In particular the signed
// list is not evidence of the independent last-cycle electorate.
#[cfg(test)]
fn candidate(
    r: Request,
    asset: B32,
    now: u64,
    terms: &Terms,
    proofs: &[lifecycle::Proof],
) -> Result<(Action, Option<Proposal>), Fail> {
    if !(1..=8).contains(&proofs.len())
        || !terms.valid()
        || r.term != terms.term
        || r.revision != terms.revision
        || r.wake != now / DAY_MS
        || r.expires <= now
        || r.authority_at.height >= r.at.height
        || r.at.ordinal != 0
    {
        return Err(malformed());
    }
    let payments = proofs
        .iter()
        .map(|p| {
            let step = &p.act;
            let pay = Payment { recipient: step.recipient, amount: step.amount, mandate: step.mandate };
            if payment::body(&r, &pay) != *step {
                return Err(malformed());
            }
            Ok(pay)
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let proposal = match &terms.vote {
        None => None,
        Some(v) => {
            // A weighted request needs an independently defined digest for
            // its complete choice set. No first-choice substitution.
            if v.mode == 3 {
                return Err(unavailable());
            }
            if v.opens != now || v.expires > r.expires {
                return Err(malformed());
            }
            let ballot = Ballot {
                champion: r.champion,
                digest: r.digest,
                opens: v.opens,
                closes: v.closes,
                expires: v.expires,
                mode: v.mode,
                quorum_bps: v.quorum_bps,
                candidates: Vec::new(),
                voters: v.voters.clone(),
                recused: v.recused.clone(),
            };
            Some(Proposal { ballot, version: r.version, source: r.source, op: lifecycle::ACT })
        }
    };
    let a = Action {
        request: r,
        asset,
        charge: terms.now.bill(&r, lifecycle::ACT),
        hold: terms.later.bill(&r, APPLY),
        payments,
    };
    payment::choices(&a, proposal.as_ref().map(|p| &p.ballot))?;
    Ok((a, proposal))
}

#[cfg(test)]
fn compare(rule: u32, a: &Action, ballot: Option<&Ballot>, bytes: &[u8]) -> Result<(), Fail> {
    if a.request.source == ZERO32
        || preimage(a, ballot)? != bytes
        || p61::action_source(rule, a, ballot).map_err(|code| Fail::field(code, 1))? != a.request.source
    {
        return Err(malformed());
    }
    Ok(())
}

/// Use the accepted top-level frame for the action position and the
/// immutable earlier appointment for the authority position. No new bill
/// is debited here. The caller owns the transaction's one atomic charge.
#[cfg(test)]
pub(crate) fn resolve(s: &dyn StateWrite, cx: &Cx<'_>, source: &B32) -> Result<(Action, Option<Proposal>), Fail> {
    let (p, admitted) = ingress::position(cx, lifecycle::ACT)?;
    if admitted != *source {
        return Err(malformed());
    }
    let bytes = decision_bytes(p, source)?;
    let terms = Terms::decode(bytes)?;
    let (id, version, proofs) = act_rows(p, source)?;
    let act = &proofs.first().ok_or_else(malformed)?.act;
    let h = cx.header;
    if h.principal != id
        || h.key_type != 2
        || h.fee_mode != 3
        || h.sponsor_ref != ZERO32
        || h.key_id == ZERO32
        || h.auth_ref == ZERO32
        || act.expires > h.expires_at
    {
        return Err(unavailable());
    }
    let (d, _) = immutable(p, &id, terms.term, terms.revision)?.ok_or_else(unavailable)?;
    if d.key_id != h.key_id || d.grant_id != h.auth_ref {
        return Err(unavailable());
    }
    let asset = cx.params.currency_asset;
    let r = Request {
        network: p.network,
        champion: id,
        digest: act.digest(&p.network, &asset, &id, version),
        version,
        source: admitted,
        at: Point { height: p.height, transaction: p.transaction, ordinal: p.ordinal },
        committee_source: d.source,
        authority_at: d.at,
        term: d.term,
        revision: d.revision,
        roster_root: d.roster_root,
        wake: act.wake,
        index: act.index,
        leaf: act.leaf,
        runner: act.runner,
        auditor: act.auditor,
        expires: act.expires,
    };
    let (a, proposal) = candidate(r, asset, p.time_ms, &terms, &proofs)?;
    let ballot = proposal.as_ref().map(|v| &v.ballot);
    compare(cx.params.rules.version, &a, ballot, bytes)?;
    check_policy(p.parent_state, s, &a, ballot)?;
    Ok((a, proposal))
}

mod flex;
pub(crate) use flex::{flex_preimage, resolve_flex};

#[cfg(test)]
mod tests;
