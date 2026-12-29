//! A Champion pays once when its committee changes. A repeat can only
//! return the receipt from the original change. These tests start after
//! the committee decision, roster and fee quote have been verified.
//! None of those inputs comes from a transaction submitted by a relay.
#![cfg(test)]
#![forbid(unsafe_code)]

use chain_exec::Params;
use chain_tx::{ids, versions, Rules};
use std::collections::BTreeMap;

type Id = [u8; 32];
const ZERO: Id = [0; 32];
const LIMIT: usize = 64;
const DAY_MS: u64 = 86_400_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Scope {
    network: Id,
    champion: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Position {
    height: u64,
    transaction: u32,
    ordinal: u32,
}

// A roster producer supplies distinct operators. Neither an account
// nor a validator identifier alone establishes that fact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Seat {
    validator: Id,
    account: Id,
    operator: Id,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Selection {
    day: u32,
    root: Id,
    members: Vec<Seat>,
}

impl Selection {
    fn check(&self, champion: Id) -> Result<(), Refusal> {
        if self.root == ZERO || !(3..=LIMIT).contains(&self.members.len()) {
            return Err(Refusal::Roster);
        }
        for (i, seat) in self.members.iter().enumerate() {
            let prefix = &self.members[..i];
            if seat.validator == ZERO
                || seat.account == ZERO
                || seat.operator == ZERO
                || seat.account == champion
                || prefix.last().is_some_and(|p| p.validator >= seat.validator)
                || prefix.iter().any(|p| p.account == seat.account || p.operator == seat.operator)
            {
                return Err(Refusal::Roster);
            }
        }
        Ok(())
    }

    fn threshold(&self) -> usize {
        self.members.len() / 2 + 1
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Decision {
    scope: Scope,
    term: u32,
    revision: u32,
    selection: Selection,
    threshold: u16,
    public_key: [u8; 48],
    commitments: Id,
    budget_id: Id,
    quote_id: Id,
    fee: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Budget {
    scope: Scope,
    id: Id,
    remaining: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Quote {
    scope: Scope,
    id: Id,
    budget_id: Id,
    term: u32,
    revision: u32,
    fee: u128,
}

// Inputs from the accepted branch at the precise transaction position.
// Keep these separate from the verified committee result.
struct Context<'a> {
    rules: u32,
    term: u32,
    at: Position,
    source: Id,
    selection: &'a Selection,
    quote: Option<Quote>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    Rules,
    Scope,
    Roster,
    Term,
    Conflict,
    Position,
    Budget,
    Insufficient,
    Quote,
    Stale,
    Recused,
    Frozen,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Receipt {
    at: Position,
    source: Id,
    result: Decision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Book {
    scope: Scope,
    budget: Option<Budget>,
    history: BTreeMap<Position, Receipt>,
    revisions: BTreeMap<u32, Position>,
    admitted: BTreeMap<Position, Admission>,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Applied { fee: u128 },
    Duplicate { original: Position },
}

impl Decision {
    fn follows(&self, old: &Decision) -> Result<(), Refusal> {
        if old.revision.checked_add(1) != Some(self.revision)
            || self.selection.day < old.selection.day
            || self.public_key != old.public_key
            || self.commitments == old.commitments
        {
            return Err(Refusal::Conflict);
        }
        let retained = old.selection.members.iter().filter(|s| self.selection.members.contains(s)).count();
        let threshold = old.selection.threshold();
        let allowed = if self.term == old.term {
            retained < old.selection.members.len() && retained > threshold
        } else {
            old.term.checked_add(1) == Some(self.term) && retained >= threshold
        };
        if !allowed {
            return Err(Refusal::Term);
        }
        Ok(())
    }

    fn expected_quote(&self) -> Quote {
        Quote {
            scope: self.scope,
            id: self.quote_id,
            budget_id: self.budget_id,
            term: self.term,
            revision: self.revision,
            fee: self.fee,
        }
    }
}

impl Book {
    fn settle(&mut self, decision: &Decision, cx: &Context<'_>) -> Result<Outcome, Refusal> {
        if !matches!(chain_tx::rules::joint_version(cx.rules), 19 | 20) {
            return Err(Refusal::Rules);
        }
        if decision.scope != self.scope || self.scope.network == ZERO || self.scope.champion == ZERO {
            return Err(Refusal::Scope);
        }
        if let Some(&original) = self.revisions.get(&decision.revision) {
            let receipt = self.history.get(&original).ok_or(Refusal::Conflict)?;
            if &receipt.result != decision || receipt.at != original {
                return Err(Refusal::Conflict);
            }
            if cx.at < original {
                return Err(Refusal::Position);
            }
            return Ok(Outcome::Duplicate { original });
        }
        if cx.source == ZERO {
            return Err(Refusal::Position);
        }
        if decision.term != cx.term || decision.public_key == [0; 48] || decision.commitments == ZERO {
            return Err(Refusal::Term);
        }
        decision.selection.check(self.scope.champion)?;
        if &decision.selection != cx.selection || usize::from(decision.threshold) != cx.selection.threshold() {
            return Err(Refusal::Roster);
        }
        if let Some((&at, last)) = self.history.last_key_value() {
            if cx.at <= at || at != last.at || self.admitted.last_key_value().is_some_and(|(&a, _)| a >= cx.at) {
                return Err(Refusal::Position);
            }
            decision.follows(&last.result)?;
        } else if decision.term != 0 || decision.revision != 1 {
            return Err(Refusal::Term);
        }
        if decision.quote_id == ZERO || cx.quote != Some(decision.expected_quote()) {
            return Err(Refusal::Quote);
        }
        let budget = self.budget.as_mut().ok_or(Refusal::Budget)?;
        if decision.budget_id == ZERO || budget.scope != self.scope || budget.id != decision.budget_id {
            return Err(Refusal::Budget);
        }
        let available = budget.remaining.checked_sub(decision.fee).ok_or(Refusal::Insufficient)?;
        budget.remaining = available;
        self.history.insert(cx.at, Receipt { at: cx.at, source: cx.source, result: decision.clone() });
        self.revisions.insert(decision.revision, cx.at);
        Ok(Outcome::Applied { fee: decision.fee })
    }

    // The result is effective after its position. Later records must
    // never lend their authority to an earlier act in the same block.
    fn before(&self, at: Position) -> Result<&Receipt, Refusal> {
        let (&pos, record) = self.history.range(..at).next_back().ok_or(Refusal::Stale)?;
        if pos != record.at
            || record.result.scope != self.scope
            || self.revisions.get(&record.result.revision) != Some(&pos)
        {
            return Err(Refusal::Conflict);
        }
        Ok(record)
    }
}

// The act digest in the existing payment format does not cover an
// electorate. A proposal that needs a vote also needs independent
// confirmation of the snapshot, timing and offered choices.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Poll {
    snapshot: Id,
    opens: u64,
    closes: u64,
    expires: u64,
    mode: u8,
    quorum_bps: u16,
    candidates: Vec<Id>,
    voters: Vec<(Id, u128)>,
    recused: Vec<Id>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Act {
    scope: Scope,
    digest: Id,
    wake: u64,
    index: u16,
    charter: u32,
    mandate: u32,
    budget_id: Id,
    asset: Id,
    recipient: Id,
    amount: u128,
    leaf: Id,
    runner: Id,
    auditor: Id,
    expires: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CertifiedAct {
    act: Act,
    term: u32,
    revision: u32,
    key: [u8; 48],
    commitments: Id,
    roster_root: Id,
    authority_at: Position,
    source: Id,
    poll: Option<Poll>,
}

struct Observed<'a> {
    rules: u32,
    act: Act,
    at: Position,
    now: u64,
    term: u32,
    frozen: bool,
    active: &'a Selection,
    poll: Option<&'a Poll>,
}

// This confirmation only joins the committee decision to the expected
// act. Lifecycle limits, independent approvals, metering, settlement and
// the availability of funds must still pass their own checks.
#[derive(Debug, PartialEq, Eq)]
struct Confirmed<'a> {
    act: &'a Act,
    poll: Option<&'a Poll>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Origin {
    at: Position,
    source: Id,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Admission {
    source: Id,
    now: u64,
    certificate: CertifiedAct,
}

impl Book {
    fn proof_for(&self, certificate: &CertifiedAct, at: Position) -> Result<(), Refusal> {
        let receipt = self.before(at)?;
        let approved = &receipt.result;
        if certificate.authority_at != receipt.at
            || certificate.source != receipt.source
            || certificate.term != approved.term
            || certificate.revision != approved.revision
            || certificate.key != approved.public_key
            || certificate.commitments != approved.commitments
            || certificate.roster_root != approved.selection.root
        {
            return Err(Refusal::Stale);
        }
        Ok(())
    }

    fn current<'a>(&self, certificate: &'a CertifiedAct, live: &Observed<'_>) -> Result<Confirmed<'a>, Refusal> {
        if !matches!(chain_tx::rules::joint_version(live.rules), 19 | 20) {
            return Err(Refusal::Rules);
        }
        if live.frozen {
            return Err(Refusal::Frozen);
        }
        let act = &certificate.act;
        if act.scope != self.scope || act != &live.act || act.digest == ZERO || act.charter == 0 || act.leaf == ZERO {
            return Err(Refusal::Scope);
        }
        let approved = &self.before(live.at)?.result;
        if act.recipient == ZERO || act.amount == 0 || act.asset == ZERO || act.budget_id == ZERO {
            return Err(Refusal::Scope);
        }
        if live.term != approved.term || live.now >= act.expires || act.wake != live.now / DAY_MS {
            return Err(Refusal::Stale);
        }
        live.active.check(self.scope.champion)?;
        if live.active.day < approved.selection.day
            || (live.active.day == approved.selection.day && live.active != &approved.selection)
            || !approved.selection.members.iter().all(|seat| live.active.members.contains(seat))
        {
            return Err(Refusal::Roster);
        }
        let conflict = |id| approved.selection.members.iter().any(|s| s.account == id);
        if act.runner == ZERO
            || act.auditor == ZERO
            || act.runner == act.auditor
            || act.runner == act.recipient
            || act.auditor == act.recipient
            || conflict(act.runner)
            || conflict(act.auditor)
        {
            return Err(Refusal::Recused);
        }
        let poll = certificate.poll.as_ref();
        if poll != live.poll || poll.is_some_and(|p| p.snapshot == ZERO || p.expires > act.expires) {
            return Err(Refusal::Stale);
        }
        Ok(Confirmed { act, poll })
    }
}

impl Book {
    fn confirm<'a>(&self, certificate: &'a CertifiedAct, live: &Observed<'_>) -> Result<Confirmed<'a>, Refusal> {
        self.proof_for(certificate, live.at)?;
        self.current(certificate, live)
    }

    fn admit(&mut self, cert: &CertifiedAct, live: &Observed<'_>, source: Id) -> Result<Origin, Refusal> {
        self.confirm(cert, live)?;
        let at = live.at;
        if source == ZERO
            || self.admitted.last_key_value().is_some_and(|(&p, _)| p >= at)
            || self.history.last_key_value().is_some_and(|(&p, _)| p >= at)
        {
            return Err(Refusal::Position);
        }
        if let Some((_, saved)) = self.admitted.last_key_value() {
            let prior = saved.certificate.act;
            if saved.now > live.now || (cert.act.wake, cert.act.index) <= (prior.wake, prior.index) {
                return Err(Refusal::Stale);
            }
        }
        self.admitted.insert(at, Admission { source, now: live.now, certificate: cert.clone() });
        Ok(Origin { at, source })
    }

    // Committee service continues while execution is paused. Only an
    // act recorded before the change can use the earlier committee.
    fn recheck<'a>(
        &self,
        origin: Origin,
        cert: &'a CertifiedAct,
        live: &Observed<'_>,
    ) -> Result<Confirmed<'a>, Refusal> {
        let saved = self.admitted.get(&origin.at).ok_or(Refusal::Stale)?;
        if origin.at >= live.at || saved.now > live.now || origin.source != saved.source || &saved.certificate != cert {
            return Err(Refusal::Stale);
        }
        self.proof_for(cert, origin.at)?;
        self.current(cert, live)
    }
}

// Earlier votes survive a pause. They cannot replace the fresh approval
// and budget required before a pending action can return to execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pending {
    origin: Origin,
    act: Act,
    budget_id: Id,
    amount: u128,
    submitted: Id,
}

#[derive(Clone, Copy)]
struct Allowance {
    origin: Origin,
    act: Act,
    at: Position,
    amount: u128,
    budget: Budget,
    normal_fee: u128,
    latest_settled: Option<(u64, u16)>,
    winner: Option<Id>,
    candidate: Id,
    per_act: u128,
    remaining_today: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Disposition {
    Wait,
    Discard,
    SubmitForExecution,
}

impl Pending {
    fn is_choice(&self, poll: Option<&Poll>) -> bool {
        self.submitted != ZERO
            && match poll {
                Some(p) if p.mode == 3 => p.candidates.contains(&self.submitted),
                Some(p) if !matches!(p.mode, 1 | 2) => false,
                _ => self.submitted == self.act.digest,
            }
    }

    fn resume(&self, book: &Book, cert: &CertifiedAct, live: &Observed<'_>, current: Option<Allowance>) -> Disposition {
        if live.frozen {
            return Disposition::Wait;
        }
        let Some(fresh) = current else { return Disposition::Discard };
        let Ok(check) = book.recheck(self.origin, cert, live) else { return Disposition::Discard };
        let matches_vote = match check.poll {
            None => fresh.winner.is_none(),
            Some(p) => p.closes <= live.now && live.now < p.expires && fresh.winner == Some(self.submitted),
        };
        if !matches_vote
            || self.origin != fresh.origin
            || !self.is_choice(check.poll)
            || self.act != *check.act
            || self.act != fresh.act
            || self.submitted != fresh.candidate
            || fresh.at != live.at
            || fresh.latest_settled.is_some_and(|last| (self.act.wake, self.act.index) <= last)
            || self.amount != self.act.amount
            || self.budget_id != self.act.budget_id
            || fresh.amount != self.amount
            || fresh.amount > fresh.per_act
            || fresh.amount > fresh.remaining_today
            || self.budget_id == ZERO
            || fresh.budget.scope != self.act.scope
            || fresh.budget.id != self.budget_id
            || self.amount.checked_add(fresh.normal_fee).is_none_or(|cost| cost > fresh.budget.remaining)
        {
            return Disposition::Discard;
        }
        Disposition::SubmitForExecution
    }
}

const SUBJECT: Scope = Scope { network: ids::NETWORK_ID_CHAIN_1, champion: [202; 32] };
const FIRST: Position = Position { height: 99, transaction: 3, ordinal: 0 };
const NEXT: Position = Position { ordinal: 1, ..FIRST };
const LAST: Position = Position { ordinal: 2, ..FIRST };

fn selection(n: u8) -> Selection {
    Selection {
        day: 20,
        root: [9; 32],
        members: (1..=n).map(|i| Seat { validator: [i; 32], account: [64 + i; 32], operator: [128 + i; 32] }).collect(),
    }
}

fn first() -> Decision {
    Decision {
        scope: SUBJECT,
        term: 0,
        revision: 1,
        selection: selection(5),
        threshold: 3,
        public_key: [7; 48],
        commitments: [8; 32],
        budget_id: [9; 32],
        quote_id: [10; 32],
        fee: 17,
    }
}

fn context(d: &Decision, at: Position) -> Context<'_> {
    Context { rules: 19, term: d.term, at, source: [99; 32], selection: &d.selection, quote: Some(d.expected_quote()) }
}

fn book() -> Book {
    Book {
        scope: SUBJECT,
        budget: Some(Budget { scope: SUBJECT, id: [9; 32], remaining: 100 }),
        history: BTreeMap::new(),
        revisions: BTreeMap::new(),
        admitted: BTreeMap::new(),
    }
}

fn opened() -> (Book, Decision) {
    let d = first();
    let mut s = book();
    assert_eq!(s.settle(&d, &context(&d, FIRST)), Ok(Outcome::Applied { fee: 17 }));
    (s, d)
}

fn replace(d: &Decision, retained: usize, term: u32) -> Decision {
    let mut replacement = d.clone();
    let size = replacement.selection.members.len();
    let mut other = selection((size * 2 - retained) as u8);
    replacement.selection.members.truncate(retained);
    replacement.selection.members.extend(other.members.drain(size..));
    replacement.selection.day += 1;
    replacement.selection.root[0] += 1;
    replacement.commitments[0] += 1;
    replacement.quote_id[0] += 1;
    replacement.term = term;
    replacement.revision += 1;
    replacement
}

fn approved(d: &Decision) -> CertifiedAct {
    CertifiedAct {
        act: Act {
            scope: d.scope,
            digest: [20; 32],
            wake: 0,
            index: 3,
            charter: 4,
            mandate: 0,
            budget_id: [42; 32],
            asset: [12; 32],
            recipient: [18; 32],
            amount: 13,
            leaf: [90; 32],
            runner: [211; 32],
            auditor: [212; 32],
            expires: 1_000,
        },
        term: d.term,
        revision: d.revision,
        key: d.public_key,
        commitments: d.commitments,
        roster_root: d.selection.root,
        authority_at: FIRST,
        source: [99; 32],
        poll: None,
    }
}

fn observe<'a>(d: &'a Decision, cert: &'a CertifiedAct, at: Position) -> Observed<'a> {
    Observed {
        rules: 19,
        act: cert.act,
        at,
        now: 100,
        term: d.term,
        frozen: false,
        active: &d.selection,
        poll: cert.poll.as_ref(),
    }
}
fn poll() -> Poll {
    Poll {
        snapshot: [33; 32],
        opens: 100,
        closes: 200,
        expires: 300,
        mode: 3,
        quorum_bps: 5_000,
        candidates: vec![[31; 32], [32; 32]],
        voters: vec![([14; 32], 90), ([15; 32], 10)],
        recused: vec![[14; 32]],
    }
}

fn parameters(version: u32) -> Params {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for v in 1..=version {
        r.version = v;
        r.define(versions::definition(v).unwrap());
        if let Some(p) = versions::entry_params(v) {
            r.apply_params(&p).unwrap();
        }
        if v == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.currency_asset = ids::asset_6529();
            r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        }
    }
    Params::new(r)
}

#[path = "champion_receipts/checks.rs"]
mod checks;
#[path = "champion_receipts/history.rs"]
mod history;
#[path = "champion_receipts/pending.rs"]
mod pending;
#[path = "champion_receipts/selectors.rs"]
mod selectors;
#[path = "champion_receipts/votes.rs"]
mod votes;
