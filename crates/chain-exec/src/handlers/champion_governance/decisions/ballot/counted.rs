//! Counted ballots. OPEN, cast, count and PAY each enter through a
//! signed transaction against the same ordered branch.
mod lane;
mod membership;
pub(crate) use product::{vote_at, voted};
pub use product::{voted_funding_quote, with_batch};
pub mod count_service {
    #[cfg(feature = "test-clock")]
    #[doc(hidden)]
    pub use super::product::clock;
    pub use super::product::ordinary::{member_crossings, recover, required_crossings, ArchiveSource, Recovery};
}
mod product;
pub(crate) use product::validate_session;
mod tally;

use super::*;
use crate::numbers;
use chain_tx::hash::{address_word, keccak256};

const PENDING: u16 = 0xe161;
const CAST: u16 = 0xe162;
const VERSION: u16 = 2;
const AGGREGATE_BYTES: usize = 45;
const MARKER_BYTES: usize = 13;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in super::super) struct Domain {
    pub(in super::super) network: B32,
    pub(in super::super) binding: Binding,
    pub(in super::super) action: B32,
    pub(in super::super) policy: B32,
    pub(in super::super) plan: B32,
    pub(in super::super) kind: u16,
    pub(in super::super) mode: u8,
    pub(in super::super) quorum_bps: u16,
    pub(in super::super) ranked: Vec<B32>,
}

impl Domain {
    // The retained frame verifies the rule and profile at the opening
    // slot. The first action row accepts earlier openings. Rule 21
    // keeps that same action start and carries Rule 20 openings.
    fn carries_opening(&self, r: &chain_tx::Rules, opening: u32, at: u64) -> bool {
        opening.checked_add(1) == Some(r.version)
            && chain_tx::rules::joint_version(opening) == 19
            && r.joint_version() == 19
            && chain_tx::actions::active(r)
            && self.network == r.network_id
            && r.actions_since_ms <= at
            && (self.binding.opens < r.actions_since_ms || chain_tx::actions::keeps_opening(opening, r.version))
    }

    pub(in super::super) fn choices(&self) -> Result<u8, Fail> {
        require(
            self.network != ZERO32
                && self.action != ZERO32
                && self.binding.champion != ZERO32
                && self.binding.source != ZERO32
                && self.kind != 0
                && self.binding.op == lifecycle::ACT
                && self.binding.version != 0
                && self.binding.opens < self.binding.closes
                && self.binding.closes < self.binding.expires
                && self.plan != ZERO32
                && self.policy != ZERO32
                && (1..=10_000).contains(&self.quorum_bps),
            codes::FIELD_RULE,
        )?;
        match self.mode {
            1 | 2 if self.ranked.is_empty() => Ok(2),
            3 if (1..=8).contains(&self.ranked.len())
                && self.ranked.iter().enumerate().all(|(i, x)| *x != ZERO32 && !self.ranked[..i].contains(x)) =>
            {
                u8::try_from(self.ranked.len()).map_err(|_| invariant())
            }
            _ => Err(Fail::field(codes::FIELD_RULE, 0)),
        }
    }

    // plan is the immutable rule and funding commitment, excluding the mutable
    // lock balance, cursor, count, and any reference back to this digest.
    pub(in super::super) fn canonical(&self) -> Result<Vec<u8>, Fail> {
        let n = self.choices()?;
        let mut bytes = b"6529/champion/counted-vote/v2".to_vec();
        bytes.extend(wire::VOTE.to_be_bytes());
        bytes.extend(self.network);
        bytes.extend(self.binding.bytes());
        bytes.extend(self.action);
        bytes.extend(self.policy);
        bytes.extend(self.plan);
        bytes.extend(self.kind.to_be_bytes());
        bytes.extend([self.mode, n]);
        bytes.extend(self.quorum_bps.to_be_bytes());
        for d in &self.ranked {
            bytes.extend(d);
        }
        Ok(bytes)
    }
}

pub(in super::super) fn pending(d: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING).b32(d).build()
}
pub(in super::super) fn voted(d: &B32, who: &B32) -> Vec<u8> {
    KeyBuilder::new(CAST).b32(d).b32(who).build()
}

fn tag(family: u16) -> [u8; 4] {
    let [a, b] = family.to_be_bytes();
    let [c, d] = VERSION.to_be_bytes();
    [a, b, c, d]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in super::super) struct Counter {
    pub(in super::super) options: u8,
    pub(in super::super) count: u64,
    pub(in super::super) digest: B32,
}

impl Counter {
    pub(in super::super) fn bytes(&self) -> [u8; AGGREGATE_BYTES] {
        let mut out = [0; AGGREGATE_BYTES];
        out[..4].copy_from_slice(&tag(PENDING));
        out[4] = self.options;
        out[5..13].copy_from_slice(&self.count.to_be_bytes());
        out[13..].copy_from_slice(&self.digest);
        out
    }

    pub(in super::super) fn parse(raw: &[u8], digest: &B32, options: u8, end: u64) -> Result<Self, Fail> {
        if raw.len() != AGGREGATE_BYTES
            || raw[..4] != tag(PENDING)
            || raw[4] != options
            || !(1..=8).contains(&options)
            || raw[13..] != digest[..]
            || *digest == ZERO32
        {
            return Err(invariant());
        }
        let count = u64::from_be_bytes(raw[5..13].try_into().map_err(|_| invariant())?);
        if count >= end {
            return Err(invariant());
        }
        Ok(Self { options, count, digest: *digest })
    }

    pub(in super::super) fn advance(self, end: u64) -> Result<Self, Fail> {
        let count = self.count.checked_add(1).filter(|n| *n < end).ok_or_else(invariant)?;
        Ok(Self { count, ..self })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in super::super) struct Marker {
    pub(in super::super) choice: u8,
    pub(in super::super) accepted_ms: u64,
}

impl Marker {
    pub(in super::super) fn checked(choice: u8, t: u64, domain: &Domain) -> Result<Self, Fail> {
        require((1..=domain.choices()?).contains(&choice), codes::VOTE_OUT_OF_RANGE)?;
        require(domain.binding.opens <= t && t < domain.binding.closes, 0x3120)?;
        Ok(Self { choice, accepted_ms: t })
    }

    pub(in super::super) fn bytes(&self) -> [u8; MARKER_BYTES] {
        let mut out = [0; MARKER_BYTES];
        out[..4].copy_from_slice(&tag(CAST));
        out[4] = self.choice;
        out[5..].copy_from_slice(&self.accepted_ms.to_be_bytes());
        out
    }

    pub(in super::super) fn parse(raw: &[u8], domain: &Domain) -> Result<Self, Fail> {
        if raw.len() != MARKER_BYTES || raw[..4] != tag(CAST) {
            return Err(invariant());
        }
        let t = u64::from_be_bytes(raw[5..].try_into().map_err(|_| invariant())?);
        Self::checked(raw[4], t, domain).map_err(|_| invariant())
    }
}

pub(in super::super) mod funding {
    //! Bounded counting terms. An authenticated capacity allocation and a
    //! conservative issuance limit must come from the actual admission view.
    use super::*;
    type Id = B32;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in super::super::super) struct Plan {
        pub(in super::super::super) owner: Id,
        pub(in super::super::super) asset: Id,
        pub(in super::super::super) allocation: Id,
        pub(in super::super::super) bound: u64,
        pub(in super::super::super) pairs: u64,
        pub(in super::super::super) per_page: u128,
        pub(in super::super::super) per_pair: u128,
        pub(in super::super::super) empty: u128,
        pub(in super::super::super) finish: u128,
        pub(in super::super::super) close_slot: u64,
        pub(in super::super::super) per_slot: u64,
        pub(in super::super::super) session_start: u64,
        pub(in super::super::super) cutoff: u64,
        pub(in super::super::super) proof_slots: u64,
        pub(in super::super::super) signing_slots: u64,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(in super::super::super) struct Portion {
        pub(in super::super::super) index: u64,
        pub(in super::super::super) first: u64,
        pub(in super::super::super) length: u64,
        pub(in super::super::super) last: bool,
        pub(in super::super::super) ceiling: u128,
    }

    impl Plan {
        pub(in super::super::super) fn commitment(&self) -> Id {
            let mut b = b"6529/champion/count-plan/v1".to_vec();
            for x in [self.owner, self.asset, self.allocation] {
                b.extend(x);
            }
            for n in [
                self.bound,
                self.pairs,
                self.close_slot,
                self.per_slot,
                self.session_start,
                self.cutoff,
                self.proof_slots,
                self.signing_slots,
            ] {
                b.extend(n.to_be_bytes());
            }
            for x in [self.per_page, self.per_pair, self.empty, self.finish] {
                b.extend(x.to_be_bytes());
            }
            keccak256(&b)
        }

        fn pages(&self, n: u64) -> Option<u64> {
            if self.pairs == 0 || n > self.bound || self.bound == u64::MAX {
                return None;
            }
            Some(n.div_ceil(self.pairs).max(1))
        }

        fn quote(&self, n: u64) -> Option<u128> {
            let fixed = self.per_page.checked_mul(u128::from(self.pages(n)?))?;
            let rows = if n == 0 { self.empty } else { self.per_pair.checked_mul(u128::from(n))? };
            fixed.checked_add(rows)?.checked_add(self.finish)
        }

        // Canonical ordinary profile. The zeroed field prevents a cycle
        // through the plan, the approved source and finally the vote ID.
        pub(in super::super::super) fn ordinary_tag(&self) -> Id {
            let quote = Self { allocation: ZERO32, ..*self };
            let mut b = b"6529/champion/ordinary-count/v1".to_vec();
            b.extend(quote.commitment());
            keccak256(&b)
        }

        pub(in super::super::super) fn required(&self) -> Option<u128> {
            if [self.owner, self.asset, self.allocation].contains(&ZERO32) || self.per_page == 0 {
                return None;
            }
            if self.per_slot == 0 {
                // The deadline applies to PAY. Delayed ordinary calls may
                // finish the same count without extending that deadline.
                if self.proof_slots != 0
                    || self.signing_slots != 0
                    || self.close_slot != self.session_start.checked_add(1)?
                    || self.session_start >= self.cutoff
                    || self.bound == 0
                    || !(1..=64).contains(&self.pairs)
                    || [self.per_pair, self.empty, self.finish].contains(&0)
                    || self.allocation != self.ordinary_tag()
                {
                    return None;
                }
                return Some(self.quote(0)?.max(self.quote(self.bound)?));
            }
            // Legacy timing arithmetic remains isolated from ordinary terms.
            let pages = self.pages(self.bound)?;
            let complete = self.close_slot.checked_add((pages - 1) / self.per_slot)?;
            let free = self.close_slot.checked_add(pages / self.per_slot)?;
            let signed =
                self.session_start.max(complete.checked_add(self.proof_slots)?).checked_add(self.signing_slots)?;
            if signed.max(free) >= self.cutoff {
                return None;
            }
            Some(self.quote(0)?.max(self.quote(self.bound)?))
        }

        // Only a verified current cursor supplies index and frozen count.
        // first names the first serial to read. An empty proof reads no serial.
        pub(in super::super::super) fn portion(&self, frozen: u64, index: u64) -> Option<Portion> {
            let pages = self.pages(frozen)?;
            if index >= pages {
                return None;
            }
            let prior = index.checked_mul(self.pairs)?;
            let length = frozen.checked_sub(prior)?.min(self.pairs);
            let last = index == pages - 1;
            let rows = if frozen == 0 { self.empty } else { self.per_pair.checked_mul(u128::from(length))? };
            let ceiling = self.per_page.checked_add(rows)?.checked_add(if last { self.finish } else { 0 })?;
            Some(Portion { index, first: prior.checked_add(1)?, length, last, ceiling })
        }
    }

    // The accounting adapter must read the real balances for exactly this plan
    // and account at both sides of the same staged debit. The lock is per vote.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub(in super::super::super) struct Balance {
        pub(in super::super::super) available: u128,
        pub(in super::super::super) reserved: u128,
    }
    impl Balance {
        pub(in super::super::super) fn locks(self, next: Self, amount: u128) -> bool {
            self.reserved == 0
                && amount != 0
                && next.reserved == amount
                && self.available.checked_sub(amount) == Some(next.available)
        }
    }
}
pub(in super::super) use self::funding::{Balance, Plan};

// No implementation on the public path. These checks require the executor's
// actual current branch, agreed funding lock and group policy, never a request.
pub(in super::super) trait Admission {
    // Identify an immutable authoritative parent, branch, placement and clock.
    // A staged overlay must still match that exact parent at outer publication.
    type Position: PartialEq;
    fn position(&self, s: &dyn StateWrite, cx: &Cx<'_>) -> Result<Self::Position, Fail>;
    fn accepted(&self, s: &dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<Domain, Fail>;
    fn eligible(&self, s: &dyn StateWrite, cx: &Cx<'_>, d: &Domain, who: &B32) -> Result<(), Fail>;
    // Reserve the complete worst-case count including empty and finish work,
    // joint schedule capacity and growth. Failure aborts the whole opening.
    // A voluntary fee does not confer ownership of the next cursor.
    fn plan(&self, s: &dyn StateWrite, d: &Domain) -> Result<Plan, Fail>;
    fn balance(&self, s: &dyn StateWrite, p: &Plan, id: &B32) -> Result<Balance, Fail>;
    fn lock_and_bind(&self, s: &mut dyn StateWrite, cx: &Cx<'_>, d: &Domain, id: &B32) -> Result<(), Fail>;
}

pub(in super::super) fn digest(d: &Domain) -> Result<B32, Fail> {
    let id = keccak256(&d.canonical()?);
    require(id != ZERO32 && id != d.action, codes::FIELD_RULE)?;
    Ok(id)
}

fn counter_end(s: &dyn StateWrite) -> Result<u64, Fail> {
    let k = numbers::kind::PRINCIPAL;
    // A missing or encoded zero is not proof of an empty principal domain.
    let row = chain_state::records::read(s, &keys::number_counter(k, &ZERO32))?;
    let raw = chain_state::records::uint(keys::family::NUMBER_COUNTER, &row, "next").map_err(AccessError::Record)?;
    u64::try_from(raw).ok().filter(|n| *n > 0).ok_or_else(invariant)
}

fn issued(s: &dyn StateWrite, who: &B32, end: u64) -> Result<(), Fail> {
    let k = numbers::kind::PRINCIPAL;
    let n = numbers::number_of(s, k, &ZERO32, who)?.ok_or_else(|| Fail::field(codes::KEY_NOT_BOUND, 0))?;
    if !(1..end).contains(&n) || numbers::id_of(s, k, &ZERO32, n)? != *who {
        return Err(invariant());
    }
    Ok(())
}

pub(in super::super) fn begin<A: Admission>(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, a: &A) -> Result<(), Fail> {
    joint(cx)?;
    let position = a.position(s, cx)?;
    atomic(s, |s| {
        let d = a.accepted(s, cx, id)?;
        require(
            d.network == cx.params.network_id && digest(&d)? == *id && cx.block.time_ms == d.binding.opens,
            codes::FIELD_RULE,
        )?;
        require(!frozen(s, &d.binding.champion, d.binding.opens)?, 0x3108)?;
        require(
            binding(s, id)?.is_none() && s.get(&pending(id)).map_err(AccessError::State)?.is_none(),
            codes::ALREADY_EXISTS,
        )?;
        let p = a.plan(s, &d)?;
        require(p.commitment() == d.plan && counter_end(s)? - 1 <= p.bound, codes::LIMIT)?;
        let total = p.required().ok_or_else(|| Fail::field(codes::LIMIT, 0))?;
        let before = a.balance(s, &p, id)?;
        require(before.reserved == 0 && before.available >= total, codes::LIMIT)?;
        let value = Counter { digest: *id, options: d.choices()?, count: 0 };
        if a.position(s, cx)? != position {
            return Err(invariant());
        }
        a.lock_and_bind(s, cx, &d, id)?;
        if !before.locks(a.balance(s, &p, id)?, total) || a.position(s, cx)? != position || a.accepted(s, cx, id)? != d
        {
            return Err(invariant());
        }
        if binding(s, id)?.is_some()
            || s.get(&pending(id)).map_err(AccessError::State)?.is_some()
            || a.plan(s, &d)? != p
            || counter_end(s)? - 1 > p.bound
        {
            return Err(invariant());
        }
        s.set(&pending(id), value.bytes().to_vec()).map_err(AccessError::State)?;
        write(s, &key(id), &d.binding.bytes())
    })
}

fn load(s: &dyn StateWrite, d: &Domain, id: &B32, end: u64) -> Result<Counter, Fail> {
    if digest(d)? != *id || binding(s, id)? != Some(d.binding) {
        return Err(invariant());
    }
    let raw = s.get(&pending(id)).map_err(AccessError::State)?.ok_or_else(invariant)?;
    Counter::parse(&raw, id, d.choices()?, end)
}

// The count is read on execution, never supplied as part of the vote.
// On a storage publication fault, the executor must abort its outer overlay.
pub(in super::super) fn cast<A: Admission>(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    body: &Value,
    a: &A,
) -> Result<(), Fail> {
    joint(cx)?;
    wire::check(wire::VOTE, body, cx.header, &cx.params.rules)?;
    let (id, choice) = wire::vote(body)?;
    let position = a.position(s, cx)?;
    atomic(s, |s| {
        let d = a.accepted(s, cx, &id)?;
        require(d.network == cx.params.network_id, codes::FIELD_RULE)?;
        let end = counter_end(s)?;
        let c = load(s, &d, &id, end)?;
        let p = a.plan(s, &d)?;
        let total = p.required().ok_or_else(invariant)?;
        if p.commitment() != d.plan || end - 1 > p.bound || a.balance(s, &p, &id)?.reserved != total {
            return Err(invariant());
        }
        let m = Marker::checked(choice, cx.block.time_ms, &d)?;
        let crate::Signer::Wallet { address } = cx.signer else {
            return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0));
        };
        let who = &cx.header.principal;
        let p = typed::get::<Principal, _>(s, &keys::principal(who))?;
        require(
            *who != ZERO32
                && p.status == Principal::ACTIVE
                && p.kind == Principal::PERSON
                && !p.is_champion()
                && p.anchor == *address
                && cx.header.key_id == address_word(address)
                && crate::money::bound_to(s, address)? == Some(*who),
            codes::KEY_NOT_BOUND,
        )?;
        issued(s, who, end)?;
        a.eligible(s, cx, &d, who)?;
        let k = voted(&id, who);
        require(s.get(&k).map_err(AccessError::State)?.is_none(), codes::ALREADY_EXISTS)?;
        let next = c.advance(end)?;
        if a.position(s, cx)? != position {
            return Err(invariant());
        }
        s.set(&k, m.bytes().to_vec()).map_err(AccessError::State)?;
        s.set(&pending(&id), next.bytes().to_vec()).map_err(AccessError::State)?;
        Ok(())
    })
}

// Open only on the externally authenticated close view. The scan pays for
// each issued identity, including excluded and departed holders. The caller
// must reconcile its exact cast total with count at the end of that scan.
pub(in super::super) struct Ledger<'a> {
    state: &'a dyn StateWrite,
    domain: &'a Domain,
    counter: Counter,
    end: u64,
}
impl<'a> Ledger<'a> {
    pub(in super::super) fn on(state: &'a dyn StateWrite, domain: &'a Domain, id: &B32) -> Result<Self, Fail> {
        let end = counter_end(state)?;
        let counter = load(state, domain, id, end)?;
        Ok(Self { state, domain, counter, end })
    }

    pub(in super::super) fn counts(&self) -> (u64, u64) {
        (self.end - 1, self.counter.count)
    }

    pub(in super::super) fn row(&self, n: u64) -> Result<(B32, Option<Marker>), Fail> {
        if !(1..self.end).contains(&n) {
            return Err(invariant());
        }
        let who = numbers::id_of(self.state, numbers::kind::PRINCIPAL, &ZERO32, n)?;
        if who == ZERO32 || numbers::number_of(self.state, numbers::kind::PRINCIPAL, &ZERO32, &who)? != Some(n) {
            return Err(invariant());
        }
        let key = voted(&self.counter.digest, &who);
        let marker = self
            .state
            .get(&key)
            .map_err(AccessError::State)?
            .map(|raw| Marker::parse(&raw, self.domain))
            .transpose()?;
        if marker.is_some() && self.counter.count == 0 {
            return Err(invariant());
        }
        Ok((who, marker))
    }
}

// A volunteer identifies one expected checkpoint. Neither voter IDs nor
// weights, rankings, prices, pages or a replacement action are caller inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) struct Expected {
    pub(in super::super) vote: B32,
    pub(in super::super) cut: B32,
    pub(in super::super) index: u64,
    pub(in super::super) prior: B32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) struct Progress {
    pub(in super::super) expected: Expected,
    pub(in super::super) observed: u64,
    pub(in super::super) finished: bool,
}

impl Ledger<'_> {
    pub(in super::super) fn domain(&self) -> &Domain {
        self.domain
    }
    #[cfg(test)]
    pub(in super::super) fn frozen_view(&self) -> &dyn StateWrite {
        self.state
    }

    // Current must authenticate the exact frozen branch, checkpoint and payer.
    // The outer transaction charges the fee. This path cannot authorize payment.

    pub(in super::super) fn advance<T: CountStep>(
        &self,
        s: &mut dyn StateWrite,
        cx: &Cx<'_>,
        wanted: Expected,
        gate: &T,
    ) -> Result<Progress, Fail> {
        joint(cx)?;
        let id = self.counter.digest;
        require(id == wanted.vote && wanted.cut != ZERO32 && wanted.prior != ZERO32, codes::FIELD_RULE)?;
        require(cx.block.time_ms >= self.domain.binding.closes, 0x3120)?;
        let (issued, distinct) = self.counts();
        atomic(s, |s| {
            let (plan, before) = gate.current(s, cx, self)?;
            require(!before.finished && before.expected == wanted, codes::STALE_VERSION)?;
            if self.domain.network != cx.params.network_id
                || self.domain.plan != plan.commitment()
                || plan.required().is_none()
                || before.observed > distinct
            {
                return Err(invariant());
            }
            let page = plan.portion(issued, wanted.index).ok_or_else(invariant)?;
            if before.observed >= page.first {
                return Err(invariant());
            }
            let mut sum = gate.start(s, cx, self, &page)?;
            let mut observed = before.observed;
            for offset in 0..page.length {
                let n = page.first.checked_add(offset).ok_or_else(invariant)?;
                let (who, mark) = self.row(n)?;
                if mark.is_some() {
                    observed = observed.checked_add(1).filter(|v| *v <= distinct).ok_or_else(invariant)?;
                }
                gate.include(self, &mut sum, n, who, mark)?;
            }
            if page.last && observed != distinct {
                return Err(invariant());
            }
            let next = wanted.index.checked_add(1).ok_or_else(invariant)?;
            if gate.current(s, cx, self)? != (plan, before) {
                return Err(invariant());
            }
            let after = gate.publish(s, cx, self, &page, sum, observed)?;
            if after.expected.vote != id
                || after.expected.cut != wanted.cut
                || after.expected.index != next
                || after.expected.prior == ZERO32
                || after.expected.prior == wanted.prior
                || after.observed != observed
                || after.finished != page.last
                || gate.current(s, cx, self)? != (plan, after)
            {
                return Err(invariant());
            }
            Ok(after)
        })
    }
}

// This boundary has no live implementation. The worker sees the authenticated
// census cut even when its fee is paid on a later block. Count execution never
// substitutes the later payer's state for the immutable electorate.
pub(in super::super) trait CountStep {
    type Sum;
    fn current(&self, s: &dyn StateWrite, cx: &Cx<'_>, cut: &Ledger<'_>) -> Result<(Plan, Progress), Fail>;
    fn start(
        &self,
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        cut: &Ledger<'_>,
        page: &funding::Portion,
    ) -> Result<Self::Sum, Fail>;
    fn include(
        &self,
        cut: &Ledger<'_>,
        sum: &mut Self::Sum,
        number: u64,
        who: B32,
        cast: Option<Marker>,
    ) -> Result<(), Fail>;
    fn publish(
        &self,
        s: &mut dyn StateWrite,
        cx: &Cx<'_>,
        cut: &Ledger<'_>,
        page: &funding::Portion,
        sum: Self::Sum,
        observed: u64,
    ) -> Result<Progress, Fail>;
}
