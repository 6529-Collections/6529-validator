//! Read-only payment eligibility from a completed count. No caller receives
//! spending authority from a vote. The executor still owns admission, current
//! signatures and atomic consumption of the original decision and fresh source.
use super::*;
use crate::handlers::champion_governance::decisions::Payment;
use chain_tx::champions::DAY_MS;

fn valid(ok: bool) -> Result<(), Fail> {
    require(ok, codes::FIELD_RULE)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Offer {
    pub network: B32,
    pub champion: B32,
    pub revision: u32,
    pub policy: B32,
    pub vote: B32,
    pub winner: B32,
    pub asset: B32,
    pub payment: Payment,
}

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub per_act: u128,
    pub per_day: u128,
    pub total_out: u128,
    pub max_fee: u128,
    pub bytes: u32,
    pub work: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Session {
    pub ordinal: u64,
    pub id: B32,
    pub starts: u64,
    pub ends: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Opening {
    pub offer: Offer,
    pub original: Session,
    pub deadline: u64,
    pub envelope_expires: u64,
    pub limits: Limits,
}

// Only the matched history replay can bridge a range. Each entry maps
// one retained row to the last contiguous omitted revision. Ordinary
// orders have no such entries and must still advance one row at a time.
#[derive(Clone, Default)]
struct ClosedRanges(std::collections::BTreeMap<u64, u64>);

impl ClosedRanges {
    fn next(&self, ordinal: u64) -> Option<u64> {
        self.0.get(&ordinal).copied().unwrap_or(ordinal).checked_add(1)
    }
}

// The canonical ordinal and reverse lookup for each session must come
// from one authenticated policy order. They are unrelated to TDH days,
// signing key terms, arrival times or the order in which people volunteer.
pub(super) struct Selection {
    expected: Expected,
    opening: Opening,
    close: u64,
    last: Session,
    closed: ClosedRanges,
    pending: Option<Session>,
    pinned: bool,
    // Present only after an authenticated count reservation has been
    // matched to the original session, never supplied by a later payer.
    funded: Option<B32>,
}

impl Selection {
    pub(super) fn start(d: &Domain, expected: Expected, opening: Opening) -> Result<Self, Fail> {
        let initial = opening.original;
        valid(
            expected.vote == digest(d)?
                && expected.cut != ZERO32
                && expected.index != 0
                && expected.prior != ZERO32
                && initial.id != ZERO32
                && initial.starts <= d.binding.opens
                && d.binding.opens < initial.ends,
        )?;
        Ok(Self {
            expected,
            opening,
            close: d.binding.closes,
            last: initial,
            closed: ClosedRanges::default(),
            pending: None,
            pinned: initial.ends > d.binding.closes,
            funded: None,
        })
    }

    fn funding_id(d: &Domain, o: &Opening) -> B32 {
        let r = o.original;
        lifecycle::voted::funded_scope(lifecycle::voted::FundedScope {
            network: &d.network,
            champion: &d.binding.champion,
            version: d.binding.version,
            source: &d.binding.source,
            action: &d.action,
            policy: &d.policy,
            closes: d.binding.closes,
            deadline: o.deadline,
            original: &r.id,
            ordinal: r.ordinal,
            starts: r.starts,
            ends: r.ends,
        })
    }

    // One bounded transition. Unclassified facts retain their exact
    // identity, and no later fact can bypass the missing classification.
    // An expired first opportunity stays pinned even on late discovery.
    pub(super) fn advance(
        &mut self,
        expected: Expected,
        previous: B32,
        row: Session,
        reverse_ordinal: u64,
        eligible: Option<bool>,
    ) -> Result<(), Fail> {
        valid(
            !self.pinned
                && expected == self.expected
                && previous == self.last.id
                && self.closed.next(self.last.ordinal) == Some(row.ordinal)
                && reverse_ordinal == row.ordinal
                && row.id != ZERO32
                && row.id != previous
                && row.id != self.opening.original.id
                && row.starts >= self.last.starts
                && row.starts < row.ends
                && self.pending.is_none_or(|pending| pending == row),
        )?;
        let Some(allowed) = eligible else {
            self.pending = Some(row);
            return Ok(());
        };
        self.pending = None;
        self.last = row;
        self.pinned = allowed && row.ends > self.close;
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct Current {
    pub offer: Offer,
    pub source: B32,
    pub session: B32,
    pub issued: u64,
    pub wake: u64,
    pub expires: u64,
    pub grant_expires: u64,
    pub payer: B32,
    pub limits: Limits,
    pub spent: u128,
    pub fees: u128,
    pub remaining: u128,
    pub address_funds: u128,
    pub fee_funds: u128,
    pub wire_bytes: u32,
    pub byte_price: u128,
    pub ru_price: u128,
    pub tip: u128,
    pub service_charge: u128,
}

// This key does not change when a fresh source, session or wake is proposed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct DecisionKey {
    pub network: B32,
    pub champion: B32,
    pub vote: B32,
}

// No ordinary implementation here. These are mandatory executor checks,
// never statement fields or permissions inferred from a count payer.
pub(super) trait Evidence {
    // Authenticate the immutable ledger and cut corresponding to this vote.
    fn close(&self, s: &dyn StateWrite, cx: &Cx<'_>, vote: &B32) -> Result<(&Ledger<'_>, B32), Fail>;
    // Verify the opening commitment, winner's exact payment preimage,
    // all prior ceilings, and certified session order at the checkpoint.
    fn selection(&self, s: &dyn StateWrite, cx: &Cx<'_>, expected: Expected, winner: B32) -> Result<&Selection, Fail>;
    // Verify a new action and fresh signatures, current policy, key, grant,
    // budget, freeze/termination, principal and native currency balances and
    // ordinary fee terms at the exact current position. No extra service fee.
    fn authorized(&self, s: &dyn StateWrite, cx: &Cx<'_>, offer: &Offer, session: &Session) -> Result<Current, Fail>;
    // Require authenticated non-consumption of BOTH keys. Applied and
    // charged failures are terminal. Missing proof is never a free slot.
    fn unused(&self, s: &dyn StateWrite, cx: &Cx<'_>, key: DecisionKey, source: &B32) -> Result<(), Fail>;
}

#[must_use]
pub(super) struct Checked {
    pub key: DecisionKey,
    pub source: B32,
    pub winner: B32,
    pub session: B32,
    pub reservation: B32,
    pub payment: Payment,
    pub until: u64,
    pub reserve: u128,
}

fn exposure(prior: Limits, fresh: &Current) -> Result<u128, Fail> {
    let now = fresh.limits;
    valid(
        fresh.wire_bytes != 0
            && fresh.wire_bytes <= now.bytes
            && now.bytes <= prior.bytes
            && now.work != 0
            && now.work <= prior.work
            && now.max_fee <= prior.max_fee
            && fresh.byte_price != 0
            && fresh.ru_price != 0
            && fresh.tip == 0
            && fresh.service_charge == 0,
    )?;
    let overflow = || Fail::field(codes::LIMIT, 0);
    let reserve = fresh
        .byte_price
        .checked_mul(u128::from(fresh.wire_bytes))
        .and_then(|v| v.checked_add(fresh.ru_price.checked_mul(u128::from(now.work))?))
        .ok_or_else(overflow)?;
    let amount = fresh.offer.payment.amount;
    let day = fresh.spent.checked_add(amount).ok_or_else(overflow)?;
    let total = day.checked_add(fresh.fees).and_then(|v| v.checked_add(reserve)).ok_or_else(overflow)?;
    require(
        amount <= fresh.address_funds
            && reserve <= fresh.fee_funds
            && reserve <= now.max_fee
            && amount <= now.per_act.min(prior.per_act)
            && day <= now.per_day.min(prior.per_day)
            && total <= now.total_out.min(prior.total_out)
            && amount.checked_add(reserve).is_some_and(|v| v <= fresh.remaining),
        codes::LIMIT,
    )?;
    Ok(reserve)
}

fn completed(
    s: &dyn StateWrite,
    d: &Domain,
    p: &Plan,
    rate: Tariff,
    id: B32,
    ledger: &Ledger<'_>,
    cut: B32,
) -> Result<(Expected, B32), Fail> {
    check_book(s, &id, d, p, rate)?;
    let t = Cursor::read(s, d, &id)?;
    let Decision::Winner(winner) = t.outcome else {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
    };
    let (issued, distinct) = ledger.counts();
    let last = t.index.checked_sub(1).and_then(|i| p.portion(issued, i)).ok_or_else(invariant)?;
    if ledger.domain() != d
        || cut == ZERO32
        || t.cut != cut
        || !last.last
        || t.spent > p.required().ok_or_else(invariant)?
        || load(s, d, &id, issued.checked_add(1).ok_or_else(invariant)?)?.count != distinct
        || t.outcome != next_result(&t.tally, d, issued, distinct)?
        || money::balance(s, HolderKind::System, &vault(&d.network, &id), &p.asset)? != 0
    {
        return Err(invariant());
    }
    Ok((t.checkpoint(id, cut).expected, winner))
}

pub(super) fn check<A: Evidence>(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    d: &Domain,
    p: &Plan,
    rate: Tariff,
    proof: &A,
) -> Result<Checked, Fail> {
    joint(cx)?;
    let now = cx.block.time_ms;
    let id = digest(d)?;
    let b = &d.binding;
    valid(
        d.network == cx.params.network_id
            && p.asset == cx.params.currency_asset
            && d.kind == 1
            && b.closes <= now
            && now < b.expires
            && p.close_slot > crossing(cx, b.closes)?
            && slot(cx, now)? >= p.close_slot,
    )?;
    require(!frozen(s, &b.champion, now)?, 0x3108)?;
    let (ledger, cut) = proof.close(s, cx, &id)?;
    let (expected, winner) = completed(s, d, p, rate, id, ledger, cut)?;
    let selected = proof.selection(s, cx, expected, winner)?;
    let first = selected.last;
    let old = selected.opening;
    let offer = old.offer;
    valid(
        selected.expected == expected
            && selected.close == b.closes
            && selected.pinned
            && offer.network == d.network
            && offer.champion == b.champion
            && offer.revision == b.version
            && offer.policy == d.policy
            && offer.vote == id
            && offer.winner == winner
            && offer.asset == p.asset
            && offer.payment.mandate == 0
            && offer.payment.amount != 0
            && offer.payment.recipient != ZERO32
            && offer.payment.recipient != b.champion
            && old.deadline != u64::MAX
            && old.deadline <= old.envelope_expires,
    )?;
    let starts = b.closes.max(first.starts);
    let stop = b.expires.min(old.deadline).min(first.ends);
    // The old fixed reservation still requires an exact row. A new
    // reservation funds the full count interval. Permission expires at
    // the earlier actual session boundary even if counting finishes late.
    let (reservation, service_start, service_end) = match selected.funded {
        Some(scope) => {
            valid(scope != ZERO32 && scope == Selection::funding_id(d, &old))?;
            (scope, b.closes, old.deadline.min(b.expires))
        }
        None => (first.id, first.starts, stop),
    };
    valid(
        starts <= now
            && now < stop
            && p.session_start == crossing(cx, service_start)?
            && p.cutoff == crossing(cx, service_end)?
            && slot(cx, now)? < p.cutoff,
    )?;
    let fresh = proof.authorized(s, cx, &offer, &first)?;
    let until = stop.min(fresh.expires).min(fresh.grant_expires);
    valid(
        fresh.offer == offer
            && fresh.session == first.id
            && fresh.payer == b.champion
            && fresh.source != ZERO32
            && fresh.source != b.source
            && fresh.source != id
            && fresh.issued >= starts
            && fresh.issued <= now
            && now < until
            && fresh.wake == now / DAY_MS
            && fresh.issued / DAY_MS == fresh.wake,
    )?;
    let reserve = exposure(old.limits, &fresh)?;
    let key = DecisionKey { network: d.network, champion: b.champion, vote: id };
    proof.unused(s, cx, key, &fresh.source)?;
    Ok(Checked {
        key,
        source: fresh.source,
        winner,
        session: first.id,
        reservation,
        payment: offer.payment,
        until,
        reserve,
    })
}

#[cfg(test)]
pub(super) mod cases {
    use super::super::tests::with_completed;
    use super::*;

    pub(in super::super) struct Facts<'a> {
        ledger: &'a Ledger<'a>,
        cut: B32,
        selection: Selection,
        fresh: Current,
        permissions: bool,
        available: Option<bool>,
        source_live: bool,
    }

    impl Evidence for Facts<'_> {
        fn close(&self, _: &dyn StateWrite, _: &Cx<'_>, _: &B32) -> Result<(&Ledger<'_>, B32), Fail> {
            Ok((self.ledger, self.cut))
        }
        fn selection(&self, _: &dyn StateWrite, _: &Cx<'_>, _: Expected, _: B32) -> Result<&Selection, Fail> {
            Ok(&self.selection)
        }
        fn authorized(&self, _: &dyn StateWrite, _: &Cx<'_>, _: &Offer, _: &Session) -> Result<Current, Fail> {
            valid(self.permissions)?;
            Ok(self.fresh)
        }
        fn unused(&self, _: &dyn StateWrite, _: &Cx<'_>, key: DecisionKey, source: &B32) -> Result<(), Fail> {
            let offer = self.selection.opening.offer;
            valid(
                key.network == offer.network
                    && key.champion == offer.champion
                    && key.vote == offer.vote
                    && *source == self.fresh.source
                    && self.available == Some(true)
                    && self.source_live,
            )
        }
    }

    pub(in super::super) fn facts<'a>(
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        d: &Domain,
        p: &Plan,
        ledger: &'a Ledger<'a>,
        cut: B32,
        (session, starts, ends, deadline): (B32, u64, u64, u64),
    ) -> Result<Facts<'a>, Fail> {
        let id = digest(d)?;
        let progress = checkpoint(s, d, &cut)?;
        assert!(progress.finished);
        assert_eq!(ledger.counts(), (2, 1));
        assert_eq!(progress.observed, 1);
        assert_eq!(progress.expected.index, 2);
        let width = u64::from(cx.params.slot_ms);
        let offer = Offer {
            network: d.network,
            champion: d.binding.champion,
            revision: d.binding.version,
            policy: d.policy,
            vote: id,
            winner: d.ranked[1],
            asset: p.asset,
            payment: Payment { recipient: [7; 32], amount: 7, mandate: 0 },
        };
        let limits = Limits { per_act: 7, per_day: 10, total_out: 29, max_fee: 18, bytes: 3, work: 4 };
        let original = Session { id: [51; 32], ordinal: 41, starts: d.binding.opens, ends: d.binding.opens + width };
        let opening = Opening { offer, original, deadline, envelope_expires: d.binding.expires, limits };
        let first = Session { id: session, ordinal: 42, starts, ends };
        let mut selection = Selection::start(d, progress.expected, opening)?;
        selection.advance(progress.expected, original.id, first, 42, Some(true))?;
        let fresh = Current {
            offer,
            source: [59; 32],
            session: first.id,
            issued: first.starts.max(d.binding.closes),
            wake: cx.block.time_ms / DAY_MS,
            expires: d.binding.expires,
            grant_expires: first.ends,
            payer: offer.champion,
            limits,
            spent: 3,
            fees: 1,
            remaining: 25,
            address_funds: 7,
            fee_funds: 18,
            wire_bytes: 3,
            byte_price: 2,
            ru_price: 3,
            tip: 0,
            service_charge: 0,
        };
        Ok(Facts { ledger, cut, selection, fresh, permissions: true, available: Some(true), source_live: true })
    }

    fn fixture(
        f: impl FnOnce(&mut dyn StateWrite, &Cx<'_>, &Domain, &Plan, Tariff, &mut Facts<'_>) -> Result<(), Fail>,
    ) {
        with_completed(|s, cx, d, p, r, ledger, cut| {
            let width = u64::from(cx.params.slot_ms);
            let mut facts = facts(
                s,
                cx,
                d,
                p,
                ledger,
                cut,
                ([52; 32], p.session_start * width, (p.cutoff + 2) * width, p.cutoff * width),
            )?;
            f(s, cx, d, p, r, &mut facts)
        })
        .unwrap()
    }

    #[test]
    fn complete_cursor_binds_the_exact_winning_offer_without_payment() {
        fixture(|s, cx, d, p, r, a| {
            let before = Cursor::read(s, d, &a.fresh.offer.vote)?.bytes();
            let out = check(s, cx, d, p, r, a)?;
            assert_eq!(out.key.vote, digest(d)?);
            assert_eq!(out.source, a.fresh.source);
            assert_eq!(out.winner, d.ranked[1]);
            assert_eq!(out.payment, a.fresh.offer.payment);
            assert_eq!(out.session, a.selection.last.id);
            assert_eq!(out.until, a.selection.opening.deadline);
            assert_eq!(out.reserve, 18);
            assert_eq!(Cursor::read(s, d, &out.key.vote)?.bytes(), before);
            Ok(())
        });
    }

    #[test]
    fn terminal_code_alone_cannot_authorize_a_different_or_incomplete_result() {
        fixture(|s, cx, d, p, r, a| {
            let id = digest(d)?;
            let original = Cursor::read(s, d, &id)?.bytes();
            for case in 0..7 {
                let mut t = Cursor::read(s, d, &id)?;
                match case {
                    0 => t.outcome = Decision::Pending,
                    1 => t.outcome = Decision::Empty,
                    2 => t.outcome = Decision::Rejected,
                    3 => t.outcome = Decision::Winner(d.ranked[0]),
                    4 => t.index -= 1,
                    5 => t.cut = [117; 32],
                    _ => t.spent = p.required().unwrap() + 1,
                }
                t.put(s, &id)?;
                assert!(check(s, cx, d, p, r, a).is_err(), "case {case}");
                s.set(&subkey(&id, 2), original.clone()).map_err(AccessError::State)?;
            }
            a.selection.expected.prior[1] ^= 1;
            assert!(check(s, cx, d, p, r, a).is_err());
            Ok(())
        });
    }

    #[test]
    fn uncertain_or_missing_session_does_not_permit_a_later_one() {
        fixture(|s, cx, d, p, r, a| {
            let e = a.selection.expected;
            let old = a.selection.opening;
            let first = a.selection.last;
            let next = Session { ordinal: 43, id: [53; 32], ..first };
            let mut search = Selection::start(d, e, old)?;
            assert!(search.advance(e, old.original.id, next, 43, Some(true)).is_err());
            assert!(search.advance(e, old.original.id, first, 43, Some(true)).is_err());
            assert!(search.advance(e, [90; 32], first, 42, Some(true)).is_err());
            let mut other = e;
            other.cut = [111; 32];
            assert!(search.advance(other, old.original.id, first, 42, Some(true)).is_err());
            search.advance(e, old.original.id, first, 42, None)?;
            let replacement = Session { id: [60; 32], ..first };
            assert!(search.advance(e, old.original.id, replacement, 42, Some(true)).is_err());
            assert!(search.advance(e, first.id, next, 43, Some(true)).is_err());
            a.selection = search;
            assert!(check(s, cx, d, p, r, a).is_err());
            a.selection.advance(e, old.original.id, first, 42, Some(false))?;
            a.selection.advance(e, first.id, next, 43, Some(true))?;
            assert!(check(s, cx, d, p, r, a).is_err());
            a.fresh.session = next.id;
            assert_eq!(check(s, cx, d, p, r, a)?.session, next.id);
            Ok(())
        });
    }

    #[test]
    fn overlapping_first_slot_is_sticky_even_when_discovered_after_expiry() {
        fixture(|s, cx, d, p, r, a| {
            let e = a.selection.expected;
            let old = a.selection.opening;
            let mut search = Selection::start(d, e, old)?;
            let ended = Session { starts: old.original.ends, ends: d.binding.closes, ..a.selection.last };
            search.advance(e, old.original.id, ended, 42, Some(true))?;
            assert!(!search.pinned);
            let overlap = Session { ordinal: 43, id: [53; 32], starts: d.binding.closes - 1, ..a.selection.last };
            search.advance(e, ended.id, overlap, 43, Some(true))?;
            assert!(search.pinned);
            assert_eq!(search.last.id, overlap.id);

            let mut search = Selection::start(d, e, old)?;
            let first = Session { starts: d.binding.closes - 1, ends: cx.block.time_ms, ..a.selection.last };
            search.advance(e, old.original.id, first, 42, Some(true))?;
            assert!(search.pinned);
            let later = Session { ordinal: 43, id: [53; 32], starts: d.binding.closes, ..a.selection.last };
            assert!(search.advance(e, first.id, later, 43, Some(true)).is_err());
            a.selection = search;
            assert!(check(s, cx, d, p, r, a).is_err());
            Ok(())
        });
    }

    #[test]
    fn altered_effect_or_forwarded_authority_requires_new_approval() {
        fixture(|s, cx, d, p, r, a| {
            let base = a.fresh;
            for case in 0..13 {
                a.fresh = base;
                let offer = &mut a.fresh.offer;
                match case {
                    0 => offer.payment.amount -= 1,
                    1 => offer.payment.recipient = [66; 32],
                    2 => offer.payment.mandate = 1,
                    3 => offer.winner = d.ranked[0],
                    4 => offer.vote[1] ^= 1,
                    5 => offer.policy[0] ^= 1,
                    6 => offer.asset[0] ^= 1,
                    7 => offer.revision += 1,
                    8 => a.fresh.session = a.selection.opening.original.id,
                    9 => a.fresh.source = d.binding.source,
                    10 => a.fresh.payer = p.owner,
                    11 => a.fresh.tip = 1,
                    _ => a.fresh.service_charge = 1,
                }
                assert!(check(s, cx, d, p, r, a).is_err(), "case {case}");
            }
            a.fresh = base;
            a.selection.opening.offer.winner = d.ranked[0];
            a.fresh.offer = a.selection.opening.offer;
            assert!(check(s, cx, d, p, r, a).is_err());
            Ok(())
        });
    }

    #[test]
    fn gate_rechecks_live_permission_and_both_unused_keys() {
        fixture(|s, cx, d, p, r, a| {
            a.permissions = false;
            assert!(check(s, cx, d, p, r, a).is_err());
            a.permissions = true;
            a.source_live = false;
            assert!(check(s, cx, d, p, r, a).is_err());
            a.source_live = true;
            for status in [None, Some(false)] {
                a.available = status;
                for source in [[61; 32], [62; 32]] {
                    a.fresh.source = source;
                    assert!(check(s, cx, d, p, r, a).is_err());
                }
            }
            Ok(())
        });
    }

    #[test]
    fn issuance_is_inclusive_but_every_expiry_is_exclusive() {
        fixture(|s, cx, d, p, r, a| {
            let now = cx.block.time_ms;
            let original = a.fresh;
            assert_eq!(original.issued, d.binding.closes);
            assert_eq!(check(s, cx, d, p, r, a)?.until, a.selection.opening.deadline);
            for case in 0..5 {
                a.fresh = original;
                match case {
                    0 => a.fresh.issued -= 1,
                    1 => a.fresh.issued = now + 1,
                    2 => a.fresh.expires = now,
                    3 => a.fresh.grant_expires = now,
                    _ => a.fresh.wake += 1,
                }
                assert!(check(s, cx, d, p, r, a).is_err());
            }
            a.fresh = original;
            a.fresh.issued = now;
            a.fresh.grant_expires = now + 1;
            assert_eq!(check(s, cx, d, p, r, a)?.until, now + 1);
            a.selection.opening.envelope_expires = now;
            assert!(check(s, cx, d, p, r, a).is_err());
            a.selection.opening.envelope_expires = d.binding.expires;
            a.selection.opening.deadline = now;
            assert!(check(s, cx, d, p, r, a).is_err());
            Ok(())
        });
    }

    #[test]
    fn both_original_and_current_caps_bound_the_full_network_reserve() {
        fixture(|s, cx, d, p, r, a| {
            let fresh = a.fresh;
            let opening = a.selection.opening;
            for case in 0..17 {
                a.fresh = fresh;
                a.selection.opening = opening;
                let old = &mut a.selection.opening.limits;
                let cur = &mut a.fresh;
                match case {
                    0 => old.per_act -= 1,
                    1 => old.per_day -= 1,
                    2 => old.total_out -= 1,
                    3 => old.max_fee -= 1,
                    4 => old.bytes -= 1,
                    5 => old.work -= 1,
                    6 => cur.limits.per_act -= 1,
                    7 => cur.limits.per_day -= 1,
                    8 => cur.limits.total_out -= 1,
                    9 => cur.limits.max_fee -= 1,
                    10 => cur.address_funds -= 1,
                    11 => cur.fee_funds -= 1,
                    12 => cur.remaining -= 1,
                    13 => cur.spent = u128::MAX,
                    14 => cur.fees = u128::MAX,
                    15 => cur.ru_price = u128::MAX,
                    _ => cur.byte_price = u128::MAX,
                }
                assert!(check(s, cx, d, p, r, a).is_err(), "case {case}");
            }
            a.selection.opening = opening;
            a.fresh = fresh;
            assert_eq!(check(s, cx, d, p, r, a)?.reserve, 18);
            Ok(())
        });
    }
}

pub(super) mod terminal;
pub(crate) use terminal::validate_session;
