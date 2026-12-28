//! Freeze the complete allocation before the first payment. A continuation
//! may place less into a refund pool, never divert the difference down the
//! order. A payee that cannot take now retains its own reservation.
use super::*;
use crate::handlers::nft_rights::pot;

pub(super) fn place(s: &mut dyn StateWrite, cx: &Cx, w: &B32, f: Args<'_>) -> Result<(), Fail> {
    let i = f.u(2);
    let a = account(s, w, i)?;
    let k = key(ORDER, w, i);
    need(a.out & ORDERED != 0, 0x3881, 2)?;
    need(!exists(s, &k)?, 0x3887, 2)?;
    let mut o = Order { grace: f.t(3), on_late: f.u(4), on_default: f.u(5), on_cure: f.u(6), ..Order::default() };
    for (j, row) in f.rows(7).iter().enumerate() {
        let r = Args::new(row)?;
        let step = Step {
            kind: r.u(1),
            group: r.u(2),
            mask: r.n(3) as u32,
            payee_kind: r.u(4),
            payee: r.w(5),
            amount: r.n(6),
            bps: r.n(7) as u16,
            first: r.t(8),
            every: r.t(9),
            lead: r.t(10),
            cap: r.n(11),
            ..Step::default()
        };
        let d = step.payee[31];
        match step.payee_kind {
            1 => match principal(s, &step.payee, 7) {
                Err(Fail::Rule(_)) => return Err(Reject::field(0x100f, 7, j as u32 + 1).into()),
                r => {
                    r?;
                }
            },
            2 => {
                let target = read::<Account>(s, &key(ACCOUNT, w, d))?;
                check(
                    target.is_some_and(|x| {
                        x.asset == a.asset
                            && if x.kind == 2 { matches!(step.kind, 2 | 4) && j + 1 != f.rows(7).len() } else { d > i }
                    }),
                    0x3881,
                    7,
                    j,
                )?;
            }
            3 | 4 => {
                let mode = pot::mode(s, w, d)?;
                let dated = step.payee_kind == 4;
                let feeder =
                    if dated { read::<Limits>(s, &limits_key(w, d))?.is_some_and(|l| l.feeder == i) } else { true };
                let eligible = matches!(mode, 2 | 3)
                    && (!dated || mode == 3 && feeder)
                    && home(&class(s, w, d, 7)?, &work(s, w)?) == a.asset;
                check(eligible, if dated { 0x3898 } else { 0x3491 }, 7, j)?;
            }
            _ => {}
        }
        if step.mask != 0 {
            check(step.mask & !machine::work_masks(s, w)?.0 == 0, 0x388c, 7, j)?;
        }
        o.steps.push(step);
    }
    write(s, &k, &o)?;
    event(s, cx, w, 147, &cx.header.principal, &id(w, i), o.steps.len() as u64, 0)
}

impl Step {
    fn active(&self, state: u8) -> bool {
        self.flags & 1 == 0 && (self.mask == 0 || state_matches(self.mask, state))
    }
    fn left(&self) -> u128 {
        if self.cap == 0 {
            u128::MAX
        } else {
            self.cap.saturating_sub(self.paid)
        }
    }
    fn due(&self, now: u64) -> u128 {
        if now < self.first || self.kind != 1 {
            return 0;
        }
        let count = 1 + u128::from((now - self.first).checked_div(self.every).unwrap_or(0));
        count.saturating_mul(self.amount).saturating_sub(self.paid).min(self.left())
    }
    fn date(&self, now: u64) -> Option<u64> {
        if self.flags & 1 != 0 || self.due(now) == 0 {
            return None;
        }
        let elapsed = (self.paid / self.amount) * u128::from(self.every);
        Some(self.first.saturating_add(elapsed as u64))
    }
}

fn gap(e: &Escrow) -> u128 {
    if e.status == REFUNDING {
        e.outstanding.saturating_sub(e.pool)
    } else {
        0
    }
}
fn begin(s: &dyn StateView, w: &B32, o: &mut Order, a: &mut Account, now: u64) -> Result<(), Fail> {
    o.start = now;
    o.state = roles::work_state_at(s, w, now)?.0;
    o.runs = o.runs.checked_add(1).ok_or(Fail::field(0x1006, 3))?;
    let total = a.free(s, w, 0)?;
    let mut rem = total;
    for t in &mut o.steps {
        t.take = 0;
        t.flags = u8::from(matches!(t.payee_kind, 3 | 4) && supply(s, w, t.payee[31])? == 0);
    }
    let mut j = 0;
    while j < o.steps.len() {
        let t = &o.steps[j];
        if !t.active(o.state) {
            j += 1;
            continue;
        }
        if t.kind == 1 {
            let mut end = j + 1;
            while end < o.steps.len() && t.group != 0 && o.steps[end].group == t.group {
                end += 1;
            }
            let mut total_due = 0;
            for e in &mut o.steps[j..end] {
                if e.active(o.state) {
                    e.take = e.due(now.saturating_add(e.lead));
                    total_due = plus(total_due, e.take)?;
                }
            }
            let budget = rem;
            for e in &mut o.steps[j..end] {
                if total_due > budget {
                    e.take = ratio(budget, e.take, total_due)?;
                }
                rem -= e.take;
            }
            j = end;
            continue;
        }
        let mut n = match t.kind {
            2 => ratio(rem, t.bps.into(), 10_000)?,
            3 => t.amount.saturating_sub(account(s, w, t.payee[31])?.balance().saturating_add(t.kept)),
            _ => rem,
        }
        .min(rem)
        .min(t.left());
        if t.payee_kind == 2 {
            if let Some(e) = read::<Escrow>(s, &key(ESCROW, w, t.payee[31]))? {
                let prior =
                    o.steps[..j].iter().filter(|p| p.payee_kind == 2 && p.payee == t.payee).map(|p| p.take).sum();
                n = n.min(gap(&e).saturating_sub(prior));
            }
        }
        rem -= n;
        o.steps[j].take = n;
        j += 1;
    }
    o.rem = total - rem;
    a.reserved = plus(a.reserved, o.rem)?;
    o.cursor = 1;
    Ok(())
}

enum Placed {
    Paid(u128),
    Kept,
}
#[allow(clippy::too_many_arguments, reason = "The account, order step and optional date all affect placement.")]
fn pay(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    i: u8,
    a: &mut Account,
    t: &Step,
    n: u128,
    start: Option<u64>,
) -> Result<Placed, Fail> {
    let j = t.payee[31];
    let now = cx.block.time_ms;
    match t.payee_kind {
        1 | 5 => {
            if a.paused(s, w, now)? {
                return Ok(Placed::Kept);
            }
            let p = if t.payee_kind == 1 {
                t.payee
            } else {
                // A PARTY may be absent at placement and at payment. Keep
                // its share reserved until a principal can take it.
                match authority::party_principal(s, w, j, now) {
                    Err(Fail::Rule(r)) if r.code == 0x3802 => return Ok(Placed::Kept),
                    other => other?,
                }
            };
            if p == ZERO32 {
                return Ok(Placed::Kept);
            }
            a.send(s, w, i, &p, n, true)?;
        }
        2 => {
            let mut dst = account(s, w, j)?;
            if dst.kind == 2 {
                let mut e = escrow(s, w, j)?;
                let paid = n.min(gap(&e));
                if paid > 0 {
                    a.debit(s, w, i, paid, true)?;
                    dst.reserved = plus(dst.reserved, paid)?;
                    dst.credit(s, w, j, paid)?;
                    e.pool = plus(e.pool, paid)?;
                    write(s, &key(ESCROW, w, j), &e)?;
                }
                return Ok(Placed::Paid(paid));
            }
            if !ordered(s, w, j, &dst)? || dst.out & 6 == 0 && a.paused(s, w, now)? {
                return Ok(Placed::Kept);
            }
            a.debit(s, w, i, n, true)?;
            dst.credit(s, w, j, n)?;
        }
        3 | 4 => {
            let date = if t.payee_kind == 4 { start } else { None };
            if !pot::from_account(s, cx, w, j, &a.asset, &id(w, i), n, date)? {
                return Ok(Placed::Kept);
            }
            a.reserved = a.reserved.checked_sub(n).ok_or(Fail::field(0x3884, 2))?;
            a.paid_out = plus(a.paid_out, n)?;
            if date.is_some() {
                event(s, cx, w, 149, &ZERO32, &id(w, i), j.into(), n)?;
            }
        }
        _ => return Err(ExecError::Invariant("unknown payment order payee").into()),
    }
    Ok(Placed::Paid(n))
}

fn stages(s: &mut dyn StateWrite, cx: &Cx, w: &B32, i: u8, o: &mut Order) -> Result<bool, Fail> {
    let now = cx.block.time_ms;
    let state = roles::work_state_at(s, w, now)?.0;
    let mut full = true;
    let mut date = None;
    for t in &o.steps {
        if let Some(d) = t.date(now) {
            full = false;
            if t.active(state) {
                date = Some(date.map_or(d, |prev: u64| prev.min(d)))
            }
        }
    }
    let before = o.stage;
    let signer = &cx.header.principal;
    let aid = id(w, i);
    if let Some(d) = date {
        o.late_since = d;
        if o.stage == 0 {
            o.stage = 1;
            o.late_runs = o.late_runs.saturating_add(1);
            event(s, cx, w, 156, signer, &aid, 1, d.into())?;
        }
        if o.stage < 2 && now >= d.saturating_add(o.grace) {
            o.stage = 2;
            event(s, cx, w, 156, signer, &aid, 2, d.into())?;
        }
    } else if full && o.stage != 0 {
        event(s, cx, w, 156, signer, &aid, 3, o.late_since.into())?;
        o.stage = 0;
        o.late_since = 0;
    }
    let changed = before != o.stage || o.stage != o.fired;
    for _ in 0..2 {
        if o.fired == o.stage {
            break;
        }
        let next = if o.fired > o.stage { 0 } else { o.fired + 1 };
        let hook = match next {
            0 => o.on_cure,
            1 => o.on_late,
            _ => o.on_default,
        };
        if hook != NONE {
            let fired = roles::fire_as(s, cx, w, 0, 0, hook, &aid)?;
            let n = if next == 0 { 3 } else { next };
            event(s, cx, w, 156, signer, &aid, u64::from(n) | 64 | if fired { 0 } else { 128 }, o.late_since.into())?;
            if !fired {
                break;
            }
        }
        o.fired = next;
    }
    Ok(changed)
}
pub(super) fn run(s: &mut dyn StateWrite, cx: &Cx, w: &B32, f: Args<'_>) -> Result<(), Fail> {
    let i = f.u(2);
    let k = key(ORDER, w, i);
    let mut a = account(s, w, i)?;
    a.active(cx, &a.asset, 2)?;
    let mut o: Order = load(s, &k, 2)?;
    let run = if o.cursor == 0 { o.runs.checked_add(1).ok_or(Fail::field(0x1006, 3))? } else { o.runs };
    need(f.n(3) == run.into(), 0x1001, 3)?;
    let mut retried = false;
    for t in &mut o.steps {
        if t.kept != 0 {
            if let Placed::Paid(n) = pay(s, cx, w, i, &mut a, t, t.kept, None)? {
                t.kept -= n;
                retried |= n > 0;
            }
        }
    }
    let mark = o.cursor == 0 && a.free(s, w, 0)? == 0;
    if !mark {
        if o.cursor == 0 {
            begin(s, w, &mut o, &mut a, cx.block.time_ms)?;
        }
        let j = usize::from(o.cursor) - 1;
        let end = (j + usize::from(f.u(4))).min(o.steps.len());
        for t in &mut o.steps[j..end] {
            if t.take == 0 {
                continue;
            }
            let n = match pay(s, cx, w, i, &mut a, t, t.take, Some(o.start))? {
                Placed::Paid(n) => n,
                Placed::Kept => {
                    t.kept = plus(t.kept, t.take)?;
                    t.take
                }
            };
            o.rem = o.rem.checked_sub(n).ok_or(Fail::field(0x3884, 2))?;
            t.paid = plus(t.paid, n)?;
        }
        if end == o.steps.len() {
            let placed = o.steps.iter().map(|t| t.take).sum::<u128>() - o.rem;
            a.reserved = a.reserved.checked_sub(o.rem).ok_or(Fail::field(0x3884, 2))?;
            o.rem = 0;
            o.cursor = 0;
            event(s, cx, w, 148, &cx.header.principal, &id(w, i), run.into(), placed)?;
        } else {
            o.cursor = end as u8 + 1;
        }
    }
    if o.cursor == 0 {
        let changed = stages(s, cx, w, i, &mut o)?;
        need(!mark || changed || retried, 0x3892, 2)?;
    }
    a.save(s, w, i)?;
    write(s, &k, &o)
}
