//! A second implementation of the section 7 economy for tests.
//! It covers the issuance curve, release
//! and the closed form, the halves, the cut and a key's share, and the
//! loops built on them, the start over a walk's days, a unit over a
//! bucket's days and the moved part's settle at a passed fold. It is
//! written from settle.py and the spec's 7.1 to 7.5, not from chain-econ,
//! so the tests that run chain-econ against it check one reading against
//! another. Its own 256-bit arithmetic stands apart from chain-econ's
//! `arith` for the same reason.

use super::{DayAward, DayStart, DaysIn, DaysOut, Money, PassedIn, PassedOut, SettleTrace, Split, StartDay, Vest, B32};
use chain_econ::linear::VestEntry;

/// The supply cap, 21e27 base units (7.1).
pub const CAP: u128 = 21_000_000_000_000_000_000_000_000_000;
pub const PERIOD_DAYS: u32 = 1_461;
pub const HALVINGS: u32 = 8;
pub const R0: u128 = 8_975_396_000_000_000_000_000_000;
pub const RHO: u128 = 18_437_994_398_145_588_903;
pub const TAIL: u128 = R0 >> HALVINGS;
pub const TAIL_DAY: u32 = HALVINGS * PERIOD_DAYS;
/// The absent recipient's place in a cut: all ones.
pub const ABSENT: B32 = [0xff; 32];
const M64: u128 = u64::MAX as u128;

/// A 256-bit product, high and low halves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256 {
    pub hi: u128,
    pub lo: u128,
}

impl U256 {
    fn bit(&self, i: u32) -> u128 {
        if i >= 128 {
            (self.hi >> (i - 128)) & 1
        } else {
            (self.lo >> i) & 1
        }
    }

    /// The quotient and remainder by `d` above 0, the quotient's high half
    /// required to be 0 (every caller's quotient fits 128 bits).
    pub fn div_rem(&self, d: u128) -> (u128, u128) {
        assert!(d > 0, "a division by 0");
        let (mut q_hi, mut q_lo, mut r) = (0u128, 0u128, 0u128);
        for i in (0..256).rev() {
            let carry = r >> 127;
            r = (r << 1) | self.bit(i);
            if carry == 1 || r >= d {
                r = r.wrapping_sub(d);
                if i >= 128 {
                    q_hi |= 1 << (i - 128);
                } else {
                    q_lo |= 1 << i;
                }
            }
        }
        assert_eq!(q_hi, 0, "a quotient past 128 bits");
        (q_lo, r)
    }
}

/// `a x b` in 256 bits.
pub fn mul(a: u128, b: u128) -> U256 {
    let (a1, a0, b1, b0) = (a >> 64, a & M64, b >> 64, b & M64);
    let (p00, p01, p10, p11) = (a0 * b0, a0 * b1, a1 * b0, a1 * b1);
    let mid = (p00 >> 64) + (p01 & M64) + (p10 & M64);
    U256 { hi: p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64), lo: (p00 & M64) | (mid << 64) }
}

/// `floor(a x b / 2^128)`.
pub fn mul_hi(a: u128, b: u128) -> u128 {
    mul(a, b).hi
}

/// 7.1's issuance on day `d` after `issuanceStartDay`, before the cap:
/// each day of a period the day before times RHO / 2^64, rounded down, each
/// period starting at R0 halved once more; TAIL from day 11,688.
pub fn day_issuance(d: u32) -> u128 {
    if d >= TAIL_DAY {
        return TAIL;
    }
    let (k, j) = (d / PERIOD_DAYS, d % PERIOD_DAYS);
    let mut x = R0 >> k;
    for _ in 0..j {
        let p = mul(x, RHO);
        x = (p.hi << 64) | (p.lo >> 64);
    }
    x
}

/// 7.4's release: all of `u` at or below vestDust, else ceil(u / d).
pub fn release(v: Vest, u: u128) -> u128 {
    if u <= v.dust {
        u
    } else {
        u.div_ceil(v.divisor)
    }
}

/// 7.4's ratio ((d - 1) / d)^n in 128-bit fixed point, n at least 1, and
/// the products taken.
pub fn closed_ratio(d: u128, n: u32) -> (u128, u32) {
    let r = U256 { hi: d - 1, lo: 0 }.div_rem(d).0;
    let (mut big, mut steps) = (r, 0);
    let bits = 32 - n.leading_zeros();
    for i in (0..bits - 1).rev() {
        big = mul_hi(big, big);
        steps += 1;
        if (n >> i) & 1 == 1 {
            big = mul_hi(big, r);
            steps += 1;
        }
    }
    (big, steps)
}

/// 7.4's closed form over `j` days with no award: (released, left).
pub fn vest_days(v: Vest, u: u128, j: u32) -> (u128, u128) {
    if j == 0 {
        return (0, u);
    }
    let start = u;
    let mut u = u;
    if j > 1 && u > v.dust {
        u = mul_hi(u, closed_ratio(v.divisor, j - 1).0);
    }
    u -= release(v, u);
    (start - u, u)
}

/// `x` cut in halves by `proposerShareBps`, the proposers' rounded down.
pub fn halves(x: u128, bps: u16) -> (u128, u128) {
    let p = mul(x, u128::from(bps)).div_rem(10_000).0;
    (p, x - p)
}

/// 7.2's cut of `amount` over the weights and the absent weight.
pub fn make_split(amount: u128, weights: &[(B32, u128)], total: u128) -> Split {
    if total == 0 {
        return Split { amount, total: 0, cut_remainder: 0, cut_key: [0; 32] };
    }
    let listed: u128 = weights.iter().map(|w| w.1).sum();
    assert!(listed <= total, "the weights pass their total");
    let (mut floors, mut rems) = (0u128, Vec::new());
    for (k, w) in weights {
        let (q, r) = mul(amount, *w).div_rem(total);
        floors += q;
        if r > 0 {
            rems.push((r, 0u8, *k));
        }
    }
    let (q, r) = mul(amount, total - listed).div_rem(total);
    floors += q;
    if r > 0 {
        rems.push((r, 1, ABSENT));
    }
    let left = amount - floors;
    if left == 0 {
        return Split { amount, total, cut_remainder: total, cut_key: [0; 32] };
    }
    rems.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    assert!((left as usize) < rems.len());
    let (r, _, k) = rems[left as usize - 1];
    Split { amount, total, cut_remainder: r, cut_key: k }
}

/// A key's share of a split: its floor, and one more unit when its
/// remainder ranks at or above the cut.
pub fn share(s: &Split, key: &B32, w: u128) -> u128 {
    if s.total == 0 || w == 0 {
        return 0;
    }
    let (q, r) = mul(s.amount, w).div_rem(s.total);
    let up = r > s.cut_remainder || (r == s.cut_remainder && *key <= s.cut_key);
    q + u128::from(up)
}

/// The share a split's listed keys take, all but the absent recipient's.
pub fn paid<M: Money + ?Sized>(m: &M, s: &Split, weights: &[(B32, u128)]) -> u128 {
    weights.iter().map(|(k, w)| m.share(s, k, *w)).sum()
}

/// settle.start's money over the walk's days: each day's D cut to what
/// the cap leaves after the days before it issue, its Q released from the
/// pool they leave, the halves and the four splits.
pub fn start_range<M: Money + ?Sized>(m: &M, issued: u128, pool: u128, days: &[StartDay]) -> Vec<DayStart> {
    let (mut iss, mut p) = (issued, pool);
    let mut out = Vec::new();
    for d in days {
        let issuance = m.day_issuance(d.day - d.issuance_start_day).min(CAP - iss);
        let returned = m.release(d.vest, p);
        let (dp, dv) = m.halves(issuance, d.proposer_share_bps);
        let (qp, qv) = m.halves(returned, d.proposer_share_bps);
        let wp: Vec<(B32, u128)> = d.keys.iter().filter(|k| k.step == 0).map(|k| (k.key, k.blocks)).collect();
        let wv: Vec<(B32, u128)> = d.keys.iter().filter(|k| k.step == 0).map(|k| (k.key, k.votes)).collect();
        let splits = [
            m.make_split(dp, &wp, d.slots),
            m.make_split(dv, &wv, d.vote_total),
            m.make_split(qp, &wp, d.slots),
            m.make_split(qv, &wv, d.vote_total),
        ];
        let (issued_before, pool_before) = (iss, p);
        let paid_issue = paid(m, &splits[0], &wp) + paid(m, &splits[1], &wv);
        let paid_return = paid(m, &splits[2], &wp) + paid(m, &splits[3], &wv);
        iss += paid_issue;
        p -= paid_return;
        let keys = d.keys.len() as u32;
        let work = d.start_per_key * u64::from(keys);
        out.push(DayStart {
            day: d.day,
            issuance,
            returned,
            splits,
            keys,
            work,
            issued_before,
            pool_before,
            paid_issue,
            paid_return,
        });
    }
    out
}

/// settle.start's money over the walk's days in either vesting rule: as
/// `start_range`, each day's Q by its rule. Under vestRule 2 a day before A
/// returns by the release before it; what the pool holds beyond its entries
/// enters on the day before the walk's first day, or on A - 1 for a walk
/// that starts before A, from the pool its earlier days leave, and each
/// day from A returns what the entries release (D181). Returns ForfeitEntries
/// after the walk's days from A, or None when no day is from A.
pub fn start_walk<M: Money + ?Sized>(
    m: &M,
    issued: u128,
    pool: u128,
    pool_entries: &[VestEntry],
    days: &[StartDay],
) -> (Vec<DayStart>, Option<Vec<VestEntry>>) {
    let (mut iss, mut p) = (issued, pool);
    let mut pe: Option<Vec<VestEntry>> = None;
    let mut out = Vec::new();
    for d in days {
        let issuance = m.day_issuance(d.day - d.issuance_start_day).min(CAP - iss);
        let mut extra = 0;
        let returned = match d.lin {
            Some(l) if d.day >= l.a_day => {
                let held = match pe.take() {
                    Some(e) => e,
                    None => {
                        extra += d.prices.pool_entries;
                        schedule(pool_entries, p, d.day - 1, l.divisor)
                    }
                };
                let (q, rest) = vest_range(&held, d.day, d.day, l.divisor);
                pe = Some(rest);
                extra += d.prices.linear_day;
                q
            }
            Some(l) => m.release(l.before, p),
            None => {
                assert!(pool_entries.is_empty(), "ForfeitEntries under vestRule 1");
                m.release(d.vest, p)
            }
        };
        let (dp, dv) = m.halves(issuance, d.proposer_share_bps);
        let (qp, qv) = m.halves(returned, d.proposer_share_bps);
        let wp: Vec<(B32, u128)> = d.keys.iter().filter(|k| k.step == 0).map(|k| (k.key, k.blocks)).collect();
        let wv: Vec<(B32, u128)> = d.keys.iter().filter(|k| k.step == 0).map(|k| (k.key, k.votes)).collect();
        let splits = [
            m.make_split(dp, &wp, d.slots),
            m.make_split(dv, &wv, d.vote_total),
            m.make_split(qp, &wp, d.slots),
            m.make_split(qv, &wv, d.vote_total),
        ];
        let (issued_before, pool_before) = (iss, p);
        let paid_issue = paid(m, &splits[0], &wp) + paid(m, &splits[1], &wv);
        let paid_return = paid(m, &splits[2], &wp) + paid(m, &splits[3], &wv);
        iss += paid_issue;
        p -= paid_return;
        let keys = d.keys.len() as u32;
        let work = d.start_per_key * u64::from(keys) + extra;
        out.push(DayStart {
            day: d.day,
            issuance,
            returned,
            splits,
            keys,
            work,
            issued_before,
            pool_before,
            paid_issue,
            paid_return,
        });
    }
    (out, pe)
}

// ------------------------------------------------- 7.4 under vestRule 2

/// settle.entry_of: an amount that entered on `day`, its part floor(x / d).
pub fn entry_of(day: u32, amount: u128, d: u32) -> VestEntry {
    VestEntry { day, part: amount / u128::from(d), left: amount }
}

/// settle.entry_release: e's part on each day from e.day + 1 to e.day +
/// d - 1 in lo to hi, and all it has left once e.day + d is in the range or
/// behind it.
pub fn entry_release(e: &VestEntry, lo: u32, hi: u32, d: u32) -> u128 {
    if hi < lo {
        return 0;
    }
    let end = i64::from(e.day) + i64::from(d);
    if end <= i64::from(hi) {
        return e.left;
    }
    let n = i64::from(hi).min(end - 1) - i64::from(lo).max(i64::from(e.day) + 1) + 1;
    e.left.min(e.part * n.max(0) as u128)
}

/// settle.vest_range: what the entries release over lo to hi, and the
/// entries with something left.
pub fn vest_range(entries: &[VestEntry], lo: u32, hi: u32, d: u32) -> (u128, Vec<VestEntry>) {
    let (mut r, mut out) = (0u128, Vec::new());
    for e in entries {
        let x = entry_release(e, lo, hi, d);
        r += x;
        if x < e.left {
            out.push(VestEntry { left: e.left - x, ..*e });
        }
    }
    (r, out)
}

/// settle.add_entry: an amount entering on `day`, its own entry or added to
/// the day's, part to part and left to left.
pub fn add_entry(entries: &[VestEntry], day: u32, amount: u128, d: u32) -> Vec<VestEntry> {
    let mut out = entries.to_vec();
    if amount == 0 {
        return out;
    }
    let new = entry_of(day, amount, d);
    match out.iter_mut().find(|e| e.day == day) {
        Some(e) => {
            e.part += new.part;
            e.left += amount;
        }
        None => {
            out.push(new);
            out.sort_by_key(|e| e.day);
        }
    }
    out
}

/// settle.merge_entries: a fold's entries into its destination's, by day.
pub fn merge_entries(dst: &[VestEntry], src: &[VestEntry]) -> Vec<VestEntry> {
    let mut out: std::collections::BTreeMap<u32, VestEntry> = dst.iter().map(|e| (e.day, *e)).collect();
    for e in src {
        let x = out.entry(e.day).or_insert(VestEntry { day: e.day, part: 0, left: 0 });
        x.part += e.part;
        x.left += e.left;
    }
    out.into_values().collect()
}

pub fn entries_left(entries: &[VestEntry]) -> u128 {
    entries.iter().map(|e| e.left).sum()
}

/// settle.schedule: the entries and what `u` holds beyond them as one more
/// amount on `day`.
pub fn schedule(entries: &[VestEntry], u: u128, day: u32, d: u32) -> Vec<VestEntry> {
    let held = entries_left(entries);
    assert!(u >= held, "a balance below its entries: {u} < {held}");
    add_entry(entries, day, u - held, d)
}

/// The first day from `lo` to `last` whose step is 2 or 3 (settle's
/// `_forfeit_day`): the walk's first day at the step
/// the account's first unit held, when the unit holds it, each other day
/// at its Incident's, an own bucket's pending days before the walk's first
/// day included.
pub fn forfeit_day(x: &DaysIn<'_>, lo: u32) -> Option<u32> {
    forfeit_day_to(x, lo, x.last)
}

/// `forfeit_day` over `lo` to `last`, a segment's last day: the
/// reference's `_forfeit_day` line for line, `fresh` its inner function
/// and `w` the walk's first day. Its mutation OWN_FIRST_DAY_FRESH drops
/// the `lo < w <= last` arm.
pub fn forfeit_day_to(x: &DaysIn<'_>, lo: u32, last: u32) -> Option<u32> {
    let i = x.incident;
    let fresh = |f: u32, t: u32| -> Option<u32> {
        if (i.step != 2 && i.step != 3) || f > t {
            return None;
        }
        let d = f.max(i.from_day);
        (d <= t.min(i.to_day)).then_some(d)
    };
    let w = x.walk_first;
    if let Some(step) = x.held_step.filter(|_| lo == w || (lo < w && w <= last)) {
        if let Some(d) = w.checked_sub(1).and_then(|t| fresh(lo, t)) {
            return Some(d);
        }
        if step == 2 || step == 3 {
            return Some(w);
        }
        return w.checked_add(1).and_then(|f| fresh(f, last));
    }
    fresh(lo, last)
}

/// The step of the account's Incident period on `day`, 0 when it covers
/// no such day.
fn period_step(i: &super::Incident, day: u32) -> u8 {
    if i.step != 0 && i.from_day <= day && day <= i.to_day {
        i.step
    } else {
        0
    }
}

/// settle.settle_bucket's days, the payout aside: a key bucket's days to
/// its lastDay one at a time, forfeit, release and the day's award; the
/// days after it, and every day of an own bucket, by the closed form to the
/// first step 2 or 3 day, which forfeits the rest. Under vestRule 2 (D181)
/// the days run in segments: before A by the release before it, from A
/// linearly, what the balance holds beyond its entries entering on the day
/// before the segment's first day. The work is the unit's extras only.
pub fn settle_days<M: Money + ?Sized>(m: &M, x: &DaysIn<'_>) -> DaysOut {
    let (mut u, mut p) = (x.unvested, x.forfeit_pool);
    let (mut released, mut forfeited, mut award, mut issued, mut work) = (0u128, 0u128, 0u128, 0u128, 0u64);
    let award_to = match x.key {
        Some(_) => x.last.min(x.last_day),
        None => x.first - 1,
    };
    // (first day, last day, the linear divisor or None, the release)
    let mut segs: Vec<(u32, u32, Option<u32>, Vest)> = Vec::new();
    match x.lin {
        None => segs.push((x.first, x.last, None, x.vest)),
        Some(l) => {
            if x.first < l.a_day {
                segs.push((x.first, x.last.min(l.a_day - 1), None, l.before));
            }
            if x.last >= x.first.max(l.a_day) {
                segs.push((x.first.max(l.a_day), x.last, Some(l.divisor), x.vest));
            }
        }
    }
    let mut ents: Option<Vec<VestEntry>> = None;
    for (s0, s1, lin, vest) in segs {
        let further = if lin.is_some() { x.prices.linear_day } else { x.prices.day_vest };
        if let Some(dv) = lin {
            ents = Some(schedule(x.entries, u, s0 - 1, dv));
            work += x.prices.vest_entries;
        }
        for d in s0..=s1.min(award_to) {
            let a: &DayAward = x.awards.iter().find(|a| a.day == d).expect("each award day's splits");
            let step = match x.held_step {
                Some(s) if d == x.walk_first => s,
                _ => period_step(&x.incident, d),
            };
            if d > x.first {
                work += further;
                if d > x.walk_first && a.has_keys {
                    work += x.prices.day_keyday;
                }
            }
            let f = if step == 2 || step == 3 { u } else { 0 };
            u -= f;
            let r = match lin {
                Some(dv) => {
                    if f > 0 {
                        ents = Some(Vec::new());
                    }
                    let (r, rest) = vest_range(ents.as_ref().unwrap(), d, d, dv);
                    ents = Some(rest);
                    r
                }
                None => m.release(vest, u),
            };
            u -= r;
            let (mut ip, mut rp) = (0, 0);
            if let (Some((blocks, votes)), 0) = (a.key_day, step) {
                let k = x.key.unwrap();
                ip = m.share(&a.splits[0], &k, blocks) + m.share(&a.splits[1], &k, votes);
                rp = m.share(&a.splits[2], &k, blocks) + m.share(&a.splits[3], &k, votes);
            }
            assert!(rp <= p + f, "a return the pool can't back");
            p = p + f - rp;
            u += ip + rp;
            if let Some(dv) = lin {
                ents = Some(add_entry(ents.as_ref().unwrap(), d, ip + rp, dv));
            }
            released += r;
            forfeited += f;
            award += ip + rp;
            issued += ip;
        }
        let lo = s0.max(award_to + 1);
        if lo <= s1 {
            let ff = forfeit_day_to(x, lo, s1);
            let j = ff.unwrap_or(s1 + 1) - lo;
            let (r, run) = match lin {
                Some(dv) => {
                    let (r, rest) = vest_range(ents.as_ref().unwrap(), lo, lo + j - 1, dv);
                    ents = Some(rest);
                    u -= r;
                    (r, x.prices.linear_range)
                }
                None => {
                    let (r, left) = m.vest_days(vest, u, j);
                    u = left;
                    (r, x.prices.closed_form)
                }
            };
            if j > 1 {
                work += run;
            } else if j == 1 && lo > x.first {
                work += further;
            }
            released += r;
            if ff.is_some() {
                p += u;
                forfeited += u;
                u = 0;
                if lin.is_some() {
                    ents = Some(Vec::new());
                }
            }
        }
    }
    if let Some(e) = &ents {
        assert_eq!(entries_left(e), u, "a bucket's entries hold its balance");
    }
    DaysOut { released, forfeited, award, issued, unvested: u, forfeit_pool: p, work, entries: ents }
}

/// What settle.py's TRACE records of a unit (the reference,
/// `settle_bucket`): over `settle_days`' segments, each award day's award,
/// kept when above 0, and its day when a step 2 or 3 forfeits there; each
/// segment's run after the award days, its first forfeit day by its first
/// day; and `awardTo`.
pub fn settle_trace<M: Money + ?Sized>(m: &M, x: &DaysIn<'_>) -> SettleTrace {
    let award_to = match x.key {
        Some(_) => x.last.min(x.last_day),
        None => x.first - 1,
    };
    let mut tr = SettleTrace { award_to, ..SettleTrace::default() };
    let mut segs: Vec<(u32, u32)> = Vec::new();
    match x.lin {
        None => segs.push((x.first, x.last)),
        Some(l) => {
            if x.first < l.a_day {
                segs.push((x.first, x.last.min(l.a_day - 1)));
            }
            if x.last >= x.first.max(l.a_day) {
                segs.push((x.first.max(l.a_day), x.last));
            }
        }
    }
    for (s0, s1) in segs {
        for d in s0..=s1.min(award_to) {
            let a: &DayAward = x.awards.iter().find(|a| a.day == d).expect("each award day's splits");
            let step = match x.held_step {
                Some(s) if d == x.walk_first => s,
                _ => period_step(&x.incident, d),
            };
            if step == 2 || step == 3 {
                tr.forfeits.push(d);
            }
            if let (Some((blocks, votes)), 0) = (a.key_day, step) {
                let k = x.key.unwrap();
                let award = m.share(&a.splits[0], &k, blocks)
                    + m.share(&a.splits[1], &k, votes)
                    + m.share(&a.splits[2], &k, blocks)
                    + m.share(&a.splits[3], &k, votes);
                if award > 0 {
                    tr.awards.insert(d, award);
                }
            }
        }
        let lo = s0.max(award_to + 1);
        if lo <= s1 {
            tr.runs.insert(lo, forfeit_day_to(x, lo, s1));
        }
    }
    tr
}

/// settle._linked_passed's money: the moved part settles over `day + 1` to
/// `last` by the closed form to the receiving account's first step 2 or 3
/// day among them, which forfeits the rest.
pub fn passed<M: Money + ?Sized>(m: &M, x: &PassedIn<'_>) -> PassedOut {
    let lo = x.day + 1;
    let days = DaysIn {
        key: None,
        first: lo,
        last: x.last,
        last_day: 0,
        walk_first: x.walk_first,
        held_step: None,
        incident: x.incident,
        unvested: x.unvested,
        fees: 0,
        forfeit_pool: 0,
        vest: x.vest,
        prices: x.prices,
        awards: &[],
        lin: None,
        entries: &[],
    };
    let ff = forfeit_day(&days, lo);
    let (released, left) = m.vest_days(x.vest, x.unvested, ff.unwrap_or(x.last + 1) - lo);
    let lost = if ff.is_some() { left } else { 0 };
    PassedOut { released, lost, left: left - lost }
}
