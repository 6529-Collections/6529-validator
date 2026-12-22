//! chain-econ's own bookkeeping beside the model's: at each place the
//! model takes a decision of 7.5 (the cursor's ranges, a walk's start and
//! finish, a key bucket's or an own bucket's unit, the off-roster list's
//! removal and top-up, a best-effort unit), a replay through chain-econ
//! (`State::shadow`) asks chain-econ the same and asserts it agrees. The
//! model's decision is the one it follows, written from settle.py.

use chain_econ::daily::{self, AwardSplit, SettleCursor, SettlePrices, SettleRules, SettleValues};
use chain_econ::vesting::Vesting;

use super::model::{Cursor, OffWalk, Prices, State, R7, ZERO};
use super::{DayStart, Split, B32};

/// chain-econ's settle rules from the block's values.
pub fn rules(r: &R7, p: &Prices) -> SettleRules {
    let v = SettleValues {
        issuance_start_day: r.issuance_start_day,
        proposer_share_bps: r.proposer_share_bps,
        vesting: Vesting::new(u16::try_from(r.vest.divisor).unwrap(), r.vest.dust).unwrap(),
        max_payout_credits: u16::try_from(r.max_payout_credits).unwrap(),
        max_settle_credits: r.max_settle_credits,
        payout_credit_fee: r.payout_credit_fee,
        off_roster_settle_days: u16::try_from(r.off_roster_settle_days).unwrap(),
        off_roster_work_bps: u16::try_from(r.off_roster_work_bps).unwrap(),
        // Section 7's logs run vestRule 1; linearVesting's are M4b's.
        linear: None,
    };
    SettleRules::new(v, if p.unit().v1 { SettlePrices::V1 } else { SettlePrices::L }).unwrap()
}

/// chain-econ's start of the walk of n to m on the cursor `c`.
pub fn begin(c: &mut SettleCursor, r: &R7, p: &Prices, n: u32, m: u32, s: &DayStart, block_day: u32) {
    let first = daily::DayStart {
        day: s.day,
        issuance: s.issuance,
        returned: s.returned,
        splits: daily::Splits {
            proposer_issue: to_src(&s.splits[0]),
            voter_issue: to_src(&s.splits[1]),
            proposer_return: to_src(&s.splits[2]),
            voter_return: to_src(&s.splits[3]),
        },
        keys: s.keys,
        work: s.work,
        issued_before: s.issued_before,
        pool_before: s.pool_before,
        paid_issue: s.paid_issue,
        paid_return: s.paid_return,
    };
    c.begin(n, m, &first, &rules(r, p), block_day).unwrap();
}

fn to_src(s: &Split) -> AwardSplit {
    AwardSplit { amount: s.amount, total: s.total, cut_remainder: s.cut_remainder, cut_key: s.cut_key }
}

/// chain-econ's SettleCursor holding the model's.
pub fn cursor(s: &State) -> SettleCursor {
    let c = &s.cursor;
    SettleCursor {
        finished_day: c.finished_day,
        day: c.day,
        accounts: c.accounts,
        walk_end: c.walk_end,
        prev_day_end: c.prev_day_end,
        day_end: c.day_end,
        next: c.next,
        buckets_left: c.buckets_left,
        credits_left: u16::try_from(c.credits_left).unwrap(),
        day_credits_left: c.day_credits_left,
        step: c.step,
        proposer_issue: to_src(&c.splits[0]),
        voter_issue: to_src(&c.splits[1]),
        proposer_return: to_src(&c.splits[2]),
        voter_return: to_src(&c.splits[3]),
        last_day: if c.day != 0 { s.walk_end() } else { 0 },
    }
}

/// chain-econ's cursor agrees with the model's, field by field.
pub fn same(src: &SettleCursor, m: &Cursor, at: &str) {
    let got = (
        src.finished_day,
        src.day,
        src.accounts,
        src.walk_end,
        src.prev_day_end,
        src.day_end,
        src.next,
        src.buckets_left,
        u32::from(src.credits_left),
        src.day_credits_left,
        src.step,
    );
    let want = (
        m.finished_day,
        m.day,
        m.accounts,
        m.walk_end,
        m.prev_day_end,
        m.day_end,
        m.next,
        m.buckets_left,
        m.credits_left,
        m.day_credits_left,
        m.step,
    );
    assert_eq!(got, want, "chain-econ's SettleCursor after {at}");
}

pub fn range(r: super::model::Range) -> daily::Range {
    match r {
        super::model::Range::Walk => daily::Range::Walk,
        super::model::Range::PrevDay => daily::Range::PrevDay,
        super::model::Range::Day => daily::Range::Day,
    }
}

/// A key bucket's unit: what it settles and where and when it folds.
#[allow(clippy::too_many_arguments)]
pub fn key_unit(
    s: &State,
    a: &B32,
    k: &B32,
    first: u32,
    last_day: u32,
    last: u32,
    settle: Option<(u32, u32)>,
    folds: Option<(u32, Option<B32>)>,
) {
    let into = (!s.named(a, k)).then(|| {
        let namer = s.auth.get(k);
        // fold_into refuses a namer equal to the account, which names it.
        daily::fold_into(a, namer.filter(|n| *n != a), &s.receiver(a)).unwrap()
    });
    let want_into = (!s.named(a, k)).then(|| match s.linked_namer(a, k) {
        Some(t) => daily::FoldInto::Linked(t),
        None => daily::FoldInto::Own,
    });
    assert_eq!(into, want_into, "chain-econ's fold_into");
    let u = daily::key_unit(first, last_day, last, into).unwrap();
    let fold = u.fold.map(|f| {
        (
            f.day,
            match f.into {
                daily::FoldInto::Own => None,
                daily::FoldInto::Linked(t) => Some(t),
            },
        )
    });
    assert_eq!((u.settle, fold), (settle, folds), "chain-econ's key_unit");
}

/// A linked key fold's plan: the destination's settle before it, or the
/// moved part's days when the walk has passed it.
pub fn linked_fold(
    dest_cycle: Option<u32>,
    passed: bool,
    day: u32,
    last: u32,
    ready: Option<(u32, u32)>,
    moved: Option<(u32, u32)>,
) {
    let p = daily::linked_fold(dest_cycle, passed, day, last).unwrap();
    let dest = match p.dest {
        daily::DestPrep::Settle { first, last } => Some((first, last)),
        _ => None,
    };
    assert_eq!((dest, p.passed), (ready, moved), "chain-econ's linked_fold");
}

/// An own bucket's fold plan, from the receiving own bucket's next day.
pub fn own_fold(s: &State, to: &B32, next_day: u32, day: u32, ready: Option<(u32, u32)>, moved: Option<(u32, u32)>) {
    let b = s.bucket.get(&(*to, ZERO));
    let walk = (s.cursor.day != 0).then(|| daily::WalkAt {
        first: s.cursor.day,
        last: s.walk_end(),
        passed: s.settle_account.get(to).is_some_and(|sa| sa.0 < s.cursor.next),
    });
    let nd = daily::own_next_day(b.map(|b| b.cycle), walk, s.cursor.finished_day).unwrap();
    assert_eq!(nd, next_day, "chain-econ's own_next_day");
    let p = daily::own_fold(nd, day, b.map(|b| b.cycle)).unwrap();
    let dest = match p.dest {
        daily::DestPrep::Settle { first, last } => Some((first, last)),
        _ => None,
    };
    assert_eq!((dest, p.passed), (ready, moved), "chain-econ's own_fold");
}

/// An own bucket's unit in the settle's walk.
pub fn own_unit(a: &B32, to: &B32, buckets: u32, first: u32, last: u32, want: &str) {
    let got = match daily::own_unit(a, to, buckets, first, last).unwrap() {
        daily::OwnUnit::Fold { into } => {
            assert_eq!(into, *to);
            "fold"
        }
        daily::OwnUnit::Leave => "leave",
        daily::OwnUnit::Settle { first: f, last: l } => {
            assert_eq!((f, l), (first, last));
            "settle"
        }
        daily::OwnUnit::Idle => "idle",
    };
    assert_eq!(got, want, "chain-econ's own_unit");
}

/// A leaver's own Bucket record, written when it has none.
pub fn leave_record(own_cycle: Option<u32>, walk_first: u32, written: Option<u32>) {
    assert_eq!(daily::leave_record(own_cycle, walk_first).unwrap(), written, "chain-econ's leave_record");
}

/// How the unit at index 0 closes its account.
pub fn close_account(buckets: u32, own_record: bool, want: &str) {
    let got = match daily::close_account(buckets, own_record).unwrap() {
        daily::Close::Next => "next",
        daily::Close::Removed => "removed",
        daily::Close::OffRoster => "offRoster",
    };
    assert_eq!(got, want, "chain-econ's close_account");
}

fn walk(w: &OffWalk) -> daily::OffRosterWalk {
    daily::OffRosterWalk { count: w.count, next: w.next, left: w.left }
}

fn same_walk(src: &daily::OffRosterWalk, m: &OffWalk, at: &str) {
    assert_eq!((src.count, src.next, src.left), (m.count, m.next, m.left), "chain-econ's OffRosterWalk after {at}");
}

/// A removal from the off-roster list: its moves and the walk after.
pub fn off_remove(before: &OffWalk, i: u32, moves: &[(u32, u32)], after: &OffWalk) {
    let mut w = walk(before);
    let got = w.remove(i).unwrap();
    let mv: Vec<(u32, u32)> = got.moves.iter().flatten().map(|m| (m.from, m.to)).collect();
    assert_eq!(mv, moves, "chain-econ's OffRosterWalk::remove");
    assert_eq!(got.deleted, before.count - 1);
    same_walk(&w, after, "remove");
}

/// An account joins the off-roster list's end.
pub fn off_push(before: &OffWalk, after: &OffWalk) {
    let mut w = walk(before);
    assert_eq!(w.push().unwrap(), before.count);
    same_walk(&w, after, "push");
}

/// A walk's finish tops the best-effort walk up.
pub fn top_up(before: &OffWalk, days: u32, after: &OffWalk) {
    let mut w = walk(before);
    w.top_up(u16::try_from(days).unwrap()).unwrap();
    same_walk(&w, after, "top_up");
}

/// A best-effort unit's kind.
pub fn off_unit(a: &B32, on_list: bool, own_cycle: Option<u32>, fin: u32, to: &B32, want: (&str, u32, u32)) {
    let got = match daily::off_unit(a, on_list, own_cycle, fin, to).unwrap() {
        daily::OffUnit::Leave => ("leave", 0, 0),
        daily::OffUnit::Pass => ("pass", 0, 0),
        daily::OffUnit::Settle { first, last } => ("settle", first, last),
        daily::OffUnit::FoldOwn { day, into } => {
            assert_eq!(into, *to);
            ("fold", day, 0)
        }
    };
    assert_eq!(got, want, "chain-econ's off_unit");
}

/// 7.4's vestDust close.
pub fn dust_closes(u: u128, phi: u128, claimable: u128, closes: bool) {
    assert_eq!(daily::dust_closes(u, phi, claimable), closes, "chain-econ's dust_closes");
}

/// Whether a listing takes the account off the off-roster list: not while
/// a switch's deletion runs, which keeps its place (3.6).
pub fn listing_leaves(on: bool, switch: bool, leaves: bool) {
    assert_eq!(daily::listing_leaves_off_roster(on, switch), leaves, "chain-econ's listing_leaves_off_roster");
}
