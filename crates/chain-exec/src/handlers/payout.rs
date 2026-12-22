//! PAYOUT_SET (0x0902, CHAIN-SPEC 1.11): where an account's validation
//! income goes, for its own bucket (`validatorKeyId` zero) or one of its
//! validator keys.
//!
//! | Check, in order | On failure |
//! | --- | --- |
//! | A non-zero `validatorKeyId` is one of the account's keys | 0x2905, field 1 |
//! | For each ACCOUNT recipient, in order: not the account itself | 0x2904, field 2 and the item |
//! | ... ACTIVE or HELD (CHAIN-SPEC 5.7) | 0x100F, field 2 and the item |
//! | ... its default route, current or next, names no ACCOUNT that is this one | 0x2904, field 2 and the item |
//!
//! Step 5 has refused any signer but a wallet (0x020D), and step 6 the
//! list's shape: ascending by (kind, id), at most 32, each share at least
//! 1 and the shares summing to 10,000 unless the list is empty.
//!
//! The handler first moves a `next` due before the block's cycle day
//! (`nextFromDay` at most that day - 1) into `current`; a `next` due on the
//! day itself is replaced, since that day's settle reads the route as it
//! was. It then writes the body's list as `next`, from the cycle day + 1.
//! An empty list clears the route from then. opWork is 12,800 plus 8,000
//! per ACCOUNT recipient, each added before that recipient's checks.
//!
//! Assumption: an account's validator keys are those its authorization
//! names, which section 8 records and is not written yet. Until it is, no
//! key is any account's: `set` refuses every key route with 0x2905, and
//! `set_with` takes the account's keys from its caller.
//!
//! Step 9 (1.11, owner decision 22): a PAYOUT_SET whose record's `next` is
//! due while the settle of `nextFromDay - 1` has not finished, a settle
//! more than a day late, fails 0x020A, so a late settle never pays a route
//! promoted early. The settle's progress is SettleCursor's `finishedDay`
//! (7.5), which `late_settle` reads.

use chain_state::keys;
use chain_state::state::StateWrite;
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{B32, ZERO32};
use chain_tx::ops::{PayoutSet, RECIPIENT_PRINCIPAL};

use super::Cx;
use crate::error::{ExecError, Fail};
use crate::signer::Signer;
use crate::typed::{self, PayoutRoute, Principal};

/// Step 9's late-settle gate for a PAYOUT_SET of `account` in a block at
/// `time_ms` (1.11, owner decision 22): `lag_check` of the route the body
/// names, on the block's cycle day, with the settle's progress
/// SettleCursor's `finishedDay` (7.5). 0x020A while that route's `next` is
/// due and the settle of `nextFromDay - 1` is unfinished.
pub fn late_settle<V: chain_state::state::StateView + ?Sized>(
    view: &V,
    account: &B32,
    o: &PayoutSet,
    time_ms: u64,
) -> Result<(), Fail> {
    let day = u32::try_from(time_ms / crate::params::DAY_MS)
        .map_err(|_| Fail::Stop(ExecError::Invariant("a block past cycle day 2^32")))?;
    // The last cycle whose settle has finished, which SettleCursor holds
    // (1.11, 7.5).
    let settled = crate::awards::cursor(view)?.finished_day;
    lag_check(view, account, &o.validator_key_id, day, Some(settled)).map(|_| ())
}

/// The late-settle rule step 9 runs for a PAYOUT_SET of `account`'s route
/// for key `key`, in a block of cycle day `day` (1.11, owner decision 22,
/// as the reference's `payout_lag_check` has it): while the
/// route's `next` is due (`nextFromDay` set and at most `day - 1`), a
/// settle that still reads `current` must have finished, `settled` (the
/// last cycle whose settle has finished) at least `nextFromDay - 1`, else
/// 0x020A with no detail. `settled` `None`: no settle lags. Returns
/// whether `next` is due. Section 7 records the settle's progress; until
/// then `late_settle` admits every PAYOUT_SET.
pub fn lag_check<V: chain_state::state::StateView + ?Sized>(
    view: &V,
    account: &B32,
    key: &B32,
    day: u32,
    settled: Option<u32>,
) -> Result<bool, Fail> {
    let k = keys::payout_route(account, key);
    if !chain_state::records::exists(view, &k)? {
        return Ok(false);
    }
    let cur = typed::get::<PayoutRoute, _>(view, &k)?;
    let due = cur.next_from_day != 0 && u64::from(cur.next_from_day) < u64::from(day);
    if due && settled.is_some_and(|d| u64::from(d) + 1 < u64::from(cur.next_from_day)) {
        return Err(Fail::Rule(Reject::new(codes::PRINCIPAL_RECONCILING)));
    }
    Ok(due)
}

pub fn set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PayoutSet) -> Result<(), Fail> {
    set_with(s, cx, o, |_| Ok(false))
}

/// PAYOUT_SET, with `owns_key` saying whether a key is the account's.
pub fn set_with(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &PayoutSet,
    mut owns_key: impl FnMut(&B32) -> Result<bool, Fail>,
) -> Result<(), Fail> {
    if !matches!(cx.signer, Signer::Wallet { .. }) {
        return Err(Fail::Stop(ExecError::Invariant("a PAYOUT_SET by other than a wallet, which step 5 refuses")));
    }
    let p = cx.header.principal;
    let k = o.validator_key_id;
    if k != ZERO32 && !owns_key(&k)? {
        return Err(Fail::field(codes::PAYOUT_KEY_NOT_OWN, 1));
    }
    for (i, r) in o.recipients.iter().enumerate().filter(|(_, r)| r.kind == RECIPIENT_PRINCIPAL) {
        // 5.4: each ACCOUNT recipient's 8,000 RU before its checks.
        cx.meter.add(crate::work::PAYOUT_PER_ACCOUNT)?;
        let item = |code| Fail::Rule(Reject::field(code, 2, i as u32 + 1));
        if r.id == p {
            return Err(item(codes::PAYOUT_CYCLE));
        }
        if !typed::get::<Principal, _>(&*s, &keys::principal(&r.id))?.counts_as_active() {
            return Err(item(codes::TARGET_INACTIVE));
        }
        let back = typed::get::<PayoutRoute, _>(&*s, &keys::payout_route(&r.id, &ZERO32))?;
        if back.current.iter().chain(&back.next).any(|x| x.kind == RECIPIENT_PRINCIPAL && x.id == p) {
            return Err(item(codes::PAYOUT_CYCLE));
        }
    }
    let day = cx.block.cycle_day().ok_or(ExecError::Invariant("a cycle day past uint32"))?;
    let key = keys::payout_route(&p, &k);
    let mut route = typed::get::<PayoutRoute, _>(&*s, &key)?;
    if route.next_from_day != 0 && route.next_from_day < day {
        route.current = core::mem::take(&mut route.next);
    }
    route.next = o.recipients.clone();
    route.next_from_day = day.checked_add(1).ok_or(ExecError::Invariant("a cycle day past uint32"))?;
    typed::put(s, &key, &route)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;
    use crate::params::{Block, Params, DAY_MS};
    use chain_state::state::StateView;
    use chain_state::{records, Overlay, State};
    use chain_tx::hash::address_word;
    use chain_tx::header::TxHeader;
    use chain_tx::ops::{PayoutRecipient, RECIPIENT_ADDRESS};

    const Q: B32 = [0xb2; 32];
    const R: B32 = [0xb3; 32];
    const KEY_K: B32 = [0x4b; 32];

    fn world() -> State {
        let mut s = state();
        for (id, status) in [(Q, 1), (R, 1), ([0xb4; 32], 4), ([0xb5; 32], 2), ([0xb6; 32], 3)] {
            typed::put(&mut s, &keys::principal(&id), &Principal { kind: 1, status, ..Principal::default() }).unwrap();
        }
        s
    }

    fn account(id: B32, bps: u16) -> PayoutRecipient {
        PayoutRecipient { kind: RECIPIENT_PRINCIPAL, id, bps }
    }

    fn address(b: u8, bps: u16) -> PayoutRecipient {
        PayoutRecipient { kind: RECIPIENT_ADDRESS, id: address_word(&[b; 20]), bps }
    }

    fn body(key: B32, recipients: Vec<PayoutRecipient>) -> PayoutSet {
        PayoutSet { validator_key_id: key, recipients }
    }

    /// The day `BLOCK` is in, and a block on another day.
    fn day() -> u32 {
        BLOCK.cycle_day().unwrap()
    }

    fn on_day(d: u32) -> Block {
        Block { height: BLOCK.height, time_ms: u64::from(d) * DAY_MS + 5 }
    }

    fn go_at(s: &mut dyn StateWrite, who: B32, block: &Block, o: &PayoutSet) -> Result<(), Fail> {
        let h = TxHeader { principal: who, ..wallet_header() };
        let (w, p) = (wallet(), Params::with_later_ops());
        let c = Cx { block, ..cx(&h, &w, &p) };
        set_with(s, &c, o, |k| Ok(who == P && *k == KEY_K))
    }

    fn go(s: &mut dyn StateWrite, who: B32, o: &PayoutSet) -> Result<(), Fail> {
        go_at(s, who, &BLOCK, o)
    }

    fn route<V: StateView>(v: &V, who: &B32, key: &B32) -> PayoutRoute {
        typed::get::<PayoutRoute, _>(v, &keys::payout_route(who, key)).unwrap()
    }

    #[test]
    fn no_settle_is_late_before_section_7() {
        // 1.11, owner decision 22: step 9 refuses a PAYOUT_SET over a due
        // next while the settle of nextFromDay - 1 is unfinished. Section 7
        // records the settle's progress; until then no settle runs and none
        // is late, so the gate admits even a route whose next is long due.
        let mut s = state();
        let due = PayoutRoute { current: vec![], next: vec![], next_from_day: 1 };
        typed::put(&mut s, &keys::payout_route(&P, &ZERO32), &due).unwrap();
        let body = PayoutSet { validator_key_id: ZERO32, recipients: vec![] };
        assert_eq!(late_settle(&s, &P, &body, 100 * crate::params::DAY_MS), Ok(()));
        // It reads the route the body names: on a witness without it, the
        // block stops.
        let none = s.witness(&Default::default());
        assert!(matches!(late_settle(&none, &P, &body, 100 * crate::params::DAY_MS), Err(Fail::Stop(_))));
    }

    #[test]
    fn a_route_waits_from_the_next_day() {
        let s = world();
        let mut o = Overlay::new(&s);
        let rs = vec![account(Q, 3_000), address(1, 7_000)];
        go(&mut o, P, &body(ZERO32, rs.clone())).unwrap();
        assert_eq!(route(&o, &P, &ZERO32), PayoutRoute { current: vec![], next: rs, next_from_day: day() + 1 });
        // A key's route is its own record.
        go(&mut o, P, &body(KEY_K, vec![address(2, 10_000)])).unwrap();
        assert_eq!(route(&o, &P, &KEY_K).next, vec![address(2, 10_000)]);
    }

    #[test]
    fn a_due_route_is_promoted_and_one_due_today_replaced() {
        let s = world();
        let mut o = Overlay::new(&s);
        let d = day();
        go_at(&mut o, P, &on_day(d), &body(ZERO32, vec![address(1, 10_000)])).unwrap();
        // On d + 1 the route waiting from d + 1 is due that day: replaced.
        go_at(&mut o, P, &on_day(d + 1), &body(ZERO32, vec![address(2, 10_000)])).unwrap();
        assert_eq!(
            route(&o, &P, &ZERO32),
            PayoutRoute { current: vec![], next: vec![address(2, 10_000)], next_from_day: d + 2 }
        );
        // On d + 5 the route due from d + 2 moves into current first.
        go_at(&mut o, P, &on_day(d + 5), &body(ZERO32, vec![address(3, 10_000)])).unwrap();
        assert_eq!(
            route(&o, &P, &ZERO32),
            PayoutRoute { current: vec![address(2, 10_000)], next: vec![address(3, 10_000)], next_from_day: d + 6 }
        );
    }

    #[test]
    fn an_empty_list_clears_the_route_from_the_next_day() {
        let s = world();
        let mut o = Overlay::new(&s);
        let d = day();
        go_at(&mut o, P, &on_day(d), &body(ZERO32, vec![address(1, 10_000)])).unwrap();
        go_at(&mut o, P, &on_day(d + 3), &body(ZERO32, vec![])).unwrap();
        assert_eq!(
            route(&o, &P, &ZERO32),
            PayoutRoute { current: vec![address(1, 10_000)], next: vec![], next_from_day: d + 4 }
        );
        // On d + 6 the empty route, due from d + 4, moves into current.
        go_at(&mut o, P, &on_day(d + 6), &body(ZERO32, vec![])).unwrap();
        assert_eq!(route(&o, &P, &ZERO32), PayoutRoute { current: vec![], next: vec![], next_from_day: d + 7 });
        // An empty route set over no record leaves only nextFromDay.
        let mut o = Overlay::new(&s);
        go(&mut o, Q, &body(ZERO32, vec![])).unwrap();
        assert!(records::exists(&o, &keys::payout_route(&Q, &ZERO32)).unwrap());
    }

    #[test]
    fn a_key_that_is_not_the_accounts() {
        let s = world();
        let mut o = Overlay::new(&s);
        let r = go(&mut o, P, &body([0x4c; 32], vec![]));
        assert_eq!(r, Err(Fail::field(codes::PAYOUT_KEY_NOT_OWN, 1)));
        // Before the recipients: a key not P's and P itself named.
        let r = go(&mut o, P, &body([0x4c; 32], vec![account(P, 10_000)]));
        assert_eq!(r, Err(Fail::field(codes::PAYOUT_KEY_NOT_OWN, 1)));
        // Until section 8, `set` owns no key.
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let r = set(&mut o, &cx(&h, &w, &p), &body(KEY_K, vec![]));
        assert_eq!(r, Err(Fail::field(codes::PAYOUT_KEY_NOT_OWN, 1)));
        assert!(o.diff().is_empty());
        assert_eq!(set(&mut o, &cx(&h, &w, &p), &body(ZERO32, vec![])), Ok(()));
    }

    #[test]
    fn account_recipients_are_checked_in_order() {
        let s = world();
        let mut o = Overlay::new(&s);
        let item = |code, i| Err(Fail::Rule(Reject::field(code, 2, i)));
        // Itself.
        assert_eq!(go(&mut o, P, &body(ZERO32, vec![account(P, 10_000)])), item(codes::PAYOUT_CYCLE, 1));
        // CHAIN-SPEC 5.7: a HELD account counts as ACTIVE; a MERGING one
        // does not.
        assert!(go(&mut Overlay::new(&s), P, &body(ZERO32, vec![account([0xb5; 32], 10_000)])).is_ok());
        assert_eq!(go(&mut o, P, &body(ZERO32, vec![account([0xb6; 32], 10_000)])), item(codes::TARGET_INACTIVE, 1));
        // Not ACTIVE (MERGED), and absent.
        let closed = vec![address(1, 5_000), account([0xb4; 32], 5_000)];
        assert_eq!(go(&mut o, P, &body(ZERO32, closed)), Err(Fail::Rule(Reject::field(codes::TARGET_INACTIVE, 2, 2))));
        assert_eq!(go(&mut o, P, &body(ZERO32, vec![account([0xee; 32], 10_000)])), item(codes::TARGET_INACTIVE, 1));
        // The first fault decides: Q is fine, the second CLOSED, the third
        // absent.
        let rs = vec![account(Q, 1), account([0xb4; 32], 1), account([0xee; 32], 9_998)];
        assert_eq!(go(&mut o, P, &body(ZERO32, rs)), item(codes::TARGET_INACTIVE, 2));
        let rs = vec![account(P, 1), account([0xee; 32], 9_999)];
        assert_eq!(go(&mut o, P, &body(ZERO32, rs)), item(codes::PAYOUT_CYCLE, 1));
        assert!(o.diff().is_empty());
    }

    #[test]
    fn a_route_back_to_the_account_is_a_cycle() {
        let s = world();
        let mut o = Overlay::new(&s);
        // Q's waiting default route names P.
        go(&mut o, Q, &body(ZERO32, vec![account(P, 5_000), address(1, 5_000)])).unwrap();
        let r = go(&mut o, P, &body(ZERO32, vec![account(Q, 10_000)]));
        assert_eq!(r, Err(Fail::Rule(Reject::field(codes::PAYOUT_CYCLE, 2, 1))));
        // A key route of P is checked against Q's default route too.
        let r = go(&mut o, P, &body(KEY_K, vec![account(Q, 10_000)]));
        assert_eq!(r, Err(Fail::Rule(Reject::field(codes::PAYOUT_CYCLE, 2, 1))));
        // R's default route doesn't name P: fine.
        go(&mut o, P, &body(ZERO32, vec![account(R, 10_000)])).unwrap();
        // Q's check reads only P's default route, so a key route of P
        // naming Q doesn't stop Q naming P: a cycle a later change makes.
        let mut o = Overlay::new(&s);
        go(&mut o, P, &body(KEY_K, vec![account(Q, 10_000)])).unwrap();
        go(&mut o, Q, &body(ZERO32, vec![account(P, 10_000)])).unwrap();
    }

    #[test]
    fn a_refusal_leaves_a_due_route_waiting() {
        // A refused PAYOUT_SET changes nothing, its promotion included
        // (CHAIN-SPEC 1.11): the checks run before any write.
        let s = world();
        let mut o = Overlay::new(&s);
        let d = day();
        go_at(&mut o, P, &on_day(d), &body(ZERO32, vec![address(1, 10_000)])).unwrap();
        let before = o.diff().clone();
        let r = go_at(&mut o, P, &on_day(d + 3), &body(ZERO32, vec![account(P, 10_000)]));
        assert!(r.is_err());
        assert_eq!(o.diff(), &before);
    }

    #[test]
    fn its_work_counts_account_recipients() {
        let op = chain_tx::ops::Op::PayoutSet(body(ZERO32, vec![account(Q, 1), account(R, 1), address(1, 9_998)]));
        // 8,000 per ACCOUNT recipient (5.4).
        assert_eq!(crate::work::admission_op_work(&op, &crate::Params::with_later_ops()), Some(12_800 + 2 * 8_000));
    }

    #[test]
    fn signers_but_a_wallet_stop_the_block() {
        let s = world();
        let mut o = Overlay::new(&s);
        let (h, k, p) = (session_header(), session(live_grant()), Params::with_later_ops());
        assert!(matches!(set(&mut o, &cx(&h, &k, &p), &body(ZERO32, vec![])), Err(Fail::Stop(_))));
    }
}
