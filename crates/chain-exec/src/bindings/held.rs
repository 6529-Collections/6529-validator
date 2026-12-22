//! HELD (CHAIN-SPEC 5.7): step 9's identity checks, IDENTITY_KEEP,
//! IDENTITY_LEAVE and KEEP_DUE.
//!
//! **Step 9**, for a transaction of principal p, in 5.7's one order
//! (draft A, draft B's step9Order); `signer::identity_checks` runs part 1
//! ahead of chain-tx's signer checks and tip rule:
//! 1. the identity checks: p MERGED fails 0x210C, p MERGING 0x020A
//!    (`gate`); a mark of the pass under way 0x020A; then PAYOUT_SET's
//!    late settle, 0x020A (`gate_late`); p HELD 0x2109 for any
//!    operation but KEEP and LEAVE; KEEP's and LEAVE's own checks
//!    (`keep_leave`): p not HELD fails 0x2109, and a KEEP from a wallet not
//!    in Hold's `seniors`, or one that already has a Keep record, or while
//!    `contested` is 1, fails 0x210B;
//! 2. signer resolution (`signer`, chain-tx's `check_signers`): the
//!    binding check (0x0205), a policy's signers (0x0205, 0x0212, 0x010F);
//! 3. the tip rule (0x0213), KEEP and LEAVE carrying none;
//! 4. the nonce; the claim's items; then fee coverage (KEEP and LEAVE
//!    that p's balance cannot cover pass with no fee, `payer`), the fee
//!    allowance and the work bound.
//!
//! IDENTITY_CREATE fails 0x020A at step 9 while the binding step lags
//! (`create_gate`). Each of these refusals is free and carries no detail.
//!
//! **IDENTITY_KEEP** writes `Keep[(p, wallet)]`; the first KEEP of a round
//! sets `keepEndsMs` = block time + `keepWaitMs` and queues KEEP_DUE at
//! that time, for 5,000 RU more. **IDENTITY_LEAVE** unbinds the wallet,
//! deletes its Keep record, writes `Left[(p, wallet)]` = the block's day,
//! and moves the anchor if it left.
//!
//! **KEEP_DUE** acts only on a HELD p whose `keepEndsMs` is the item's
//! `dueTime`. While the step lags it waits a day. Otherwise it counts, for
//! each cluster of the current day, the KEEP-sending wallets of `seniors`
//! still bound to p in it; a cluster qualifies at half of `seniorAtHold`
//! or more. One qualifying cluster is the target set (the rule's effects 1
//! to 4, no merge), and p's mark of the pass under way is cleared; two
//! make the hold `contested`; none ends the round. Either way but the
//! first, the Keep records go and `keepEndsMs` is 0.

use chain_state::keys;
use chain_state::queue::{self, Item, KEEP_DUE};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{address_word, B32};
use chain_tx::ops::code;

use super::{bound_wallets, fix_anchor, rule, step, unbind, Cluster, Day, Detail, KeepDue, Note};
use crate::error::{ExecError, Fail};
use crate::handlers::Cx;
use crate::money;
use crate::params::{Env, DAY_MS};
use crate::signer::Signer;
use crate::tdh;
use crate::typed::{self, BindingScan, Hold, Left, Principal};
use crate::work;

/// Step 9's checks 1 to 3 for a transaction of principal p with operation
/// `op_type`, for an operation with no 0x020A of its own.
pub fn gate<V: StateView + ?Sized>(view: &V, pr: &Principal, op_type: u16) -> Result<(), Fail> {
    gate_late(view, pr, op_type, &|| Ok(()))
}

/// `gate` with `late`, the operation's own 0x020A (PAYOUT_SET's late
/// settle), in its place in 5.7's identity checks: MERGED
/// (0x210C), MERGING (0x020A), a mark of the pass under way (0x020A),
/// then `late`, then HELD (0x2109).
pub fn gate_late<V: StateView + ?Sized>(
    view: &V,
    pr: &Principal,
    op_type: u16,
    late: &dyn Fn() -> Result<(), Fail>,
) -> Result<(), Fail> {
    match pr.status {
        Principal::MERGED => return Err(Fail::Rule(Reject::new(codes::MERGED))),
        Principal::MERGING => return Err(Fail::Rule(Reject::new(codes::PRINCIPAL_RECONCILING))),
        _ => {}
    }
    if step::marked(view, pr)? {
        return Err(Fail::Rule(Reject::new(codes::PRINCIPAL_RECONCILING)));
    }
    late()?;
    if pr.status == Principal::HELD && !is_keep_or_leave(op_type) {
        return Err(Fail::Rule(Reject::new(codes::IDENTITY_HELD)));
    }
    Ok(())
}

fn is_keep_or_leave(op_type: u16) -> bool {
    op_type == code::IDENTITY_KEEP || op_type == code::IDENTITY_LEAVE
}

/// Step 9's check 4, before signer resolution: KEEP's and LEAVE's own
/// checks, for wallet `w` signing for p.
pub fn keep_leave<V: StateView + ?Sized>(
    view: &V,
    p: &B32,
    pr: &Principal,
    op_type: u16,
    w: &[u8; 20],
) -> Result<(), Fail> {
    if !is_keep_or_leave(op_type) {
        return Ok(());
    }
    if pr.status != Principal::HELD {
        return Err(Fail::Rule(Reject::new(codes::IDENTITY_HELD)));
    }
    if op_type == code::IDENTITY_KEEP {
        let hold = typed::get_present::<Hold, _>(view, &keys::hold(p), "a HELD principal with no Hold")?;
        if !hold.seniors.contains(w) || hold.contested != 0 || records::exists(view, &keys::keep(p, w))? {
            return Err(Fail::Rule(Reject::new(codes::KEEP_CLOSED)));
        }
    }
    Ok(())
}

/// IDENTITY_CREATE at step 9: refused while the binding step lags, so a
/// new identity never binds by a day newer than a pass still to run.
pub fn create_gate<V: StateView + ?Sized>(view: &V, activation_day: u32) -> Result<(), Fail> {
    if step::lags(view, activation_day)? {
        return Err(Fail::Rule(Reject::new(codes::PRINCIPAL_RECONCILING)));
    }
    Ok(())
}

/// Who pays a transaction's fee (section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payer {
    Principal,
    /// KEEP and LEAVE that p's balance cannot cover pass with no fee: each
    /// wallet sends at most one KEEP per round and one LEAVE.
    None,
}

/// The payer of a transaction of principal p whose `worst` is `fee_due`
/// (6.3): a KEEP or LEAVE that p's balance cannot cover is due no fee.
/// `fees::cover` applies the rule through chain-econ's `Fee::due`; this
/// reads it alone, for the split vectors' `payer`. p's balance in the
/// currency `cur`.
pub fn payer<V: StateView + ?Sized>(
    view: &V,
    p: &B32,
    op_type: u16,
    fee_due: u128,
    cur: &B32,
) -> Result<Payer, ExecError> {
    if !is_keep_or_leave(op_type) {
        return Ok(Payer::Principal);
    }
    let have = money::balance(view, keys::HolderKind::Principal, p, cur)?;
    Ok(if have >= fee_due { Payer::Principal } else { Payer::None })
}

fn wallet_of(cx: &Cx<'_>, what: &'static str) -> Result<[u8; 20], Fail> {
    match cx.signer {
        Signer::Wallet { address } => Ok(*address),
        _ => Err(Fail::Stop(ExecError::Invariant(what))),
    }
}

/// KEEP_DUE for principal p, due at `due_ms`.
pub fn keep_due_item(p: &B32, due_ms: u64) -> Item {
    Item { kind: KEEP_DUE, due_time: due_ms, object_ref: *p, data: Vec::new() }
}

/// 5.7 (draft C, draft B): KEEP_DUE unbinds a wallet p's policy in force
/// or a pending change not yet due names, which changes the policy (1.9),
/// only when the KEEP senders it counted for the target set, taken as
/// signers, meet the POLICY rule of the policy in force at the block's
/// time, evaluated as it stands, not by the minimal-set rule. True when no such wallet would be unbound: a stolen
/// key's KEEP cannot shed the wallets that guard p's policy.
fn policy_allows_keep(
    s: &dyn StateWrite,
    p: &B32,
    bound: &[[u8; 20]],
    target: &[[u8; 20]],
    senders: &[[u8; 20]],
    now: u64,
) -> Result<bool, ExecError> {
    // p's record through `policy::record`, as every reader of an identity's
    // own policy: a wallet's own rules there stop it, never read as none.
    // The stop can't be reached, and KEEP_DUE can't refuse: it is a queue
    // item (a system step, `items::run_item_at`), and p is the HELD identity
    // IDENTITY_KEEP checked; no Principal sits at an address word.
    let Some(rec) = crate::policy::record(s, p)? else { return Ok(true) };
    // The record at the block's time: a due change is the policy
    // in force, and a wallet only the policy it replaced names is not
    // named.
    let rec = crate::policy::settled(rec, now)?;
    let named = |w: &[u8; 20]| {
        let id = address_word(w);
        rec.policy.members.iter().chain(rec.pending.iter().flat_map(|c| c.policy.members.iter())).any(|m| m.id == id)
    };
    if !bound.iter().any(|w| !target.contains(w) && named(w)) {
        return Ok(true);
    }
    let signed =
        senders.iter().filter_map(|w| rec.policy.member_index(w)).filter(|&i| i < 16).fold(0u16, |acc, i| acc | 1 << i);
    Ok(rec
        .policy
        .rule(chain_tx::shared::class::POLICY)
        .is_some_and(|r| chain_tx::shared::evaluate(r.nodes, signed, None)))
}

/// IDENTITY_KEEP (0x010D). It adds 5,000 RU when it starts a round.
pub fn keep(s: &mut dyn StateWrite, cx: &Cx<'_>) -> Result<(), Fail> {
    let w = wallet_of(cx, "an IDENTITY_KEEP signed by other than a wallet")?;
    let p = cx.header.principal;
    records::write(s, &keys::keep(&p, &w), vec![])?;
    let hk = keys::hold(&p);
    let hold = typed::get::<Hold, _>(&*s, &hk)?;
    if hold.keep_ends_ms != 0 {
        return Ok(());
    }
    cx.meter.add(work::KEEP_STARTS_ROUND)?;
    let now = cx.block.time_ms;
    let due = now.checked_add(cx.params.keep_wait_ms).ok_or(ExecError::Invariant("a KEEP round past 2^64 ms"))?;
    typed::put(s, &hk, &Hold { keep_ends_ms: due, ..hold })?;
    queue::add(s, queue::EXPIRY, now, keep_due_item(&p, due))?;
    Ok(())
}

/// IDENTITY_LEAVE (0x010E).
pub fn leave(s: &mut dyn StateWrite, cx: &Cx<'_>) -> Result<(), Fail> {
    let w = wallet_of(cx, "an IDENTITY_LEAVE signed by other than a wallet")?;
    let p = cx.header.principal;
    // From rule version 11, a principal whose key holds a wallet's own
    // rules is refused (0x0209) before the unbinding rule reads it; below
    // it that read stops, as before. Neither is reached.
    crate::policy::refuse_wallet_rules(&*s, crate::policy::fail_closed_only(&cx.params.rules), &p)?;
    records::remove(s, &keys::keep(&p, &w))?;
    unbind(s, &p, &w, cx.block.time_ms, cx.tdh)?;
    cx.meter.add(chain_tx::work::INCIDENT_MOVE)?;
    let day = u32::try_from(cx.block.time_ms / DAY_MS).map_err(|_| ExecError::Invariant("a day past 2^32"))?;
    typed::put(s, &keys::left(&p, &w), &Left { day })?;
    fix_anchor(s, &p)?;
    Ok(())
}

/// KEEP_DUE's work: 5,000 plus 10,000 for each of the 16 wallets a
/// principal can hold, 165,000 RU whatever `maxWalletsPerIdentity` is in
/// force (draft D, 5.4), the most its reads and writes can take.
pub fn keep_due_work() -> u64 {
    5_000 + 10_000 * crate::work::MAX_WALLETS_CEILING
}

/// KEEP_DUE's effect (5.7), at the block `env` gives.
pub fn keep_due(
    s: &mut dyn StateWrite,
    it: &Item,
    env: &Env<'_>,
    notes: &mut Vec<Note>,
    detail: Detail,
) -> Result<(), ExecError> {
    let p = it.object_ref;
    let hk = keys::hold(&p);
    let pr = typed::get::<Principal, _>(&*s, &keys::principal(&p))?;
    let has_hold = records::exists(&*s, &hk)?;
    let hold = typed::get::<Hold, _>(&*s, &hk)?;
    let note = |day, outcome| Note::KeepDue { principal: p, day, outcome };
    if pr.status != Principal::HELD || !has_hold || hold.keep_ends_ms != it.due_time {
        notes.push(note(0, KeepDue::Nothing));
        return Ok(());
    }
    let params = env.params;
    let now = env.block.time_ms;
    if step::lags(&*s, params.activation_day)? {
        let later = it.due_time.checked_add(DAY_MS).ok_or(ExecError::Invariant("a KEEP round past 2^64 ms"))?;
        typed::put(s, &hk, &Hold { keep_ends_ms: later, ..hold })?;
        queue::add(s, queue::EXPIRY, now, keep_due_item(&p, later))?;
        notes.push(note(0, KeepDue::WaitsADay));
        return Ok(());
    }
    let lists = tdh::current_day(&*s)?.ok_or(ExecError::Invariant("a KEEP_DUE with no TDH day"))?;
    let day = Day { inputs: env.tdh, lists };
    let ws = bound_wallets(&*s, &p)?;
    let mut counts: Vec<(Cluster, u64)> = Vec::new();
    // The KEEP senders counted, with their clusters.
    let mut keepers: Vec<([u8; 20], Cluster)> = Vec::new();
    for w in &ws {
        if !hold.seniors.contains(w) || !records::exists(&*s, &keys::keep(&p, w))? {
            continue;
        }
        let k = day.key(w)?;
        keepers.push((*w, k));
        match counts.iter_mut().find(|(c, _)| *c == k) {
            Some((_, n)) => *n += 1,
            None => counts.push((k, 1)),
        }
    }
    let qualifying: Vec<Cluster> =
        counts.iter().filter(|(_, c)| 2 * c >= u64::from(hold.senior_at_hold)).map(|(k, _)| *k).collect();
    // Each counted cluster's members, for the vectors' notes only: 5.7
    // reads the qualifying cluster's alone.
    let mut shown = Vec::new();
    if detail == Detail::Full {
        for (k, c) in &counts {
            shown.push((day.members(k)?, *c));
        }
        shown.sort();
    }
    let mut refused = None;
    if let [k] = qualifying.as_slice() {
        let members = day.members(k)?;
        let senders: Vec<[u8; 20]> = keepers.iter().filter(|(_, c)| c == k).map(|(w, _)| *w).collect();
        if policy_allows_keep(&*s, &p, &ws, &members, &senders, now)? {
            let scan = typed::get::<BindingScan, _>(&*s, &keys::binding_scan())?;
            if scan.scan_day != 0 && pr.reconcile_day == scan.scan_day {
                typed::put(s, &keys::principal(&p), &Principal { reconcile_day: 0, ..pr })?;
            }
            let rule::Applied { unbound, bound, .. } = rule::apply_target(s, &p, &members, &day, params, env.block)?;
            notes.push(note(day.n(), KeepDue::Kept { counts: shown, target: members, unbound, bound }));
            return Ok(());
        }
        refused = Some(members);
    }
    for w in &ws {
        records::remove(s, &keys::keep(&p, w))?;
    }
    let outcome = if let Some(target) = refused {
        typed::put(s, &hk, &Hold { keep_ends_ms: 0, ..hold })?;
        KeepDue::PolicyNotMet { counts: shown, target }
    } else if qualifying.len() == 2 {
        typed::put(s, &hk, &Hold { contested: 1, keep_ends_ms: 0, ..hold })?;
        KeepDue::Contested { counts: shown }
    } else {
        typed::put(s, &hk, &Hold { keep_ends_ms: 0, ..hold })?;
        KeepDue::NoneQualifies { counts: shown }
    };
    notes.push(note(day.n(), outcome));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::params::{Block, Params};
    use chain_state::{Overlay, State};

    /// An IDENTITY_LEAVE by a principal at an address account whose key
    /// holds its wallet's own rules: from rule version 11 (`fail_closed`)
    /// refused 0x0209 naming header field 2 before the unbinding rule reads
    /// the key; below it that read stops, as before. No Principal sits at
    /// an address word, so neither is reached.
    #[test]
    fn a_leave_for_an_address_account_with_a_wallets_rules_is_refused_from_rule_version_11() {
        use crate::wallet::{self, WalletRecord};
        use chain_tx::hash::address_word;
        use chain_tx::shared::{PolicyMember, PolicyNode};
        use chain_tx::wallet_rules::WalletPolicy;
        let x = [0x5d; 20];
        let pa = address_word(&x);
        let mut s = State::new();
        let pr = Principal { kind: 1, status: 1, anchor: ADDR, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&pa), &pr).unwrap();
        crate::membership::bind(&mut s, &pa, &ADDR, crate::typed::AddressBinding::ANCHOR, 0, 1, false).unwrap();
        crate::membership::bind(&mut s, &pa, &[0x02; 20], crate::membership::VIA_JOINED, 0, 1, false).unwrap();
        let one = || vec![PolicyNode::new(1, vec![], vec![0])];
        let wp = WalletPolicy::from_rules(
            vec![PolicyMember { kind: 1, id: address_word(&[0x03; 20]) }],
            vec![(1, one()), (2, one())],
            0,
            7,
        );
        wallet::put(&mut s, &x, &WalletRecord::first(wp), false).unwrap();
        let ten = Params::with_later_ops();
        let eleven = Params::new(ten.rules.clone().with_fail_closed());
        let run = |p: &Params| {
            let h = chain_tx::header::TxHeader {
                principal: pa,
                key_type: 1,
                key_id: address_word(&ADDR),
                ..Default::default()
            };
            let signer = crate::signer::Signer::Wallet { address: ADDR };
            let mut o = Overlay::new(&s);
            leave(&mut o, &cx(&h, &signer, p))
        };
        let r = run(&ten);
        assert!(matches!(r, Err(Fail::Stop(_))), "below rule version 11, as before: {r:?}");
        assert_eq!(run(&eleven), Err(Fail::Rule(Reject::header(codes::PRINCIPAL_INACTIVE, 2))));
    }

    fn held_state() -> State {
        let mut s = state();
        // ADDR's BOUND_ADDRESS number, as `bind` assigns it.
        let w = chain_tx::hash::address_word(&ADDR);
        crate::numbers::assign(&mut s, crate::numbers::kind::BOUND_ADDRESS, &P, &w, 1).unwrap();
        let pr = Principal { status: Principal::HELD, ..principal() };
        typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
        typed::put(&mut s, &keys::hold(&P), &Hold { senior_at_hold: 1, seniors: vec![ADDR], ..Hold::default() })
            .unwrap();
        s
    }

    #[test]
    fn a_keep_for_a_held_principal_with_no_hold_stops() {
        // A HELD principal has its Hold: one missing is a broken
        // invariant, never a Hold of zeros that would refuse the KEEP.
        let mut s = held_state();
        records::remove(&mut s, &keys::hold(&P)).unwrap();
        let pr = typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap();
        let got = keep_leave(&s, &P, &pr, code::IDENTITY_KEEP, &ADDR);
        assert_eq!(got, Err(Fail::Stop(ExecError::Invariant("a HELD principal with no Hold"))));
    }

    #[test]
    fn the_first_keep_of_a_round_starts_it_for_5000_more() {
        let s = held_state();
        let (h, w, p, m) = (wallet_header(), wallet(), Params::with_later_ops(), crate::meter::Meter::unlimited());
        let c = Cx { meter: &m, ..cx(&h, &w, &p) };
        let mut o = Overlay::new(&s);
        assert_eq!(keep(&mut o, &c), Ok(()));
        assert_eq!(m.op_work(), 5_000);
        let due = BLOCK.time_ms + p.keep_wait_ms;
        assert_eq!(typed::get::<Hold, _>(&o, &keys::hold(&P)).unwrap().keep_ends_ms, due);
        assert!(records::exists(&o, &keys::keep(&P, &ADDR)).unwrap());
        let head = queue::head(&o, queue::EXPIRY).unwrap();
        assert_eq!(head.pending, 1);
        let item = queue::item(&o, queue::EXPIRY, due / DAY_MS, 0).unwrap();
        assert_eq!(item, keep_due_item(&P, due));
        // A later KEEP of the same round changes no time and costs no more.
        let other = [0xa2; 20];
        let w2 = Signer::Wallet { address: other };
        let c2 = Cx { signer: &w2, ..c };
        assert_eq!(keep(&mut o, &c2), Ok(()));
        assert_eq!(m.op_work(), 5_000, "no more");
        assert_eq!(typed::get::<Hold, _>(&o, &keys::hold(&P)).unwrap().keep_ends_ms, due);
        assert_eq!(queue::head(&o, queue::EXPIRY).unwrap().pending, 1);
    }

    #[test]
    fn a_leave_unbinds_and_leaves_a_left_record_of_its_day() {
        let mut s = held_state();
        records::write(&mut s, &keys::keep(&P, &ADDR), vec![]).unwrap();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        leave(&mut o, &cx(&h, &w, &p)).unwrap();
        assert!(!records::exists(&o, &keys::address_binding(&ADDR)).unwrap());
        assert!(!records::exists(&o, &keys::keep(&P, &ADDR)).unwrap());
        let left = typed::get::<Left, _>(&o, &keys::left(&P, &ADDR)).unwrap();
        assert_eq!(u64::from(left.day), BLOCK.time_ms / DAY_MS);
        assert_eq!(typed::get::<Principal, _>(&o, &keys::principal(&P)).unwrap().wallets, 0);
    }

    #[test]
    fn keep_due_needs_its_block_and_costs_its_most() {
        let s = held_state();
        // Due at 5, where the round ends at 0: not this round's.
        let it = keep_due_item(&P, 5);
        let mut o = Overlay::new(&s);
        assert!(matches!(
            crate::items::run_item(&mut o, &it, 10, &chain_tx::ids::asset_fake6529()),
            Err(ExecError::Invariant(_))
        ));
        // draft D: 165,000 whatever maxWalletsPerIdentity is in force.
        assert_eq!(crate::items::item_cost(&it), 165_000);
        // Through the queue, with the block: an item whose round has moved
        // on does nothing.
        queue::add(&mut o, queue::EXPIRY, 0, it).unwrap();
        let env = Env { block: Block { height: 2, time_ms: DAY_MS }, ..env() };
        let r = crate::items::run_queue(&mut o, &env, 16, 250_000).unwrap();
        assert_eq!((r.ran.len(), r.work), (1, 165_000));
        assert_eq!(typed::get::<Principal, _>(&o, &keys::principal(&P)).unwrap().status, Principal::HELD);
    }

    /// `inputs` with each cluster read counted.
    struct Clusters<'a> {
        inner: &'a crate::tdh::HeldLists,
        reads: std::cell::Cell<u64>,
    }

    impl crate::tdh::TdhInputs for Clusters<'_> {
        fn leaf(&self, d: &crate::tdh::DayLists, a: &[u8; 20]) -> Result<Option<crate::tdh::TdhLeaf>, ExecError> {
            self.inner.leaf(d, a)
        }
        fn cluster(&self, d: &crate::tdh::DayLists, cid: &B32) -> Result<Vec<crate::tdh::TdhLeaf>, ExecError> {
            self.reads.set(self.reads.get() + 1);
            self.inner.cluster(d, cid)
        }
        fn change(&self, d: &crate::tdh::DayLists, i: u32) -> Result<[u8; 20], ExecError> {
            self.inner.change(d, i)
        }
        fn paired(&self, d: &crate::tdh::DayLists, x: &[u8; 20], y: &[u8; 20]) -> Result<bool, ExecError> {
            self.inner.paired(d, x, y)
        }
        fn actor(&self, d: &crate::tdh::DayLists, w: &[u8; 20]) -> Result<Option<crate::tdh::Actor>, ExecError> {
            self.inner.actor(d, w)
        }
        fn leaf_under(&self, day: u32, r: &B32, a: &[u8; 20]) -> Result<Option<crate::tdh::TdhLeaf>, ExecError> {
            self.inner.leaf_under(day, r, a)
        }
    }

    #[test]
    fn a_blocks_keep_due_reads_only_the_qualifying_cluster() {
        // 5.7 reads the members of the one qualifying cluster and no other,
        // so a witness of its reads serves a block (`Detail::Spec`); the
        // vectors' notes read every counted cluster's (`Detail::Full`).
        const N: u32 = 9;
        let (a, b, x) = ([0xa1; 20], [0xa2; 20], [0xa3; 20]);
        let (c1, c2) = ([0xc1; 32], [0xc2; 32]);
        let due = u64::from(N) * DAY_MS + 5;
        // Kept: only a's cluster counted. Contested: a's and b's.
        for (keepers, kept) in [(vec![a], true), (vec![a, b], false)] {
            for detail in [Detail::Spec, Detail::Full] {
                let mut s = State::new();
                let pr = Principal { kind: 1, status: Principal::HELD, anchor: a, ..Principal::default() };
                typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
                crate::bindings::bind(&mut s, &P, &a, 2, c1, 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
                crate::bindings::bind(&mut s, &P, &b, 2, c2, 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
                let hold = Hold { senior_at_hold: 2, seniors: vec![a, b], keep_ends_ms: due, ..Hold::default() };
                typed::put(&mut s, &keys::hold(&P), &hold).unwrap();
                for k in &keepers {
                    records::write(&mut s, &keys::keep(&P, k), vec![]).unwrap();
                }
                let leaf = |w, cid, n| crate::tdh::TdhLeaf {
                    wallet: w,
                    cid,
                    identity_tdh: 10,
                    wallet_tdh: 5,
                    wallet_count: n,
                };
                let mut held = crate::tdh::HeldLists::new();
                let (wallet_root, changes_root) =
                    held.insert(N, vec![leaf(a, c1, 2), leaf(b, c2, 1), leaf(x, c1, 2)], vec![]).unwrap();
                let day = crate::typed::TdhDay { wallet_root, wallet_count: 3, changes_root, ..Default::default() };
                typed::put(&mut s, &keys::tdh_day(N), &day).unwrap();
                typed::put(&mut s, &keys::meta(), &crate::typed::Meta { tdh_cycle_current: N }).unwrap();
                typed::put(&mut s, &keys::binding_scan(), &BindingScan { finished_day: N, ..BindingScan::default() })
                    .unwrap();
                let inputs = Clusters { inner: &held, reads: std::cell::Cell::new(0) };
                let params = Params::with_later_ops();
                let env = Env {
                    block: Block { height: 2, time_ms: due },
                    params: &params,
                    tdh: &inputs,
                    entry_ordinal: &crate::EntryOrdinal::new(),
                };
                let mut o = Overlay::new(&s);
                let mut notes = Vec::new();
                keep_due(&mut o, &keep_due_item(&P, due), &env, &mut notes, detail).unwrap();
                let outcome = match &notes[..] {
                    [Note::KeepDue { outcome, .. }] => outcome.clone(),
                    other => panic!("{other:?}"),
                };
                assert_eq!(matches!(outcome, KeepDue::Kept { .. }), kept, "{outcome:?}");
                match detail {
                    Detail::Spec => assert_eq!(inputs.reads.get(), u64::from(kept), "the target's cluster alone"),
                    Detail::Full => assert!(inputs.reads.get() > u64::from(kept), "the notes read more"),
                }
            }
        }
    }

    #[test]
    fn identity_create_waits_while_the_step_lags() {
        let mut s = State::new();
        assert_eq!(create_gate(&s, 5), Ok(()), "no day applied");
        typed::put(&mut s, &keys::meta(), &crate::typed::Meta { tdh_cycle_current: 6 }).unwrap();
        assert_eq!(create_gate(&s, 6), Ok(()), "the activation day itself");
        assert_eq!(create_gate(&s, 5), Err(Fail::Rule(Reject::new(codes::PRINCIPAL_RECONCILING))));
        let done = BindingScan { finished_day: 5, ..BindingScan::default() };
        typed::put(&mut s, &keys::binding_scan(), &done).unwrap();
        assert_eq!(create_gate(&s, 5), Ok(()), "day 6's pass is next: no lag");
        let running = BindingScan { scan_day: 5, phase: 1, ..BindingScan::default() };
        typed::put(&mut s, &keys::binding_scan(), &running).unwrap();
        assert!(create_gate(&s, 1).is_err(), "day 5's pass still runs");
    }

    #[test]
    fn a_leaving_anchor_moves_to_the_lowest_number_left() {
        let mut s = held_state();
        let other = [0xa2; 20];
        crate::bindings::bind(&mut s, &P, &other, 2, [0; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        let pr = typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap();
        typed::put(&mut s, &keys::principal(&P), &Principal { anchor: ADDR, ..pr }).unwrap();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        leave(&mut o, &cx(&h, &w, &p)).unwrap();
        assert_eq!(typed::get::<Principal, _>(&o, &keys::principal(&P)).unwrap().anchor, other);
        let b = crate::bindings::binding_of(&o, &other).unwrap().unwrap();
        assert_eq!(b.via, crate::typed::AddressBinding::ANCHOR);
    }

    #[test]
    fn a_keep_due_that_keeps_clears_the_mark_of_the_pass_under_way() {
        use crate::tdh::{HeldLists, Lists, TdhLeaf};
        // P, HELD on day 9 with ADDR its one senior wallet, which sent KEEP;
        // the round ends at `due`. Day 9's pass is under way and has marked
        // P. 1 of 1 qualifies: P keeps ADDR and becomes ACTIVE, unmarked.
        let mut s = held_state();
        let due = 10 * DAY_MS;
        let hold = Hold { held_day: 9, senior_at_hold: 1, keep_ends_ms: due, seniors: vec![ADDR], ..Hold::default() };
        typed::put(&mut s, &keys::hold(&P), &hold).unwrap();
        records::write(&mut s, &keys::keep(&P, &ADDR), vec![]).unwrap();
        let pr = typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap();
        typed::put(&mut s, &keys::principal(&P), &Principal { reconcile_day: 9, ..pr }).unwrap();
        let mut held = HeldLists::new();
        let leaf = TdhLeaf { wallet: ADDR, cid: [0xc1; 32], identity_tdh: 1, wallet_tdh: 1, wallet_count: 1 };
        let d = held.insert_lists(9, Lists { leaves: vec![leaf], ..Lists::default() }).unwrap();
        typed::put(&mut s, &keys::tdh_day(9), &d.tdh_day()).unwrap();
        typed::put(&mut s, &keys::meta(), &crate::typed::Meta { tdh_cycle_current: 9 }).unwrap();
        let scan = BindingScan { scan_day: 9, phase: step::MARK, ..BindingScan::default() };
        typed::put(&mut s, &keys::binding_scan(), &scan).unwrap();
        let params = Params { activation_day: 9, ..Params::with_later_ops() };
        let env = Env {
            block: Block { height: 2, time_ms: due },
            params: &params,
            tdh: &held,
            entry_ordinal: &crate::EntryOrdinal::new(),
        };
        let mut notes = Vec::new();
        keep_due(&mut s, &keep_due_item(&P, due), &env, &mut notes, Detail::Full).unwrap();
        assert!(matches!(&notes[..], [Note::KeepDue { outcome: KeepDue::Kept { .. }, .. }]), "{notes:?}");
        let pr = typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap();
        assert_eq!((pr.status, pr.reconcile_day), (Principal::ACTIVE, 0));
        assert!(!records::exists(&s, &keys::hold(&P)).unwrap());
        assert!(!records::exists(&s, &keys::keep(&P, &ADDR)).unwrap());
    }

    #[test]
    fn keep_and_leave_go_free_when_the_balance_cannot_cover_them() {
        let mut s = held_state();
        assert_eq!(payer(&s, &P, code::IDENTITY_KEEP, 1, &chain_tx::ids::asset_fake6529()), Ok(Payer::None));
        assert_eq!(payer(&s, &P, code::IDENTITY_LEAVE, 1, &chain_tx::ids::asset_fake6529()), Ok(Payer::None));
        assert_eq!(payer(&s, &P, code::BALANCE_TRANSFER, 1, &chain_tx::ids::asset_fake6529()), Ok(Payer::Principal));
        money::credit(&mut s, keys::HolderKind::Principal, &P, &chain_tx::ids::asset_fake6529(), 1).unwrap();
        assert_eq!(payer(&s, &P, code::IDENTITY_KEEP, 1, &chain_tx::ids::asset_fake6529()), Ok(Payer::Principal));
        assert_eq!(payer(&s, &P, code::IDENTITY_KEEP, 2, &chain_tx::ids::asset_fake6529()), Ok(Payer::None));
    }
}
