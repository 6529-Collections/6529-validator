//! RATING_SET (0x0701, P40 §9.1; CHAIN-SPEC §5.5 and 1.3).
//!
//! Signed by the rater's wallet, or by a session key whose grant lists it
//! and holds a budget of the matter. Its scope key is (PRINCIPAL, target).
//! Step 6 refuses a WAVE target with 0x010D (CHAIN-SPEC 5.5) but under a
//! rule set with waves (P61 1.15), where `wave_rep::set` runs it; every
//! other target here is a principal.
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 0 | No reduction of this rater and matter is under way (§5.6), and no merge names the rater (5.7) | 0x2705 |
//! | 1 | The target, in place of P40's check 1 (5.5): an identity, a PERSON principal | 0x100F, field 3 |
//! | 1 | A MERGING or MERGED target: the new value's size is below the old one's (5.7) | 0x210C |
//! | 1 | Any other target is ACTIVE or HELD | 0x100F, field 3 |
//! | - | A session key's grant with scopes lists (PRINCIPAL, target); none does in rule version 1 | 0x1005 |
//! | 2 | The target does not resolve to p: its credit holder (5.7) is not p | 0x2701, field 3 |
//! | 3 | `priorVersion` is the rating's `updatedHeight`, 0 if none | 0x1001, field 7 |
//! | 4 | REP: the category exists, or `categoryName` creates it | 0x2703, field 4 |
//! | 5 | With `new = spent - abs(old) + abs(value)` exactly: `new <= min(cap, 2^59)` or `new <= spent` | 0x2702, field 6 |
//! | 6 | A new rating: the rater's count is below maxRatingsPerRater | 0x2704 |
//! | 7 | A session key: its grant's budget of the matter covers `abs(value - old)` | 0x100D |
//! | - | A new rating takes no total's `raters` past 2^64 - 1 | 0x1008, 0 (a derived value) |
//!
//! Check 5 lets a rater over its cap lower a rating or repeat one (CHAIN-
//! SPEC 5.5). A repeat writes
//! nothing, so an earlier session key's `viaGrant` stays.
//!
//! From the pTDH row check 5 is P65 section 6's (`ptdh::own`): p's room
//! leaves out what p has granted in the matter's budget family and counts
//! out what p's grantees hold of p's budget, and a change by p to a rating
//! a grantee set through a live pTDH grant trims it (keeping its
//! `viaGrant`) or replaces it, the grant giving back its `used` in the
//! effects. The holder and grant reads are charged as made.
//!
//! Check 5 first adds 1,000 RU per wallet its cap reads, one per entry of
//! the rater's BoundAt list, `Principal.wallets` (CHAIN-SPEC 5.4, 5.5). It
//! adds them every time: also when `new <= spent` would pass without the
//! cap, and on a repeat. So a RATING_SET that check 5 or a later
//! check fails pays them too; one that fails before check 5 doesn't.
//!
//! Check 2: a schema rule refuses a target of p itself at step 6, so the
//! check fails only for a principal that merged into p, which a credit
//! would reach p through. There is no reconciliation: the daily scan
//! (§5.6) takes its place.
//!
//! Effects: a new REP category is written (`Category`, with its
//! REP_CATEGORY number), a value-0 rating included; then, if the value
//! changes, the rating is set as `ratings::lists::set` writes it, with
//! `viaGrant` the session key's grant or zero for a wallet; and a session
//! key's grant spends `abs(value - old)` of its budget of the matter.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::ids::kind;
use chain_tx::ops::{RatingSet, Scope, TARGET_WAVE};

use super::{check_scope, Cx};
use crate::bindings::merge;
use crate::error::Fail;
use crate::numbers;
use crate::ptdh::own;
use crate::ratings::{cap, lists, scan, RatingKey, REP};
use crate::signer::Signer;
use crate::typed::{self, Capability, Category, Principal, RaterBudget, Rating};

/// Check 5's ceiling: RATING_SET never raises a `spent` above
/// 2^59, so a merged `spent`, at most 9 x 2^59 with 8 aliases, stays
/// below 2^63.
pub const SPENT_MAX: u128 = 1 << 59;

/// RATING_SET. At check 5 it adds 1,000 RU per wallet its cap reads.
pub fn set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &RatingSet) -> Result<(), Fail> {
    let p = cx.header.principal;
    // P61, rule version 10 (5.5's first check): under a rule set that runs
    // the merges, RATING_SET fails 0x2705 while `MergeWork[p]`, the keyed
    // form, exists or p is MERGING, whatever its target, a wave's included,
    // before any other work: a merge's start counts q's wallets in cap(p)
    // while q's ratings still stand, so neither side rates until it ends.
    let merges = chain_tx::merges::runs(&cx.params.rules);
    if merges && crate::merges::names(&*s, &p)? {
        return Err(Fail::field(codes::REDUCTION_UNDER_WAY, 0));
    }
    // A wave's REP (P61 1.15): state matter 3, its own checks.
    if o.target_kind == TARGET_WAVE {
        return super::wave_rep::set(s, cx, o);
    }
    // Rule set L reads the singleton MergeWork (5.5).
    if scan::reducing(&*s, &p, o.matter)? || (!merges && scan::merging(&*s, &p)?) {
        return Err(Fail::field(codes::REDUCTION_UNDER_WAY, 0));
    }
    let k =
        RatingKey { rater: p, matter: o.matter, target_kind: o.target_kind, target: o.target, category: o.category };
    let old = typed::get::<Rating, _>(&*s, &k.rating())?;
    // 1. The target is an identity: a shared account or an id with no
    // Principal record is none (5.5).
    let tk = keys::principal(&o.target);
    let target = typed::get::<Principal, _>(&*s, &tk)?;
    if !records::exists(&*s, &tk)? || target.kind != Principal::PERSON {
        return Err(Fail::field(codes::TARGET_INACTIVE, 3));
    }
    // CHAIN-SPEC 5.7: a merged target's ratings may only shrink, and the
    // app offers the principal it merged into instead.
    let merged = target.status == Principal::MERGING || target.status == Principal::MERGED;
    if merged && !merge::lowers(old.value, o.value) {
        return Err(Fail::field(codes::MERGED, 0));
    }
    if !merged && !target.counts_as_active() {
        return Err(Fail::field(codes::TARGET_INACTIVE, 3));
    }
    // The grant's scope, once the target check is done as one unit (5.5
    // puts it in place of P40's check 1, right after 0x2705).
    check_scope(cx, &[Scope { object_kind: kind::PRINCIPAL, object_id: o.target }])?;
    // 2. A target that resolves to p: one merged into p.
    if merge::credit_holder(&*s, &o.target)? == p {
        return Err(Fail::field(codes::SELF_RATING, 3));
    }
    // 3.
    if old.updated_height != o.prior_version {
        return Err(Fail::field(codes::STALE_VERSION, 7));
    }
    // 4.
    let ck = keys::category(&o.category);
    let new_category = o.matter == REP && !records::exists(&*s, &ck)?;
    if new_category && o.category_name.is_empty() {
        return Err(Fail::field(codes::CATEGORY_NOT_FOUND, 4));
    }
    // 5. 0x2702 names field 6, the value (CHAIN-SPEC 5.5).
    // In P65 section 12's pinned order: cap(p)'s wallets, RaterBudget, then
    // the pTDH row's records.
    cx.meter.add(cx.params.rules.prices().cap_wallet() * cap::wallets_read(&*s, &p)?)?;
    let cap_p = cap::cap(&*s, cx.tdh, &p)?;
    let rb = typed::get::<RaterBudget, _>(&*s, &keys::rater_budget(&p, o.matter))?;
    let change = check_5(cx, &*s, &p, o.matter, &old, o.value, rb.spent, cap_p)?;
    // 6.
    if old.value == 0 && o.value != 0 && rb.count >= cx.params.max_ratings_per_rater {
        return Err(Fail::field(codes::RATING_LIMIT, 0));
    }
    // 7.
    let size = (i128::from(o.value) - i128::from(old.value)).unsigned_abs();
    let via = spend_grant(s, cx, o.matter, size)?;
    // `raters` is a uint64: a new rating that would take a total past
    // 2^64 - 1 fails 0x1008, naming no field (5.5's Details).
    if old.value == 0 && o.value != 0 && lists::raters_full(&*s, &k)? {
        return Err(Fail::field(codes::ARITHMETIC, 0));
    }

    if new_category {
        let c = Category { name: o.category_name.clone(), created_height: cx.block.height };
        typed::put(s, &ck, &c)?;
        numbers::assign(s, numbers::kind::REP_CATEGORY, &ZERO32, &o.category, cx.block.height)?;
    }
    let via = apply_5(s, cx, &p, o.matter, change, via)?;
    lists::set(s, &k, o.value, cx.block.height, &via)?;
    // Founder-run champions (rule version 17), the rating branch: a rating
    // of a champion, of any matter, which the target's Principal read above
    // shows, reads the Champion and cap(target), charged as made, and runs
    // the freeze rule with the champion's live score
    // (`champions::run_rule`). No other target reads a record more.
    if cx.params.rules.champions() && target.is_champion() {
        cx.meter.add(chain_tx::work::champions::BRANCH)?;
        crate::champions::run_rule(s, cx.tdh, &o.target, cx.block.time_ms)?;
    }
    Ok(())
}

/// Check 5, 0x2702 naming field 6, the value: rater p's `spent` of state
/// matter `m` moving from `spent` with the rating from `old` to `value`,
/// against `cap_p`, `cap(p)`. With `new = spent - abs(old) + abs(value)`
/// exactly: `new <= min(cap, 2^59)` or `new <= spent`. From the pTDH row
/// it is P65 section 6's (`ptdh::own::check5`): the room counts what p has
/// granted in the matter's budget family and leaves out what its grantees
/// hold of it, and it reads p's PtdhHolder and the PtdhGrant the old
/// `viaGrant` names, each charged as made. Returns the change a proxied
/// rating takes in the effects.
#[allow(clippy::too_many_arguments)]
pub(super) fn check_5<V: StateView + ?Sized>(
    cx: &Cx<'_>,
    s: &V,
    p: &B32,
    m: u8,
    old: &Rating,
    value: i64,
    spent: u64,
    cap_p: u128,
) -> Result<own::Change, Fail> {
    if cx.params.rules.ptdh() {
        let v = own::check5(s, p, m, old, value, spent, cap_p)?;
        cx.meter.add(v.reads.ru(cx.params.prices()))?;
        if !v.pass {
            return Err(Fail::field(codes::OVER_RATING_BUDGET, 6));
        }
        return Ok(v.change);
    }
    let spent = i128::from(spent);
    let new = spent - i128::from(old.value.unsigned_abs()) + i128::from(value.unsigned_abs());
    let room = cap_p.min(SPENT_MAX);
    if new > room as i128 && new > spent {
        return Err(Fail::field(codes::OVER_RATING_BUDGET, 6));
    }
    Ok(own::Change::None)
}

/// Check 5's change, as the effects make it (`ptdh::own::apply`): a trim
/// or replace of a proxied rating writes its grant and g's summary, which
/// costs the prices lane's PROXIED_CHANGE_COMPUTE as made (P65 draft C,
/// section 12), as the mask's write costs its own. Returns the rating's
/// `viaGrant`.
pub(super) fn apply_5(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    p: &B32,
    m: u8,
    change: own::Change,
    via: B32,
) -> Result<B32, Fail> {
    if change != own::Change::None {
        cx.meter.add(chain_tx::work::ptdh::PROXIED_CHANGE_COMPUTE)?;
    }
    Ok(own::apply(s, p, m, change, via)?)
}

/// Check 7 and its effect: a session key's grant spends `change` of its
/// budget of the matter (budget kind 1 REP, 2 NIC); a change of 0 spends
/// nothing. Returns the rating's `viaGrant`: the grant, or zero for a
/// wallet.
pub(crate) fn spend_grant(s: &mut dyn StateWrite, cx: &Cx<'_>, matter: u8, change: u128) -> Result<B32, Fail> {
    let Signer::SessionKey { grant_id, .. } = cx.signer else { return Ok(ZERO32) };
    if change == 0 {
        return Ok(*grant_id);
    }
    let gk = keys::capability(grant_id);
    let mut g = typed::get::<Capability, _>(&*s, &gk)?;
    let Some(b) = g.budgets.iter_mut().find(|b| b.kind == matter) else {
        return Err(Fail::field(codes::OVER_GRANT_BUDGET, 0));
    };
    match b.spent.checked_add(change) {
        Some(spent) if spent <= b.limit => b.spent = spent,
        _ => return Err(Fail::field(codes::OVER_GRANT_BUDGET, 0)),
    }
    typed::put(s, &gk, &g)?;
    Ok(*grant_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::params::Params;
    use crate::ratings::ALL;
    use crate::tdh::{self, HeldLists, TdhLeaf};
    use crate::typed::{GrantBudget, Meta, RatingReduce, RatingTotal, TdhDay};
    use chain_state::{Overlay, State};
    use chain_tx::header::TxHeader;
    use chain_tx::ops::{budget, MATTER_NIC, MATTER_REP, TARGET_PRINCIPAL, TARGET_WAVE};

    const TARGET: B32 = [0x7a; 32];
    const CAT: B32 = [0xca; 32];

    /// P's wallet ADDR holds `tdh` on day 9, a cluster of one; TARGET is an
    /// ACTIVE principal.
    fn world(tdh: u64) -> (State, HeldLists) {
        let mut s = state();
        typed::put(&mut s, &keys::principal(&TARGET), &Principal { kind: 1, status: 1, ..Principal::default() })
            .unwrap();
        typed::put(&mut s, &keys::category(&CAT), &Category { name: "Art".into(), created_height: 1 }).unwrap();
        numbers::assign(&mut s, numbers::kind::BOUND_ADDRESS, &P, &chain_tx::hash::address_word(&ADDR), 1).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
        let lists = day_9(&mut s, tdh);
        (s, lists)
    }

    /// Day 9's lists, ADDR holding `tdh` alone, and their roots in state.
    fn day_9(s: &mut dyn StateWrite, tdh: u64) -> HeldLists {
        let mut lists = HeldLists::new();
        let leaf = TdhLeaf { wallet: ADDR, cid: [0xc1; 32], identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 };
        let (wallet_root, changes_root) = lists.insert(9, vec![leaf], vec![]).unwrap();
        let day = TdhDay { wallet_root, wallet_count: 1, changes_root, ..TdhDay::default() };
        typed::put(s, &keys::tdh_day(9), &day).unwrap();
        lists
    }

    fn op(value: i64, prior_version: u64) -> RatingSet {
        RatingSet {
            matter: MATTER_REP,
            target_kind: TARGET_PRINCIPAL,
            target: TARGET,
            category: CAT,
            category_name: String::new(),
            value,
            prior_version,
        }
    }

    fn run(s: &mut dyn StateWrite, lists: &HeldLists, signer: &Signer, o: &RatingSet) -> Result<(), Fail> {
        let h = if matches!(signer, Signer::Wallet { .. }) { wallet_header() } else { session_header() };
        let p = Params::with_later_ops();
        let c = Cx { tdh: lists, ..cx(&h, signer, &p) };
        set(s, &c, o)
    }

    fn rating_of(v: &dyn chain_state::StateView) -> Rating {
        let k =
            RatingKey { rater: P, matter: MATTER_REP, target_kind: TARGET_PRINCIPAL, target: TARGET, category: CAT };
        typed::get::<Rating, _>(v, &k.rating()).unwrap()
    }

    #[test]
    fn a_wallet_rates_within_its_cap() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        run(&mut o, &lists, &wallet(), &op(600, 0)).unwrap();
        assert_eq!(rating_of(&o), Rating { value: 600, updated_height: BLOCK.height, via_grant: ZERO32, index: 0 });
        // Changing it needs its version; the change then fits the cap.
        assert_eq!(run(&mut o, &lists, &wallet(), &op(-1_000, 0)), Err(Fail::field(codes::STALE_VERSION, 7)));
        run(&mut o, &lists, &wallet(), &op(-1_000, BLOCK.height)).unwrap();
        assert_eq!(rating_of(&o).value, -1_000);
        assert_eq!(
            run(&mut o, &lists, &wallet(), &op(1_001, BLOCK.height)),
            Err(Fail::field(codes::OVER_RATING_BUDGET, 6))
        );
    }

    /// Founder-run champions (rule version 17), the rating branch: a rating
    /// of a champion, REP or NIC, runs the freeze rule, its two reads
    /// charged (`BRANCH`). A target that is no champion, or a rule set
    /// without the champions, reads and writes nothing more.
    #[test]
    fn a_rating_of_a_champion_runs_the_freeze_rule() {
        use crate::typed::Champion;
        let (mut s, lists) = world(1_000);
        let (h, w) = (wallet_header(), wallet());
        let mut rules = Params::with_later_ops().rules;
        rules.champions = true;
        let (on, off) = (Params::new(rules), Params::with_later_ops());
        let counted = |s: &mut dyn StateWrite, p: &Params, o: &RatingSet| {
            let m = crate::meter::Meter::unlimited();
            (set(s, &Cx { tdh: &lists, meter: &m, ..cx(&h, &w, p) }, o), m.op_work())
        };
        let (r, plain) = counted(&mut Overlay::new(&s), &on, &op(-600, 0));
        assert_eq!((r, plain), (Ok(()), counted(&mut Overlay::new(&s), &off, &op(-600, 0)).1), "no champion");
        let tk = keys::principal(&TARGET);
        let pr = typed::get::<Principal, _>(&s, &tk).unwrap();
        typed::put(&mut s, &tk, &Principal { flags: chain_tx::champions::PRINCIPAL_CHAMPION, ..pr }).unwrap();
        let rec = Champion { founder: P, charter_hash: [1; 32], daily_out_cap: 1, ..Champion::default() };
        typed::put(&mut s, &keys::champion(&TARGET), &rec).unwrap();
        let champion = |v: &dyn chain_state::StateView| typed::get::<Champion, _>(v, &keys::champion(&TARGET)).unwrap();
        // REP -600 and no TDH of its own: frozen at the block's time.
        let mut o = Overlay::new(&s);
        assert_eq!(counted(&mut o, &on, &op(-600, 0)), (Ok(()), plain + chain_tx::work::champions::BRANCH));
        assert_eq!((champion(&o).frozen_since_ms, champion(&o).clear_at_ms), (BLOCK.time_ms, 0));
        let mut o = Overlay::new(&s);
        assert_eq!(counted(&mut o, &off, &op(-600, 0)), (Ok(()), plain), "without the champions");
        assert_eq!(champion(&o), rec);
        // A NIC rating runs it too: REP -600 that no rule has seen, set
        // without the champions, freezes it at the NIC rating.
        assert_eq!(counted(&mut s, &off, &op(-600, 0)).0, Ok(()));
        assert_eq!(champion(&s), rec);
        let nic = RatingSet { matter: MATTER_NIC, category: ZERO32, ..op(-300, 0) };
        let (r, nic_plain) = counted(&mut Overlay::new(&s), &off, &nic);
        assert_eq!(r, Ok(()));
        let mut o = Overlay::new(&s);
        assert_eq!(counted(&mut o, &on, &nic), (Ok(()), nic_plain + chain_tx::work::champions::BRANCH));
        assert_eq!((champion(&o).frozen_since_ms, champion(&o).clear_at_ms), (BLOCK.time_ms, 0));
    }

    #[test]
    fn under_rule_version_6_the_cap_is_tdh_alone() {
        // 5.5: check 5's cap is cap(p) under rule version 6 too.
        let (s, lists) = world(1_000);
        let h = wallet_header();
        let w = wallet();
        for p in [Params::new(chain_tx::rules::Rules::row6_preview([0; 32])), Params::with_later_ops()] {
            let mut o = Overlay::new(&s);
            let at = |s: &mut dyn StateWrite, o: &RatingSet| set(s, &Cx { tdh: &lists, ..cx(&h, &w, &p) }, o);
            let v = p.rules.version;
            assert_eq!(at(&mut o, &op(1_001, 0)), Err(Fail::field(codes::OVER_RATING_BUDGET, 6)), "{v}");
            at(&mut o, &op(1_000, 0)).unwrap();
            assert_eq!(rating_of(&o).value, 1_000);
        }
    }

    #[test]
    fn the_cap_costs_1000_per_wallet_it_reads_once_read() {
        // CHAIN-SPEC 5.4 and 5.5: 1,000 RU per wallet the cap reads, P's
        // BoundAt list, added as check 5 starts, so a failure there or
        // after pays it, one before it doesn't.
        let (mut s, lists) = world(1_000);
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let c = Cx { tdh: &lists, ..cx(&h, &w, &p) };
        let counted = |s: &mut dyn StateWrite, o: &RatingSet| {
            let m = crate::meter::Meter::unlimited();
            (set(s, &Cx { meter: &m, ..c }, o), m.op_work())
        };
        let mut o = Overlay::new(&s);
        assert_eq!(counted(&mut o, &op(600, 0)), (Ok(()), 1_000), "one wallet");
        assert_eq!(counted(&mut o, &op(1_001, 0)).1, 0, "0x1001 at check 3, before the cap");
        let over = counted(&mut o, &op(1_001, BLOCK.height));
        assert_eq!(over, (Err(Fail::field(codes::OVER_RATING_BUDGET, 6)), 1_000), "check 5 read it");
        // Three wallets on P's list: 3,000.
        let pk = keys::principal(&P);
        let pr = typed::get::<Principal, _>(&s, &pk).unwrap();
        for (i, w) in [[0xa2u8; 20], [0xa3; 20]].iter().enumerate() {
            typed::put(&mut s, &keys::bound_at(&P, i as u8 + 1), &crate::typed::BoundAt { address: *w }).unwrap();
        }
        typed::put(&mut s, &pk, &Principal { wallets: 3, ..pr }).unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(counted(&mut o, &op(600, 0)), (Ok(()), 3_000));
    }

    #[test]
    fn check_5_lets_a_rater_over_its_cap_lower_or_repeat() {
        // spent 800 against a cap that fell to 300.
        let (mut s, lists) = world(1_000);
        run(&mut s, &lists, &wallet(), &op(800, 0)).unwrap();
        let l300 = day_9(&mut s, 300);
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        // Check 5's charge, P's one wallet, comes every time,
        // also when new <= spent passes without the cap.
        let metered = |s: &mut dyn StateWrite, o: &RatingSet| {
            let m = crate::meter::Meter::unlimited();
            let r = set(s, &Cx { tdh: &l300, meter: &m, ..cx(&h, &w, &p) }, o);
            (r, m.op_work())
        };
        let mut o = Overlay::new(&s);
        // The same value: new = spent, which passes (CHAIN-SPEC 5.5)
        // and writes nothing.
        let before = rating_of(&o);
        assert_eq!(metered(&mut o, &op(800, BLOCK.height)), (Ok(()), 1_000), "a repeat pays the cap's read");
        assert_eq!(rating_of(&o), before);
        assert!(o.diff().is_empty(), "a repeat writes nothing");
        // Higher, over the cap and above spent: refused.
        assert_eq!(
            run(&mut o, &l300, &wallet(), &op(801, BLOCK.height)),
            Err(Fail::field(codes::OVER_RATING_BUDGET, 6))
        );
        // Lower, still over the cap: new < spent passes, and pays.
        assert_eq!(metered(&mut o, &op(500, BLOCK.height)), (Ok(()), 1_000), "a lowering pays the cap's read");
        assert_eq!(rating_of(&o).value, 500);
    }

    #[test]
    fn a_wave_target_never_reaches_the_handler() {
        // Rule version 1 has no waves: step 6 refuses a WAVE target with
        // 0x010D on field 2 (CHAIN-SPEC 5.5), so the handler reads every
        // target as a principal.
        let w = chain_tx::testing::Wallet::from_seed(b"chain-exec rating rater");
        let net = [0x65; 32];
        let h = TxHeader {
            rule_version: 1,
            key_id: chain_tx::hash::address_word(&w.address()),
            not_before: BLOCK.time_ms,
            expires_at: BLOCK.time_ms + 60_000,
            fee_mode: 3,
            max_work: 1_000_000,
            ..wallet_header()
        };
        let wave = RatingSet { target_kind: TARGET_WAVE, ..op(5, 0) };
        let mut tx = chain_tx::SignedTx {
            network_id: net,
            header: h,
            op_type: chain_tx::ops::code::RATING_SET,
            op_version: 1,
            body: chain_tx::ops::Op::RatingSet(wave).to_value(),
            signatures: vec![],
        };
        tx.signatures = vec![w.entry(&tx.tx_id().unwrap())];
        let rules = chain_tx::Rules::with_later_ops(net);
        let refused = chain_tx::admit(&tx.encode().unwrap(), &rules).map(|_| ());
        assert_eq!(refused, Err(chain_tx::Reject::field(codes::FIELD_RULE, 2, 0)));
    }

    #[test]
    fn checks_in_order() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        // 0: a reduction of this rater and matter.
        let red = RatingReduce { rater: P, matter: MATTER_REP, next: 1, num: 1, den: 2 };
        typed::put(&mut o, &keys::rating_reduce(), &red).unwrap();
        assert_eq!(run(&mut o, &lists, &wallet(), &op(5, 0)), Err(Fail::field(codes::REDUCTION_UNDER_WAY, 0)));
        let mut o = Overlay::new(&s);
        // 1: an inactive target.
        let gone = RatingSet { target: [0x7b; 32], ..op(5, 0) };
        assert_eq!(run(&mut o, &lists, &wallet(), &gone), Err(Fail::field(codes::TARGET_INACTIVE, 3)));
        // 4: an unknown category with no name.
        let unknown = RatingSet { category: [0xcb; 32], ..op(5, 0) };
        assert_eq!(run(&mut o, &lists, &wallet(), &unknown), Err(Fail::field(codes::CATEGORY_NOT_FOUND, 4)));
        // 6: the most ratings.
        let full = RaterBudget { spent: 0, count: Params::with_later_ops().max_ratings_per_rater, rater_index: 0 };
        typed::put(&mut o, &keys::rater_budget(&P, MATTER_REP), &full).unwrap();
        assert_eq!(run(&mut o, &lists, &wallet(), &op(5, 0)), Err(Fail::field(codes::RATING_LIMIT, 0)));
        assert!(o.diff().keys().all(|k| *k == keys::rating_reduce() || *k == keys::rater_budget(&P, MATTER_REP)));
    }

    #[test]
    fn a_merge_holds_its_raters_back_and_a_merged_target_only_shrinks() {
        use crate::typed::MergeWork;
        // CHAIN-SPEC 5.7. While MergeWork names the rater, as p or q:
        // 0x2705, as during a reduction.
        let (s, lists) = world(1_000);
        for (from, into) in [(P, [9; 32]), ([9; 32], P)] {
            let mut o = Overlay::new(&s);
            let mw = MergeWork { from, into, day: 9, stage: 4, matter: 1, next: 0 };
            typed::put(&mut o, &keys::merge_work(), &mw).unwrap();
            assert_eq!(run(&mut o, &lists, &wallet(), &op(5, 0)), Err(Fail::field(codes::REDUCTION_UNDER_WAY, 0)));
        }
        // A HELD target counts as ACTIVE.
        let mut o = Overlay::new(&s);
        let t = typed::get::<Principal, _>(&o, &keys::principal(&TARGET)).unwrap();
        typed::put(&mut o, &keys::principal(&TARGET), &Principal { status: Principal::HELD, ..t.clone() }).unwrap();
        run(&mut o, &lists, &wallet(), &op(600, 0)).unwrap();
        // Once the target merges into another, the rating may only shrink:
        // a lower value and 0 pass, the same or a larger one fails 0x210C.
        let merged = Principal { status: Principal::MERGED, merged_into: [9; 32], ..t.clone() };
        typed::put(&mut o, &keys::principal(&TARGET), &merged).unwrap();
        // The principal it merged into, on record as a merge leaves it.
        typed::put(&mut o, &keys::principal(&[9; 32]), &Principal { status: Principal::ACTIVE, ..t }).unwrap();
        let h = BLOCK.height;
        for (v, ok) in [(600, false), (-601, false), (700, false), (-599, true)] {
            let r = run(&mut Overlay::new(&o), &lists, &wallet(), &op(v, h));
            assert_eq!(r.is_ok(), ok, "{v}: {r:?}");
            if !ok {
                assert_eq!(r, Err(Fail::field(codes::MERGED, 0)));
            }
        }
        assert_eq!(run(&mut o, &lists, &wallet(), &op(0, h)), Ok(()));
        assert_eq!(rating_of(&o).value, 0, "deleted");
        // A new rating of a merged target is a larger one: 0x210C, before
        // the scope check.
        assert_eq!(run(&mut o, &lists, &wallet(), &op(1, 0)), Err(Fail::field(codes::MERGED, 0)));
        // MERGING, with its mergedInto set, is the same.
        let merging = Principal { status: Principal::MERGING, ..merged };
        typed::put(&mut o, &keys::principal(&TARGET), &merging).unwrap();
        assert_eq!(run(&mut o, &lists, &wallet(), &op(1, 0)), Err(Fail::field(codes::MERGED, 0)));
    }

    #[test]
    fn a_new_category_is_created_by_name_even_by_a_value_0_rating() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        let name = "Photography";
        let id = chain_tx::ids::category_id(name);
        let named = RatingSet { category: id, category_name: name.into(), ..op(0, 0) };
        run(&mut o, &lists, &wallet(), &named).unwrap();
        let c = typed::get::<Category, _>(&o, &keys::category(&id)).unwrap();
        assert_eq!(c, Category { name: name.into(), created_height: BLOCK.height });
        assert_eq!(numbers::number_of(&o, numbers::kind::REP_CATEGORY, &ZERO32, &id), Ok(Some(1)));
        let k = RatingKey { rater: P, matter: MATTER_REP, target_kind: 1, target: TARGET, category: id };
        assert!(!records::exists(&o, &k.rating()).unwrap(), "a value-0 rating writes no rating");
    }

    #[test]
    fn a_session_key_spends_the_size_of_the_change() {
        let (mut s, lists) = world(10_000);
        let g = Capability {
            ops: vec![chain_tx::ops::code::RATING_SET],
            budgets: vec![GrantBudget { kind: budget::REP, asset_id: ZERO32, limit: 1_000, spent: 0 }],
            ..live_grant()
        };
        typed::put(&mut s, &keys::capability(&GRANT), &g).unwrap();
        let key = session(g.clone());
        let mut o = Overlay::new(&s);
        run(&mut o, &lists, &key, &op(400, 0)).unwrap();
        assert_eq!(rating_of(&o).via_grant, GRANT);
        // +400 to -400 costs 800: 1,200 in all, over the 1,000.
        assert_eq!(run(&mut o, &lists, &key, &op(-400, BLOCK.height)), Err(Fail::field(codes::OVER_GRANT_BUDGET, 0)));
        run(&mut o, &lists, &key, &op(-200, BLOCK.height)).unwrap();
        let spent = typed::get::<Capability, _>(&o, &keys::capability(&GRANT)).unwrap().budgets[0].spent;
        assert_eq!(spent, 1_000);
        // The same value spends nothing and passes; a wallet clears viaGrant.
        run(&mut o, &lists, &key, &op(-200, BLOCK.height)).unwrap();
        run(&mut o, &lists, &wallet(), &op(-100, BLOCK.height)).unwrap();
        assert_eq!(rating_of(&o).via_grant, ZERO32);
        // NIC under a grant with no NIC budget: refused.
        let nic = RatingSet { matter: MATTER_NIC, category: ZERO32, ..op(5, 0) };
        assert_eq!(run(&mut o, &lists, &key, &nic), Err(Fail::field(codes::OVER_GRANT_BUDGET, 0)));
    }

    #[test]
    fn the_target_is_an_identity_that_does_not_resolve_to_p() {
        // draft D's check in place of P40's check 1, then check 2.
        let (mut s, lists) = world(1_000);
        let w = wallet();
        let to = |t: B32, v: i64| RatingSet { target: t, ..op(v, 0) };
        // A shared account, ACTIVE, and an id with no Principal record:
        // 0x100F, field 3.
        let shared = [0x5a; 32];
        typed::put(&mut s, &keys::principal(&shared), &Principal { kind: 2, status: 1, ..Principal::default() })
            .unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(run(&mut o, &lists, &w, &to(shared, 5)), Err(Fail::field(codes::TARGET_INACTIVE, 3)));
        assert_eq!(run(&mut o, &lists, &w, &to([0x5b; 32], 5)), Err(Fail::field(codes::TARGET_INACTIVE, 3)));
        // TARGET rated -20, then merged into P: lowering it to -10 resolves
        // to P, 0x2701, field 3; merged into another, it passes.
        run(&mut o, &lists, &w, &op(-20, 0)).unwrap();
        let k = keys::principal(&TARGET);
        let t = typed::get::<Principal, _>(&o, &k).unwrap();
        let into = |o: &mut Overlay<'_, State>, to: B32| {
            let merged = Principal { status: Principal::MERGED, merged_into: to, ..t.clone() };
            typed::put(o, &k, &merged).unwrap();
        };
        into(&mut o, P);
        let lower = op(-10, BLOCK.height);
        assert_eq!(run(&mut o, &lists, &w, &lower), Err(Fail::field(codes::SELF_RATING, 3)));
        // A larger one is 0x210C first.
        assert_eq!(run(&mut o, &lists, &w, &op(-30, BLOCK.height)), Err(Fail::field(codes::MERGED, 0)));
        let other = [0x5c; 32];
        typed::put(&mut o, &keys::principal(&other), &Principal { kind: 1, status: 1, ..Principal::default() })
            .unwrap();
        into(&mut o, other);
        run(&mut o, &lists, &w, &lower).unwrap();
        assert_eq!(rating_of(&o).value, -10);
    }

    #[test]
    fn a_grant_with_scopes_admits_only_its_targets_before_check_1() {
        let (mut s, lists) = world(1_000);
        let scoped = |id: B32| Capability {
            ops: vec![chain_tx::ops::code::RATING_SET],
            scopes: vec![Scope { object_kind: kind::PRINCIPAL, object_id: id }],
            budgets: vec![GrantBudget { kind: budget::REP, asset_id: ZERO32, limit: 1_000, spent: 0 }],
            ..live_grant()
        };
        typed::put(&mut s, &keys::capability(&GRANT), &scoped([0x7c; 32])).unwrap();
        let key = session(scoped([0x7c; 32]));
        let mut o = Overlay::new(&s);
        // Another target than the scope's: 0x1005, detail 0.
        assert_eq!(run(&mut o, &lists, &key, &op(5, 0)), Err(Fail::field(codes::OUT_OF_SCOPE, 0)));
        // The whole target check comes first: an identity that is not
        // ACTIVE, out of scope, is 0x100F.
        let idle = [0x7b; 32];
        typed::put(&mut o, &keys::principal(&idle), &Principal { kind: 1, status: 0, ..Principal::default() }).unwrap();
        let gone = RatingSet { target: idle, ..op(5, 0) };
        assert_eq!(run(&mut o, &lists, &key, &gone), Err(Fail::field(codes::TARGET_INACTIVE, 3)));
        // After check 1: an id with no Principal record is 0x100F.
        let none = RatingSet { target: [0x7d; 32], ..op(5, 0) };
        assert_eq!(run(&mut o, &lists, &key, &none), Err(Fail::field(codes::TARGET_INACTIVE, 3)));
        // After check 0: a reduction under way comes first.
        let red = RatingReduce { rater: P, matter: MATTER_REP, next: 1, num: 1, den: 2 };
        typed::put(&mut o, &keys::rating_reduce(), &red).unwrap();
        assert_eq!(run(&mut o, &lists, &key, &op(5, 0)), Err(Fail::field(codes::REDUCTION_UNDER_WAY, 0)));
        // The scope's own target passes.
        let mut o = Overlay::new(&s);
        typed::put(&mut o, &keys::capability(&GRANT), &scoped(TARGET)).unwrap();
        run(&mut o, &lists, &session(scoped(TARGET)), &op(5, 0)).unwrap();
        assert_eq!(rating_of(&o).value, 5);
    }

    #[test]
    fn a_new_rating_past_a_totals_raters_fails_0x1008() {
        // 5.5: `raters` is a uint64; a new rating that would take it past
        // 2^64 - 1 fails 0x1008 with no detail, and changes nothing. A
        // change of an existing rating adds no rater and passes.
        let (mut s, lists) = world(1_000);
        let full = RatingTotal { sum: 0, raters: u64::MAX };
        typed::put(&mut s, &keys::rating_total(TARGET_PRINCIPAL, &TARGET, MATTER_REP, &ALL), &full).unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(run(&mut o, &lists, &wallet(), &op(5, 0)), Err(Fail::field(codes::ARITHMETIC, 0)));
        assert!(!records::exists(
            &o,
            &RatingKey { rater: P, matter: MATTER_REP, target_kind: TARGET_PRINCIPAL, target: TARGET, category: CAT }
                .rating()
        )
        .unwrap());
        let mut s2 = s.copy_full();
        typed::put(&mut s2, &keys::rating_total(TARGET_PRINCIPAL, &TARGET, MATTER_REP, &ALL), &RatingTotal::default())
            .unwrap();
        let mut o = Overlay::new(&s2);
        run(&mut o, &lists, &wallet(), &op(5, 0)).unwrap();
        let d = o.into_diff();
        s2.apply(&d).unwrap();
        typed::put(&mut s2, &keys::rating_total(TARGET_PRINCIPAL, &TARGET, MATTER_REP, &ALL), &full).unwrap();
        let mut o = Overlay::new(&s2);
        run(&mut o, &lists, &wallet(), &op(7, BLOCK.height)).unwrap();
        assert_eq!(rating_of(&o).value, 7);
    }

    #[test]
    fn check_5_holds_spent_to_2_pow_59_above_the_cap() {
        // CHAIN-SPEC 5.5: new <= min(cap, 2^59). A cap of
        // 2^64 - 1, above the ceiling, and spent 9 below it.
        let (mut s, lists) = world(u64::MAX);
        assert_eq!(SPENT_MAX, 576_460_752_303_423_488, "2^59");
        let near = RaterBudget { spent: (SPENT_MAX - 9) as u64, count: 1, rater_index: 0 };
        typed::put(&mut s, &keys::rater_budget(&P, MATTER_REP), &near).unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(cap::cap(&o, &lists, &P), Ok(u128::from(u64::MAX)));
        // 10 more passes 2^59: refused, though under the cap.
        assert_eq!(run(&mut o, &lists, &wallet(), &op(10, 0)), Err(Fail::field(codes::OVER_RATING_BUDGET, 6)));
        // 9 more reaches it exactly: passes.
        run(&mut o, &lists, &wallet(), &op(9, 0)).unwrap();
        let rb = typed::get::<RaterBudget, _>(&o, &keys::rater_budget(&P, MATTER_REP)).unwrap();
        assert_eq!(u128::from(rb.spent), SPENT_MAX);
    }

    #[test]
    fn no_day_applied_means_a_cap_of_zero() {
        let (mut s, lists) = world(1_000);
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 0 }).unwrap();
        assert_eq!(tdh::current_day(&s), Ok(None));
        let mut o = Overlay::new(&s);
        assert_eq!(run(&mut o, &lists, &wallet(), &op(1, 0)), Err(Fail::field(codes::OVER_RATING_BUDGET, 6)));
    }
}
