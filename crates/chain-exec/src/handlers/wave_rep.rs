//! RATING_SET with a WAVE target (P61 1.15, rule version 7): a wave's REP.
//! Step 6 admits it only under a rule set with waves and with `matter` 1;
//! `rating::set` hands it here.
//!
//! A wave rating has **state matter 3, WAVE_REP**: every record it reads or
//! writes is keyed by 3, not by the body's 1 (Rating, RatingByTarget,
//! RaterBudget, RatingTotal of its category and ALL, RatingAt, RaterAt with
//! `RaterCount[3]`), so wave REP has its own budget, lists and totals, as
//! 6529.io's WAVE_REP does. A session key spends its grant's REP budget
//! (kind 1), the body's matter.
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | no reduction of (p, 3) under way (5.6) | 0x2705, 0 |
//! | 2 | `Wave[target]` present | 0x1002, field 3 |
//! | 3 | p is not the wave's controller, nor, from rule version 10 (a rule set that runs the merges), an entry of p's `mergedFrom` | 0x2701, field 3 |
//! | 4 | `isMember(Wave.readGroup, p)`: p may read the wave | 0x260A, field 3 |
//! | - | a session key's grant with scopes lists (WAVE, target); none does in rule version 7 | 0x1005 |
//! | 5 | `priorVersion` is the rating's `updatedHeight`, 0 if none | 0x1001, field 7 |
//! | 6 | a non-zero category exists, or field 5 creates it | 0x2703, field 4 |
//! | 7 | `new = spent - abs(old) + abs(value)`: `new <= min(cap(p), 2^59)` or `new <= spent` | 0x2702, field 6 |
//! | 8 | a new rating: `RaterBudget[(p, 3)].count` below maxRatingsPerRater | 0x2704, 0 |
//! | 9 | a session key: its grant's REP budget covers `abs(value - old)` | 0x100D, 0 |
//! | - | a new rating takes no total's `raters` past 2^64 - 1 | 0x1008, 0 |
//!
//! From the pTDH row check 7 is P65 section 6's check 5 for matter 3
//! (`rating::check_5`): `outWaveRep` and `usedWaveRep` in the room, and a
//! proxied wave rating trimmed or replaced as a person's is.
//!
//! A CLOSED wave can be rated: a rater can lower or erase a rating, and
//! the scan still reduces. Category zero is 6529.io's empty wave REP
//! category, with its own total beside ALL's.
//!
//! **Work** (P61 5.4): rule version 6's RATING_SET with the WavesImport,
//! Wave and RaterCount reads in its base, plus 3,700 RU a wallet `cap(p)`
//! reads and the read group's `isMember`, as `waves::Reader` charges them,
//! the wallets once.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::hash::ZERO32;
use chain_tx::ids::kind;
use chain_tx::ops::{RatingSet, Scope, MATTER_REP};

use super::rating::{apply_5, check_5, spend_grant};
use super::{check_scope, Cx};
use crate::error::Fail;
use crate::numbers;
use crate::ratings::{lists, scan, RatingKey};
use crate::typed::{self, Category, Principal, RaterBudget, Rating, Wave};
use crate::waves::Reader;

/// RATING_SET of a wave (1.15).
pub fn set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &RatingSet) -> Result<(), Fail> {
    // 5.4: a wave rating's WavesImport, Wave and RaterCount reads beyond
    // RATING_SET's base.
    cx.meter.add(chain_tx::work::wave_rating_work(cx.params))?;
    let p = cx.header.principal;
    let m = lists::WAVE_REP;
    if scan::reducing(&*s, &p, m)? {
        return Err(Fail::field(codes::REDUCTION_UNDER_WAY, 0));
    }
    let mut r = Reader::new(cx);
    let wk = keys::wave(&o.target);
    if !records::exists(&*s, &wk)? {
        return Err(Fail::field(codes::NOT_FOUND, 3));
    }
    let w: Wave = typed::get(&*s, &wk)?;
    // P61, "A wave's REP after merges": from rule version 10 an identity
    // that merged into p controls no wave p may rate. p's Principal is the
    // envelope's read.
    let aliases = match chain_tx::merges::runs(&cx.params.rules) {
        true => typed::get::<Principal, _>(&*s, &keys::principal(&p))?.merged_from,
        false => Vec::new(),
    };
    if w.controller == p || aliases.contains(&w.controller) {
        return Err(Fail::field(codes::SELF_RATING, 3));
    }
    if !r.is_member(&*s, &w.read_group, false)? {
        return Err(Fail::field(codes::NOT_ELIGIBLE, 3));
    }
    check_scope(cx, &[Scope { object_kind: kind::WAVE, object_id: o.target }])?;
    let k = RatingKey { rater: p, matter: m, target_kind: o.target_kind, target: o.target, category: o.category };
    let old = typed::get::<Rating, _>(&*s, &k.rating())?;
    if old.updated_height != o.prior_version {
        return Err(Fail::field(codes::STALE_VERSION, 7));
    }
    let ck = keys::category(&o.category);
    let new_category = o.category != ZERO32 && !records::exists(&*s, &ck)?;
    if new_category && o.category_name.is_empty() {
        return Err(Fail::field(codes::CATEGORY_NOT_FOUND, 4));
    }
    let cap_p = r.cap(&*s)?;
    let rb = typed::get::<RaterBudget, _>(&*s, &keys::rater_budget(&p, m))?;
    let change = check_5(cx, &*s, &p, m, &old, o.value, rb.spent, cap_p)?;
    if old.value == 0 && o.value != 0 && rb.count >= cx.params.max_ratings_per_rater {
        return Err(Fail::field(codes::RATING_LIMIT, 0));
    }
    let size = (i128::from(o.value) - i128::from(old.value)).unsigned_abs();
    let via = spend_grant(s, cx, MATTER_REP, size)?;
    if old.value == 0 && o.value != 0 && lists::raters_full(&*s, &k)? {
        return Err(Fail::field(codes::ARITHMETIC, 0));
    }
    if new_category {
        let c = Category { name: o.category_name.clone(), created_height: cx.block.height };
        typed::put(s, &ck, &c)?;
        numbers::assign(s, numbers::kind::REP_CATEGORY, &ZERO32, &o.category, cx.block.height)?;
    }
    let via = apply_5(s, cx, &p, m, change, via)?;
    lists::set(s, &k, o.value, cx.block.height, &via)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::meter::Meter;
    use crate::params::Params;
    use crate::ratings::ALL;
    use crate::signer::Signer;
    use crate::tdh::HeldLists;
    use crate::typed::{Capability, GrantBudget, GroupDef, RaterAt, RaterCount, RatingTotal};
    use crate::waves::membership::tests::{group, world, READ};
    use chain_state::{Overlay, State};
    use chain_tx::hash::B32;
    use chain_tx::ops::{budget, TARGET_PRINCIPAL};
    use chain_tx::rules::Rules;
    use chain_tx::wave_ops::{group as grp, wave, GroupRef, Member};

    const OTHER: B32 = [0x0b; 32];
    const W: B32 = [0x77; 32];

    fn params() -> Params {
        Params::new(Rules::row7_preview([0; 32]))
    }

    /// Wave W, controlled by OTHER, with read group `read`.
    fn wave_of(s: &mut State, read: GroupRef) {
        let w = Wave {
            version: 1,
            controller: OTHER,
            wave_type: 1,
            status: wave::OPEN,
            read_group: read,
            ..Wave::default()
        };
        typed::put(s, &keys::wave(&W), &w).unwrap();
    }

    fn op(value: i64, prior_version: u64, category: B32, name: &str) -> RatingSet {
        RatingSet {
            matter: MATTER_REP,
            target_kind: chain_tx::ops::TARGET_WAVE,
            target: W,
            category,
            category_name: name.into(),
            value,
            prior_version,
        }
    }

    /// RATING_SET as `who`, signed by `signer`, on day 9's lists; its
    /// result and the work it charged.
    fn run(
        s: &mut dyn StateWrite,
        lists: &HeldLists,
        who: B32,
        signer: &Signer,
        o: &RatingSet,
    ) -> (Result<(), Fail>, u64) {
        let h = chain_tx::header::TxHeader { principal: who, ..wallet_header() };
        let p = params();
        let m = Meter::unlimited();
        let c = Cx { tdh: lists, meter: &m, ..cx(&h, signer, &p) };
        (crate::handlers::rating::set(s, &c, o), m.op_work())
    }

    fn total(v: &dyn chain_state::StateView, category: &B32) -> RatingTotal {
        typed::get(v, &keys::rating_total(2, &W, lists::WAVE_REP, category)).unwrap()
    }

    #[test]
    fn a_wave_rating_is_state_matter_3_with_its_own_budget() {
        let (mut s, lists) = world();
        wave_of(&mut s, GroupRef::default());
        // P's REP budget is nearly spent on a person: no bearing on waves.
        typed::put(
            &mut s,
            &keys::principal(&OTHER),
            &crate::typed::Principal { kind: 1, status: 1, ..Default::default() },
        )
        .unwrap();
        let person = RatingSet {
            target_kind: TARGET_PRINCIPAL,
            target: OTHER,
            category: [0xca; 32],
            category_name: "Art".into(),
            ..op(140, 0, ZERO32, "")
        };
        assert_eq!(run(&mut s, &lists, P, &wallet(), &person).0, Ok(()));
        let mut o = Overlay::new(&s);
        // Two wallets read for cap(p), once; a wave with no read group reads
        // nothing more.
        assert_eq!(run(&mut o, &lists, P, &wallet(), &op(100, 0, ZERO32, "")), (Ok(()), 3 * READ + 2 * READ));
        let k = RatingKey { rater: P, matter: 3, target_kind: 2, target: W, category: ZERO32 };
        let r: Rating = typed::get(&o, &k.rating()).unwrap();
        assert_eq!((r.value, r.updated_height, r.via_grant, r.index), (100, BLOCK.height, ZERO32, 0));
        assert_eq!(total(&o, &ZERO32), RatingTotal { sum: 100, raters: 1 });
        assert_eq!(total(&o, &ALL), RatingTotal { sum: 100, raters: 1 });
        let rb: RaterBudget = typed::get(&o, &keys::rater_budget(&P, 3)).unwrap();
        assert_eq!((rb.spent, rb.count, rb.rater_index), (100, 1, 0));
        assert_eq!(typed::get::<RaterAt, _>(&o, &keys::rater_at(3, 0)).unwrap().rater, P);
        assert_eq!(typed::get::<RaterCount, _>(&o, &keys::rater_count(3)).unwrap().raters, 1);
        assert_eq!(typed::get::<RaterBudget, _>(&o, &keys::rater_budget(&P, 1)).unwrap().spent, 140, "REP's own");
        // Over the cap (150): refused; lowering stays allowed.
        assert_eq!(
            run(&mut o, &lists, P, &wallet(), &op(151, BLOCK.height, ZERO32, "")).0,
            Err(Fail::field(codes::OVER_RATING_BUDGET, 6))
        );
        assert_eq!(
            run(&mut o, &lists, P, &wallet(), &op(100, 0, ZERO32, "")).0,
            Err(Fail::field(codes::STALE_VERSION, 7))
        );
        // Erasing it empties matter 3's list.
        assert_eq!(run(&mut o, &lists, P, &wallet(), &op(0, BLOCK.height, ZERO32, "")).0, Ok(()));
        assert!(!records::exists(&o, &k.rating()).unwrap());
        assert!(!records::exists(&o, &keys::rater_count(3)).unwrap(), "RaterCount at 0 is deleted");
        assert!(!records::exists(&o, &keys::rater_at(3, 0)).unwrap());
        assert_eq!(total(&o, &ALL), RatingTotal { sum: 0, raters: 0 });
    }

    #[test]
    fn a_wave_rating_is_refused() {
        let (mut s, lists) = world();
        let go = |s: &State, who, o: &RatingSet| run(&mut Overlay::new(s), &lists, who, &wallet(), o).0;
        assert_eq!(go(&s, P, &op(5, 0, ZERO32, "")), Err(Fail::field(codes::NOT_FOUND, 3)), "no wave");
        wave_of(&mut s, GroupRef::default());
        assert_eq!(go(&s, OTHER, &op(5, 0, ZERO32, "")), Err(Fail::field(codes::SELF_RATING, 3)), "its controller");
        // A category: named to create it, else it must exist.
        let cat = chain_tx::ids::category_id("Memes");
        assert_eq!(go(&s, P, &op(5, 0, cat, "")), Err(Fail::field(codes::CATEGORY_NOT_FOUND, 4)));
        let mut o = Overlay::new(&s);
        assert_eq!(run(&mut o, &lists, P, &wallet(), &op(5, 0, cat, "Memes")).0, Ok(()));
        assert_eq!(typed::get::<Category, _>(&o, &keys::category(&cat)).unwrap().name, "Memes");
        assert_eq!(total(&o, &cat).sum, 5);
        assert_eq!(total(&o, &ALL).sum, 5);
        // A members-only wave: p must read it; the read group's reads are
        // charged with the cap's wallets, once.
        let readers = group(
            &mut s,
            4,
            GroupDef {
                predicate_mode: grp::LIST_ONLY,
                includes: vec![Member { kind: 1, value: OTHER }],
                ..GroupDef::default()
            },
        );
        wave_of(&mut s, readers);
        assert_eq!(
            run(&mut Overlay::new(&s), &lists, P, &wallet(), &op(5, 0, ZERO32, "")),
            (Err(Fail::field(codes::NOT_ELIGIBLE, 3)), 3 * READ + 2 * READ)
        );
        let readers = group(
            &mut s,
            5,
            GroupDef {
                predicate_mode: grp::ALL_CLAUSES,
                excludes: vec![Member { kind: 2, value: chain_tx::hash::address_word(&[0xee; 20]) }],
                ..GroupDef::default()
            },
        );
        wave_of(&mut s, readers);
        let (res, ru) = run(&mut Overlay::new(&s), &lists, P, &wallet(), &op(5, 0, ZERO32, ""));
        assert_eq!(
            (res, ru),
            (Ok(()), 3 * READ + 4 * READ),
            "Group, GroupDef and two wallets, the wallets shared with the cap"
        );
        // A CLOSED wave can be rated.
        let closed = Wave { status: wave::CLOSED, ..typed::get(&s, &keys::wave(&W)).unwrap() };
        typed::put(&mut s, &keys::wave(&W), &closed).unwrap();
        assert_eq!(go(&s, P, &op(5, 0, ZERO32, "")), Ok(()));
    }

    #[test]
    fn max_ratings_per_rater_counts_matter_3() {
        let (mut s, lists) = world();
        wave_of(&mut s, GroupRef::default());
        let mut rules = Rules::row7_preview([0; 32]);
        rules.max_ratings_per_rater = 1;
        let p = Params::new(rules);
        let h = chain_tx::header::TxHeader { principal: P, ..wallet_header() };
        let w = wallet();
        let c = Cx { tdh: &lists, ..cx(&h, &w, &p) };
        set(&mut s, &c, &op(5, 0, ZERO32, "")).unwrap();
        let cat = chain_tx::ids::category_id("Memes");
        assert_eq!(set(&mut s, &c, &op(5, 0, cat, "Memes")), Err(Fail::field(codes::RATING_LIMIT, 0)));
        // Changing the one it has is no new rating.
        assert_eq!(set(&mut s, &c, &op(7, BLOCK.height, ZERO32, "")), Ok(()));
    }

    #[test]
    fn a_session_key_spends_its_rep_budget() {
        let (mut s, lists) = world();
        wave_of(&mut s, GroupRef::default());
        let g = Capability {
            budgets: vec![GrantBudget { kind: budget::REP, asset_id: ZERO32, limit: 50, spent: 0 }],
            ..live_grant()
        };
        typed::put(&mut s, &keys::capability(&GRANT), &g).unwrap();
        let key = session(g);
        let mut o = Overlay::new(&s);
        assert_eq!(
            run(&mut o, &lists, P, &key, &op(60, 0, ZERO32, "")).0,
            Err(Fail::field(codes::OVER_GRANT_BUDGET, 0))
        );
        assert_eq!(run(&mut o, &lists, P, &key, &op(40, 0, ZERO32, "")).0, Ok(()));
        let k = RatingKey { rater: P, matter: 3, target_kind: 2, target: W, category: ZERO32 };
        assert_eq!(typed::get::<Rating, _>(&o, &k.rating()).unwrap().via_grant, GRANT);
        let spent = typed::get::<Capability, _>(&o, &keys::capability(&GRANT)).unwrap().budgets[0].spent;
        assert_eq!(spent, 40);
    }

    #[test]
    fn a_reduction_of_matter_3_holds_its_rater() {
        let (mut s, lists) = world();
        wave_of(&mut s, GroupRef::default());
        let red = crate::typed::RatingReduce { rater: P, matter: 3, next: 1, num: 1, den: 2 };
        typed::put(&mut s, &keys::rating_reduce(), &red).unwrap();
        assert_eq!(
            run(&mut Overlay::new(&s), &lists, P, &wallet(), &op(5, 0, ZERO32, "")).0,
            Err(Fail::field(codes::REDUCTION_UNDER_WAY, 0))
        );
        // A reduction of P's REP does not hold its wave REP.
        typed::put(&mut s, &keys::rating_reduce(), &crate::typed::RatingReduce { matter: 1, ..red }).unwrap();
        assert_eq!(run(&mut Overlay::new(&s), &lists, P, &wallet(), &op(5, 0, ZERO32, "")).0, Ok(()));
    }
}
