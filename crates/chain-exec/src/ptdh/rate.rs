//! PTDH_RATE (0x0804, P65 section 6): a grantee rates as its grantor g,
//! from g's budget, through a grant whose scope covers the rating.
//!
//! The body is RATING_SET's seven fields and `grantId` as field 8. The
//! rating is g's own: rater g, `viaGrant` the grant. A `targetKind` of 2
//! rates a wave with state matter 3, wave REP, as the waves row's RATING_SET
//! of a wave does. A grantee sets only a rating of g that is absent or whose
//! `viaGrant` is this grant; it never edits g's own ratings or another
//! grantee's.
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | the grant exists; it is not ENDED; g is its grantor | 0x2802, 0x2807; field 8 |
//! | 2 | the actor is its grantee; a wallet grantee only as itself, principal zero | 0x2803, field 8 |
//! | 3 | RATING_SET's 0x2705, for g | 0x2705, 0 |
//! | 4 | the grant has not lapsed: `endDay` 0 or `Meta.tdhCycleCurrent < endDay` | 0x2805, 0 |
//! | 5 | the scope covers the matter and the category; a wave by UNLIMITED, WAVE_REP or `repWaves` | 0x2804, 0 |
//! | 6 | an identity is neither g, the grantee, nor a wallet grantee's identity; a wave exists, g is not its controller and g reads it | 0x2701, 0x1002, 0x260A; field 3 |
//! | 7 | an identity target: RATING_SET's target rules, for g's rating | 0x100F, field 3; 0x210C, 0 |
//! | 8 | `priorVersion` is the rating's `updatedHeight` | 0x1001, field 7 |
//! | 9 | the rating is absent or via this grant | 0x2810, 0 |
//! | 10 | the category exists, or the name creates it, where the scope may | 0x2703, field 4 |
//! | 11 | a repeat writes no rating and changes no `used` | - |
//! | 12 | `used_new = used_m - abs(old) + abs(value)` at most `amount`, or at most `used_m` | 0x2806, 0 |
//! | 13 | g's `spent` within `min(cap(g), 2^59)`, or not rising | 0x2702, field 6 |
//! | 14 | a new rating of g: below `maxRatingsPerRater` | 0x2704, 0 |
//! | 15 | a session key's REP or NIC budget covers `abs(value - old)`; a wave rating spends REP | 0x100D, 0 |
//! | - | a new rating takes no total's `raters` past 2^64 - 1 | 0x1008, 0 |
//!
//! The rating is g's, so a wave's rules apply to g and never to the
//! grantee (owner, 22 November): its controller rule and its read group.
//! Effects: the grant's `used_m` becomes `used_new` and g's summary's moves
//! with it; RATING_SET's effects then run as g's, with `viaGrant` the
//! grant. The grantee pays the fee (the fee step's).
//!
//! **Work** (P65 section 12). It starts from RATING_SET's opWork for its
//! target. Each read of its own is charged as made and once a
//! transaction, at the present price or, for a record that isn't there,
//! the absent one (`readRu`): the grant (check 1), Meta (4), the scope (5), a wallet
//! grantee's AddressBinding (6, an identity target), g's Principal (13, or
//! 6 when a wave's read group reads g's wallets) and g's PtdhHolder (the
//! effects, when `used` moves). Beside them run
//! RATING_SET's charges for its target kind: `cap(g)`'s wallets at check
//! 13 for an identity, and for a wave its WavesImport, Wave and
//! RaterCount reads and g's membership reads through `waves::Reader`, which
//! reads g's wallets once for checks 6 and 13. The existing Rating is read
//! once check 6 passes, and every later check uses that read.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::ops::{MATTER_NIC, MATTER_REP, TARGET_WAVE};
use chain_tx::ptdh_ops::PtdhRate;

use super::{holder, own, put_holder, scope, status};
use crate::bindings::merge;
use crate::error::{ExecError, Fail};
use crate::handlers::rating::{spend_grant, SPENT_MAX};
use crate::handlers::Cx;
use crate::numbers;
use crate::ratings::{cap, lists, scan, RatingKey};
use crate::signer::Signer;
use crate::typed::{self, Category, Meta, Principal, PtdhGrant, PtdhHolder, PtdhScope, RaterBudget, Rating, Wave};
use crate::waves::Reader;

/// Field 8, `grantId`.
const GRANT_FIELD: u32 = 8;

/// PTDH_RATE's handler after step 9.
pub fn rate(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PtdhRate) -> Result<(), Fail> {
    let b = &o.rating;
    let wave = b.target_kind == TARGET_WAVE;
    if wave {
        // 5.4: a wave rating's WavesImport, Wave and RaterCount reads, as
        // RATING_SET of a wave charges them.
        cx.meter.add(chain_tx::work::wave_rating_work(cx.params))?;
    }
    // 1.
    let gk = keys::ptdh_grant(&o.grant_id);
    let present = records::exists(&*s, &gk)?;
    read(cx, present)?;
    if !present {
        return Err(Fail::field(codes::PTDH_GRANT_ABSENT, GRANT_FIELD));
    }
    let mut grant = typed::get::<PtdhGrant, _>(&*s, &gk)?;
    if grant.status == status::ENDED {
        return Err(Fail::field(codes::PTDH_NOT_LIVE, GRANT_FIELD));
    }
    let g = grant.grantor;
    // 2.
    if !is_grantee(cx, &grant) {
        return Err(Fail::field(codes::PTDH_NOT_GRANTEE, GRANT_FIELD));
    }
    // The state matter: a wave's REP is 3 (P61 1.15).
    let m = if wave { lists::WAVE_REP } else { b.matter };
    // 3. RatingReduce, then, for an identity target, MergeWork alone (P65
    // section 12's order; `scan::merge_names` says why it is enough).
    // P61, rule version 10: under a rule set that runs the merges the
    // keyed `MergeWork[g]`, or g MERGING, in place of the singleton, and
    // for every target, a wave's included (5.5: neither side of a merge
    // rates until it ends, itself or through a grantee).
    let merges = chain_tx::merges::runs(&cx.params.rules);
    let merging = |s: &dyn StateWrite| match merges {
        true => crate::merges::names(s, &g),
        false => scan::merge_names(s, &g),
    };
    if scan::reducing(&*s, &g, m)? || ((merges || !wave) && merging(&*s)?) {
        return Err(Fail::field(codes::REDUCTION_UNDER_WAY, 0));
    }
    // 4. Lazily and exactly: no lapse needs the grant scan to have run.
    read(cx, records::exists(&*s, &keys::meta())?)?;
    let n = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
    if grant.end_day != 0 && n >= grant.end_day {
        return Err(Fail::field(codes::PTDH_LAPSED, 0));
    }
    // 5. A live grant's scope is there while the grant names it.
    read(cx, true)?;
    let sc = typed::get_present::<PtdhScope, _>(&*s, &keys::ptdh_scope(&grant.scope_id), "a grant's scope is absent")?;
    let flags = sc.scope.flags;
    let unlimited = flags & scope::UNLIMITED != 0;
    let covered = match (wave, b.matter) {
        (true, _) => unlimited || flags & scope::WAVE_REP != 0 || sc.scope.rep_waves.binary_search(&b.target).is_ok(),
        (false, MATTER_REP) => {
            unlimited || flags & scope::REP != 0 || sc.scope.categories.binary_search(&b.category).is_ok()
        }
        (false, MATTER_NIC) => unlimited || flags & scope::NIC != 0,
        _ => false,
    };
    if !covered {
        return Err(Fail::field(codes::PTDH_OUT_OF_SCOPE, 0));
    }
    // 6. The wave's rules read g, through a reader of g's own.
    let mut r = Reader::for_principal(g, cx.block.time_ms, cx.params.prices().read(), cx.tdh, cx.meter);
    let mut principal_read = false;
    if wave {
        let wk = keys::wave(&b.target);
        if !records::exists(&*s, &wk)? {
            return Err(Fail::field(codes::NOT_FOUND, 3));
        }
        let w: Wave = typed::get(&*s, &wk)?;
        // P61, "A wave's REP after merges": from rule version 10 the wave's
        // controller is neither g nor an entry of g's `mergedFrom`. g's
        // Principal is charged where it is first read, and not again.
        let aliases = match chain_tx::merges::runs(&cx.params.rules) {
            true => {
                read(cx, records::exists(&*s, &keys::principal(&g))?)?;
                principal_read = true;
                typed::get::<Principal, _>(&*s, &keys::principal(&g))?.merged_from
            }
            false => Vec::new(),
        };
        if w.controller == g || aliases.contains(&w.controller) {
            return Err(Fail::field(codes::SELF_RATING, 3));
        }
        let member = r.is_member(&*s, &w.read_group, false)?;
        // A read group that reached g's wallets read g's Principal for
        // their count: charged here, where it was read, and not again.
        if read_wallets(&r) {
            read(cx, true)?;
            principal_read = true;
        }
        if !member {
            return Err(Fail::field(codes::NOT_ELIGIBLE, 3));
        }
    } else {
        // A wallet grantee's AddressBinding is read before the target is
        // compared, in P65 section 12's pinned order.
        let grantee_identity = own_identity(&*s, cx, &grant)?;
        if b.target == g || b.target == grantee_identity {
            return Err(Fail::field(codes::SELF_RATING, 3));
        }
    }
    // The existing rating, read once check 6 passes, for either target
    // kind; the checks after it and the effects use this one read.
    let k = RatingKey { rater: g, matter: m, target_kind: b.target_kind, target: b.target, category: b.category };
    let has_old = records::exists(&*s, &k.rating())?;
    let old = typed::get::<Rating, _>(&*s, &k.rating())?;
    // 7.
    let mut champion_target = false;
    if !wave {
        let tk = keys::principal(&b.target);
        let target = typed::get::<Principal, _>(&*s, &tk)?;
        champion_target = target.is_champion();
        if !records::exists(&*s, &tk)? || target.kind != Principal::PERSON {
            return Err(Fail::field(codes::TARGET_INACTIVE, 3));
        }
        let merged = target.status == Principal::MERGING || target.status == Principal::MERGED;
        if merged && !merge::lowers(old.value, b.value) {
            return Err(Fail::field(codes::MERGED, 0));
        }
        if !merged && !target.counts_as_active() {
            return Err(Fail::field(codes::TARGET_INACTIVE, 3));
        }
    }
    // 8.
    if old.updated_height != b.prior_version {
        return Err(Fail::field(codes::STALE_VERSION, 7));
    }
    // 9.
    if has_old && old.via_grant != o.grant_id {
        return Err(Fail::field(codes::PTDH_RATING_NOT_OURS, 0));
    }
    // 10. A named-category scope covers listed categories only, which
    // exist, so only REP-any and UNLIMITED can reach a new one. A wave's
    // category zero needs no record.
    let ck = keys::category(&b.category);
    let new_category = match wave {
        true => b.category != ZERO32 && !records::exists(&*s, &ck)?,
        false => b.matter == MATTER_REP && !records::exists(&*s, &ck)?,
    };
    if new_category && b.category_name.is_empty() {
        return Err(Fail::field(codes::CATEGORY_NOT_FOUND, 4));
    }
    // 11 and 12. A repeat leaves `used` as it is, which passes.
    let (old_size, new_size) = (old.value.unsigned_abs(), b.value.unsigned_abs());
    let used = *own::grant_used(&mut grant, m)?;
    let used_new: u64 = (i128::from(used) - i128::from(old_size) + i128::from(new_size))
        .try_into()
        .map_err(|_| ExecError::Invariant("a grant's used below a rating it holds"))?;
    if used_new > grant.amount && used_new > used {
        return Err(Fail::field(codes::PTDH_GRANT_USED, 0));
    }
    // 13. g's REP, NIC or wave REP never passes its TDH, the budget
    // families' cap C over all of g's wallets. g's Principal is no
    // envelope's here, so its read is charged; a repeat makes these reads
    // too.
    if !principal_read {
        read(cx, records::exists(&*s, &keys::principal(&g))?)?;
    }
    let cap_g = match wave {
        true => r.cap(&*s)?,
        false => {
            cx.meter.add(cx.params.rules.prices().cap_wallet() * cap::wallets_read(&*s, &g)?)?;
            cap::cap(&*s, cx.tdh, &g)?
        }
    };
    // RaterBudget after cap(g)'s reads, as RATING_SET's check 5 reads them.
    let rb = typed::get::<RaterBudget, _>(&*s, &keys::rater_budget(&g, m))?;
    let spent = i128::from(rb.spent);
    let spent_new = spent - i128::from(old_size) + i128::from(new_size);
    if spent_new > cap_g.min(SPENT_MAX) as i128 && spent_new > spent {
        return Err(Fail::field(codes::OVER_RATING_BUDGET, 6));
    }
    // 14.
    if old.value == 0 && b.value != 0 && rb.count >= cx.params.max_ratings_per_rater {
        return Err(Fail::field(codes::RATING_LIMIT, 0));
    }
    // 15. The rating's viaGrant is the pTDH grant, whoever signs.
    let budget = if b.matter == MATTER_NIC && !wave { MATTER_NIC } else { MATTER_REP };
    spend_grant(s, cx, budget, (i128::from(b.value) - i128::from(old.value)).unsigned_abs())?;
    if old.value == 0 && b.value != 0 && lists::raters_full(&*s, &k)? {
        return Err(Fail::field(codes::ARITHMETIC, 0));
    }

    if new_category {
        let c = Category { name: b.category_name.clone(), created_height: cx.block.height };
        typed::put(s, &ck, &c)?;
        numbers::assign(s, numbers::kind::REP_CATEGORY, &ZERO32, &b.category, cx.block.height)?;
    }
    if b.value == old.value {
        return Ok(());
    }
    if used_new != used {
        *own::grant_used(&mut grant, m)? = used_new;
        typed::put(s, &gk, &grant)?;
        let hk = keys::ptdh_holder(holder::PRINCIPAL, &g);
        read(cx, true)?;
        let mut h = typed::get_present::<PtdhHolder, _>(&*s, &hk, "a grantor with a live grant has no PtdhHolder")?;
        let total = own::holder_used(&mut h, m)?;
        *total = (i128::from(*total) + i128::from(used_new) - i128::from(used))
            .try_into()
            .map_err(|_| ExecError::Invariant("a summary's used out of range"))?;
        put_holder(s, holder::PRINCIPAL, &g, &h)?;
    }
    lists::set(s, &k, b.value, cx.block.height, &o.grant_id)?;
    // Founder-run champions (rule version 17), the rating branch, as
    // RATING_SET's: a rating of a champion, of any matter, which the
    // target's Principal read in check 7 shows, reads the Champion and
    // cap(target), charged as made, and runs the freeze rule with the
    // champion's live score (`champions::run_rule`).
    if cx.params.rules.champions() && champion_target {
        cx.meter.add(chain_tx::work::champions::BRANCH)?;
        crate::champions::run_rule(s, cx.tdh, &b.target, cx.block.time_ms)?;
    }
    Ok(())
}

/// Check 2: an identity grantee acts as its principal, by a bound wallet
/// or a session key whose grant lists 0x0804; a wallet grantee acts only
/// as itself, with principal zero, bound or not.
fn is_grantee(cx: &Cx<'_>, grant: &PtdhGrant) -> bool {
    let p = cx.header.principal;
    match grant.grantee_kind {
        holder::PRINCIPAL => p != ZERO32 && p == grant.grantee,
        holder::ADDRESS => {
            let signer = match cx.signer {
                Signer::PreIdentity { address } | Signer::Wallet { address } => Some(address_word(address)),
                _ => None,
            };
            p == ZERO32 && signer == Some(grant.grantee)
        }
        _ => false,
    }
}

/// The identity the grantee is or acts for: an identity grantee itself, a
/// wallet grantee's identity while bound (its AddressBinding, one read),
/// else none (zero, which no target is).
fn own_identity(s: &dyn StateWrite, cx: &Cx<'_>, grant: &PtdhGrant) -> Result<B32, Fail> {
    match grant.grantee_kind {
        holder::PRINCIPAL => Ok(grant.grantee),
        _ => {
            let Some(w) = chain_tx::hash::word_address(&grant.grantee) else { return Ok(ZERO32) };
            let b = crate::bindings::binding_of(s, &w)?;
            read(cx, b.is_some())?;
            Ok(b.map_or(ZERO32, |b| b.principal_id))
        }
    }
}

/// Whether g's reader has read g's wallets, so g's Principal for their
/// count: an identity always holds one, whose BoundAt read the log keeps.
fn read_wallets(r: &Reader<'_>) -> bool {
    r.reads.iter().any(|k| chain_state::keys::family_of(k) == Some(chain_state::keys::family::BOUND_AT))
}

/// One read of PTDH_RATE's own, beside RATING_SET's opWork it starts from,
/// charged as made and once a transaction at the present or absent price
/// (P65 section 12, `readRu`).
fn read(cx: &Cx<'_>, present: bool) -> Result<(), Fail> {
    cx.meter.add(crate::ptdh::mask::Reads::one(present).ru(cx.params.prices()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::BLOCK;
    use crate::meter::Meter;
    use crate::params::Params;
    use crate::ptdh::fixture::*;
    use crate::typed::{Capability, GrantBudget, GroupDef, MergeWork, RatingReduce};
    use crate::waves::membership::tests::group;
    use chain_state::{Overlay, State, StateView};
    use chain_tx::header::TxHeader;
    use chain_tx::ops::{budget, RatingSet, TARGET_PRINCIPAL};
    use chain_tx::ptdh_ops::GrantScope;
    use chain_tx::wave_ops::{group as grp, wave, Member};

    const G: B32 = [0x91; 32];
    const GW: [u8; 20] = [0x91; 20];
    const H: B32 = [0x92; 32];
    const HW: [u8; 20] = [0x92; 20];
    const T: B32 = [0x7a; 32];
    const TW: [u8; 20] = [0x7a; 20];
    const LOOSE: [u8; 20] = [0x94; 20];
    const CAT: B32 = [0xca; 32];
    const GRANT: B32 = [0x88; 32];
    const SCOPE: B32 = [0x89; 32];
    const KEY_GRANT: B32 = [0x6b; 32];

    fn rep() -> GrantScope {
        GrantScope { flags: scope::REP, ..GrantScope::default() }
    }

    /// G (1,000 TDH) granted `amount` to H under `sc`; T is an identity
    /// and CAT a REP category.
    fn world(sc: GrantScope, amount: u64) -> World {
        let mut w = World::new();
        w.identity(G, &[(GW, 1_000)]);
        w.identity(H, &[(HW, 0)]);
        w.identity(T, &[(TW, 0)]);
        w.wallet(LOOSE, 0);
        typed::put(&mut w.s, &keys::category(&CAT), &Category { name: "Art".into(), created_height: 1 }).unwrap();
        typed::put(&mut w.s, &keys::ptdh_scope(&SCOPE), &PtdhScope { refs: 1, scope: sc }).unwrap();
        let gr = PtdhGrant {
            grantor: G,
            grantee_kind: holder::PRINCIPAL,
            grantee: H,
            scope_id: SCOPE,
            amount,
            status: status::ACTIVE,
            ..PtdhGrant::default()
        };
        typed::put(&mut w.s, &keys::ptdh_grant(&GRANT), &gr).unwrap();
        let h = PtdhHolder { out_rep: amount, out_wave_rep: amount, grants_out: 1, ..PtdhHolder::default() };
        typed::put(&mut w.s, &keys::ptdh_holder(holder::PRINCIPAL, &G), &h).unwrap();
        w
    }

    fn body(value: i64, prior: u64) -> PtdhRate {
        PtdhRate {
            rating: RatingSet {
                matter: MATTER_REP,
                target_kind: TARGET_PRINCIPAL,
                target: T,
                category: CAT,
                category_name: String::new(),
                value,
                prior_version: prior,
            },
            grant_id: GRANT,
        }
    }

    fn wave_body(value: i64, category: B32, name: &str) -> PtdhRate {
        PtdhRate {
            rating: RatingSet {
                matter: MATTER_REP,
                target_kind: TARGET_WAVE,
                target: W_PHOTO,
                category,
                category_name: name.into(),
                value,
                prior_version: 0,
            },
            grant_id: GRANT,
        }
    }

    /// PTDH_RATE signed as `header` and `signer`, under `params`: its
    /// result and the work it added.
    fn run_metered(
        w: &World,
        s: &mut dyn StateWrite,
        header: &TxHeader,
        signer: &Signer,
        params: &Params,
        o: &PtdhRate,
    ) -> (Result<(), Fail>, u64) {
        let m = Meter::unlimited();
        let c = Cx { tdh: &w.lists, meter: &m, ..crate::handlers::testkit::cx(header, signer, params) };
        (rate(s, &c, o), m.op_work())
    }

    fn run_signed(
        w: &World,
        s: &mut dyn StateWrite,
        header: &TxHeader,
        signer: &Signer,
        params: &Params,
        o: &PtdhRate,
    ) -> Result<(), Fail> {
        run_metered(w, s, header, signer, params, o).0
    }

    /// PTDH_RATE by identity p's wallet `a`.
    fn run(w: &World, s: &mut dyn StateWrite, p: B32, a: [u8; 20], o: &PtdhRate) -> Result<(), Fail> {
        let (h, signer) = signed_by(p, a);
        run_signed(w, s, &h, &signer, &ptdh_params(), o)
    }

    /// The grantee H rates on a copy of `s`.
    fn by_h(w: &World, s: &State, o: &PtdhRate) -> Result<(), Fail> {
        run(w, &mut Overlay::new(s), H, HW, o)
    }

    /// PTDH_RATE by wallet `a` as itself, principal zero.
    fn run_as_wallet(w: &World, s: &mut dyn StateWrite, a: [u8; 20], o: &PtdhRate) -> Result<(), Fail> {
        let h = TxHeader { principal: ZERO32, key_type: 1, key_id: address_word(&a), ..TxHeader::default() };
        run_signed(w, s, &h, &Signer::PreIdentity { address: a }, &ptdh_params(), o)
    }

    fn rating_key(target: &B32, m: u8, category: &B32) -> RatingKey {
        let target_kind = if m == lists::WAVE_REP { TARGET_WAVE } else { TARGET_PRINCIPAL };
        RatingKey { rater: G, matter: m, target_kind, target: *target, category: *category }
    }

    fn g_rating(s: &dyn StateView, target: &B32, m: u8, category: &B32) -> Rating {
        typed::get::<Rating, _>(s, &rating_key(target, m, category).rating()).unwrap()
    }

    fn used(s: &dyn StateView) -> (u64, u64) {
        let gr = typed::get::<PtdhGrant, _>(s, &keys::ptdh_grant(&GRANT)).unwrap();
        let h = typed::get::<PtdhHolder, _>(s, &keys::ptdh_holder(holder::PRINCIPAL, &G)).unwrap();
        (gr.used_rep, h.used_rep)
    }

    fn fail(code: u16, field: u32) -> Result<(), Fail> {
        Err(Fail::field(code, field))
    }

    /// Founder-run champions (rule version 17), the rating branch: a rating
    /// of a champion, REP or NIC, runs the freeze rule, its two reads
    /// charged (`BRANCH`), as RATING_SET's does. Under a rule set without
    /// the champions, or of a target that is no champion, the same rating
    /// reads and writes nothing more.
    #[test]
    fn a_rating_of_a_champion_runs_the_freeze_rule() {
        use crate::typed::Champion;
        let mut w = world(rep(), 500);
        let (h, signer) = signed_by(H, HW);
        let mut rules = ptdh_params().rules;
        rules.champions = true;
        let on = Params::new(rules);
        // A target that is no champion, under the champions: as without.
        let (r, none) = run_metered(&w, &mut Overlay::new(&w.s), &h, &signer, &on, &body(-300, 0));
        let (r0, off) = run_metered(&w, &mut Overlay::new(&w.s), &h, &signer, &ptdh_params(), &body(-300, 0));
        assert_eq!((&r, none), (&r0, off));
        assert_eq!(r0, Ok(()));
        // T marked a champion.
        let pr = typed::get::<Principal, _>(&w.s, &keys::principal(&T)).unwrap();
        let marked = Principal { flags: chain_tx::champions::PRINCIPAL_CHAMPION, ..pr };
        typed::put(&mut w.s, &keys::principal(&T), &marked).unwrap();
        let rec = Champion { founder: G, charter_hash: [1; 32], daily_out_cap: 1, ..Champion::default() };
        typed::put(&mut w.s, &keys::champion(&T), &rec).unwrap();
        let mut o = Overlay::new(&w.s);
        let (r, work) = run_metered(&w, &mut o, &h, &signer, &on, &body(-300, 0));
        assert_eq!(r, Ok(()));
        let now = typed::get::<Champion, _>(&o, &keys::champion(&T)).unwrap();
        assert_eq!((now.frozen_since_ms, now.clear_at_ms), (BLOCK.time_ms, 0), "REP -300 and no TDH: frozen");
        assert_eq!(work, off + chain_tx::work::champions::BRANCH);
        // Without the champions: no freeze, and no work more.
        let mut o = Overlay::new(&w.s);
        let (r, without) = run_metered(&w, &mut o, &h, &signer, &ptdh_params(), &body(-300, 0));
        assert_eq!((r, without), (Ok(()), off));
        assert_eq!(typed::get::<Champion, _>(&o, &keys::champion(&T)).unwrap(), rec);
        // A NIC rating runs it too, under a grant of both matters: REP -300
        // that no rule has seen, given without the champions, freezes it at
        // the NIC rating.
        let mut w = world(GrantScope { flags: scope::REP | scope::NIC, ..GrantScope::default() }, 500);
        typed::put(&mut w.s, &keys::principal(&T), &marked).unwrap();
        typed::put(&mut w.s, &keys::champion(&T), &rec).unwrap();
        let mut o = Overlay::new(&w.s);
        assert_eq!(run_metered(&w, &mut o, &h, &signer, &ptdh_params(), &body(-300, 0)).0, Ok(()));
        assert_eq!(typed::get::<Champion, _>(&o, &keys::champion(&T)).unwrap(), rec);
        let nic = PtdhRate {
            rating: RatingSet { matter: MATTER_NIC, category: ZERO32, ..body(-200, 0).rating },
            grant_id: GRANT,
        };
        let (r, nic_off) = run_metered(&w, &mut Overlay::new(&o), &h, &signer, &ptdh_params(), &nic);
        assert_eq!(r, Ok(()));
        let mut o2 = Overlay::new(&o);
        assert_eq!(
            run_metered(&w, &mut o2, &h, &signer, &on, &nic),
            (Ok(()), nic_off + chain_tx::work::champions::BRANCH)
        );
        let now = typed::get::<Champion, _>(&o2, &keys::champion(&T)).unwrap();
        assert_eq!((now.frozen_since_ms, now.clear_at_ms), (BLOCK.time_ms, 0));
    }

    #[test]
    fn a_grantee_rates_as_its_grantor() {
        let w = world(rep(), 500);
        let mut o = Overlay::new(&w.s);
        assert_eq!(run(&w, &mut o, H, HW, &body(300, 0)), Ok(()));
        let r = g_rating(&o, &T, lists::REP, &CAT);
        assert_eq!((r.value, r.via_grant, r.updated_height), (300, GRANT, BLOCK.height));
        assert_eq!(used(&o), (300, 300));
        assert_eq!(typed::get::<RaterBudget, _>(&o, &keys::rater_budget(&G, 1)).unwrap().spent, 300, "g's spent");
        // A smaller size gives back the difference, whatever the sign.
        assert_eq!(run(&w, &mut o, H, HW, &body(-200, BLOCK.height)), Ok(()));
        assert_eq!(used(&o), (200, 200));
        // A repeat writes nothing.
        let before = o.diff().clone();
        assert_eq!(run(&w, &mut o, H, HW, &body(-200, BLOCK.height)), Ok(()));
        assert_eq!(o.diff(), &before);
        // Erasing it returns all of it.
        assert_eq!(run(&w, &mut o, H, HW, &body(0, BLOCK.height)), Ok(()));
        assert_eq!(used(&o), (0, 0));
        assert!(!records::exists(&o, &rating_key(&T, lists::REP, &CAT).rating()).unwrap());
    }

    #[test]
    fn the_checks_run_in_order() {
        let w = world(rep(), 500);
        // 1. Absent, then ENDED: field 8.
        let absent = PtdhRate { grant_id: [0x01; 32], ..body(5, 0) };
        assert_eq!(by_h(&w, &w.s, &absent), fail(codes::PTDH_GRANT_ABSENT, 8));
        let gk = keys::ptdh_grant(&GRANT);
        let gr = typed::get::<PtdhGrant, _>(&w.s, &gk).unwrap();
        let mut s = w.s.copy_full();
        typed::put(&mut s, &gk, &PtdhGrant { status: status::ENDED, ..gr.clone() }).unwrap();
        assert_eq!(by_h(&w, &s, &body(5, 0)), fail(codes::PTDH_NOT_LIVE, 8));
        // 2. Neither g nor anyone else but the grantee acts.
        for (p, a) in [(G, GW), (T, TW)] {
            assert_eq!(run(&w, &mut Overlay::new(&w.s), p, a, &body(5, 0)), fail(codes::PTDH_NOT_GRANTEE, 8));
        }
        // 3. A reduction of g's REP under way.
        let mut s = w.s.copy_full();
        let red = RatingReduce { rater: G, matter: 1, next: 1, num: 1, den: 2 };
        typed::put(&mut s, &keys::rating_reduce(), &red).unwrap();
        assert_eq!(by_h(&w, &s, &body(5, 0)), fail(codes::REDUCTION_UNDER_WAY, 0));
        // 3. A merge under way naming g, as the one merged or the one it
        // merges into; one naming neither doesn't hold g.
        let other = [0x95; 32];
        for (from, into, held) in [(G, other, true), (other, G, true), (other, [0x96; 32], false)] {
            let mut s = w.s.copy_full();
            let mw = MergeWork { from, into, day: DAY, stage: 2, matter: 0, next: 0 };
            typed::put(&mut s, &keys::merge_work(), &mw).unwrap();
            let want = if held { fail(codes::REDUCTION_UNDER_WAY, 0) } else { Ok(()) };
            assert_eq!(by_h(&w, &s, &body(5, 0)), want, "{from:?} into {into:?}");
        }
        // 4. Lapsed from its end day on, before the grant scan reaches it;
        // live the day before.
        let mut s = w.s.copy_full();
        typed::put(&mut s, &gk, &PtdhGrant { end_day: DAY, ..gr.clone() }).unwrap();
        assert_eq!(by_h(&w, &s, &body(5, 0)), fail(codes::PTDH_LAPSED, 0));
        typed::put(&mut s, &gk, &PtdhGrant { end_day: DAY + 1, ..gr.clone() }).unwrap();
        assert_eq!(by_h(&w, &s, &body(5, 0)), Ok(()));
        // 5. A NIC scope, REP in other categories, or votes and wave REP
        // don't cover a REP rating; a listed category and UNLIMITED do.
        for sc in [
            GrantScope { flags: scope::NIC, ..GrantScope::default() },
            GrantScope { categories: vec![[0x01; 32]], ..GrantScope::default() },
            GrantScope { flags: scope::WAVE_REP | scope::DECISIONS, ..GrantScope::default() },
        ] {
            let x = world(sc, 500);
            assert_eq!(by_h(&x, &x.s, &body(5, 0)), fail(codes::PTDH_OUT_OF_SCOPE, 0));
        }
        for sc in [
            GrantScope { categories: vec![CAT], ..GrantScope::default() },
            GrantScope { flags: scope::UNLIMITED, ..GrantScope::default() },
        ] {
            let x = world(sc, 500);
            assert_eq!(by_h(&x, &x.s, &body(5, 0)), Ok(()));
        }
        // 6. Neither g nor the grantee.
        for t in [G, H] {
            let o = PtdhRate { rating: RatingSet { target: t, ..body(5, 0).rating }, grant_id: GRANT };
            assert_eq!(by_h(&w, &w.s, &o), fail(codes::SELF_RATING, 3));
        }
        // 7. RATING_SET's target rules: an absent target, and a SHARED
        // account, are no identity.
        let o = PtdhRate { rating: RatingSet { target: [0x0e; 32], ..body(5, 0).rating }, grant_id: GRANT };
        assert_eq!(by_h(&w, &w.s, &o), fail(codes::TARGET_INACTIVE, 3));
        let mut s = w.s.copy_full();
        let shared = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&[0x0e; 32]), &shared).unwrap();
        assert_eq!(by_h(&w, &s, &o), fail(codes::TARGET_INACTIVE, 3));
        // 8. The rating's version.
        assert_eq!(by_h(&w, &w.s, &body(5, 7)), fail(codes::STALE_VERSION, 7));
        // 9. g's own rating of T, or another grant's, is not this grant's.
        for via in [ZERO32, [0x77; 32]] {
            let mut s = w.s.copy_full();
            lists::set(&mut s, &rating_key(&T, lists::REP, &CAT), 40, 3, &via).unwrap();
            assert_eq!(by_h(&w, &s, &body(5, 3)), fail(codes::PTDH_RATING_NOT_OURS, 0));
        }
        // 10. A new category needs its name, and REP-any may create one.
        let new_cat = chain_tx::ids::category_id("Photo");
        let o = PtdhRate { rating: RatingSet { category: new_cat, ..body(5, 0).rating }, grant_id: GRANT };
        assert_eq!(by_h(&w, &w.s, &o), fail(codes::CATEGORY_NOT_FOUND, 4));
        let named =
            PtdhRate { rating: RatingSet { category_name: "Photo".into(), ..o.rating.clone() }, grant_id: GRANT };
        let mut ov = Overlay::new(&w.s);
        assert_eq!(run(&w, &mut ov, H, HW, &named), Ok(()));
        assert_eq!(typed::get::<Category, _>(&ov, &keys::category(&new_cat)).unwrap().name, "Photo");
        // 12. No more than the grant carries.
        assert_eq!(by_h(&w, &w.s, &body(501, 0)), fail(codes::PTDH_GRANT_USED, 0));
        // 13. g's spent within cap(g): g gave 800 of its own already.
        let mut s = w.s.copy_full();
        lists::set(&mut s, &rating_key(&[0x7b; 32], lists::REP, &CAT), 800, 3, &ZERO32).unwrap();
        assert_eq!(by_h(&w, &s, &body(201, 0)), fail(codes::OVER_RATING_BUDGET, 6));
        assert_eq!(by_h(&w, &s, &body(200, 0)), Ok(()));
        // 14. maxRatingsPerRater counts g's ratings.
        let mut rules = ptdh_params().rules;
        rules.max_ratings_per_rater = 1;
        let (h, signer) = signed_by(H, HW);
        let limited = run_signed(&w, &mut Overlay::new(&s), &h, &signer, &Params::new(rules), &body(5, 0));
        assert_eq!(limited, fail(codes::RATING_LIMIT, 0));
    }

    #[test]
    fn a_cut_grant_rates_down_but_never_up() {
        // The grant was cut to 200 while its grantee holds 300 of g's REP:
        // lowering passes, and used falls; raising fails.
        let w = world(rep(), 500);
        let mut o = Overlay::new(&w.s);
        assert_eq!(run(&w, &mut o, H, HW, &body(300, 0)), Ok(()));
        let gk = keys::ptdh_grant(&GRANT);
        let gr = typed::get::<PtdhGrant, _>(&o, &gk).unwrap();
        typed::put(&mut o, &gk, &PtdhGrant { amount: 200, ..gr }).unwrap();
        assert_eq!(run(&w, &mut o, H, HW, &body(250, BLOCK.height)), Ok(()));
        assert_eq!(run(&w, &mut o, H, HW, &body(260, BLOCK.height)), fail(codes::PTDH_GRANT_USED, 0));
        assert_eq!(used(&o), (250, 250));
    }

    #[test]
    fn a_session_key_of_the_grantee_spends_its_own_budget() {
        let w = world(rep(), 500);
        let mut s = w.s.copy_full();
        let cap = Capability {
            version: 1,
            grantor: H,
            ops: vec![0x0804],
            status: Capability::ACTIVE,
            budgets: vec![GrantBudget { kind: budget::REP, asset_id: ZERO32, limit: 50, spent: 0 }],
            ..Capability::default()
        };
        typed::put(&mut s, &keys::capability(&KEY_GRANT), &cap).unwrap();
        let h = TxHeader { principal: H, key_type: 2, key_id: [0x5b; 32], auth_ref: KEY_GRANT, ..TxHeader::default() };
        let key = Signer::SessionKey { key_id: [0x5b; 32], grant_id: KEY_GRANT, grant: Box::new(cap) };
        let mut o = Overlay::new(&s);
        let p = ptdh_params();
        assert_eq!(run_signed(&w, &mut o, &h, &key, &p, &body(60, 0)), fail(codes::OVER_GRANT_BUDGET, 0));
        assert_eq!(run_signed(&w, &mut o, &h, &key, &p, &body(40, 0)), Ok(()));
        // The rating's viaGrant is the pTDH grant, not the key's.
        assert_eq!(g_rating(&o, &T, lists::REP, &CAT).via_grant, GRANT);
        let spent = typed::get::<Capability, _>(&o, &keys::capability(&KEY_GRANT)).unwrap().budgets[0].spent;
        assert_eq!(spent, 40);
    }

    #[test]
    fn a_wallet_grantee_rates_only_as_itself() {
        let mut w = world(rep(), 500);
        let gk = keys::ptdh_grant(&GRANT);
        let gr = typed::get::<PtdhGrant, _>(&w.s, &gk).unwrap();
        let to_wallet = PtdhGrant { grantee_kind: holder::ADDRESS, grantee: address_word(&LOOSE), ..gr };
        typed::put(&mut w.s, &gk, &to_wallet).unwrap();
        let mut o = Overlay::new(&w.s);
        assert_eq!(run_as_wallet(&w, &mut o, LOOSE, &body(100, 0)), Ok(()));
        assert_eq!(g_rating(&o, &T, lists::REP, &CAT).via_grant, GRANT);
        // Another wallet, or an identity, is not the grantee.
        assert_eq!(run_as_wallet(&w, &mut Overlay::new(&w.s), HW, &body(5, 0)), fail(codes::PTDH_NOT_GRANTEE, 8));
        assert_eq!(by_h(&w, &w.s, &body(5, 0)), fail(codes::PTDH_NOT_GRANTEE, 8));
        // Bound to T, the wallet cannot rate T.
        w.identity(T, &[(TW, 0), (LOOSE, 0)]);
        assert_eq!(run_as_wallet(&w, &mut Overlay::new(&w.s), LOOSE, &body(5, 0)), fail(codes::SELF_RATING, 3));
    }

    #[test]
    fn a_wave_rating_applies_the_waves_rules_to_g() {
        let w = world(GrantScope { flags: scope::WAVE_REP, ..GrantScope::default() }, 500);
        let mut o = Overlay::new(&w.s);
        assert_eq!(run(&w, &mut o, H, HW, &wave_body(100, ZERO32, "")), Ok(()));
        let r = g_rating(&o, &W_PHOTO, lists::WAVE_REP, &ZERO32);
        assert_eq!((r.value, r.via_grant), (100, GRANT));
        let gr = typed::get::<PtdhGrant, _>(&o, &keys::ptdh_grant(&GRANT)).unwrap();
        assert_eq!((gr.used_wave_rep, gr.used_rep), (100, 0), "matter 3's used");
        // A wave in repWaves covers it; REP-any never does.
        let listed = world(GrantScope { rep_waves: vec![W_PHOTO], ..GrantScope::default() }, 500);
        assert_eq!(by_h(&listed, &listed.s, &wave_body(1, ZERO32, "")), Ok(()));
        let rep_any = world(rep(), 500);
        assert_eq!(by_h(&rep_any, &rep_any.s, &wave_body(1, ZERO32, "")), fail(codes::PTDH_OUT_OF_SCOPE, 0));
        // Any covering scope may create a category: a REP list never
        // limits a wave rating.
        let cat = chain_tx::ids::category_id("Photo");
        assert_eq!(by_h(&w, &w.s, &wave_body(1, cat, "Photo")), Ok(()));
        // g is the wave's controller: refused, the rule being g's.
        let mut s = w.s.copy_full();
        let wk = keys::wave(&W_PHOTO);
        let wv = typed::get::<Wave, _>(&s, &wk).unwrap();
        typed::put(&mut s, &wk, &Wave { controller: G, ..wv.clone() }).unwrap();
        assert_eq!(by_h(&w, &s, &wave_body(1, ZERO32, "")), fail(codes::SELF_RATING, 3));
        // A read group that admits the grantee and not g: refused.
        let readers = group(
            &mut s,
            4,
            GroupDef {
                predicate_mode: grp::LIST_ONLY,
                includes: vec![Member { kind: 1, value: H }],
                ..GroupDef::default()
            },
        );
        typed::put(&mut s, &wk, &Wave { read_group: readers, ..wv.clone() }).unwrap();
        assert_eq!(by_h(&w, &s, &wave_body(1, ZERO32, "")), fail(codes::NOT_ELIGIBLE, 3));
        // A CLOSED wave can be rated; an absent one cannot.
        typed::put(&mut s, &wk, &Wave { status: wave::CLOSED, ..wv }).unwrap();
        assert_eq!(by_h(&w, &s, &wave_body(1, ZERO32, "")), Ok(()));
        let unlimited = world(GrantScope { flags: scope::UNLIMITED, ..GrantScope::default() }, 500);
        let absent =
            PtdhRate { rating: RatingSet { target: [0x5f; 32], ..wave_body(1, ZERO32, "").rating }, grant_id: GRANT };
        assert_eq!(by_h(&unlimited, &unlimited.s, &absent), fail(codes::NOT_FOUND, 3));
    }

    fn wave_rated(value: i64, prior: u64) -> PtdhRate {
        PtdhRate { rating: RatingSet { prior_version: prior, ..wave_body(value, ZERO32, "").rating }, grant_id: GRANT }
    }

    #[test]
    fn a_wave_ratings_checks_run_in_order() {
        let w = world(GrantScope { flags: scope::WAVE_REP, ..GrantScope::default() }, 500);
        // 3. A reduction of g's wave REP holds it; one of g's REP does not.
        let mut s = w.s.copy_full();
        let red = RatingReduce { rater: G, matter: lists::WAVE_REP, next: 1, num: 1, den: 2 };
        typed::put(&mut s, &keys::rating_reduce(), &red).unwrap();
        assert_eq!(by_h(&w, &s, &wave_rated(5, 0)), fail(codes::REDUCTION_UNDER_WAY, 0));
        typed::put(&mut s, &keys::rating_reduce(), &RatingReduce { matter: lists::REP, ..red }).unwrap();
        assert_eq!(by_h(&w, &s, &wave_rated(5, 0)), Ok(()));
        // 3. A merge naming g holds only its identity ratings.
        let mut s = w.s.copy_full();
        let mw = MergeWork { from: G, into: [0x95; 32], day: DAY, stage: 2, matter: 0, next: 0 };
        typed::put(&mut s, &keys::merge_work(), &mw).unwrap();
        assert_eq!(by_h(&w, &s, &wave_rated(5, 0)), Ok(()));
        // 8.
        assert_eq!(by_h(&w, &w.s, &wave_rated(5, 7)), fail(codes::STALE_VERSION, 7));
        // 9. g's own rating of the wave.
        let mut s = w.s.copy_full();
        lists::set(&mut s, &rating_key(&W_PHOTO, lists::WAVE_REP, &ZERO32), 40, 3, &ZERO32).unwrap();
        assert_eq!(by_h(&w, &s, &wave_rated(5, 3)), fail(codes::PTDH_RATING_NOT_OURS, 0));
        // 12.
        assert_eq!(by_h(&w, &w.s, &wave_rated(501, 0)), fail(codes::PTDH_GRANT_USED, 0));
        // 13. g gave 800 of wave REP of its own elsewhere; cap(g) is 1,000,
        // read through g's reader.
        let mut s = w.s.copy_full();
        lists::set(&mut s, &rating_key(&[0x5e; 32], lists::WAVE_REP, &ZERO32), 800, 3, &ZERO32).unwrap();
        assert_eq!(by_h(&w, &s, &wave_rated(201, 0)), fail(codes::OVER_RATING_BUDGET, 6));
        assert_eq!(by_h(&w, &s, &wave_rated(200, 0)), Ok(()));
        // 14. maxRatingsPerRater counts g's ratings of matter 3.
        let mut rules = ptdh_params().rules;
        rules.max_ratings_per_rater = 1;
        let (h, signer) = signed_by(H, HW);
        let limited = run_signed(&w, &mut Overlay::new(&s), &h, &signer, &Params::new(rules), &wave_rated(5, 0));
        assert_eq!(limited, fail(codes::RATING_LIMIT, 0));
    }

    #[test]
    fn a_merging_target_can_only_be_lowered() {
        // Check 7: RATING_SET's target rules, the target compared as given.
        let w = world(rep(), 500);
        let mut s = w.s.copy_full();
        assert_eq!(run(&w, &mut s, H, HW, &body(100, 0)), Ok(()));
        let tk = keys::principal(&T);
        let t = typed::get::<Principal, _>(&s, &tk).unwrap();
        typed::put(&mut s, &tk, &Principal { status: Principal::MERGING, ..t }).unwrap();
        assert_eq!(by_h(&w, &s, &body(150, BLOCK.height)), fail(codes::MERGED, 0));
        assert_eq!(by_h(&w, &s, &body(-100, BLOCK.height)), fail(codes::MERGED, 0), "the same size");
        assert_eq!(by_h(&w, &s, &body(50, BLOCK.height)), Ok(()));
    }

    #[test]
    fn a_repeat_still_creates_its_category() {
        // Check 11: a value-0 rating of an absent rating writes no rating
        // and no used, and its name still creates the category.
        let w = world(rep(), 500);
        let cat = chain_tx::ids::category_id("Photo");
        let o = PtdhRate {
            rating: RatingSet { category: cat, category_name: "Photo".into(), ..body(0, 0).rating },
            grant_id: GRANT,
        };
        let mut ov = Overlay::new(&w.s);
        assert_eq!(run(&w, &mut ov, H, HW, &o), Ok(()));
        assert!(records::exists(&ov, &keys::category(&cat)).unwrap());
        assert!(!records::exists(&ov, &rating_key(&T, lists::REP, &cat).rating()).unwrap());
        assert_eq!(used(&ov), (0, 0));
    }

    #[test]
    fn a_nic_grant_rates_nic_only() {
        let nic = GrantScope { flags: scope::NIC, ..GrantScope::default() };
        let w = world(nic, 500);
        let o = PtdhRate {
            rating: RatingSet { matter: MATTER_NIC, category: ZERO32, ..body(120, 0).rating },
            grant_id: GRANT,
        };
        let mut ov = Overlay::new(&w.s);
        assert_eq!(run(&w, &mut ov, H, HW, &o), Ok(()));
        assert_eq!(g_rating(&ov, &T, lists::NIC, &ZERO32).via_grant, GRANT);
        let gr = typed::get::<PtdhGrant, _>(&ov, &keys::ptdh_grant(&GRANT)).unwrap();
        let h = typed::get::<PtdhHolder, _>(&ov, &keys::ptdh_holder(holder::PRINCIPAL, &G)).unwrap();
        assert_eq!((gr.used_nic, h.used_nic, gr.used_rep), (120, 120, 0));
        // A NIC grant covers no REP.
        assert_eq!(by_h(&w, &w.s, &body(5, 0)), fail(codes::PTDH_OUT_OF_SCOPE, 0));
    }

    #[test]
    fn it_charges_each_of_its_reads_once_as_made() {
        // P65 section 12: the grant (check 1), Meta (4), the scope (5), a
        // wallet grantee's AddressBinding (6), g's Principal (13) and g's
        // summary (the effects), each once; beside RATING_SET's charges
        // for the target kind.
        let p = ptdh_params();
        let (r, a, cap_wallet) = (p.prices().read(), p.prices().absent(), p.prices().cap_wallet());
        let (h, signer) = signed_by(H, HW);
        // An identity target: g's one wallet at the cap's price.
        let w = world(rep(), 500);
        let mut s = w.s.copy_full();
        assert_eq!(run_metered(&w, &mut s, &h, &signer, &p, &body(5, 0)), (Ok(()), 5 * r + cap_wallet));
        // A repeat still runs checks 12 to 15, cap(g)'s reads included,
        // and writes nothing: no summary read.
        let mut o = Overlay::new(&s);
        assert_eq!(run_metered(&w, &mut o, &h, &signer, &p, &body(5, BLOCK.height)), (Ok(()), 4 * r + cap_wallet));
        assert!(o.diff().is_empty(), "a repeat writes nothing");
        // A wave: its WavesImport, Wave and RaterCount reads, and g's one
        // wallet through g's reader, read once for checks 6 and 13.
        let wave = world(GrantScope { flags: scope::WAVE_REP, ..GrantScope::default() }, 500);
        let ran = run_metered(&wave, &mut Overlay::new(&wave.s), &h, &signer, &p, &wave_rated(5, 0));
        assert_eq!(ran, (Ok(()), chain_tx::work::wave_rating_work(&p) + 6 * r));
        // A failure at check 12 pays the three reads before it.
        let ran = run_metered(&w, &mut Overlay::new(&w.s), &h, &signer, &p, &body(501, 0));
        assert_eq!(ran, (fail(codes::PTDH_GRANT_USED, 0), 3 * r));
        // A MERGED target fails check 7 after the Rating's read, which is
        // RATING_SET's own, so the same three.
        let mut m = w.s.copy_full();
        let tk = keys::principal(&T);
        let t = typed::get::<Principal, _>(&m, &tk).unwrap();
        typed::put(&mut m, &tk, &Principal { status: Principal::MERGED, ..t }).unwrap();
        let ran = run_metered(&w, &mut Overlay::new(&m), &h, &signer, &p, &body(5, 0));
        assert_eq!(ran, (fail(codes::MERGED, 0), 3 * r));
        // A wallet grantee's AddressBinding, for an identity target: an
        // unbound wallet's is absent, at the absent price.
        let mut x = w.s.copy_full();
        let gk = keys::ptdh_grant(&GRANT);
        let gr = typed::get::<PtdhGrant, _>(&x, &gk).unwrap();
        let to_wallet = PtdhGrant { grantee_kind: holder::ADDRESS, grantee: address_word(&LOOSE), ..gr };
        typed::put(&mut x, &gk, &to_wallet).unwrap();
        let hz = TxHeader { principal: ZERO32, key_type: 1, key_id: address_word(&LOOSE), ..TxHeader::default() };
        let loose = Signer::PreIdentity { address: LOOSE };
        let ran = run_metered(&w, &mut Overlay::new(&x), &hz, &loose, &p, &body(5, 0));
        assert_eq!(ran, (Ok(()), 5 * r + a + cap_wallet));
        // Its AddressBinding is read before the target is compared, so a
        // rating of g itself has paid it when check 6 fails.
        let of_g = PtdhRate { rating: RatingSet { target: G, ..body(5, 0).rating }, grant_id: GRANT };
        let ran = run_metered(&w, &mut Overlay::new(&x), &hz, &loose, &p, &of_g);
        assert_eq!(ran, (fail(codes::SELF_RATING, 3), 3 * r + a));
        // An absent grant is read at the absent price, and fails.
        let absent = PtdhRate { grant_id: [0x01; 32], ..body(5, 0) };
        let ran = run_metered(&w, &mut Overlay::new(&w.s), &h, &signer, &p, &absent);
        assert_eq!(ran, (fail(codes::PTDH_GRANT_ABSENT, 8), a));
    }

    #[test]
    fn the_handlers_route_ptdh_rate_here() {
        let op = chain_tx::ops::Op::PtdhRate(body(5, 0));
        assert!(crate::handlers::supports(&op));
        let w = world(rep(), 500);
        let (h, signer) = signed_by(H, HW);
        let p = ptdh_params();
        let c = Cx { tdh: &w.lists, ..crate::handlers::testkit::cx(&h, &signer, &p) };
        let mut o = Overlay::new(&w.s);
        assert_eq!(crate::handlers::run(&mut o, &c, &op), Ok(()));
        assert_eq!(g_rating(&o, &T, lists::REP, &CAT).via_grant, GRANT);
    }

    #[test]
    fn a_wave_rating_by_a_grantees_key_spends_its_rep_budget() {
        // Check 15 for a wave: the key's REP budget, as the waves row's
        // RATING_SET of a wave spends it; the rating's viaGrant stays the
        // pTDH grant.
        let w = world(GrantScope { flags: scope::WAVE_REP, ..GrantScope::default() }, 500);
        let mut s = w.s.copy_full();
        let cap = Capability {
            version: 1,
            grantor: H,
            ops: vec![0x0804],
            status: Capability::ACTIVE,
            budgets: vec![GrantBudget { kind: budget::REP, asset_id: ZERO32, limit: 50, spent: 0 }],
            ..Capability::default()
        };
        typed::put(&mut s, &keys::capability(&KEY_GRANT), &cap).unwrap();
        let h = TxHeader { principal: H, key_type: 2, key_id: [0x5b; 32], auth_ref: KEY_GRANT, ..TxHeader::default() };
        let key = Signer::SessionKey { key_id: [0x5b; 32], grant_id: KEY_GRANT, grant: Box::new(cap) };
        let p = ptdh_params();
        let mut o = Overlay::new(&s);
        assert_eq!(run_signed(&w, &mut o, &h, &key, &p, &wave_rated(51, 0)), fail(codes::OVER_GRANT_BUDGET, 0));
        assert_eq!(run_signed(&w, &mut o, &h, &key, &p, &wave_rated(50, 0)), Ok(()));
        assert_eq!(g_rating(&o, &W_PHOTO, lists::WAVE_REP, &ZERO32).via_grant, GRANT);
    }

    #[test]
    fn a_read_group_that_admits_g_and_not_the_grantee_lets_it_rate() {
        // The wave's rules are g's: a read group of g alone is no bar to
        // g's grantee.
        let w = world(GrantScope { flags: scope::WAVE_REP, ..GrantScope::default() }, 500);
        let mut s = w.s.copy_full();
        let readers = group(
            &mut s,
            5,
            GroupDef {
                predicate_mode: grp::LIST_ONLY,
                includes: vec![Member { kind: 1, value: G }],
                ..GroupDef::default()
            },
        );
        let wk = keys::wave(&W_PHOTO);
        let wv = typed::get::<Wave, _>(&s, &wk).unwrap();
        typed::put(&mut s, &wk, &Wave { read_group: readers, ..wv }).unwrap();
        assert_eq!(by_h(&w, &s, &wave_rated(5, 0)), Ok(()));
    }

    #[test]
    fn a_read_group_that_reads_gs_wallets_charges_gs_principal_at_check_6() {
        // P65 section 12: each read is charged where it is made. A read
        // group that excludes a wallet reads g's wallets at check 6, and g's
        // Principal with them; a failure at check 8 has paid both.
        let p = ptdh_params();
        let r = p.prices().read();
        let (h, signer) = signed_by(H, HW);
        let w = world(GrantScope { flags: scope::WAVE_REP, ..GrantScope::default() }, 500);
        let mut s = w.s.copy_full();
        let readers = group(
            &mut s,
            6,
            GroupDef {
                predicate_mode: grp::ALL_CLAUSES,
                excludes: vec![Member { kind: 2, value: address_word(&[0xee; 20]) }],
                ..GroupDef::default()
            },
        );
        let wk = keys::wave(&W_PHOTO);
        let wv = typed::get::<Wave, _>(&s, &wk).unwrap();
        typed::put(&mut s, &wk, &Wave { read_group: readers, ..wv }).unwrap();
        let base = chain_tx::work::wave_rating_work(&p);
        // Grant, Meta, scope; Group and GroupDef; g's Principal and its one
        // BoundAt at check 6.
        let stale = run_metered(&w, &mut Overlay::new(&s), &h, &signer, &p, &wave_rated(5, 7));
        assert_eq!(stale, (fail(codes::STALE_VERSION, 7), base + 7 * r));
        // On success the Principal is not charged again at check 13, and
        // the summary is read in the effects.
        let ok = run_metered(&w, &mut Overlay::new(&s), &h, &signer, &p, &wave_rated(5, 0));
        assert_eq!(ok, (Ok(()), base + 8 * r));
    }

    /// Under rule version 10, a keyed merge naming g, as the identity merged
    /// into (`MergeWork[g]`) or the one merged (MERGING), holds every rating
    /// in g's name, a wave's included (5.5); with none both pass.
    #[test]
    fn under_rule_version_10_a_merge_naming_g_holds_every_rating() {
        use crate::typed::MergeWorkKeyed;
        let w = world(GrantScope { flags: scope::UNLIMITED, ..GrantScope::default() }, 500);
        let mut rules = ptdh_params().rules;
        let mut d = chain_tx::versions::Definition::of(&rules);
        chain_tx::merges::open(&mut d);
        rules.define(&d);
        let params = Params::new(rules);
        let (h, signer) = signed_by(H, HW);
        let go = |s: &State, o: &PtdhRate| run_signed(&w, &mut Overlay::new(s), &h, &signer, &params, o);
        for o in [body(5, 0), wave_rated(5, 0)] {
            assert_eq!(go(&w.s, &o), Ok(()), "no merge");
        }
        let mut into = w.s.copy_full();
        let mw = MergeWorkKeyed { from: [0x95; 32], into: G, stage: 2, ..MergeWorkKeyed::default() };
        typed::put(&mut into, &keys::merge_work_of(&G), &mw).unwrap();
        let mut merging = w.s.copy_full();
        let pr = typed::get::<Principal, _>(&merging, &keys::principal(&G)).unwrap();
        typed::put(&mut merging, &keys::principal(&G), &Principal { status: Principal::MERGING, ..pr }).unwrap();
        for s in [&into, &merging] {
            for o in [body(5, 0), wave_rated(5, 0)] {
                assert_eq!(go(s, &o), fail(codes::REDUCTION_UNDER_WAY, 0), "kind {}", o.rating.target_kind);
            }
        }
    }

    /// From rule version 10 a wave whose controller merged into g is g's
    /// own for the controller rule: refused 0x2701, field 3; before it,
    /// allowed.
    #[test]
    fn under_rule_version_10_g_cant_rate_a_wave_an_alias_controls() {
        let w = world(GrantScope { flags: scope::WAVE_REP, ..GrantScope::default() }, 500);
        let alias = [0x97; 32];
        let mut s = w.s.copy_full();
        let pr = typed::get::<Principal, _>(&s, &keys::principal(&G)).unwrap();
        typed::put(&mut s, &keys::principal(&G), &Principal { merged_from: vec![alias], ..pr }).unwrap();
        let wk = keys::wave(&W_PHOTO);
        let wv = typed::get::<Wave, _>(&s, &wk).unwrap();
        typed::put(&mut s, &wk, &Wave { controller: alias, ..wv }).unwrap();
        let mut rules = ptdh_params().rules;
        let mut d = chain_tx::versions::Definition::of(&rules);
        chain_tx::merges::open(&mut d);
        rules.define(&d);
        let (h, signer) = signed_by(H, HW);
        let ten = run_signed(&w, &mut Overlay::new(&s), &h, &signer, &Params::new(rules), &wave_rated(5, 0));
        assert_eq!(ten, fail(codes::SELF_RATING, 3));
        assert_eq!(by_h(&w, &s, &wave_rated(5, 0)), Ok(()), "the pTDH row's rule set alone: the controller only");
    }
}
