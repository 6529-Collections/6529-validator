//! IDENTITY_MERGE (0x0113) and IDENTITY_MERGE_STEP (0x0114): identity
//! merges under native membership (P61, "Identity merges: rule version 10
//! (Fri 4 Dec)"; chain-tx's `merges`, chain-exec's `merges`).
//!
//! **IDENTITY_MERGE** merges q, the body's `from`, into p, the principal.
//! Step 9 has resolved every entry (`signer::merge_signers`): entry 0 and
//! the role-2 entries are p's wallets, the role-5 entries q's, and each
//! side with no identity policy signed with every wallet bound to it. Its
//! opWork starts at 95,000 and each entry after entry 0's 6,100 (`tx`).
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | `MergeWork[p]` absent; then `MergeWork[from]` absent | 0x2114, detail 0; field 1 |
//! | 2 | RatingReduce absent, or naming neither p nor q | 0x2705, detail 0 |
//! | 3 | `Principal[p].wallets + Principal[from].wallets` at most `maxWalletsPerIdentity` | 0x210F, detail 0 |
//! | 4 | p's `mergedFrom`, q and q's `mergedFrom` at most `maxMergedAliases` | 0x1006, field 1 |
//! | 5 | for p, then q, each matter 1, 2, 3: `RaterBudget.spent` at most `cap(x)`, a read a wallet first | 0x2113, detail 0 (p); field 1 (q) |
//! | 6 | with `keepHandle` 1, `Principal[from].handle` not empty | 0x1002, field 2 |
//! | 7 | `Balance[ADDRESS r]`, after the fee's reservation, at least `U x unitFee`, compared exactly | 0x1007, detail 0 |
//! | 8 | with P65's row: p's PtdhHolder `usedRep`, `usedNic` and `usedWaveRep` each 0, an absent record reading 0 | 0x2118, detail 0 |
//! | 9 | from rule version 17: p, then q, no champion; then q no founder | 0x3153, detail 0 (p), field 1 (q); 0x3154, field 1 |
//!
//! Check 9 (founder-run champions) reads the flags on the two Principals
//! check 3 reads, so it costs no read: a champion keeps its one wallet and
//! its leftover never moves by a merge, and a founder keeps its champions'
//! pause, so it may merge another in as p but never merge away as q.
//!
//! With P65's row check 7 also reads q's PtdhHolder, 3,700 RU, for U's
//! `grantsOut`: each grant q gave counts `p65_weight` units, 13 at the row's
//! prices (5.7's item 7). Check 8 reads p's, 3,700 RU, so a refusal at
//! check 7 is charged q's read and one at check 8, or a success, both.
//!
//! Check 8 (P61 1.32, P65's "Merges and closes"): stage 4 adds q's rating
//! of a key into p's rating of the same key and keeps p's `viaGrant`, and
//! stage 5 deletes p's ratings of q; neither gives a size back to a grant.
//! p's summary `used` is the sum of its live grants', each the sum of the
//! sizes of p's ratings proxied through it, so at 0 in all three matters
//! no rating of p is proxied. Only PTDH_RATE raises it, and that fails
//! 0x2705 in p's name while `MergeWork[p]` exists (`merges::names`), so it
//! stays 0 until the merge ends: no merged rating is ever larger than its
//! grant's `used`, which the rating scan's cut, RATING_SET's give-back and
//! PTDH_RATE would each meet as a broken invariant.
//!
//! Effects, in order: the reserve is put down from entry 0's address r
//! (`merges::reserve::hold`); with `keepHandle` 1 the two handles change
//! hands; step 1 (`merges::start`): q's wallets move to p, q becomes
//! MERGING and `MergeWork[p]` is written; units run, up to `maxUnits`,
//! while 65,000 RU of `maxWork` remain, 359,000 for a P65 unit
//! (`merges::run_units`); the return for the units run (`merges::settle`).
//! A failure 0x1009 after the reserve undoes it with every other write.
//!
//! **IDENTITY_MERGE_STEP** runs more units of the merge into `into`, at
//! its sender's cost: `MergeWork[into]` exists, else 0x1002, field 1; the
//! reserve and `Balance[ADDRESS reservePayer]` read, each 3,700 present or
//! 2,400 absent; then
//! units up to `maxUnits` while 72,550 RU remain (366,550 for a P65
//! unit), and the return to
//! `reservePayer`, never to `into` or the sender. Any wallet signs, with
//! principal zero (its address account paying) or its identity's.

use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::hash::address_word;
use chain_tx::merges::{self as mg, IdentityMerge, IdentityMergeStep};
use chain_tx::rules::{KIND_RU, SECTION_TXS};

use super::handle::handle_key;
use super::Cx;
use crate::error::{ExecError, Fail};
use crate::membership;
use crate::merges::{self, reserve};
use crate::money;
use crate::numbers;
use crate::ratings::cap;
use crate::ratings::lists::{NIC, REP, WAVE_REP};
use crate::signer::Signer;
use crate::typed::{self, FeeMarket, Handle, MergeWorkKeyed, Meta, Principal, RaterBudget, RatingReduce};

/// The block's base fee for RU (6.2): section 6's, when the fee step runs
/// (`Cx::fee`); else `FeeMarket` of the rule set's RU resource raised to its
/// floor, or the floor with no record, as `fees::base_fees_of` gives it.
fn ru_base_fee(s: &dyn StateWrite, cx: &Cx<'_>) -> Result<u128, Fail> {
    let (id, resource) = cx
        .params
        .fee_resource(KIND_RU, SECTION_TXS)
        .ok_or(Fail::Stop(ExecError::Invariant("a rule set with no RU fee resource")))?;
    if let Some(f) = cx.fee {
        return f
            .block
            .base_fees
            .iter()
            .find(|(r, _)| *r == id)
            .map(|(_, b)| *b)
            .ok_or(Fail::Stop(ExecError::Invariant("a block with no RU base fee")));
    }
    let k = keys::fee_market(id);
    let market = if records::exists(s, &k)? { typed::get::<FeeMarket, _>(s, &k)?.base_fee } else { 0 };
    Ok(market.max(resource.min_base_fee))
}

/// Entry 0's wallet, r: step 9 resolved a wallet signer, the operation
/// being wallet-only.
fn entry_0(cx: &Cx<'_>) -> Result<[u8; 20], Fail> {
    match cx.signer {
        Signer::Wallet { address } => Ok(*address),
        _ => Err(Fail::Stop(ExecError::Invariant("a merge signed by no wallet of p"))),
    }
}

/// The three matters a merge reads: REP, NIC and the REP of waves (1.15).
const MATTERS: [u8; 3] = [REP, NIC, WAVE_REP];

/// `RaterBudget[(x, m)]` for each matter, zero where absent.
fn budgets(s: &dyn StateWrite, x: &chain_tx::hash::B32) -> Result<[RaterBudget; 3], Fail> {
    let mut out: [RaterBudget; 3] = Default::default();
    for (b, m) in out.iter_mut().zip(MATTERS) {
        *b = typed::get::<RaterBudget, _>(s, &keys::rater_budget(x, m))?;
    }
    Ok(out)
}

/// Whether `x` has lent TDH in use: its PtdhHolder's `used` of any of the
/// three matters above 0, an absent record reading 0 (check 8).
fn lent_in_use(s: &dyn StateWrite, x: &chain_tx::hash::B32) -> Result<bool, Fail> {
    let h = crate::ptdh::book::holder(s, crate::ptdh::holder::PRINCIPAL, x)?;
    for m in MATTERS {
        if crate::ptdh::own::used_in(&h, m)? != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn merge(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &IdentityMerge) -> Result<(), Fail> {
    let (p, q) = (cx.header.principal, o.from);
    let prices = cx.params.prices();
    let cur = cx.params.currency_asset;
    // 1.
    if merges::merging_into(&*s, &p)? {
        return Err(Fail::field(codes::MERGE_RUNNING, 0));
    }
    if merges::merging_into(&*s, &q)? {
        return Err(Fail::field(codes::MERGE_RUNNING, 1));
    }
    // 2.
    let rk = keys::rating_reduce();
    if records::exists(&*s, &rk)? {
        let r = typed::get::<RatingReduce, _>(&*s, &rk)?;
        if r.rater == p || r.rater == q {
            return Err(Fail::field(codes::REDUCTION_UNDER_WAY, 0));
        }
    }
    // 3.
    let (pp, qq) = (membership::principal(&*s, &p)?, typed::get::<Principal, _>(&*s, &keys::principal(&q))?);
    if u16::from(pp.wallets) + u16::from(qq.wallets) > u16::from(cx.params.max_wallets_per_identity) {
        return Err(Fail::field(codes::IDENTITY_FULL, 0));
    }
    // 4.
    if pp.merged_from.len() + 1 + qq.merged_from.len() > usize::from(cx.params.max_merged_aliases) {
        return Err(Fail::field(codes::LIMIT, 1));
    }
    // 5. Each side's cap is read once, a read a wallet, on the day
    // execution reads.
    let (bp, bq) = (budgets(&*s, &p)?, budgets(&*s, &q)?);
    for (x, wallets, b, field) in [(p, pp.wallets, &bp, 0), (q, qq.wallets, &bq, 1)] {
        cx.meter.add(mg::per_cap_wallet(prices) * u64::from(wallets))?;
        let c = cap::cap(&*s, cx.tdh, &x)?;
        if b.iter().any(|r| u128::from(r.spent) > c) {
            return Err(Fail::field(codes::MERGE_OVER_CAP, field));
        }
    }
    // 6.
    if o.keep_handle == 1 && qq.handle.is_empty() {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    // 7. U and unitFee; the product compared exactly. With P65's row, q's
    // PtdhHolder for its `grantsOut`, each a P65 unit of `p65_weight`.
    let r = entry_0(cx)?;
    let count = |b: &[RaterBudget; 3]| b.iter().map(|x| u64::from(x.count)).sum::<u64>();
    let grants_out = match cx.params.rules.ptdh() {
        true => {
            cx.meter.add(mg::ptdh_holder_read(prices))?;
            u64::from(crate::ptdh::end::grants_out(&*s, &q)?)
        }
        false => 0,
    };
    let grants = numbers::next(&*s, numbers::kind::GRANT, &q)?;
    let units = mg::units_most(count(&bp), count(&bq), grants, grants_out, mg::p65_weight(prices));
    let unit_fee = mg::unit_fee(ru_base_fee(&*s, cx)?);
    let balance = money::balance(&*s, HolderKind::Address, &address_word(&r), &cur)?;
    let (Some(unit_fee), Some(amount)) = (unit_fee, unit_fee.and_then(|f| mg::reserve_of(units, f))) else {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 0));
    };
    if balance < amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 0));
    }
    // 8. With P65's row, p has no lent TDH in use.
    if cx.params.rules.ptdh() {
        cx.meter.add(mg::ptdh_holder_read(prices))?;
        if lent_in_use(&*s, &p)? {
            return Err(Fail::field(codes::MERGE_TDH_LENT, 0));
        }
    }
    // 9. Founder-run champions (rule version 17), by the flags on the two
    // Principals check 3 read: a merge into a champion would give it more
    // wallets, and a merge of one would leave its Champion behind, so
    // neither side may be one (0x3153, detail 0 for p, field 1 for q); and
    // q may not be a founder (0x3154, field 1). A founder may be p.
    if cx.params.rules.champions() {
        for (x, field) in [(&pp, 0), (&qq, 1)] {
            if x.is_champion() {
                return Err(Fail::field(codes::CHAMPION_WALLET, field));
            }
        }
        if qq.is_founder() {
            return Err(Fail::field(codes::FOUNDER_MERGE, 1));
        }
    }

    // Effect 1: the reserve.
    let merge_id = mg::merge_id(cx.tx_id);
    reserve::hold(s, &cx.params.rules, &r, &merge_id, &cur, amount)?;
    // Effect 2: the handles change hands, no cooldown: stage 7 sends what
    // q then holds to it.
    if o.keep_handle == 1 {
        let now = cx.block.time_ms;
        let claimed = |holder| Handle { principal_id: holder, status: Handle::CLAIMED, since: now, reserved_until: 0 };
        typed::put(s, &handle_key(&qq.handle)?, &claimed(p))?;
        if !pp.handle.is_empty() {
            typed::put(s, &handle_key(&pp.handle)?, &claimed(q))?;
        }
        let (mine, theirs) = (membership::principal(&*s, &p)?, membership::principal(&*s, &q)?);
        typed::put(s, &keys::principal(&p), &Principal { handle: qq.handle.clone(), ..mine })?;
        typed::put(s, &keys::principal(&q), &Principal { handle: pp.handle.clone(), ..theirs })?;
    }
    // Effect 3: step 1, q MERGING, MergeWork[p].
    let day = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
    let work = MergeWorkKeyed {
        from: q,
        into: p,
        day,
        stage: 2,
        matter: 0,
        next: 0,
        due_place: 0,
        merge_id,
        unit_fee,
        units_paid: units,
        reserve_payer: r,
        reserve_asset: cur,
    };
    merges::start(s, cx, &work)?;
    // Effects 4 and 5: the units, and the return for them.
    let rules = &cx.params.rules;
    let ran = merges::run_units(s, cx, &p, u64::from(o.max_units), mg::unit_room(rules), mg::p65_room(rules))?;
    merges::settle(s, cx, &work, &ran)
}

pub fn step(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &IdentityMergeStep) -> Result<(), Fail> {
    let Some(before) = merges::record(&*s, &o.into)? else {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    };
    // The reserve and `Balance[ADDRESS reservePayer]`, each at what it
    // finds: 2,400 absent (after the switch's burn; a payer at 0), 3,700
    // present. Admission counted both present (`merges::step_reserve_reads`).
    let prices = cx.params.prices();
    let payer = keys::balance(HolderKind::Address, &address_word(&before.reserve_payer), &before.reserve_asset);
    for k in [crate::held_money::key(&before.merge_id, &before.reserve_asset), payer] {
        cx.meter.add(if records::exists(&*s, &k)? { prices.read() } else { prices.absent() })?;
    }
    let rules = &cx.params.rules;
    let (room, p65_room) = (mg::step_unit_room(rules), mg::p65_step_room(rules));
    let ran = merges::run_units(s, cx, &o.into, u64::from(o.max_units), room, p65_room)?;
    merges::settle(s, cx, &before, &ran)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::{cx, BLOCK};
    use crate::meter::Meter;
    use crate::params::Params;
    use crate::ratings::lists::{self, RatingKey};
    use crate::tdh::{HeldLists, TdhLeaf};
    use crate::typed::{AddressBinding, Balance, MembershipLog, Statement, TdhDay, Wave};
    use chain_state::{Overlay, State, StateView};
    use chain_tx::hash::{B32, ZERO32};
    use chain_tx::header::TxHeader;
    use chain_tx::ops::{TARGET_PRINCIPAL, TARGET_WAVE};
    use chain_tx::rules::Rules;
    use chain_tx::versions::Definition;

    const P: B32 = [0xa1; 32];
    const Q: B32 = [0xb2; 32];
    /// A third identity both rate, and two waves: W1's controller p, W2's T.
    const T: B32 = [0x7a; 32];
    const W1: B32 = [0x51; 32];
    const W2: B32 = [0x52; 32];
    const CAT: B32 = [0xca; 32];
    /// p's wallets, A its anchor and entry 0; q's, C its anchor.
    const A: [u8; 20] = [0x0a; 20];
    const B: [u8; 20] = [0x0b; 20];
    const C: [u8; 20] = [0x0c; 20];
    const D: [u8; 20] = [0x0d; 20];
    const TX: B32 = [0x77; 32];
    const RICH: u128 = 1_000_000_000_000_000_000_000_000;
    const LEFTOVER: u128 = 777;

    /// Rule version 7's rule set with the merges opened over it, as the row
    /// that opens them will be built.
    fn params() -> Params {
        let mut r = Rules::row7_preview([0; 32]);
        let mut d = Definition::of(&r);
        chain_tx::merges::open(&mut d);
        r.define(&d);
        r.max_merged_aliases = 8;
        Params::new(r)
    }

    fn cur() -> B32 {
        params().currency_asset
    }

    fn rate(s: &mut State, rater: B32, matter: u8, kind: u8, target: B32, value: i64) {
        let category = if matter == REP { CAT } else { ZERO32 };
        let k = RatingKey { rater, matter, target_kind: kind, target, category };
        lists::set(s, &k, value, 3, &ZERO32).unwrap();
    }

    fn rating(v: &dyn StateView, rater: B32, matter: u8, kind: u8, target: B32) -> Option<i64> {
        let category = if matter == REP { CAT } else { ZERO32 };
        let k = RatingKey { rater, matter, target_kind: kind, target, category }.rating();
        records::exists(v, &k).unwrap().then(|| typed::get::<crate::typed::Rating, _>(v, &k).unwrap().value)
    }

    fn statement(p: &B32, slot: u8) -> Vec<u8> {
        keys::statement(p, &chain_tx::statements::statement_id(p, slot))
    }

    /// p (A, B; handle "pee"), q (C, D; handle "queue"), each wallet its own
    /// cluster of 10^6 on day 9; q's leftover; A's address account rich; q's
    /// statements in slots 1 and 64, p's in slot 1; q rates T, p and the
    /// two waves; p rates T and q.
    fn world() -> (State, HeldLists) {
        let mut s = State::new();
        for (id, anchor, handle, ws) in [(P, A, "pee", [A, B]), (Q, C, "queue", [C, D])] {
            let pr = Principal { kind: 1, status: 1, anchor, handle: handle.into(), ..Principal::default() };
            typed::put(&mut s, &keys::principal(&id), &pr).unwrap();
            for (i, w) in ws.iter().enumerate() {
                let via = if i == 0 { AddressBinding::ANCHOR } else { membership::VIA_JOINED };
                membership::bind(&mut s, &id, w, via, 4, 1, false).unwrap();
            }
            let h = Handle { principal_id: id, status: Handle::CLAIMED, since: 1, reserved_until: 0 };
            typed::put(&mut s, &handle_key(handle).unwrap(), &h).unwrap();
        }
        typed::put(&mut s, &keys::principal(&T), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
        let mut lists = HeldLists::new();
        let leaves: Vec<TdhLeaf> = [A, B, C, D]
            .iter()
            .map(|w| TdhLeaf {
                wallet: *w,
                cid: [w[0]; 32],
                identity_tdh: 1_000_000,
                wallet_tdh: 1_000_000,
                wallet_count: 1,
            })
            .collect();
        let (wallet_root, changes_root) = lists.insert(9, leaves, vec![]).unwrap();
        let day = TdhDay { wallet_root, wallet_count: 4, changes_root, ..TdhDay::default() };
        typed::put(&mut s, &keys::tdh_day(9), &day).unwrap();
        let bal = |h, id: &B32| keys::balance(h, id, &cur());
        typed::put(&mut s, &bal(HolderKind::Address, &address_word(&A)), &Balance { amount: RICH }).unwrap();
        typed::put(&mut s, &bal(HolderKind::Principal, &Q), &Balance { amount: LEFTOVER }).unwrap();
        let st = Statement { statement_type: 1, version: 1, content_hash: [9; 32], set_by: Statement::BY_WALLET };
        for k in [statement(&Q, 1), statement(&Q, 64), statement(&P, 1)] {
            typed::put(&mut s, &k, &st).unwrap();
        }
        typed::put(&mut s, &keys::wave(&W1), &Wave { version: 1, controller: P, ..Wave::default() }).unwrap();
        typed::put(&mut s, &keys::wave(&W2), &Wave { version: 1, controller: T, ..Wave::default() }).unwrap();
        rate(&mut s, Q, REP, TARGET_PRINCIPAL, T, 100);
        rate(&mut s, Q, REP, TARGET_PRINCIPAL, P, 50);
        rate(&mut s, Q, NIC, TARGET_PRINCIPAL, T, -5);
        rate(&mut s, Q, WAVE_REP, TARGET_WAVE, W1, 7);
        rate(&mut s, Q, WAVE_REP, TARGET_WAVE, W2, 8);
        rate(&mut s, P, REP, TARGET_PRINCIPAL, T, 20);
        rate(&mut s, P, REP, TARGET_PRINCIPAL, Q, 30);
        (s, lists)
    }

    fn header(p: B32, by: [u8; 20]) -> TxHeader {
        TxHeader { principal: p, key_type: 1, key_id: address_word(&by), ..TxHeader::default() }
    }

    fn merge_op(keep_handle: u8, max_units: u16) -> IdentityMerge {
        IdentityMerge { from: Q, keep_handle, max_units }
    }

    /// IDENTITY_MERGE by A under `p`, on `lists`, metered by `m`.
    fn run_merge(
        s: &mut dyn StateWrite,
        lists: &HeldLists,
        p: &Params,
        m: &Meter,
        o: &IdentityMerge,
    ) -> Result<(), Fail> {
        let h = header(P, A);
        let signer = Signer::Wallet { address: A };
        merge(s, &Cx { meter: m, tdh: lists, tx_id: &TX, ..cx(&h, &signer, p) }, o)
    }

    /// IDENTITY_MERGE_STEP by wallet `by` with principal zero.
    fn run_step(s: &mut dyn StateWrite, p: &Params, m: &Meter, max_units: u16) -> Result<(), Fail> {
        let h = header(ZERO32, [0x0f; 20]);
        let signer = Signer::PreIdentity { address: [0x0f; 20] };
        step(s, &Cx { meter: m, ..cx(&h, &signer, p) }, &IdentityMergeStep { into: P, max_units })
    }

    fn work(v: &dyn StateView) -> Option<MergeWorkKeyed> {
        merges::record(v, &P).unwrap()
    }

    /// U and unitFee in the world: p's 2 ratings, q's 5, q no grant.
    fn reserve_terms() -> (u64, u128) {
        let p = params();
        let (_, res) = p.fee_resource(KIND_RU, SECTION_TXS).unwrap();
        (mg::units_most(2, 5, 1, 0, 13), mg::unit_fee(res.min_base_fee).unwrap())
    }

    /// Every balance a merge can touch: the payer's, q's leftover, q's
    /// anchor's address, the reserve, FEE_POOL.
    fn money_total(v: &dyn StateView) -> u128 {
        let c = cur();
        let b = |k, id: &B32| money::balance(v, k, id, &c).unwrap();
        b(HolderKind::Address, &address_word(&A))
            + b(HolderKind::Principal, &Q)
            + b(HolderKind::Address, &address_word(&C))
            + b(HolderKind::Escrow, &mg::merge_id(&TX))
            + b(HolderKind::System, &crate::fees::fee_pool())
    }

    #[test]
    fn a_merge_moves_q_into_p_over_two_transactions() {
        let (mut s, lists) = world();
        let p = params();
        let before = money_total(&s);
        let log_before = membership::log(&s).unwrap();
        let (u, fee) = reserve_terms();
        assert_eq!(u, 2 + 10 + 1 + 72);
        assert!(fee > 0, "the RU floor");
        let m = Meter::unlimited();
        run_merge(&mut s, &lists, &p, &m, &merge_op(1, 48)).unwrap();
        // Step 1: q's wallets are p's, via MERGED, cid kept (zero under native
        // membership), boundCycle the merge's TDH cycle (9, Meta's
        // tdhCycleCurrent at the start), not the 4 they were bound to q on;
        // the log takes UNBIND then BIND for each, C before D.
        let day = typed::get::<Meta, _>(&s, &keys::meta()).unwrap().tdh_cycle_current;
        assert_eq!((day, work(&s).unwrap().day), (9, 9));
        for w in [C, D] {
            let b = crate::bindings::binding_of(&s, &w).unwrap().unwrap();
            assert_eq!((b.principal_id, b.via, b.cid, b.bound_cycle), (P, AddressBinding::MERGED, ZERO32, day));
        }
        assert_eq!(crate::bindings::bound_wallets(&s, &P).unwrap(), vec![A, B, C, D]);
        let mut want = log_before;
        for w in [C, D] {
            want = want.append(MembershipLog::UNBIND, &Q, &w).unwrap();
            want = want.append(MembershipLog::BIND, &P, &w).unwrap();
        }
        assert_eq!(membership::log(&s).unwrap(), want);
        let qq = typed::get::<Principal, _>(&s, &keys::principal(&Q)).unwrap();
        assert_eq!((qq.status, qq.wallets, qq.merged_into, qq.anchor), (Principal::MERGING, 0, P, C));
        // The handles changed hands.
        assert_eq!(typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap().handle, "queue");
        assert_eq!(typed::get::<Handle, _>(&s, &handle_key("queue").unwrap()).unwrap().principal_id, P);
        // 48 units ran, the merge goes on: 48 unitFee back to A, the reserve
        // holding the rest.
        let w = work(&s).expect("the merge goes on");
        assert_eq!((w.units_paid, w.unit_fee, w.reserve_payer, w.merge_id), (u - 48, fee, A, mg::merge_id(&TX)));
        assert_eq!(reserve::held(&s, &w.merge_id, &cur()).unwrap(), Some(u128::from(u - 48) * fee));
        assert_eq!(
            money::balance(&s, HolderKind::Address, &address_word(&A), &cur()).unwrap(),
            RICH - u128::from(u - 48) * fee
        );
        assert_eq!(money_total(&s), before, "conserved after the first transaction");
        // Stage 2 ran first: q's leftover is its anchor's.
        assert_eq!(money::balance(&s, HolderKind::Address, &address_word(&C), &cur()).unwrap(), LEFTOVER);
        assert_eq!(money::balance(&s, HolderKind::Principal, &Q, &cur()).unwrap(), 0);
        // A stranger's IDENTITY_MERGE_STEP ends it.
        run_step(&mut s, &p, &Meter::unlimited(), 48).unwrap();
        assert!(work(&s).is_none(), "MergeWork deleted");
        assert_eq!(reserve::held(&s, &mg::merge_id(&TX), &cur()).unwrap(), None, "the reserve ended");
        assert_eq!(
            money::balance(&s, HolderKind::Address, &address_word(&A), &cur()).unwrap(),
            RICH,
            "every unit returned"
        );
        assert_eq!(money_total(&s), before, "nothing created or burned");
        let qq = typed::get::<Principal, _>(&s, &keys::principal(&Q)).unwrap();
        assert_eq!((qq.status, qq.handle.as_str()), (Principal::MERGED, ""));
        let pp = typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap();
        assert_eq!(pp.merged_from, vec![Q]);
        // q's handle, p's former one, waits in its cooldown.
        assert_eq!(typed::get::<Handle, _>(&s, &handle_key("pee").unwrap()).unwrap().status, Handle::RESERVED);
        // The ratings: q's of T added to p's, of p deleted; NIC moved; the
        // wave p controls deleted, the other moved; p's of q deleted.
        assert_eq!(rating(&s, P, REP, TARGET_PRINCIPAL, T), Some(120));
        assert_eq!(rating(&s, P, NIC, TARGET_PRINCIPAL, T), Some(-5));
        assert_eq!(rating(&s, P, REP, TARGET_PRINCIPAL, Q), None);
        assert_eq!(rating(&s, P, REP, TARGET_PRINCIPAL, P), None);
        assert_eq!(rating(&s, P, WAVE_REP, TARGET_WAVE, W1), None);
        assert_eq!(rating(&s, P, WAVE_REP, TARGET_WAVE, W2), Some(8));
        for m in MATTERS {
            assert!(!records::exists(&s, &keys::rater_budget(&Q, m)).unwrap(), "q gives no rating of matter {m}");
        }
        // q's statement slots emptied, p's kept.
        assert!(!records::exists(&s, &statement(&Q, 1)).unwrap() && !records::exists(&s, &statement(&Q, 64)).unwrap());
        assert!(records::exists(&s, &statement(&P, 1)).unwrap());
    }

    #[test]
    fn the_checks_in_order() {
        let (s, lists) = world();
        let p = params();
        let m = Meter::unlimited();
        let field = |c, f| Err(Fail::field(c, f));
        let go = |s: &State, p: &Params, o: &IdentityMerge| run_merge(&mut Overlay::new(s), &lists, p, &m, o);
        assert_eq!(go(&s, &p, &merge_op(0, 0)), Ok(()));
        // 1. A merge into p; into q.
        let mw = MergeWorkKeyed { from: T, into: P, stage: 2, ..MergeWorkKeyed::default() };
        let mut s1 = s.fork();
        typed::put(&mut s1, &keys::merge_work_of(&P), &mw).unwrap();
        assert_eq!(go(&s1, &p, &merge_op(0, 0)), field(codes::MERGE_RUNNING, 0));
        let mut s1 = s.fork();
        typed::put(&mut s1, &keys::merge_work_of(&Q), &MergeWorkKeyed { into: Q, ..mw.clone() }).unwrap();
        assert_eq!(go(&s1, &p, &merge_op(0, 0)), field(codes::MERGE_RUNNING, 1));
        // 2. A reduction of q (and before it, check 1).
        let mut s2 = s.fork();
        typed::put(&mut s2, &keys::rating_reduce(), &RatingReduce { rater: Q, matter: REP, ..RatingReduce::default() })
            .unwrap();
        assert_eq!(go(&s2, &p, &merge_op(0, 0)), field(codes::REDUCTION_UNDER_WAY, 0));
        typed::put(&mut s2, &keys::merge_work_of(&P), &mw).unwrap();
        assert_eq!(go(&s2, &p, &merge_op(0, 0)), field(codes::MERGE_RUNNING, 0));
        // A reduction of a third rater stops nothing.
        let mut s2 = s.fork();
        typed::put(&mut s2, &keys::rating_reduce(), &RatingReduce { rater: T, matter: REP, ..RatingReduce::default() })
            .unwrap();
        assert_eq!(go(&s2, &p, &merge_op(0, 0)), Ok(()));
        // 3. The wallet limit: four wallets past three.
        let p3 = Params::new(Rules { max_wallets_per_identity: 3, ..p.rules.clone() });
        assert_eq!(go(&s, &p3, &merge_op(0, 0)), field(codes::IDENTITY_FULL, 0));
        // 4. The aliases: p's one, q, past maxMergedAliases 1.
        let mut s4 = s.fork();
        let pp = typed::get::<Principal, _>(&s4, &keys::principal(&P)).unwrap();
        typed::put(&mut s4, &keys::principal(&P), &Principal { merged_from: vec![T], ..pp }).unwrap();
        let p1 = Params::new(Rules { max_merged_aliases: 1, ..p.rules.clone() });
        assert_eq!(go(&s4, &p1, &merge_op(0, 0)), field(codes::LIMIT, 1));
        assert_eq!(go(&s4, &p, &merge_op(0, 0)), Ok(()), "within 8");
        // 5. Over the cap: p (detail 0), then q (field 1), any matter.
        for (who, f) in [(P, 0), (Q, 1)] {
            for matter in MATTERS {
                let mut s5 = s.fork();
                let k = keys::rater_budget(&who, matter);
                let b = typed::get::<RaterBudget, _>(&s5, &k).unwrap();
                typed::put(&mut s5, &k, &RaterBudget { spent: 2_000_001, ..b }).unwrap();
                assert_eq!(go(&s5, &p, &merge_op(0, 0)), field(codes::MERGE_OVER_CAP, f), "matter {matter}");
            }
        }
        // 6. keepHandle 1 with q's handle empty; 0 needs none.
        let mut s6 = s.fork();
        let qq = typed::get::<Principal, _>(&s6, &keys::principal(&Q)).unwrap();
        typed::put(&mut s6, &keys::principal(&Q), &Principal { handle: String::new(), ..qq }).unwrap();
        assert_eq!(go(&s6, &p, &merge_op(1, 0)), field(codes::NOT_FOUND, 2));
        assert_eq!(go(&s6, &p, &merge_op(0, 0)), Ok(()));
        // 7. A's address short of the reserve by one.
        let (u, fee) = reserve_terms();
        let mut s7 = s.fork();
        let short = Balance { amount: u128::from(u) * fee - 1 };
        typed::put(&mut s7, &keys::balance(HolderKind::Address, &address_word(&A), &cur()), &short).unwrap();
        assert_eq!(go(&s7, &p, &merge_op(0, 0)), field(codes::INSUFFICIENT_BALANCE, 0));
        let exact = Balance { amount: u128::from(u) * fee };
        typed::put(&mut s7, &keys::balance(HolderKind::Address, &address_word(&A), &cur()), &exact).unwrap();
        assert_eq!(go(&s7, &p, &merge_op(0, 0)), Ok(()), "exactly the reserve");
    }

    /// The opWork the handler adds: each side's cap wallets at check 5, each
    /// of q's wallets as it moves, each unit's price as it runs.
    #[test]
    fn the_work_it_adds() {
        let (s, lists) = world();
        let p = params();
        let pr = p.prices();
        let m = Meter::unlimited();
        run_merge(&mut Overlay::new(&s), &lists, &p, &m, &merge_op(0, 0)).unwrap();
        assert_eq!(m.op_work(), 4 * mg::per_cap_wallet(pr) + 2 * mg::per_moved_wallet(pr));
        assert_eq!(m.op_work(), 4 * 3_700 + 2 * 13_800);
        // A refusal at check 5 for q has paid both sides' cap reads.
        let mut s5 = s.fork();
        let k = keys::rater_budget(&Q, REP);
        let b = typed::get::<RaterBudget, _>(&s5, &k).unwrap();
        typed::put(&mut s5, &k, &RaterBudget { spent: 2_000_001, ..b }).unwrap();
        let m = Meter::unlimited();
        assert!(run_merge(&mut Overlay::new(&s5), &lists, &p, &m, &merge_op(0, 0)).is_err());
        assert_eq!(m.op_work(), 4 * 3_700);
        // Two units: stage 2 with a leftover (5,500 and 1,000) and the routes.
        let m = Meter::unlimited();
        run_merge(&mut Overlay::new(&s), &lists, &p, &m, &merge_op(0, 2)).unwrap();
        assert_eq!(m.op_work(), 4 * 3_700 + 2 * 13_800 + 6_500 + 5_000);
    }

    /// Rule version 12's validator seat on the keyed merge (P61, "Identity
    /// validator seat: rule version 12", "When the seat goes"): each move of
    /// one of q's wallets to p is an unbinding, which reads q's seat at the
    /// read price and deletes it when it names that wallet; the routes unit
    /// reads it again, 3,000, and finds it gone. A rule set without the seat
    /// reads nothing for it, at the price it had before, and leaves the
    /// record as it is.
    #[test]
    fn a_keyed_merge_reads_and_deletes_qs_seat_only_under_the_seat() {
        let (s, lists) = world();
        let (below, at12) = (policy_params(false), policy_params(true));
        assert!(below.rules.identity_policies() && !below.rules.validator_seat());
        assert!(at12.rules.validator_seat());
        assert_eq!(below.currency_asset, cur());
        let mut with = s.fork();
        let seat = typed::ValidatorSeat { account: address_word(&C), set_height: 3 };
        typed::put(&mut with, &keys::validator_seat(&Q), &seat).unwrap();
        // Two units, stage 2's and the routes, as `the_work_it_adds` runs them.
        let ran = |st: &State, p: &Params| {
            let m = Meter::unlimited();
            let mut o = Overlay::new(st);
            run_merge(&mut o, &lists, p, &m, &merge_op(0, 2)).unwrap();
            (m.op_work(), records::exists(&o, &keys::validator_seat(&Q)).unwrap())
        };
        let (plain, _) = ran(&s, &below);
        assert_eq!(ran(&with, &below), (plain, true), "below the seat: no read, the record kept");
        let more = 2 * at12.prices().read() + crate::bindings::merge::work::SEAT_READ;
        assert_eq!(ran(&with, &at12), (plain + more, false), "C's move deletes it, D's reads it");
        assert_eq!(ran(&s, &at12), (plain + more, false), "no seat: the same reads");
    }

    /// Rule version 12's seat reads cost a keyed merge a unit's room, not
    /// its work, where maxWork leaves at least one unit's room after the
    /// start (P61, "Identity validator seat: rule
    /// version 12", "When the seat goes", and "The bound of 48"): the start
    /// reads q's seat once for each wallet it moves, charged as made, which
    /// step 9's bound doesn't count. `merges::run_units` starts a unit only
    /// while `unit_room` of maxWork remains after everything charged so
    /// far, those reads included, and no unit costs more than its room, so
    /// the reads leave room for one unit fewer and the transaction still
    /// ends with success, not 0x1009. With maxWork room for exactly two
    /// units below rule version 12, two run; at 12 the same transaction runs
    /// one and succeeds. Either way q's wallets are p's and the money held;
    /// q's seat, naming its wallet C, is kept below 12 and gone at 12, C's
    /// move deleting it.
    #[test]
    fn the_seats_reads_leave_a_unit_fewer_with_at_least_one_units_room() {
        let (mut s, lists) = world();
        let seat_of_q = typed::ValidatorSeat { account: address_word(&C), set_height: 3 };
        typed::put(&mut s, &keys::validator_seat(&Q), &seat_of_q).unwrap();
        let (below, at12) = (policy_params(false), policy_params(true));
        let room = mg::unit_room(&below.rules);
        assert_eq!(room, mg::unit_room(&at12.rules));
        // What the start and each of the first two units add below rule
        // version 12, and what the seat's reads add at the start.
        let used = |p: &Params, units: u16| {
            let m = Meter::unlimited();
            run_merge(&mut Overlay::new(&s), &lists, p, &m, &merge_op(0, units)).unwrap();
            m.ru_used()
        };
        let (start, one, two) = (used(&below, 0), used(&below, 1), used(&below, 2));
        let (u1, u2) = (one - start, two - one);
        let seat = used(&at12, 0) - start;
        assert_eq!(seat, 2 * at12.prices().read(), "q's two wallets moved: two reads of its seat");
        // maxWork leaves room for two units below, and at 12 for the first
        // only: `x` covers the seat's reads beyond the first unit's cost and
        // is short of both the second unit and the reads themselves.
        let x = seat.saturating_sub(u1);
        assert!(x < u2.min(seat), "x {x}, u1 {u1}, u2 {u2}, seat {seat}");
        let max_work = start + u1 + room + x;
        // The units a run paid for: the reserve's count after the start
        // alone, less its count after the run.
        let paid = |p: &Params, m: &Meter, kept: bool| {
            let mut o = Overlay::new(&s);
            let before = money_total(&o);
            let r = run_merge(&mut o, &lists, p, m, &merge_op(0, 48));
            assert_eq!(money_total(&o), before, "money held");
            let mut o0 = Overlay::new(&s);
            run_merge(&mut o0, &lists, p, &Meter::unlimited(), &merge_op(0, 0)).unwrap();
            let ran = work(&o0).zip(work(&o)).map(|(a, b)| a.units_paid - b.units_paid);
            // The start's moves, whatever ran after them.
            for w in [C, D] {
                let b = crate::bindings::binding_of(&o, &w).unwrap().map(|b| b.principal_id);
                assert_eq!(b, Some(P), "q's wallet {w:?} is p's");
            }
            let qq = typed::get::<Principal, _>(&o, &keys::principal(&Q)).unwrap();
            assert_eq!((qq.status, qq.wallets), (Principal::MERGING, 0), "q merging, its wallets gone");
            assert_eq!(records::exists(&o, &keys::validator_seat(&Q)).unwrap(), kept, "q's seat kept: {kept}");
            (r, m.out_of_work(), ran)
        };
        let m = Meter::new(max_work, 0, 0);
        assert_eq!(paid(&below, &m, true), (Ok(()), false, Some(2)), "below rule version 12: two units");
        let m = Meter::new(max_work, 0, 0);
        assert_eq!(paid(&at12, &m, false), (Ok(()), false, Some(1)), "at 12: one unit, not out of work");
    }

    /// A unit starts only while 65,000 RU of maxWork remain: with 1 RU short
    /// of the room after the first unit, one runs; with it, two.
    #[test]
    fn a_unit_starts_only_with_its_room() {
        let (s, lists) = world();
        let p = params();
        let start = 4 * 3_700 + 2 * 13_800;
        for (extra, want) in [(-1i64, 1u64), (0, 2)] {
            let max_work = (start + 65_000 + 6_500) as i64 + extra;
            let m = Meter::new(max_work as u64, 0, 0);
            let mut o = Overlay::new(&s);
            run_merge(&mut o, &lists, &p, &m, &merge_op(0, 48)).unwrap();
            let (u, _) = reserve_terms();
            assert_eq!(work(&o).unwrap().units_paid, u - want, "maxWork {max_work}");
        }
        // Too little room for any: the start alone, no unit.
        let m = Meter::new(start as u64 + 64_999, 0, 0);
        let mut o = Overlay::new(&s);
        run_merge(&mut o, &lists, &p, &m, &merge_op(0, 48)).unwrap();
        assert_eq!(work(&o).unwrap().stage, 2, "no unit ran");
    }

    #[test]
    fn a_step_needs_a_merge_and_its_room_and_pays_the_payer_back() {
        let (mut s, lists) = world();
        let p = params();
        let m = Meter::unlimited();
        assert_eq!(run_step(&mut Overlay::new(&s), &p, &m, 4), Err(Fail::field(codes::NOT_FOUND, 1)));
        run_merge(&mut s, &lists, &p, &Meter::unlimited(), &merge_op(0, 0)).unwrap();
        let (u, fee) = reserve_terms();
        // The reserve's and the payer's reads, 7,400, then 72,550 RU a unit:
        // with 7,400 + 72,550 + 6,500 - 1, one unit.
        let m = Meter::new(7_400 + 72_550 + 6_500 - 1, 0, 0);
        let mut o = Overlay::new(&s);
        run_step(&mut o, &p, &m, 48).unwrap();
        let w = work(&o).unwrap();
        assert_eq!((w.stage, w.units_paid), (3, u - 1));
        // Its unitFee goes to A, the reserve's payer, not the sender.
        let a = money::balance(&o, HolderKind::Address, &address_word(&A), &cur()).unwrap();
        assert_eq!(a, RICH - u128::from(u) * fee + fee);
        assert_eq!(money::balance(&o, HolderKind::Address, &address_word(&[0x0f; 20]), &cur()).unwrap(), 0);
        // maxUnits bounds it.
        let mut o = Overlay::new(&s);
        run_step(&mut o, &p, &Meter::unlimited(), 3).unwrap();
        assert_eq!(work(&o).unwrap().units_paid, u - 3);
    }

    /// Stage 7 walks q's 64 slots, one unit a slot, then its handle unit.
    #[test]
    fn stage_7_walks_qs_statement_slots_first() {
        let (mut s, lists) = world();
        let p = params();
        run_merge(&mut s, &lists, &p, &Meter::unlimited(), &merge_op(0, 0)).unwrap();
        let w = work(&s).unwrap();
        typed::put(&mut s, &keys::merge_work_of(&P), &MergeWorkKeyed { stage: 7, matter: 0, next: 0, ..w }).unwrap();
        let m = Meter::unlimited();
        run_step(&mut s, &p, &m, 1).unwrap();
        assert_eq!((work(&s).unwrap().next, m.op_work()), (2, 7_400 + 3_500), "slot 1 read and deleted");
        assert!(!records::exists(&s, &statement(&Q, 1)).unwrap());
        run_step(&mut s, &p, &Meter::unlimited(), 48).unwrap();
        run_step(&mut s, &p, &Meter::unlimited(), 15).unwrap();
        let w = work(&s).unwrap();
        assert_eq!((w.stage, w.next), (7, 65), "64 slot units, the handle unit next");
        assert!(!records::exists(&s, &statement(&Q, 64)).unwrap());
        let m = Meter::unlimited();
        run_step(&mut s, &p, &m, 1).unwrap();
        assert_eq!((work(&s).unwrap().stage, m.op_work()), (8, 7_400 + 15_700));
    }

    /// Money: the payer, the reserve, q's leftover, its anchor and FEE_POOL
    /// sum the same before and after each transaction, at any `maxUnits`.
    #[test]
    fn money_is_conserved() {
        let (s, lists) = world();
        let p = params();
        let before = money_total(&s);
        for k in [0u16, 1, 2, 30, 48] {
            let mut o = Overlay::new(&s);
            run_merge(&mut o, &lists, &p, &Meter::unlimited(), &merge_op(0, k)).unwrap();
            assert_eq!(money_total(&o), before, "maxUnits {k}");
            while work(&o).is_some() {
                run_step(&mut o, &p, &Meter::unlimited(), 7).unwrap();
                assert_eq!(money_total(&o), before);
            }
            let a = money::balance(&o, HolderKind::Address, &address_word(&A), &cur()).unwrap();
            let c = money::balance(&o, HolderKind::Address, &address_word(&C), &cur()).unwrap();
            assert_eq!((a, c), (RICH, LEFTOVER), "every unitFee back to A, the leftover at q's anchor");
        }
    }

    #[test]
    fn the_block_time_and_height_are_the_blocks() {
        // The leftover's credit assigns C's ADDRESS number at the block's
        // height.
        let (mut s, lists) = world();
        run_merge(&mut s, &lists, &params(), &Meter::unlimited(), &merge_op(0, 1)).unwrap();
        let n = numbers::number_of(&s, numbers::kind::ADDRESS, &ZERO32, &address_word(&C)).unwrap();
        assert!(n.is_some());
        assert_eq!(BLOCK.height, 10);
    }

    /// The pTDH row's rule set with the merges opened over it.
    fn ptdh_params() -> Params {
        let mut r = Rules::ptdh_preview([0; 32]);
        let mut d = Definition::of(&r);
        chain_tx::merges::open(&mut d);
        r.define(&d);
        r.max_merged_aliases = 8;
        assert!(r.ptdh());
        Params::new(r)
    }

    /// q gave two grants, both ENDED already, so a P65 unit reads each and
    /// leaves it (P65's settle deletes it later).
    fn with_grants(s: &mut State) {
        use crate::ptdh::{holder, status};
        use crate::typed::{PtdhGrant, PtdhGrantAt, PtdhHolder};
        let h = PtdhHolder { grants_out: 2, ..PtdhHolder::default() };
        typed::put(s, &keys::ptdh_holder(holder::PRINCIPAL, &Q), &h).unwrap();
        for i in 0..2u32 {
            let id = [0x90 + i as u8; 32];
            typed::put(s, &keys::ptdh_grant_at(&Q, i), &PtdhGrantAt { grant_id: id }).unwrap();
            typed::put(s, &keys::ptdh_grant(&id), &PtdhGrant { status: status::ENDED, ..PtdhGrant::default() })
                .unwrap();
        }
    }

    /// With P65's row: check 7 reads q's PtdhHolder (3,700) and U counts
    /// each grant q gave as 13 units; check 8 reads p's (3,700, absent
    /// here, reading 0); each moved wallet's own PtdhHolder is
    /// read (absent here, 2,400); the routes unit starts the P65 walk; a P65
    /// unit needs 359,000 RU of room and returns 13 unitFee.
    #[test]
    fn with_p65s_row_the_walk_its_room_and_its_weight() {
        let (mut s, lists) = world();
        with_grants(&mut s);
        let p = ptdh_params();
        let (_, res) = p.fee_resource(KIND_RU, SECTION_TXS).unwrap();
        let fee = mg::unit_fee(res.min_base_fee).unwrap();
        let u = mg::units_most(2, 5, 1, 2, 13);
        assert_eq!(u, 2 + 10 + 1 + 72 + 26);
        // The start alone: the caps' reads, check 7's and check 8's
        // PtdhHolder, each wallet moved and its PtdhHolder absent.
        let m = Meter::unlimited();
        let mut o = Overlay::new(&s);
        run_merge(&mut o, &lists, &p, &m, &merge_op(0, 0)).unwrap();
        assert_eq!(m.op_work(), 4 * 3_700 + 2 * 3_700 + 2 * (13_800 + 2_400));
        assert_eq!(work(&o).unwrap().units_paid, u);
        assert_eq!(reserve::held(&o, &mg::merge_id(&TX), &cur()).unwrap(), Some(u128::from(u) * fee));
        // Stage 2 and the routes, then 359,000 - 1 RU left: the P65 unit
        // waits for the next sender, and the transaction succeeds.
        let start = 4 * 3_700 + 2 * 3_700 + 2 * (13_800 + 2_400);
        let m = Meter::new(start + 6_500 + 5_000 + 359_000 - 1, 0, 0);
        let mut o = Overlay::new(&s);
        run_merge(&mut o, &lists, &p, &m, &merge_op(0, 48)).unwrap();
        let w = work(&o).unwrap();
        assert_eq!((w.stage, w.matter, w.next, w.units_paid), (3, 1, 2, u - 2));
        // A step with the room runs both P65 units at 319,000 each, and
        // returns 13 unitFee for each.
        let a = |v: &dyn StateView| money::balance(v, HolderKind::Address, &address_word(&A), &cur()).unwrap();
        let before = a(&o);
        let m = Meter::unlimited();
        run_step(&mut o, &p, &m, 2).unwrap();
        let w = work(&o).unwrap();
        assert_eq!((w.stage, w.matter, w.next, w.units_paid), (4, REP, 0, u - 2 - 26));
        assert_eq!(m.op_work(), 7_400 + 2 * 319_000, "the two reads, then each priced before it runs, at k = 8");
        assert_eq!(a(&o), before + 26 * fee);
        // The step's own room for a P65 unit: 366,550.
        let mut o2 = Overlay::new(&s);
        run_merge(&mut o2, &lists, &p, &Meter::unlimited(), &merge_op(0, 2)).unwrap();
        let m = Meter::new(7_400 + 366_550 - 1, 0, 0);
        run_step(&mut o2, &p, &m, 2).unwrap();
        assert_eq!(work(&o2).unwrap().next, 2, "no P65 unit");
        let m = Meter::new(7_400 + 366_550, 0, 0);
        run_step(&mut o2, &p, &m, 2).unwrap();
        assert_eq!(work(&o2).unwrap().next, 1, "one P65 unit");
        // To the end, the money conserved and every unitFee back.
        while work(&o).is_some() {
            run_step(&mut o, &p, &Meter::unlimited(), 48).unwrap();
        }
        assert_eq!(a(&o), RICH);
        // Check 7's read is charged on a refusal there too, and check 8's,
        // after it, is not.
        let mut s7 = s.fork();
        let short = Balance { amount: u128::from(u) * fee - 1 };
        typed::put(&mut s7, &keys::balance(HolderKind::Address, &address_word(&A), &cur()), &short).unwrap();
        let m = Meter::unlimited();
        let got = run_merge(&mut Overlay::new(&s7), &lists, &p, &m, &merge_op(0, 0));
        assert_eq!(got, Err(Fail::field(codes::INSUFFICIENT_BALANCE, 0)));
        assert_eq!(m.op_work(), 4 * 3_700 + 3_700);
    }

    /// X, the identity p lends to through GP, and X's wallet.
    const X: B32 = [0xe1; 32];
    const XW: [u8; 20] = [0xe1; 20];
    const GP: B32 = [0x9a; 32];

    /// Lent TDH in a merge's way, under P65's row: p has given X a live REP
    /// grant GP of 100 (as PTDH_GRANT's effects open it), CAT exists, and
    /// p's own rating of T is gone, so X's PTDH_RATE sets it.
    fn lent_world() -> (State, HeldLists) {
        let (mut s, lists) = world();
        rate(&mut s, P, REP, TARGET_PRINCIPAL, T, 0);
        let cat = crate::typed::Category { name: "Art".into(), created_height: 1 };
        typed::put(&mut s, &keys::category(&CAT), &cat).unwrap();
        let mut w = crate::ptdh::testkit::World::new();
        w.s = s;
        let sc = crate::ptdh::testkit::scope(crate::ptdh::scope::REP, &[], &[]);
        w.grant(GP, &P, (crate::ptdh::holder::PRINCIPAL, X), &sc, 100, 0);
        assert_eq!(w.grant_of(&GP).map(|g| g.status), Some(crate::ptdh::status::ACTIVE));
        (w.s, lists)
    }

    /// X's PTDH_RATE through GP: p's rating of T set to `value`.
    fn lend(s: &mut dyn StateWrite, lists: &HeldLists, p: &Params, value: i64) -> Result<(), Fail> {
        let k = RatingKey { rater: P, matter: REP, target_kind: TARGET_PRINCIPAL, target: T, category: CAT };
        let prior = typed::get::<crate::typed::Rating, _>(&*s, &k.rating())?.updated_height;
        let rating = chain_tx::ops::RatingSet {
            matter: REP,
            target_kind: TARGET_PRINCIPAL,
            target: T,
            category: CAT,
            category_name: String::new(),
            value,
            prior_version: prior,
        };
        let o = chain_tx::ptdh_ops::PtdhRate { rating, grant_id: GP };
        let (h, signer, m) = (header(X, XW), Signer::Wallet { address: XW }, Meter::unlimited());
        crate::ptdh::rate::rate(s, &Cx { meter: &m, tdh: lists, ..cx(&h, &signer, p) }, &o)
    }

    /// `usedRep`, `usedNic` and `usedWaveRep` of x's PtdhHolder.
    fn used(v: &dyn StateView, x: &B32) -> (u64, u64, u64) {
        let h = crate::ptdh::book::holder(v, crate::ptdh::holder::PRINCIPAL, x).unwrap();
        (h.used_rep, h.used_nic, h.used_wave_rep)
    }

    /// How many of x's ratings, all three matters, name a live grant of x
    /// as their `viaGrant`: proxied ratings, each of which the rating scan,
    /// RATING_SET and PTDH_RATE check against its grant's `used`.
    fn proxied(v: &dyn StateView, x: &B32) -> usize {
        let mut n = 0;
        for m in MATTERS {
            for i in 0..typed::get::<RaterBudget, _>(v, &keys::rater_budget(x, m)).unwrap().count {
                let at = typed::get::<crate::typed::RatingAt, _>(v, &keys::rating_at(x, m, i)).unwrap();
                let k = RatingKey {
                    rater: *x,
                    matter: m,
                    target_kind: at.target_kind,
                    target: at.target,
                    category: at.category,
                };
                let r = typed::get::<crate::typed::Rating, _>(v, &k.rating()).unwrap();
                if r.via_grant != ZERO32 && crate::ptdh::own::live_grant(v, x, &r.via_grant).unwrap().is_some() {
                    n += 1;
                }
            }
        }
        n
    }

    /// A merge over a proxied rating, refused: p lends X 100 of REP
    /// through GP; X rates T 10 through it; q rates T 1,000; the merge
    /// fails 0x2118 at check 8, charged the caps' reads and both
    /// PtdhHolder reads, and writes nothing. Without check 8 stage 4 would
    /// make p's rating of T 1,010 through GP with GP's `used` at 10, and
    /// the rating scan's cut on it, p's RATING_SET or X's PTDH_RATE would
    /// each stop every node on a broken invariant. A rating lowered but not
    /// to 0 still counts.
    #[test]
    fn a_merge_into_an_identity_with_lent_tdh_in_use_fails_0x2118() {
        let (mut s, lists) = lent_world();
        let p = ptdh_params();
        lend(&mut s, &lists, &p, 10).unwrap();
        assert_eq!(rating(&s, P, REP, TARGET_PRINCIPAL, T), Some(10));
        assert_eq!((used(&s, &P), proxied(&s, &P)), ((10, 0, 0), 1));
        assert_eq!(crate::ptdh::book::grant(&s, &GP).unwrap().map(|g| g.used_rep), Some(10));
        rate(&mut s, Q, REP, TARGET_PRINCIPAL, T, 1_000);
        let lent: Result<(), Fail> = Err(Fail::field(codes::MERGE_TDH_LENT, 0));
        let m = Meter::unlimited();
        let mut o = Overlay::new(&s);
        assert_eq!(run_merge(&mut o, &lists, &p, &m, &merge_op(0, 48)), lent);
        assert_eq!(m.op_work(), 4 * 3_700 + 2 * 3_700, "the caps' reads, then q's PtdhHolder and p's");
        assert!(work(&o).is_none() && rating(&o, P, REP, TARGET_PRINCIPAL, T) == Some(10));
        lend(&mut s, &lists, &p, 1).unwrap();
        assert_eq!(used(&s, &P), (1, 0, 0));
        assert_eq!(run_merge(&mut Overlay::new(&s), &lists, &p, &Meter::unlimited(), &merge_op(0, 48)), lent);
    }

    /// p clears it, and the merge runs: X sets the rating to 0 (GP's and
    /// p's `used` fall by 10, GP stays live), or GP ends as PTDH_REVOKE
    /// ends it (its `used` leaves p's summary and the rating of 10 stays
    /// p's own). Either way check 8 passes; while the merge runs X's
    /// PTDH_RATE through GP fails 0x2705; after every transaction no rating
    /// of p names a live grant of p and p's `used` stays 0. So stage 4's
    /// sum keeps no live link, and the scan's cut on it gives nothing back.
    #[test]
    fn once_no_lent_tdh_is_in_use_the_merge_runs_and_keeps_no_live_link() {
        let p = ptdh_params();
        for revoke in [false, true] {
            let (mut s, lists) = lent_world();
            lend(&mut s, &lists, &p, 10).unwrap();
            rate(&mut s, Q, REP, TARGET_PRINCIPAL, T, 1_000);
            match revoke {
                false => lend(&mut s, &lists, &p, 0).unwrap(),
                true => {
                    crate::ptdh::end::end_as_revoke(&mut s, &GP).unwrap();
                }
            }
            assert_eq!((used(&s, &P), proxied(&s, &P)), ((0, 0, 0), 0), "revoke {revoke}");
            let live = crate::ptdh::own::live_grant(&s, &P, &GP).unwrap().is_some();
            assert_eq!(live, !revoke, "GP live after the rating of 0, gone after its end");
            run_merge(&mut s, &lists, &p, &Meter::unlimited(), &merge_op(0, 0)).unwrap();
            assert!(work(&s).is_some(), "revoke {revoke}");
            if !revoke {
                let refused: Result<(), Fail> = Err(Fail::field(codes::REDUCTION_UNDER_WAY, 0));
                assert_eq!(lend(&mut Overlay::new(&s), &lists, &p, 10), refused, "no lending while it runs");
            }
            while work(&s).is_some() {
                run_step(&mut s, &p, &Meter::unlimited(), 1).unwrap();
                assert_eq!((used(&s, &P), proxied(&s, &P)), ((0, 0, 0), 0), "revoke {revoke}");
            }
            // q's 1,000 joined p's rating of T: 1,010 with GP's 10 p's own
            // after the revoke, 1,000 after the rating of 0.
            let want = if revoke { 1_010 } else { 1_000 };
            assert_eq!(rating(&s, P, REP, TARGET_PRINCIPAL, T), Some(want), "revoke {revoke}");
            let k = RatingKey { rater: P, matter: REP, target_kind: TARGET_PRINCIPAL, target: T, category: CAT };
            let r = typed::get::<crate::typed::Rating, _>(&s, &k.rating()).unwrap();
            assert!(!crate::ptdh::own::scan_cut(&mut s, &P, REP, &r.via_grant, 1_000).unwrap(), "no grant to cut");
        }
    }

    /// Check 8 reads all three matters' `used` after check 7: a short
    /// reserve still fails 0x1007 first, charged q's read alone. A p that
    /// has lent with nothing in use passes, as does one with no PtdhHolder.
    /// Without P65's row (rule version 7's rule set here; rule versions 1
    /// to 9 run no merge at all) p's `used` is never read: the merge runs
    /// and nothing is charged for it.
    #[test]
    fn check_8_reads_each_matters_used_after_check_7() {
        use crate::ptdh::holder::PRINCIPAL;
        use crate::typed::PtdhHolder;
        let (s, lists) = world();
        let p = ptdh_params();
        let with = |h: PtdhHolder| {
            let mut x = s.fork();
            typed::put(&mut x, &keys::ptdh_holder(PRINCIPAL, &P), &h).unwrap();
            x
        };
        let go = |x: &State, p: &Params| {
            let m = Meter::unlimited();
            (run_merge(&mut Overlay::new(x), &lists, p, &m, &merge_op(0, 0)), m.op_work())
        };
        let lent = || -> Result<(), Fail> { Err(Fail::field(codes::MERGE_TDH_LENT, 0)) };
        let both: u64 = 4 * 3_700 + 2 * 3_700;
        assert_eq!(go(&with(PtdhHolder { used_rep: 1, ..PtdhHolder::default() }), &p), (lent(), both));
        assert_eq!(go(&with(PtdhHolder { used_nic: 1, ..PtdhHolder::default() }), &p), (lent(), both));
        assert_eq!(go(&with(PtdhHolder { used_wave_rep: 1, ..PtdhHolder::default() }), &p), (lent(), both));
        let idle = PtdhHolder { out_rep: 100, out_nic: 100, out_wave_rep: 100, grants_out: 3, ..PtdhHolder::default() };
        assert_eq!(go(&with(idle), &p).0, Ok(()), "lent, nothing in use");
        assert_eq!(go(&s, &p).0, Ok(()), "no PtdhHolder");
        // Check 7 first: A's address short of the reserve by one.
        let (_, res) = p.fee_resource(KIND_RU, SECTION_TXS).unwrap();
        let fee = mg::unit_fee(res.min_base_fee).unwrap();
        let mut short = with(PtdhHolder { used_rep: 1, ..PtdhHolder::default() });
        let amount = u128::from(mg::units_most(2, 5, 1, 0, 13)) * fee - 1;
        typed::put(&mut short, &keys::balance(HolderKind::Address, &address_word(&A), &cur()), &Balance { amount })
            .unwrap();
        assert_eq!(go(&short, &p), (Err(Fail::field(codes::INSUFFICIENT_BALANCE, 0)), 4 * 3_700 + 3_700));
        // Without P65's row.
        let before = params();
        assert!(!before.rules.ptdh());
        let x = with(PtdhHolder { used_rep: 1, ..PtdhHolder::default() });
        assert_eq!(go(&x, &before), (Ok(()), 4 * 3_700 + 2 * 13_800));
        for v in 1..=9 {
            let d = chain_tx::versions::definition(v).unwrap();
            assert!(!d.runs(chain_tx::ops::code::IDENTITY_MERGE, 1), "rule version {v} runs no merge");
        }
    }

    /// The merge vectors' `tdhLent` cases (P61 1.32, check 8): p's
    /// PtdhHolder as each case gives it (none, or its out and used of each
    /// matter), under P65's row or a rule set without it, with A's address
    /// covering the reserve or one short of it. Each gives the code and
    /// detail, and the PtdhHolder reads charged (q's at check 7 and p's at
    /// check 8, 3,700 each, as far as the merge gets): a refusal is charged
    /// the caps' reads and those; a merge that starts, each moved wallet's
    /// work too.
    #[test]
    fn the_vectors_tdh_lent_cases() {
        use crate::ptdh::holder::PRINCIPAL;
        use crate::typed::PtdhHolder;
        let path = format!("{}/../chain-tx/vectors/spec/vectors-merges.json", env!("CARGO_MANIFEST_DIR"));
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let cases = v["tdhLent"].as_array().expect("the tdhLent cases");
        assert!(!cases.is_empty());
        let (s, lists) = world();
        for c in cases {
            let name = c["case"].as_str().unwrap();
            let p65 = c["p65"].as_bool().unwrap();
            let p = if p65 { ptdh_params() } else { params() };
            assert_eq!(p.rules.ptdh(), p65, "{name}");
            let mut x = s.fork();
            let h = &c["ptdhHolder"];
            if !h.is_null() {
                let n = |k: &str| h[k].as_u64().unwrap();
                let rec = PtdhHolder {
                    out_rep: n("outRep"),
                    out_nic: n("outNic"),
                    out_wave_rep: n("outWaveRep"),
                    used_rep: n("usedRep"),
                    used_nic: n("usedNic"),
                    used_wave_rep: n("usedWaveRep"),
                    ..PtdhHolder::default()
                };
                typed::put(&mut x, &keys::ptdh_holder(PRINCIPAL, &P), &rec).unwrap();
            }
            if !c["reserveCovered"].as_bool().unwrap() {
                let (_, res) = p.fee_resource(KIND_RU, SECTION_TXS).unwrap();
                let amount = u128::from(mg::units_most(2, 5, 1, 0, 13)) * mg::unit_fee(res.min_base_fee).unwrap() - 1;
                let k = keys::balance(HolderKind::Address, &address_word(&A), &cur());
                typed::put(&mut x, &k, &Balance { amount }).unwrap();
            }
            let m = Meter::unlimited();
            let got = run_merge(&mut Overlay::new(&x), &lists, &p, &m, &merge_op(0, 0));
            let (code, detail) = match &got {
                Ok(()) => (0, 0),
                Err(Fail::Rule(r)) => (r.code, r.detail),
                Err(e) => panic!("{name}: {e:?}"),
            };
            let want = u16::from_str_radix(c["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            assert_eq!((code, u64::from(detail)), (want, c["detail"].as_u64().unwrap()), "{name}");
            let charged = c["ptdhReadsCharged"].as_u64().unwrap();
            let moved = match (got.is_ok(), p65) {
                (false, _) => 0,
                (true, true) => 2 * (13_800 + 2_400),
                (true, false) => 2 * 13_800,
            };
            assert_eq!(m.op_work(), 4 * 3_700 + charged + moved, "{name}");
        }
    }

    /// The pTDH row with identity policies opened over it (the multisig
    /// row's), and the merges; with `seat`, rule version 12's validator
    /// seat too (`validator_seat::open`).
    fn policy_params(seat: bool) -> Params {
        let mut r = Rules::multisig_preview([0; 32]);
        let mut d = Definition::of(&r);
        chain_tx::merges::open(&mut d);
        if seat {
            chain_tx::validator_seat::open(&mut d);
        }
        r.define(&d);
        r.max_merged_aliases = 8;
        assert!(r.identity_policies());
        Params::new(r)
    }

    /// A policy of one member, `w`, for MONEY and POLICY, at `seq`.
    fn one_policy(w: [u8; 20], seq: u64) -> crate::typed::AccountPolicy {
        use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
        let member = PolicyMember { kind: 1, id: address_word(&w) };
        let one = vec![PolicyNode::new(1, vec![], vec![0])];
        let policy = Policy::from_rules(vec![member], vec![(1, one.clone()), (2, one)]);
        crate::typed::AccountPolicy { policy, pending: None, seq }
    }

    /// 1.9's "A merge": with identity policies a p with none takes q's
    /// policy in force at `seq` 0; a p with one keeps it; the routes unit
    /// deletes q's. Without identity policies nothing is carried.
    #[test]
    fn with_identity_policies_a_p_with_none_takes_qs_policy() {
        let (mut s, lists) = world();
        crate::policy::put(&mut s, &Q, &one_policy(C, 4)).unwrap();
        let pp = policy_params(false);
        let mut o = Overlay::new(&s);
        run_merge(&mut o, &lists, &pp, &Meter::unlimited(), &merge_op(0, 0)).unwrap();
        assert_eq!(crate::policy::record(&o, &P).unwrap(), Some(one_policy(C, 0)), "q's policy, seq 0");
        assert_eq!(crate::policy::record(&o, &Q).unwrap(), Some(one_policy(C, 4)), "q's own until the routes unit");
        run_step(&mut o, &pp, &Meter::unlimited(), 2).unwrap();
        assert_eq!(work(&o).unwrap().stage, 4, "stage 2 and the routes");
        assert_eq!(crate::policy::record(&o, &Q).unwrap(), None);
        assert_eq!(crate::policy::record(&o, &P).unwrap(), Some(one_policy(C, 0)));
        // A p that holds one keeps it unchanged.
        let mut s2 = s.fork();
        crate::policy::put(&mut s2, &P, &one_policy(A, 7)).unwrap();
        let mut o = Overlay::new(&s2);
        run_merge(&mut o, &lists, &pp, &Meter::unlimited(), &merge_op(0, 0)).unwrap();
        assert_eq!(crate::policy::record(&o, &P).unwrap(), Some(one_policy(A, 7)));
        // Without identity policies (rule version 7's rule set) none moves.
        let mut o = Overlay::new(&s);
        run_merge(&mut o, &lists, &params(), &Meter::unlimited(), &merge_op(0, 0)).unwrap();
        assert_eq!(crate::policy::record(&o, &P).unwrap(), None);
    }

    /// The switch to $6529 under a merge begun in $fake6529: the next
    /// transaction's first unit burns the reserve, still in the retired
    /// asset; the return pays nothing in either asset, and the merge runs on
    /// to its end with no move.
    #[test]
    fn after_the_switch_a_step_burns_the_retired_reserve_and_moves_nothing() {
        let (mut s, lists) = world();
        let p = params();
        run_merge(&mut s, &lists, &p, &Meter::unlimited(), &merge_op(0, 0)).unwrap();
        assert_eq!(work(&s).unwrap().reserve_asset, cur());
        let (u, fee) = reserve_terms();
        let asset = crate::typed::Asset { kind: 1, decimals: 18, issued: RICH, ..crate::typed::Asset::default() };
        typed::put(&mut s, &keys::asset(&cur()), &asset).unwrap();
        let six = chain_tx::ids::asset_6529();
        let after = Params::new(Rules { currency_asset: six, ..p.rules.clone() });
        let a = |v: &dyn StateView, x: &B32| money::balance(v, HolderKind::Address, &address_word(&A), x).unwrap();
        let before = a(&s, &cur());
        run_step(&mut s, &after, &Meter::unlimited(), 2).unwrap();
        assert_eq!(reserve::held(&s, &mg::merge_id(&TX), &cur()).unwrap(), None);
        assert_eq!(typed::get::<crate::typed::Asset, _>(&s, &keys::asset(&cur())).unwrap().burned, u128::from(u) * fee);
        assert_eq!(work(&s).unwrap().units_paid, u - 2, "unitsPaid falls all the same");
        assert_eq!((a(&s, &cur()), a(&s, &six)), (before, 0), "no return in either asset");
        while work(&s).is_some() {
            run_step(&mut s, &after, &Meter::unlimited(), 48).unwrap();
        }
        assert_eq!((a(&s, &cur()), a(&s, &six)), (before, 0), "nor at the end");
    }

    /// 5.5's first check under rule version 10: while `MergeWork[p]` exists
    /// or p is MERGING, RATING_SET fails 0x2705 for every target, an
    /// identity or a wave, before any other work; once the merge ends p
    /// rates again.
    #[test]
    fn while_a_merge_runs_neither_side_rates_any_target() {
        use chain_tx::ops::RatingSet;
        let (mut s, lists) = world();
        let p = params();
        run_merge(&mut s, &lists, &p, &Meter::unlimited(), &merge_op(0, 0)).unwrap();
        let body = |kind: u8, target: B32| RatingSet {
            matter: REP,
            target_kind: kind,
            target,
            category: if kind == TARGET_WAVE { ZERO32 } else { CAT },
            category_name: String::new(),
            value: 1,
            prior_version: 0,
        };
        let rate = |s: &State, who: B32, by: [u8; 20], o: &RatingSet| {
            let (h, signer, m) = (header(who, by), Signer::Wallet { address: by }, Meter::unlimited());
            let got = crate::handlers::rating::set(
                &mut Overlay::new(s),
                &Cx { meter: &m, tdh: &lists, ..cx(&h, &signer, &p) },
                o,
            );
            (got, m.op_work())
        };
        for (who, by) in [(P, A), (Q, C)] {
            for o in [body(TARGET_PRINCIPAL, T), body(TARGET_WAVE, W2)] {
                let (got, work) = rate(&s, who, by, &o);
                assert_eq!(got, Err(Fail::field(codes::REDUCTION_UNDER_WAY, 0)), "kind {}", o.target_kind);
                assert_eq!(work, 0, "refused before any other work");
            }
        }
        while work(&s).is_some() {
            run_step(&mut s, &p, &Meter::unlimited(), 48).unwrap();
        }
        let (got, _) = rate(&s, P, A, &body(TARGET_WAVE, W2));
        assert_ne!(got, Err(Fail::field(codes::REDUCTION_UNDER_WAY, 0)), "the merge ended");
    }

    /// IDENTITY_MERGE_STEP's reads of the reserve and of
    /// `Balance[ADDRESS reservePayer]`, each at what it finds: 3,700 present,
    /// 2,400 absent (a payer at 0; the reserve after the switch's burn).
    #[test]
    fn a_step_charges_the_reserve_and_the_payers_balance_as_found() {
        let (mut s, lists) = world();
        let p = params();
        run_merge(&mut s, &lists, &p, &Meter::unlimited(), &merge_op(0, 2)).unwrap();
        let step_work = |s: &State, p: &Params| {
            let m = Meter::unlimited();
            run_step(&mut Overlay::new(s), p, &m, 1).unwrap();
            m.op_work()
        };
        let both = step_work(&s, &p);
        // A's balance spent to 0: its record gone, read at 2,400.
        let mut zero = s.fork();
        records::remove(&mut zero, &keys::balance(HolderKind::Address, &address_word(&A), &cur())).unwrap();
        assert_eq!(step_work(&zero, &p), both - 1_300, "the payer's balance absent");
        // After the switch: the first step's unit burns the reserve; the
        // next step reads it absent.
        let asset = crate::typed::Asset { kind: 1, decimals: 18, issued: RICH, ..crate::typed::Asset::default() };
        typed::put(&mut s, &keys::asset(&cur()), &asset).unwrap();
        let after = Params::new(Rules { currency_asset: chain_tx::ids::asset_6529(), ..p.rules.clone() });
        run_step(&mut s, &after, &Meter::unlimited(), 1).unwrap();
        let id = mg::merge_id(&TX);
        assert_eq!(reserve::held(&s, &id, &cur()).unwrap(), None, "burned");
        let absent = step_work(&s, &after);
        let mut back = s.fork();
        typed::put(&mut back, &keys::balance(HolderKind::Escrow, &id, &cur()), &Balance { amount: 1 }).unwrap();
        assert_eq!(step_work(&back, &after), absent + 1_300, "the reserve present reads 1,300 more");
    }

    /// Stage 5 at matter 3 deletes p's rating of a wave q controls,
    /// mirroring stage 4, and keeps one of a wave another controls; after
    /// the merge p can't rate a wave whose controller is in its
    /// `mergedFrom` (0x2701, field 3).
    #[test]
    fn waves_q_controls_leave_ps_ratings_and_stay_unratable() {
        use chain_tx::ops::RatingSet;
        const W3: B32 = [0x53; 32];
        let (mut s, lists) = world();
        typed::put(&mut s, &keys::wave(&W3), &Wave { version: 1, controller: Q, ..Wave::default() }).unwrap();
        rate(&mut s, P, WAVE_REP, TARGET_WAVE, W3, 9);
        let p = params();
        run_merge(&mut s, &lists, &p, &Meter::unlimited(), &merge_op(0, 48)).unwrap();
        while work(&s).is_some() {
            run_step(&mut s, &p, &Meter::unlimited(), 48).unwrap();
        }
        assert_eq!(rating(&s, P, WAVE_REP, TARGET_WAVE, W3), None, "p's rating of q's wave deleted");
        assert_eq!(rating(&s, P, WAVE_REP, TARGET_WAVE, W2), Some(8), "q's rating of T's wave, moved to p, kept");
        let o = RatingSet {
            matter: REP,
            target_kind: TARGET_WAVE,
            target: W3,
            category: ZERO32,
            category_name: String::new(),
            value: 1,
            prior_version: 0,
        };
        let (h, signer) = (header(P, A), Signer::Wallet { address: A });
        let m = Meter::unlimited();
        let got = crate::handlers::rating::set(
            &mut Overlay::new(&s),
            &Cx { meter: &m, tdh: &lists, ..cx(&h, &signer, &p) },
            &o,
        );
        assert_eq!(got, Err(Fail::field(codes::SELF_RATING, 3)), "q is in p's mergedFrom");
    }

    /// Stage 2 with q's anchor zero, which no rule leaves: the leftover
    /// stays at q, the unit counts, and the block goes on.
    #[test]
    fn a_zero_anchor_leaves_the_leftover_and_never_halts() {
        let (mut s, lists) = world();
        let p = params();
        run_merge(&mut s, &lists, &p, &Meter::unlimited(), &merge_op(0, 0)).unwrap();
        let qq = typed::get::<Principal, _>(&s, &keys::principal(&Q)).unwrap();
        typed::put(&mut s, &keys::principal(&Q), &Principal { anchor: [0; 20], ..qq }).unwrap();
        let before = work(&s).unwrap().units_paid;
        run_step(&mut s, &p, &Meter::unlimited(), 1).unwrap();
        let w = work(&s).unwrap();
        assert_eq!((w.stage, w.units_paid), (3, before - 1), "the unit counts");
        assert_eq!(money::balance(&s, HolderKind::Principal, &Q, &cur()).unwrap(), LEFTOVER, "the leftover stays");
        assert_eq!(money::balance(&s, HolderKind::Address, &address_word(&C), &cur()).unwrap(), 0);
    }
}
