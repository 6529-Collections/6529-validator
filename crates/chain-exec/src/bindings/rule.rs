//! The rule, for principal p on day N (CHAIN-SPEC 5.7).
//!
//! Each wallet belongs to one cluster of day N (`Day::key`). p's senior
//! wallets are the wallets bound to an ACTIVE p whose `boundCycle` plus
//! `seniorDays` is at most N, or every bound wallet when none is; a HELD
//! p's are its Hold's `seniors`, bound or since left. A senior wallet
//! that has left a HELD p counts in test (a), on both sides, but never
//! toward a cluster's majority, and it never stays.
//!
//! The cluster the rule names, K, is the one cluster that holds every
//! wallet bound to p, if there is one; otherwise the one that holds more
//! than half of p's senior wallets, counting those still bound.
//!
//! 1. One cluster holds every wallet bound to p (and, for a HELD p, every
//!    wallet of `seniors` is still bound): it is the target set.
//! 2. K holds more than half of p's senior wallets, counting those still
//!    bound, and (a) every senior wallet of p outside K has left K: no
//!    pair joins it with a senior wallet of p in K; or (b) p's senior
//!    wallets that stay with K are more than half of them. A senior wallet
//!    in K stays when it acted on day N, its `revokedFrom` names a wallet
//!    bound to p outside K, and its `registeredTo` names no wallet outside
//!    K (more than 16 registrations count as one outside).
//! 3. Otherwise no binding changes: an ACTIVE p becomes HELD, a HELD p
//!    stays HELD.
//!
//! Test (a) takes the senior wallets outside K in ascending order, and for
//! each those in K in ascending order, one proof per pair it looks up,
//! stopping at the first pair present. Test (b) reads one actor entry per
//! senior wallet in K still bound.
//!
//! With a target set: a HELD p's Keep records, Hold and the target set's
//! Left records for p go and p becomes ACTIVE; the wallets bound to p
//! outside it are unbound, ascending; those of it bound to no principal,
//! with no Left record for p, bind (CLUSTER, their day-N cid, `boundCycle`
//! N) while p holds fewer than maxWalletsPerIdentity; the anchor moves if
//! it left. Then, for an ACTIVE p, the merge check.

use std::collections::BTreeSet;

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::hash::{B32, ZERO32};

use super::{bind, binding_of, bound_wallets, cost, fix_anchor, unbind, Cluster, Day, Detail};
use super::{MergeCheck, MergeLimit, MergeRead, MergeStart, Outcome, RuleNote};
use crate::error::ExecError;
use crate::numbers;
use crate::params::{Block, Params};
use crate::policy;
use crate::tdh::MAX_ACTOR_LIST;
use crate::typed::{self, AccountPolicy, AddressBinding, Hold, MergeWork, Principal};

/// What `evaluate` finds, before any effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    /// The target set's cluster and the rule that gave it.
    pub target: Option<(Cluster, Outcome)>,
    pub seniors: Vec<[u8; 20]>,
    pub proofs: u64,
    /// The RU of its reads and proofs.
    pub ru: u64,
}

fn principal(s: &dyn StateWrite, p: &B32) -> Result<Principal, ExecError> {
    typed::get::<Principal, _>(s, &keys::principal(p))
}

/// p's senior wallets on day n, ascending.
fn seniors(
    s: &dyn StateWrite,
    p: &B32,
    pr: &Principal,
    ws: &[[u8; 20]],
    n: u32,
    params: &Params,
) -> Result<Vec<[u8; 20]>, ExecError> {
    if pr.status == Principal::HELD {
        return Ok(typed::get_present::<Hold, _>(s, &keys::hold(p), "a HELD principal with no Hold")?.seniors);
    }
    let mut out = Vec::new();
    for w in ws {
        let b = binding_of(s, w)?.ok_or(ExecError::Invariant("a BoundAt entry with no binding"))?;
        if u64::from(b.bound_cycle) + u64::from(params.senior_days) <= u64::from(n) {
            out.push(*w);
        }
    }
    if out.is_empty() {
        out = ws.to_vec();
    }
    out.sort_unstable();
    Ok(out)
}

/// Whether senior wallet `w` stays with K on day N.
fn stays(day: &Day<'_>, w: &[u8; 20], members: &[[u8; 20]], mine_outside: &[[u8; 20]]) -> Result<bool, ExecError> {
    let Some(a) = day.actor(w)? else { return Ok(false) };
    if a.registrations as usize > MAX_ACTOR_LIST || a.registered_to.iter().any(|x| !members.contains(x)) {
        return Ok(false);
    }
    Ok(a.revoked_from.iter().any(|x| mine_outside.contains(x)))
}

/// The cluster the rule names, if any.
fn named(day: &Day<'_>, ws: &[[u8; 20]], seniors: &[[u8; 20]]) -> Result<Option<Cluster>, ExecError> {
    let mut keys = BTreeSet::new();
    for w in ws {
        keys.insert(day.key(w)?);
    }
    if keys.len() == 1 {
        return Ok(keys.into_iter().next());
    }
    let mut counts: Vec<(Cluster, usize)> = Vec::new();
    for w in seniors.iter().filter(|w| ws.contains(w)) {
        let k = day.key(w)?;
        match counts.iter_mut().find(|(c, _)| *c == k) {
            Some((_, n)) => *n += 1,
            None => counts.push((k, 1)),
        }
    }
    Ok(counts.into_iter().find(|(_, c)| 2 * c > seniors.len()).map(|(k, _)| k))
}

/// p's wallets split by cluster K.
#[derive(Default)]
struct Sides {
    /// The senior wallets in K still bound: they count toward K's
    /// majority, and can stay.
    inside_bound: Vec<[u8; 20]>,
    /// Every senior wallet in K, bound or not.
    inside: Vec<[u8; 20]>,
    /// Every senior wallet outside K, bound or not.
    outside: Vec<[u8; 20]>,
    /// p's bound wallets outside K.
    mine_outside: Vec<[u8; 20]>,
}

fn sides(day: &Day<'_>, k: &Cluster, ws: &[[u8; 20]], seniors: &[[u8; 20]]) -> Result<Sides, ExecError> {
    let mut out = Sides::default();
    for x in seniors {
        if day.key(x)? == *k {
            out.inside.push(*x);
            if ws.contains(x) {
                out.inside_bound.push(*x);
            }
        } else {
            out.outside.push(*x);
        }
    }
    for w in ws {
        if day.key(w)? != *k {
            out.mine_outside.push(*w);
        }
    }
    Ok(out)
}

/// Tests (a) and (b) for cluster `k`, each in full, as the spec's vectors
/// note them beside a rule 2 outcome. Not metered, and no rule reads it.
pub fn both_tests(
    s: &dyn StateWrite,
    p: &B32,
    day: &Day<'_>,
    params: &Params,
    k: &Cluster,
) -> Result<(bool, bool), ExecError> {
    let pr = principal(s, p)?;
    let ws = bound_wallets(s, p)?;
    let seniors = seniors(s, p, &pr, &ws, day.n(), params)?;
    let members = day.members(k)?;
    let Sides { inside_bound, inside, outside, mine_outside } = sides(day, k, &ws, &seniors)?;
    let mut a = true;
    for w in &outside {
        for x in &inside {
            a &= !day.paired(w, x)?;
        }
    }
    let mut staying = 0usize;
    for x in &inside_bound {
        staying += usize::from(stays(day, x, &members, &mine_outside)?);
    }
    Ok((a, 2 * staying > seniors.len()))
}

/// The rule for p on day N, without effects: its target set and the work
/// of its reads.
pub fn evaluate(s: &dyn StateWrite, p: &B32, day: &Day<'_>, params: &Params) -> Result<Evaluation, ExecError> {
    let pr = principal(s, p)?;
    let ws = bound_wallets(s, p)?;
    let held = pr.status == Principal::HELD;
    let seniors = seniors(s, p, &pr, &ws, day.n(), params)?;
    let gone: Vec<[u8; 20]> = seniors.iter().filter(|x| !ws.contains(x)).copied().collect();
    let bp = crate::prices::Prices::of(&params.rules).binding();
    let mut ru = bp.principal() + bp.wallet() * (ws.len() + gone.len()) as u64;
    let mut out = Evaluation { target: None, seniors: seniors.clone(), proofs: 0, ru };
    let Some(k) = named(day, &ws, &seniors)? else { return Ok(out) };
    let members = day.members(&k)?;
    ru += bp.wallet() * members.iter().filter(|x| !ws.contains(x) && !gone.contains(x)).count() as u64;
    out.ru = ru;
    let Sides { inside_bound, inside, outside, mine_outside } = sides(day, &k, &ws, &seniors)?;
    let mut ws_keys = BTreeSet::new();
    for w in &ws {
        ws_keys.insert(day.key(w)?);
    }
    if ws_keys.len() == 1 && (!held || gone.is_empty()) {
        out.target = Some((k, Outcome::Rule1));
        return Ok(out);
    }
    if 2 * inside_bound.len() <= seniors.len() {
        return Ok(out);
    }
    // (a)
    let mut proofs: u64 = 0;
    let mut left = true;
    'outer: for w in &outside {
        for x in &inside {
            proofs += 1;
            if day.paired(w, x)? {
                left = false;
                break 'outer;
            }
        }
    }
    if left {
        out.target = Some((k, Outcome::Rule2a));
        out.proofs = proofs;
        out.ru = ru + cost::PROOF * proofs;
        return Ok(out);
    }
    // (b)
    let mut staying = 0usize;
    for x in &inside_bound {
        proofs += 1;
        if stays(day, x, &members, &mine_outside)? {
            staying += 1;
        }
    }
    if 2 * staying > seniors.len() {
        out.target = Some((k, Outcome::Rule2b));
    }
    out.proofs = proofs;
    out.ru = ru + cost::PROOF * proofs;
    Ok(out)
}

/// What a target set's effects did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Applied {
    pub ru: u64,
    pub unbound: Vec<[u8; 20]>,
    pub bound: Vec<[u8; 20]>,
}

/// Target set `members` (ascending) for p on day N: its effects, in 5.7's
/// order.
pub fn apply_target(
    s: &mut dyn StateWrite,
    p: &B32,
    members: &[[u8; 20]],
    day: &Day<'_>,
    params: &Params,
    block: Block,
) -> Result<Applied, ExecError> {
    let (mut ru, mut gone, mut came) = (0u64, Vec::new(), Vec::new());
    let pr = principal(&*s, p)?;
    let ws = bound_wallets(&*s, p)?;
    if pr.status == Principal::HELD {
        for w in &ws {
            let k = keys::keep(p, w);
            if records::exists(&*s, &k)? {
                records::remove(s, &k)?;
                ru += cost::RECORD;
            }
        }
        records::remove(s, &keys::hold(p))?;
        ru += cost::RECORD;
        for x in members {
            let k = keys::left(p, x);
            if records::exists(&*s, &k)? {
                records::remove(s, &k)?;
                ru += cost::RECORD;
            }
        }
        typed::put(s, &keys::principal(p), &Principal { status: Principal::ACTIVE, ..pr })?;
    }
    let mut sorted = ws.clone();
    sorted.sort_unstable();
    for w in &sorted {
        if !members.contains(w) {
            unbind(s, p, w, block.time_ms, day.inputs)?;
            gone.push(*w);
            ru += cost::UNBINDING;
        }
    }
    for x in members {
        if binding_of(&*s, x)?.is_some() || records::exists(&*s, &keys::left(p, x))? {
            continue;
        }
        if principal(&*s, p)?.wallets >= params.max_wallets_per_identity {
            break;
        }
        let moved = bind(s, p, x, AddressBinding::CLUSTER, day.cid(x)?, day.n(), block.height, &params.currency_asset)?;
        came.push(*x);
        ru += cost::RECORD + moved;
    }
    if fix_anchor(s, p)? {
        ru += cost::RECORD;
    }
    Ok(Applied { ru, unbound: gone, bound: came })
}

/// An ACTIVE p becomes HELD on day n: Hold with these senior wallets.
fn enter_held(s: &mut dyn StateWrite, p: &B32, seniors: &[[u8; 20]], n: u32) -> Result<u64, ExecError> {
    let senior_at_hold = u16::try_from(seniors.len()).map_err(|_| ExecError::Invariant("senior wallets past 2^16"))?;
    let hold = Hold { held_day: n, senior_at_hold, keep_ends_ms: 0, contested: 0, seniors: seniors.to_vec() };
    typed::put(s, &keys::hold(p), &hold)?;
    let pr = principal(&*s, p)?;
    typed::put(s, &keys::principal(p), &Principal { status: Principal::HELD, ..pr })?;
    Ok(cost::RECORD)
}

/// After x's rule gave it target set `members` and x is ACTIVE: the first
/// other principal bound to a wallet of the set, ascending by id, that is
/// ACTIVE, unmarked by this pass and has every bound wallet in the set
/// merges with x, the higher PRINCIPAL number into the lower, unless a
/// limit refuses it. Runs only while no MergeWork exists. Returns `None`
/// when no other principal is bound to a wallet of the set.
fn merge_check(
    s: &mut dyn StateWrite,
    x: &B32,
    members: &[[u8; 20]],
    n: u32,
    params: &Params,
    block: Block,
) -> Result<(u64, Option<MergeCheck>), ExecError> {
    let mut others = BTreeSet::new();
    for w in members {
        if let Some(b) = binding_of(&*s, w)? {
            if b.principal_id != *x {
                others.insert(b.principal_id);
            }
        }
    }
    if others.is_empty() {
        return Ok((0, None));
    }
    if records::exists(&*s, &keys::merge_work())? {
        return Ok((0, Some(MergeCheck::Skipped)));
    }
    let (mut ru, mut read) = (0, Vec::new());
    for y in others {
        ru += cost::MERGE_READ;
        let py = principal(&*s, &y)?;
        if py.status != Principal::ACTIVE {
            read.push((y, MergeRead::NotActive));
            continue;
        }
        if py.reconcile_day == n {
            read.push((y, MergeRead::Marked));
            continue;
        }
        let mut mine = 0usize;
        for w in members {
            if binding_of(&*s, w)?.is_some_and(|b| b.principal_id == y) {
                mine += 1;
            }
        }
        if usize::from(py.wallets) != mine {
            read.push((y, MergeRead::OutsideSet));
            continue;
        }
        read.push((y, MergeRead::Chosen));
        // Every principal has its PRINCIPAL number (1.6); one without is
        // a broken invariant, never the older of the two.
        let number = |s: &dyn StateWrite, id: &B32| -> Result<u64, ExecError> {
            numbers::number_of(s, numbers::kind::PRINCIPAL, &ZERO32, id)?
                .ok_or(ExecError::Invariant("a principal with no PRINCIPAL number"))
        };
        let (p, q) = if number(&*s, x)? < number(&*s, &y)? { (*x, y) } else { (y, *x) };
        let (pp, qq) = (principal(&*s, &p)?, principal(&*s, &q)?);
        let refused = if u64::from(pp.wallets) + u64::from(qq.wallets) > u64::from(params.max_wallets_per_identity) {
            Some(MergeLimit::Wallets)
        } else if pp.merged_from.len() + 1 + qq.merged_from.len() > usize::from(params.max_merged_aliases) {
            Some(MergeLimit::Aliases)
        } else {
            None
        };
        let mut left_deleted = vec![];
        if refused.is_none() {
            let (r, left) = start_merge(s, &p, &q, n, block, &params.currency_asset)?;
            ru += r;
            left_deleted = left;
        }
        let found = Some(MergeStart { into: p, from: q, refused });
        return Ok((ru, Some(MergeCheck::Read { read, found, left_deleted })));
    }
    Ok((ru, Some(MergeCheck::Read { read, found: None, left_deleted: vec![] })))
}

/// Merge step 1, at once: q's bindings move to p, ascending by address,
/// with `via` MERGED and their cid and `boundCycle` kept, so each wallet
/// is as senior in p as it was in q, and each one's Left record for p, if
/// any, is deleted, since the consolidation that brought it is fresh
/// consent (draft A, vectors 40 and 41); when p has no policy and q has
/// one, q's policy in force at the block's time becomes p's, with no
/// pending change and `seq` 0, since its members are now p's wallets (1.9,
/// draft B), and step 3 deletes q's record; q becomes MERGING, with
/// `wallets` 0 and `mergedInto` p; [L] q's validator weight goes to 0 and
/// 8.1's binding hook follows (`merge_unweigh`); MergeWork takes the rest.
/// Returns its
/// RU, 2,500 more per Left record it deleted, and those wallets.
pub fn start_merge(
    s: &mut dyn StateWrite,
    p: &B32,
    q: &B32,
    n: u32,
    block: Block,
    cur: &B32,
) -> Result<(u64, Vec<[u8; 20]>), ExecError> {
    let height = block.height;
    let mut ws = bound_wallets(&*s, q)?;
    for i in 0..ws.len() {
        records::remove(s, &keys::bound_at(q, i as u8))?;
    }
    ws.sort_unstable();
    let mut left = vec![];
    // Each binding's read of the wallet's AwardDelivery, and its move
    // (1.13).
    let mut reads = 0;
    for w in &ws {
        let b = binding_of(&*s, w)?.ok_or(ExecError::Invariant("a BoundAt entry with no binding"))?;
        records::remove(s, &keys::address_binding(w))?;
        records::remove(s, &keys::principal_address(q, w))?;
        reads += super::bind_from(s, p, w, AddressBinding::MERGED, b.cid, b.bound_cycle, height, q, cur)?;
        let lk = keys::left(p, w);
        if records::exists(&*s, &lk)? {
            records::remove(s, &lk)?;
            left.push(*w);
        }
    }
    // A system step, which can't refuse: `policy::record` stops on a
    // wallet's own rules (an invariant: p and q are identities), so the
    // copy never writes over them.
    if policy::record(&*s, p)?.is_none() {
        if let Some(rec) = policy::record(&*s, q)? {
            let theirs = policy::settled(rec, block.time_ms)?;
            policy::put(s, p, &AccountPolicy { policy: theirs.policy, pending: None, seq: 0 })?;
        }
    }
    let qq = principal(&*s, q)?;
    typed::put(s, &keys::principal(q), &Principal { status: Principal::MERGING, wallets: 0, merged_into: *p, ..qq })?;
    super::merge_unweigh(s, q)?;
    typed::put(s, &keys::merge_work(), &MergeWork { from: *q, into: *p, day: n, stage: 2, matter: 0, next: 0 })?;
    Ok((cost::MERGE + cost::RECORD * (ws.len() + left.len()) as u64 + reads, left))
}

/// The rule for p on day N with its effects: the target set's, entering
/// HELD, and for an ACTIVE p the merge check.
pub fn run(
    s: &mut dyn StateWrite,
    p: &B32,
    day: &Day<'_>,
    params: &Params,
    block: Block,
    detail: Detail,
) -> Result<RuleNote, ExecError> {
    let n = day.n();
    let ev = evaluate(&*s, p, day, params)?;
    let pr = principal(&*s, p)?;
    let mut note = RuleNote {
        principal: *p,
        day: n,
        status_before: pr.status,
        outcome: Outcome::Held,
        seniors: ev.seniors.clone(),
        proofs: ev.proofs,
        target: None,
        unbound: vec![],
        bound: vec![],
        merge: None,
        tests: None,
        ru: ev.ru,
    };
    match ev.target {
        Some((k, why)) => {
            if why != Outcome::Rule1 && detail == Detail::Full {
                note.tests = Some(both_tests(&*s, p, day, params, &k)?);
            }
            let members = day.members(&k)?;
            let a = apply_target(s, p, &members, day, params, block)?;
            note.ru += a.ru;
            note.outcome = why;
            note.unbound = a.unbound;
            note.bound = a.bound;
            if principal(&*s, p)?.status == Principal::ACTIVE {
                let (ru, m) = merge_check(s, p, &members, n, params, block)?;
                note.ru += ru;
                note.merge = m;
            }
            note.target = Some(members);
        }
        None if pr.status == Principal::ACTIVE => note.ru += enter_held(s, p, &ev.seniors, n)?,
        None => note.outcome = Outcome::StaysHeld,
    }
    Ok(note)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tdh::{self, Actor, DayLists, HeldLists, Lists, TdhLeaf};
    use chain_state::State;

    /// The merge's copy of q's policy reads p's with `policy::record`: an
    /// address account whose key holds its wallet's own rules stops it, and
    /// is never read as no policy, so the copy can't replace them. No merge
    /// names an address account: p and q are identities.
    #[test]
    fn the_merges_policy_copy_never_replaces_a_wallets_own_rules() {
        use crate::wallet::{self, WalletRecord};
        use chain_state::state::StateView;
        use chain_tx::hash::address_word;
        use chain_tx::shared::{PolicyMember, PolicyNode};
        use chain_tx::wallet_rules::WalletPolicy;
        const Q: B32 = [0xb2; 32];
        let mut s = State::new();
        let pr = Principal { kind: 1, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&Q), &pr).unwrap();
        let one = || vec![PolicyNode::new(1, vec![], vec![0])];
        let wp = WalletPolicy::from_rules(
            vec![PolicyMember { kind: 1, id: address_word(&[0x51; 20]) }],
            vec![(1, one()), (2, one())],
            0,
            7,
        );
        let w = [0x5d; 20];
        wallet::put(&mut s, &w, &WalletRecord::first(wp), false).unwrap();
        let before = s.get(&wallet::key(&w)).unwrap();
        let r = start_merge(&mut s, &address_word(&w), &Q, 10, at(5), &chain_tx::ids::asset_fake6529());
        assert!(r.is_err(), "it stops: {r:?}");
        assert_eq!(s.get(&wallet::key(&w)).unwrap(), before, "the wallet's rules as they were");
    }

    fn at(height: u64) -> Block {
        Block { height, time_ms: 0 }
    }

    const P: B32 = [0xa1; 32];
    const N: u32 = 10;

    fn w(b: u8) -> [u8; 20] {
        [b; 20]
    }

    /// P with these wallets, each bound on its day (`boundCycle`).
    fn world(bound: &[(u8, u32)]) -> State {
        let mut s = State::new();
        let pr = Principal { kind: 1, status: Principal::ACTIVE, anchor: w(bound[0].0), ..Principal::default() };
        typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
        for (x, cycle) in bound {
            bind(&mut s, &P, &w(*x), AddressBinding::CLUSTER, [0xc0; 32], *cycle, 1, &chain_tx::ids::asset_fake6529())
                .unwrap();
        }
        s
    }

    /// Day N with these clusters, pairs and actors.
    fn day(held: &mut HeldLists, clusters: &[&[u8]], pairs: &[(u8, u8)], actors: Vec<Actor>) -> DayLists {
        let mut leaves = Vec::new();
        for c in clusters {
            for x in *c {
                let n = c.len() as u8;
                leaves.push(TdhLeaf {
                    wallet: w(*x),
                    cid: [c[0]; 32],
                    identity_tdh: 10,
                    wallet_tdh: 5,
                    wallet_count: n,
                });
            }
        }
        leaves.sort_by_key(|l| l.wallet);
        let mut pairs: Vec<_> = pairs.iter().map(|(a, b)| tdh::pair(&w(*a), &w(*b))).collect();
        pairs.sort_unstable();
        let mut actors = actors;
        actors.sort_by_key(|a| a.wallet);
        held.insert_lists(N, Lists { leaves, changes: vec![], pairs, actors }).unwrap()
    }

    fn actor(x: u8, registered_to: &[u8], revoked_from: &[u8]) -> Actor {
        let to: Vec<_> = registered_to.iter().map(|b| w(*b)).collect();
        let from: Vec<_> = revoked_from.iter().map(|b| w(*b)).collect();
        Actor::new(w(x), &to, &from)
    }

    fn eval(s: &State, held: &HeldLists, lists: DayLists) -> Evaluation {
        evaluate(s, &P, &Day { inputs: held, lists }, &Params::with_later_ops()).unwrap()
    }

    #[test]
    fn a_held_principal_with_no_hold_stops_its_rule() {
        // A HELD p's seniors are its Hold's: one missing is a broken
        // invariant, never an empty list.
        let mut s = world(&[(1, N - 2)]);
        let pr = typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap();
        typed::put(&mut s, &keys::principal(&P), &Principal { status: Principal::HELD, ..pr }).unwrap();
        let mut held = HeldLists::new();
        let d = day(&mut held, &[&[1]], &[], vec![]);
        let got = evaluate(&s, &P, &Day { inputs: &held, lists: d }, &Params::with_later_ops());
        assert_eq!(got.map(|_| ()), Err(ExecError::Invariant("a HELD principal with no Hold")));
    }

    #[test]
    fn senior_wallets_are_bound_seniordays_or_all_when_none_is() {
        // Bound on N - 2: senior on N. On N - 1: not yet.
        let mut held = HeldLists::new();
        let d = day(&mut held, &[&[1, 2, 3]], &[], vec![]);
        let s = world(&[(1, N - 2), (2, N - 1), (3, N - 1)]);
        let e = eval(&s, &held, d);
        assert_eq!(e.seniors, vec![w(1)]);
        assert_eq!(e.target.map(|t| t.1), Some(Outcome::Rule1));
        // None senior: every bound wallet counts as one.
        let s = world(&[(1, N - 1), (2, N), (3, N - 1)]);
        assert_eq!(eval(&s, &held, d).seniors, vec![w(1), w(2), w(3)]);
    }

    /// P {1, 2, 3}, all senior; the day splits {1, 2} from {3}, and 3 still
    /// pairs with 2, so (a) fails: (b) decides, by who stays with {1, 2}.
    fn two_of_three(a1: Actor, a2: Actor) -> Evaluation {
        let mut held = HeldLists::new();
        let d = day(&mut held, &[&[1, 2], &[3]], &[(1, 2), (2, 3)], vec![a1, a2]);
        eval(&world(&[(1, 0), (2, 0), (3, 0)]), &held, d)
    }

    #[test]
    fn a_wallet_stays_when_it_revoked_from_ps_wallet_outside_and_registered_toward_none() {
        let e = two_of_three(actor(1, &[], &[3]), actor(2, &[1], &[3]));
        assert_eq!(e.target.map(|t| t.1), Some(Outcome::Rule2b));
        // (a) read one pair, 3 with 1, before 3 with 2 was found; (b) one
        // actor entry each for 1 and 2.
        assert_eq!(e.proofs, 2 + 2);
        // 2 registered toward 9, outside {1, 2}: it does not stay, and 1 of 3
        // is not a majority.
        assert_eq!(two_of_three(actor(1, &[], &[3]), actor(2, &[9], &[3])).target, None);
        // 2 registered toward 17 wallets: read as one outside any cluster.
        let many: Vec<u8> = (100..117).collect();
        let mut a2 = actor(2, &many, &[3]);
        assert_eq!(a2.registrations, 17);
        a2.registered_to = vec![w(1)];
        assert_eq!(two_of_three(actor(1, &[], &[3]), a2).target, None);
        // 2 revoked only from a wallet not bound to P.
        assert_eq!(two_of_three(actor(1, &[], &[3]), actor(2, &[], &[9])).target, None);
    }

    /// `inputs` with each pair and actor read counted: the proofs read.
    struct Counting<'a> {
        inner: &'a HeldLists,
        proofs: std::cell::Cell<u64>,
    }

    impl tdh::TdhInputs for Counting<'_> {
        fn leaf(&self, day: &DayLists, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
            self.inner.leaf(day, a)
        }
        fn cluster(&self, day: &DayLists, cid: &B32) -> Result<Vec<TdhLeaf>, ExecError> {
            self.inner.cluster(day, cid)
        }
        fn change(&self, day: &DayLists, i: u32) -> Result<[u8; 20], ExecError> {
            self.inner.change(day, i)
        }
        fn paired(&self, day: &DayLists, x: &[u8; 20], y: &[u8; 20]) -> Result<bool, ExecError> {
            self.proofs.set(self.proofs.get() + 1);
            self.inner.paired(day, x, y)
        }
        fn actor(&self, day: &DayLists, w: &[u8; 20]) -> Result<Option<Actor>, ExecError> {
            self.proofs.set(self.proofs.get() + 1);
            self.inner.actor(day, w)
        }
        fn leaf_under(&self, day: u32, root: &B32, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
            self.inner.leaf_under(day, root, a)
        }
    }

    #[test]
    fn a_block_reads_only_the_proofs_the_rule_counts() {
        // 5.7: (a) stops at the first pair present, (b) runs only when (a)
        // fails, and a witness carries each proof read. A block's rule
        // (`Detail::Spec`) reads exactly the proofs it counts; the vectors'
        // notes (`Detail::Full`) read both tests in full on top.
        for (pairs, actors, outcome) in [
            // (a) holds: no pair across; every pair read, no actor.
            (vec![], vec![], Outcome::Rule2a),
            // (a) fails at 3 with 2; (b) reads 1's and 2's actor entries.
            (vec![(1, 2), (2, 3)], vec![actor(1, &[], &[3]), actor(2, &[1], &[3])], Outcome::Rule2b),
        ] {
            let mut held = HeldLists::new();
            let d = day(&mut held, &[&[1, 2], &[3]], &pairs, actors);
            for (detail, extra) in [(Detail::Spec, false), (Detail::Full, true)] {
                let mut s = world(&[(1, 0), (2, 0), (3, 0)]);
                let inputs = Counting { inner: &held, proofs: std::cell::Cell::new(0) };
                let note =
                    run(&mut s, &P, &Day { inputs: &inputs, lists: d }, &Params::with_later_ops(), at(7), detail)
                        .unwrap();
                assert_eq!(note.outcome, outcome);
                assert_eq!(note.tests.is_some(), extra);
                if extra {
                    assert!(inputs.proofs.get() > note.proofs, "the notes read more");
                } else {
                    assert_eq!(inputs.proofs.get(), note.proofs, "{outcome:?}: the proofs it counts, and no more");
                }
            }
        }
    }

    #[test]
    fn half_is_not_more_than_half() {
        // P {1, 2, 3, 4}, all senior; {1, 2, 3} holds 3 of 4, and 4 pairs
        // with 1. Two of four stay: no target set.
        let mut held = HeldLists::new();
        let actors = vec![actor(1, &[], &[4]), actor(2, &[], &[4])];
        let d = day(&mut held, &[&[1, 2, 3], &[4]], &[(1, 4)], actors);
        let s = world(&[(1, 0), (2, 0), (3, 0), (4, 0)]);
        assert_eq!(eval(&s, &held, d).target, None);
        // A third stays: 3 of 4.
        let mut held = HeldLists::new();
        let actors = vec![actor(1, &[], &[4]), actor(2, &[], &[4]), actor(3, &[], &[4])];
        let d = day(&mut held, &[&[1, 2, 3], &[4]], &[(1, 4)], actors);
        assert_eq!(eval(&s, &held, d).target.map(|t| t.1), Some(Outcome::Rule2b));
    }

    #[test]
    fn no_cluster_named_reads_no_cluster() {
        // P {1, 2}, split 1 to 1: no cluster holds more than half, so the
        // rule reads only P and its two wallets, not 1's cluster {1, 5}.
        let mut held = HeldLists::new();
        let d = day(&mut held, &[&[1, 5], &[2]], &[], vec![]);
        let e = eval(&world(&[(1, 0), (2, 0)]), &held, d);
        let b = crate::prices::Prices::table(chain_tx::rules::RuleSetKind::L).binding();
        assert_eq!((e.target, e.ru), (None, b.principal() + 2 * b.wallet()));
    }

    #[test]
    fn the_target_set_binds_up_to_the_limit_and_never_a_wallet_that_left() {
        // P {1}; the day's cluster {1, 2, 3, 4}; P has a Left record for 3
        // from an earlier hold, and the limit is 3 wallets.
        let mut held = HeldLists::new();
        let d = day(&mut held, &[&[1, 2, 3, 4]], &[], vec![]);
        let mut s = world(&[(1, 0)]);
        typed::put(&mut s, &keys::left(&P, &w(3)), &crate::typed::Left { day: 4 }).unwrap();
        let params = Params::new(chain_tx::rules::Rules {
            max_wallets_per_identity: 3,
            ..chain_tx::rules::Rules::with_later_ops([0; 32])
        });
        let note = run(&mut s, &P, &Day { inputs: &held, lists: d }, &params, at(7), Detail::Full).unwrap();
        assert_eq!(note.outcome, Outcome::Rule1);
        assert_eq!(note.bound, vec![w(2), w(4)], "3 left P; 4 fits");
        assert!(records::exists(&s, &keys::left(&P, &w(3))).unwrap(), "an ACTIVE P keeps its Left records");
        let mut s = world(&[(1, 0)]);
        let params = Params::new(chain_tx::rules::Rules {
            max_wallets_per_identity: 2,
            ..chain_tx::rules::Rules::with_later_ops([0; 32])
        });
        let note = run(&mut s, &P, &Day { inputs: &held, lists: d }, &params, at(7), Detail::Full).unwrap();
        assert_eq!(note.bound, vec![w(2)], "the limit: 2 wallets");
        let b = binding_of(&s, &w(2)).unwrap().unwrap();
        assert_eq!((b.via, b.bound_cycle, b.cid), (AddressBinding::CLUSTER, N, [1; 32]));
    }

    #[test]
    fn a_merge_needs_every_wallet_of_the_other_in_the_target_set() {
        // P {1, 2} and Q {3, 9}; the day joins 1, 2 and 3, and 9 stays
        // apart. Q has a wallet outside the set: no merge. Without 9, Q
        // merges into P, the older.
        let q: B32 = [0xb2; 32];
        for (q_wallets, merges) in [(&[3u8, 9][..], false), (&[3u8][..], true)] {
            let mut s = world(&[(1, 0), (2, 0)]);
            numbers::assign(&mut s, numbers::kind::PRINCIPAL, &ZERO32, &P, 1).unwrap();
            numbers::assign(&mut s, numbers::kind::PRINCIPAL, &ZERO32, &q, 1).unwrap();
            let pq = Principal { kind: 1, status: Principal::ACTIVE, anchor: w(3), ..Principal::default() };
            typed::put(&mut s, &keys::principal(&q), &pq).unwrap();
            for x in q_wallets {
                bind(&mut s, &q, &w(*x), AddressBinding::CLUSTER, [0xc0; 32], 0, 1, &chain_tx::ids::asset_fake6529())
                    .unwrap();
            }
            let mut held = HeldLists::new();
            let d = day(&mut held, &[&[1, 2, 3], &[9]], &[], vec![]);
            let note =
                run(&mut s, &P, &Day { inputs: &held, lists: d }, &Params::with_later_ops(), at(7), Detail::Full)
                    .unwrap();
            assert_eq!(note.outcome, Outcome::Rule1);
            let status = typed::get::<Principal, _>(&s, &keys::principal(&q)).unwrap().status;
            if merges {
                let found = Some(MergeStart { into: P, from: q, refused: None });
                let read = vec![(q, MergeRead::Chosen)];
                assert_eq!(note.merge, Some(MergeCheck::Read { read, found, left_deleted: vec![] }));
                assert_eq!(status, Principal::MERGING);
                assert_eq!(bound_wallets(&s, &P).unwrap(), vec![w(1), w(2), w(3)]);
            } else {
                let read = vec![(q, MergeRead::OutsideSet)];
                assert_eq!(note.merge, Some(MergeCheck::Read { read, found: None, left_deleted: vec![] }));
                assert_eq!(status, Principal::ACTIVE);
            }
        }
    }

    #[test]
    fn a_merge_candidate_with_no_principal_number_stops_the_block() {
        // Every principal has a PRINCIPAL number (1.6); the merge check
        // never takes a missing one for the older.
        let q: B32 = [0xb2; 32];
        let mut s = world(&[(1, 0), (2, 0)]);
        numbers::assign(&mut s, numbers::kind::PRINCIPAL, &ZERO32, &q, 1).unwrap();
        let pq = Principal { kind: 1, status: Principal::ACTIVE, anchor: w(3), ..Principal::default() };
        typed::put(&mut s, &keys::principal(&q), &pq).unwrap();
        bind(&mut s, &q, &w(3), AddressBinding::CLUSTER, [0xc0; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        let mut held = HeldLists::new();
        let d = day(&mut held, &[&[1, 2, 3]], &[], vec![]);
        let got = run(&mut s, &P, &Day { inputs: &held, lists: d }, &Params::with_later_ops(), at(7), Detail::Full);
        assert!(matches!(got, Err(ExecError::Invariant(_))), "{got:?}");
    }
}
