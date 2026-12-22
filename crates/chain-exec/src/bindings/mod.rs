//! Bindings follow the TDH day (CHAIN-SPEC 5.7): until NFTDelegation's
//! cutover, the consolidation on Ethereum decides which wallets form an
//! identity, so the chain's bindings follow the daily result the TDH uses.
//!
//! - Here: p's bound wallets as a list (`BoundAt`), binding and unbinding
//!   a wallet, the anchor that moves when its wallet leaves, a day's lists
//!   as the rule reads them (`Day`), and what each step reports (`Note`).
//! - `rule`: the rule for one principal on one day, with its effects:
//!   bindings, HELD, and the start of a merge.
//! - `step`: the binding step of slot processing, a pass per applied day
//!   in three phases, and the marks that hold transactions back.
//! - `held`: step 9's identity checks, IDENTITY_KEEP, IDENTITY_LEAVE and
//!   the KEEP_DUE item.
//! - `merge`: MERGE_WORK, the rest of a merge, run as system work after
//!   the binding step.
//!
//! Each step charges its work as it goes (5.7, "Cost"): the block's first
//! unit always runs, and after it a unit, or a step that costs nothing,
//! starts only while `MIN_ROOM` RU of its budget remain. A unit's cost is
//! known only as it runs, so the last unit can pass the budget.

use std::collections::BTreeSet;

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::{address_word, word_address, B32, ZERO32};

use crate::error::ExecError;
use crate::numbers;
use crate::policy;
use crate::tdh::{Actor, DayLists, TdhInputs, TdhLeaf};
use crate::typed::{self, AccountPolicy, AddressBinding, Balance, BoundAt, Principal};

pub mod held;
pub mod merge;
pub mod rule;
pub mod step;

/// The step's work in RU (CHAIN-SPEC 5.7, "Cost") that is compute, the
/// same in every rule set. Its read prices, a changed address, a wallet
/// read, a principal, a weekly number and the room a unit needs, go by
/// rule set (`crate::prices::BindingPrices`).
pub mod cost {
    /// Another principal the merge check reads.
    pub const MERGE_READ: u64 = 1_000;
    /// A proof against `pairsRoot` or `actorsRoot`.
    pub const PROOF: u64 = 1_000;
    /// An AddressBinding, Hold, Keep or Left record written or deleted,
    /// with the records that go with it.
    pub const RECORD: u64 = 2_500;
    /// An unbinding (effect 2): its records, and its incident move
    /// (draft A). A binding's is `RECORD` and what `bind` returns.
    pub const UNBINDING: u64 = RECORD + chain_tx::work::INCIDENT_MOVE;
    /// A merge's start, beside a RECORD per binding it moves.
    pub const MERGE: u64 = 5_000;
}

/// p's bound wallets, in BoundAt order: `BoundAt[(p, 0)]` to
/// `BoundAt[(p, wallets - 1)]` (CHAIN-SPEC 5.7). Every read of p's bound
/// wallets walks this list.
pub fn bound_wallets<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<Vec<[u8; 20]>, ExecError> {
    let n = typed::get::<Principal, _>(view, &keys::principal(p))?.wallets;
    (0..n)
        .map(|i| {
            let at = typed::get_present::<BoundAt, _>(
                view,
                &keys::bound_at(p, i),
                "a BoundAt index below wallets with no record",
            )?;
            Ok(at.address)
        })
        .collect()
}

/// The binding of w, if w is bound.
pub fn binding_of<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<Option<AddressBinding>, ExecError> {
    let k = keys::address_binding(w);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<AddressBinding, _>(view, &k)?))
}

/// Binds w to p (CHAIN-SPEC 5.7, "Binding"): AddressBinding with `index` =
/// `Principal.wallets`, PrincipalAddress and BoundAt, w's BOUND_ADDRESS
/// number (kept if w had one), `Balance[ADDRESS w]` moved to
/// `Balance[PRINCIPAL p]`, and one more in `wallets`. Binding proves
/// nothing: no Receivable, since a wallet bound through its
/// cluster may be a contract that cannot sign (1.10). w's address
/// account's incident state follows it to p (draft A, `bind_from`), and
/// [L] 8.1's binding hook follows: w's address account now reads as p,
/// and p holds w and may take an exclusion with it. Returns the work of
/// its AwardDelivery read and claimable move and of its incident move.
#[allow(clippy::too_many_arguments)]
pub fn bind(
    s: &mut dyn StateWrite,
    p: &B32,
    w: &[u8; 20],
    via: u8,
    cid: B32,
    bound_cycle: u32,
    height: u64,
    cur: &B32,
) -> Result<u64, ExecError> {
    bind_from(s, p, w, via, cid, bound_cycle, height, &address_word(w), cur)
}

/// `bind`, with `giver` the account w comes from, whose incident state
/// moves to p (5.7, "The exclusion follows the wallet"): w's own address
/// account, or q for a merge's wallet (merge step 1). The address's
/// balance and claimable move in the currency `cur`; a $fake6529 one left
/// after the switch is the deletion's (3.6).
#[allow(clippy::too_many_arguments)]
pub fn bind_from(
    s: &mut dyn StateWrite,
    p: &B32,
    w: &[u8; 20],
    via: u8,
    cid: B32,
    bound_cycle: u32,
    height: u64,
    giver: &B32,
    cur: &B32,
) -> Result<u64, ExecError> {
    list(s, p, w, via, cid, bound_cycle, height)?;
    let from = keys::balance(keys::HolderKind::Address, &address_word(w), cur);
    let amount = typed::get::<Balance, _>(&*s, &from)?.amount;
    if amount != 0 {
        typed::put(s, &from, &Balance { amount: 0 })?;
        let to = keys::balance(keys::HolderKind::Principal, p, cur);
        let had = typed::get::<Balance, _>(&*s, &to)?.amount;
        let sum = had.checked_add(amount).ok_or(ExecError::Invariant("balances past u128"))?;
        typed::put(s, &to, &Balance { amount: sum })?;
    }
    // 1.13: the address's AwardDelivery goes, its claimable to p.
    let moved = crate::delivery::move_claimable(s, &address_word(w), p, cur)?;
    crate::awards::move_incident(s, giver, p)?;
    crate::consensus::entries::binding_moved(s, &[address_word(w), *p])?;
    Ok(moved + chain_tx::work::INCIDENT_MOVE)
}

/// The records of a bound wallet (5.7, "Bound wallets"; 1.14's native
/// binding the same): AddressBinding with `index` = `Principal.wallets`,
/// PrincipalAddress and BoundAt, w's BOUND_ADDRESS number (kept if w had
/// one), and one more in `wallets`. `bind_from` and native membership's
/// `membership::bind` both write them.
pub(crate) fn list(
    s: &mut dyn StateWrite,
    p: &B32,
    w: &[u8; 20],
    via: u8,
    cid: B32,
    bound_cycle: u32,
    height: u64,
) -> Result<(), ExecError> {
    let pk = keys::principal(p);
    let mut pr = typed::get::<Principal, _>(&*s, &pk)?;
    let index = pr.wallets;
    typed::put(s, &keys::address_binding(w), &AddressBinding { principal_id: *p, via, cid, bound_cycle, index })?;
    records::write(s, &keys::principal_address(p, w), vec![])?;
    typed::put(s, &keys::bound_at(p, index), &BoundAt { address: *w })?;
    numbers::assign(s, numbers::kind::BOUND_ADDRESS, p, &address_word(w), height)?;
    pr.wallets = index.checked_add(1).ok_or(ExecError::Invariant("a principal's wallets past 255"))?;
    typed::put(s, &pk, &pr)
}

/// A bound wallet's records gone (5.7, "Unbinding"; 1.14's the same): its
/// AddressBinding and PrincipalAddress, and its BoundAt entry by swap, the
/// last entry taking its place and its AddressBinding the new `index`; one
/// fewer in `wallets`. `unbind` and `membership::unbind` both do this.
pub(crate) fn unlist(s: &mut dyn StateWrite, p: &B32, w: &[u8; 20]) -> Result<(), ExecError> {
    let pk = keys::principal(p);
    let mut pr = typed::get::<Principal, _>(&*s, &pk)?;
    let b = typed::get::<AddressBinding, _>(&*s, &keys::address_binding(w))?;
    if b.principal_id != *p || pr.wallets == 0 {
        return Err(ExecError::Invariant("unbinding a wallet not bound to the principal"));
    }
    let last = pr.wallets - 1;
    if b.index != last {
        let moved = typed::get_present::<BoundAt, _>(
            &*s,
            &keys::bound_at(p, last),
            "a BoundAt index below wallets with no record",
        )?
        .address;
        typed::put(s, &keys::bound_at(p, b.index), &BoundAt { address: moved })?;
        let mk = keys::address_binding(&moved);
        let mb = typed::get_present::<AddressBinding, _>(&*s, &mk, "a BoundAt entry with no binding")?;
        typed::put(s, &mk, &AddressBinding { index: b.index, ..mb })?;
    }
    records::remove(s, &keys::bound_at(p, last))?;
    records::remove(s, &keys::address_binding(w))?;
    records::remove(s, &keys::principal_address(p, w))?;
    pr.wallets = last;
    typed::put(s, &pk, &pr)
}

/// Unbinds w from p (CHAIN-SPEC 5.7, "Unbinding"): its AddressBinding and
/// PrincipalAddress go, and it leaves BoundAt by swap: the last entry
/// takes its place and its AddressBinding the new `index`. Its numbers,
/// Receivable and Nonce records stay. p's incident state follows w to
/// its address account (draft A, 1,000 RU the caller counts:
/// `chain_tx::work::INCIDENT_MOVE`). Then p's policy follows 1.9's
/// unbinding rule (`policy_unbound`) at the block's time `now_ms`, p's
/// weight is rewritten (`reweigh`), and [L] 8.1's binding hook follows
/// for w's address account and p.
pub fn unbind(
    s: &mut dyn StateWrite,
    p: &B32,
    w: &[u8; 20],
    now_ms: u64,
    tdh: &dyn TdhInputs,
) -> Result<(), ExecError> {
    unlist(s, p, w)?;
    crate::awards::move_incident(s, p, &address_word(w))?;
    policy_unbound(s, p, w, now_ms)?;
    reweigh(s, tdh, p)?;
    crate::consensus::entries::binding_moved(s, &[address_word(w), *p])
}

/// [L] 8.1: an unbinding rewrites the principal's ValidatorAuth `weight`
/// and `weightDay`, when it has one, as a roster scan step does: the cap
/// over the wallets still bound, on `Meta.tdhCycleCurrent`. So a wallet
/// that leaves takes its TDH out of the stored weight before its own
/// address account can count it. Like 1.9's policy rewrite, its work is
/// not the unbinding's in rule version 1 (identities come in a later rule
/// version, which prices it). 8.1's hook writes a listed p's entry's
/// `weight`.
pub fn reweigh(s: &mut dyn StateWrite, tdh: &dyn TdhInputs, p: &B32) -> Result<(), ExecError> {
    if !records::exists(&*s, &keys::validator_auth(p))? {
        return Ok(());
    }
    let weight = crate::consensus::weight::account_weight(&*s, tdh, p)?;
    set_weight(s, p, weight)
}

/// `reweigh`'s write: p's ValidatorAuth `weight` and `weightDay` (on
/// `Meta.tdhCycleCurrent`), and 8.1's hook, a listed p's entry's `weight`.
/// p has a ValidatorAuth.
fn set_weight(s: &mut dyn StateWrite, p: &B32, weight: u64) -> Result<(), ExecError> {
    let vk = keys::validator_auth(p);
    let va = typed::get::<crate::typed::ValidatorAuth, _>(&*s, &vk)?;
    let weight_day = typed::get::<crate::typed::Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
    typed::put(s, &vk, &crate::typed::ValidatorAuth { weight, weight_day, ..va })?;
    crate::consensus::entries::set(s, p, |e| e.weight = weight)?;
    Ok(())
}

/// [L] 8.1 at merge step 1: q's ValidatorAuth weight, when it has one, is
/// rewritten as an unbinding's is (`reweigh`). q holds no wallet now, so
/// the cap is over none and the weight is 0 until step 3 ends q's
/// authorization, and a fix between them counts no wallet twice. Then
/// 8.1's binding hook for q.
pub(crate) fn merge_unweigh(s: &mut dyn StateWrite, q: &B32) -> Result<(), ExecError> {
    if records::exists(&*s, &keys::validator_auth(q))? {
        if !bound_wallets(&*s, q)?.is_empty() {
            return Err(ExecError::Invariant("a merging principal still holding a wallet"));
        }
        set_weight(s, q, 0)?;
    }
    crate::consensus::entries::binding_moved(s, &[*q])
}

/// CHAIN-SPEC 1.9's unbinding rule, for identity p that 5.7 has just
/// unbound w from (by the rule, KEEP_DUE or IDENTITY_LEAVE), at block time
/// `now_ms`. A change already due is the policy in force: when the record
/// changes, the write moves it in first, with `seq` + 1.
/// - The policy in force names w: the pending change is deleted. With no
///   other of its members still bound to p, `AccountPolicy[p]` is deleted
///   and any one bound wallet signs again; otherwise the policy becomes,
///   for every class it had, ALL over its members still bound, in their
///   old order, a single member as a MEMBER node (chain-tx's
///   `Policy::reduced`), and `seq` goes up by one.
/// - Only the pending change names w: the change is deleted, and the
///   policy in force stays.
/// - Neither names it: the record stays as it is.
///
/// Returns the bindings of the policy's other members it read, which
/// native membership's IDENTITY_REMOVE charges at the read price under
/// identity policies (`membership::unbind_under`); 5.7's unbinding
/// charges none. And whether it deleted `AccountPolicy[p]`, which the
/// validator seat's cleanup reads (`validator_seat::unbound`).
pub(crate) fn policy_unbound(
    s: &mut dyn StateWrite,
    p: &B32,
    w: &[u8; 20],
    now_ms: u64,
) -> Result<(u64, bool), ExecError> {
    // `policy::record` stops on a wallet's own rules, which can't be reached
    // here: p is an identity in every caller (IDENTITY_REMOVE's and
    // IDENTITY_LEAVE's principal, which step 9 checked and which from rule
    // version 11 they refuse first, and 5.7's binding steps, system steps
    // that can't refuse), and no Principal sits at an address word.
    let Some(rec) = policy::record(&*s, p)? else { return Ok((0, false)) };
    let rec = policy::settled(rec, now_ms)?;
    let word = address_word(w);
    let named = |pol: &chain_tx::shared::Policy| pol.members.iter().any(|m| m.id == word);
    if named(&rec.policy) {
        let mut still = BTreeSet::new();
        let mut read = 0;
        for m in &rec.policy.members {
            let a = word_address(&m.id).ok_or(ExecError::Invariant("a policy member that is no address word"))?;
            if a != *w {
                read += 1;
                if binding_of(&*s, &a)?.is_some_and(|b| b.principal_id == *p) {
                    still.insert(a);
                }
            }
        }
        let gone = match rec.policy.reduced(|a| still.contains(a)) {
            None => {
                records::remove(s, &keys::account_policy(p))?;
                true
            }
            Some(reduced) => {
                let seq = rec.seq.checked_add(1).ok_or(ExecError::Invariant("a policy's seq past 2^64"))?;
                policy::put(s, p, &AccountPolicy { policy: reduced, pending: None, seq })?;
                false
            }
        };
        return Ok((read, gone));
    }
    if rec.pending.as_ref().is_some_and(|c| named(&c.policy)) {
        policy::put(s, p, &AccountPolicy { pending: None, ..rec })?;
    }
    Ok((0, false))
}

/// An anchor no longer bound to p moves to p's bound wallet with the lowest
/// BOUND_ADDRESS number, whose `via` becomes ANCHOR (5.7, effect 4).
/// Returns whether it moved. With no wallet bound, the anchor stays.
pub fn fix_anchor(s: &mut dyn StateWrite, p: &B32) -> Result<bool, ExecError> {
    let pk = keys::principal(p);
    let pr = typed::get::<Principal, _>(&*s, &pk)?;
    if binding_of(&*s, &pr.anchor)?.is_some_and(|b| b.principal_id == *p) {
        return Ok(false);
    }
    let mut best: Option<(u64, [u8; 20])> = None;
    for w in bound_wallets(&*s, p)? {
        // bind assigns every bound wallet its number (1.6); one without is
        // a broken invariant, never the lowest.
        let n = numbers::number_of(&*s, numbers::kind::BOUND_ADDRESS, p, &address_word(&w))?
            .ok_or(ExecError::Invariant("a bound wallet with no BOUND_ADDRESS number"))?;
        if best.is_none_or(|(m, _)| n < m) {
            best = Some((n, w));
        }
    }
    let Some((_, a)) = best else { return Ok(false) };
    let bk = keys::address_binding(&a);
    let b = typed::get::<AddressBinding, _>(&*s, &bk)?;
    typed::put(s, &bk, &AddressBinding { via: AddressBinding::ANCHOR, ..b })?;
    typed::put(s, &pk, &Principal { anchor: a, ..pr })?;
    Ok(true)
}

/// A wallet's cluster on a day: the cid of its leaf, or the wallet alone
/// when it has no leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cluster {
    Cid(B32),
    Solo([u8; 20]),
}

/// Day N's lists as the rule reads them, each read checked against the
/// roots `lists` names.
#[derive(Clone, Copy)]
pub struct Day<'a> {
    pub inputs: &'a dyn TdhInputs,
    pub lists: DayLists,
}

impl Day<'_> {
    pub fn n(&self) -> u32 {
        self.lists.day
    }

    pub fn leaf(&self, w: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        self.inputs.leaf(&self.lists, w)
    }

    /// The cluster w belongs to: `tdhCluster(N, cid of tdhLeaf(N, w))`, or
    /// `{w}` when w has no leaf or its cluster has more than 16 wallets,
    /// which reads as a cluster of its own (5.2).
    pub fn key(&self, w: &[u8; 20]) -> Result<Cluster, ExecError> {
        Ok(match self.leaf(w)? {
            Some(l) if !crate::tdh::reads_alone(&l) => Cluster::Cid(l.cid),
            _ => Cluster::Solo(*w),
        })
    }

    /// w's cid, zero when it has no leaf.
    pub fn cid(&self, w: &[u8; 20]) -> Result<B32, ExecError> {
        Ok(self.leaf(w)?.map_or(ZERO32, |l| l.cid))
    }

    /// The cluster's wallets, ascending: exactly the `walletCount` leaves
    /// with its cid.
    pub fn members(&self, k: &Cluster) -> Result<Vec<[u8; 20]>, ExecError> {
        match k {
            Cluster::Solo(w) => Ok(vec![*w]),
            Cluster::Cid(c) => {
                let leaves = self.inputs.cluster(&self.lists, c)?;
                let whole = leaves.first().is_some_and(|l| usize::from(l.wallet_count) == leaves.len())
                    && leaves
                        .iter()
                        .all(|l| l.cid == *c && Some(l.wallet_count) == leaves.first().map(|f| f.wallet_count))
                    && leaves.windows(2).all(|x| x[0].wallet < x[1].wallet);
                if !whole {
                    return Err(ExecError::Input("a cluster that is not its walletCount leaves"));
                }
                Ok(leaves.iter().map(|l| l.wallet).collect())
            }
        }
    }

    pub fn paired(&self, x: &[u8; 20], y: &[u8; 20]) -> Result<bool, ExecError> {
        self.inputs.paired(&self.lists, x, y)
    }

    pub fn actor(&self, w: &[u8; 20]) -> Result<Option<Actor>, ExecError> {
        self.inputs.actor(&self.lists, w)
    }
}

/// What the rule did for one principal on one day (5.7), as the spec's
/// vectors note it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleNote {
    pub principal: B32,
    pub day: u32,
    pub status_before: u8,
    pub outcome: Outcome,
    /// p's senior wallets, ascending, and so the denominator of "more than
    /// half".
    pub seniors: Vec<[u8; 20]>,
    /// The proofs against `pairsRoot` and `actorsRoot` it read.
    pub proofs: u64,
    /// The target set, when there is one.
    pub target: Option<Vec<[u8; 20]>>,
    pub unbound: Vec<[u8; 20]>,
    pub bound: Vec<[u8; 20]>,
    /// The merge check, when another principal is bound to a wallet of
    /// the target set.
    pub merge: Option<MergeCheck>,
    /// For a target set by rule 2 and only with `Detail::Full`, tests (a)
    /// and (b) each in full, as the spec's vectors note them; unmetered,
    /// and read by nothing.
    pub tests: Option<(bool, bool)>,
    pub ru: u64,
}

/// How much the binding step and KEEP_DUE note. `Spec`, a block's: they
/// read exactly what 5.7 reads, so a witness built from the spec's reads
/// serves them. `Full`, the spec vectors' notes on top: tests (a) and (b)
/// each in full beside a rule 2 outcome, and every counted cluster's
/// members beside a KEEP_DUE, reads 5.7 doesn't make and a witness need
/// not hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Detail {
    Spec,
    Full,
}

/// The rule's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// An ACTIVE p became HELD.
    Held,
    /// A HELD p stays HELD.
    StaysHeld,
    /// One cluster holds every wallet bound to p.
    Rule1,
    /// The named cluster holds more than half of p's senior wallets, and
    /// each senior wallet outside it has left it.
    Rule2a,
    /// The same majority, and more than half of the senior wallets stay
    /// with it.
    Rule2b,
}

/// What the merge check did (5.7), as the spec's vectors note it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeCheck {
    /// A merge is under way: one merge at a time, so the check read
    /// nothing.
    Skipped,
    /// Each principal it read, ascending by id, and what it found, up to
    /// the one it chose; the merge it found, if any; and the wallets whose
    /// Left record for p the merge's step 1 deleted.
    Read { read: Vec<(B32, MergeRead)>, found: Option<MergeStart>, left_deleted: Vec<[u8; 20]> },
}

/// Why the merge check passed over a principal, or that it chose it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergeRead {
    NotActive,
    /// Marked by this day's pass (`reconcileDay` N).
    Marked,
    /// It has a wallet outside the target set.
    OutsideSet,
    Chosen,
}

/// A merge the merge check found: q (`from`) into p (`into`), started or
/// refused by a limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergeStart {
    pub into: B32,
    pub from: B32,
    pub refused: Option<MergeLimit>,
}

/// The limit that refused a merge at this visit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergeLimit {
    /// The two principals' wallets together pass maxWalletsPerIdentity.
    Wallets,
    /// p's `mergedFrom` with q and q's own pass maxMergedAliases.
    Aliases,
}

/// A KEEP_DUE's outcome (5.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeepDue {
    /// Not a HELD identity whose round ends at the item's time.
    Nothing,
    /// The step lags: the round ends a day later.
    WaitsADay,
    /// Exactly one cluster qualified and keeps the identity. `counts`, each
    /// counted cluster's members and KEEP count, only with `Detail::Full`.
    Kept { counts: Vec<(Vec<[u8; 20]>, u64)>, target: Vec<[u8; 20]>, unbound: Vec<[u8; 20]>, bound: Vec<[u8; 20]> },
    /// Two clusters qualified.
    Contested { counts: Vec<(Vec<[u8; 20]>, u64)> },
    /// None qualified: the round ends.
    NoneQualifies { counts: Vec<(Vec<[u8; 20]>, u64)> },
    /// One qualified, but it would unbind a wallet p's policy names and
    /// its KEEP senders do not meet the POLICY rule: the round ends, and p
    /// stays HELD.
    PolicyNotMet { counts: Vec<(Vec<[u8; 20]>, u64)>, target: Vec<[u8; 20]> },
}

/// A unit of MERGE_WORK (5.7), as the spec's vectors note it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MergeUnit {
    /// Step 2: q's balance added to p's.
    Balance(u128),
    /// Step 3: a GRANT number of q read; the grant revoked if it was
    /// ACTIVE.
    Grant { grant: B32, revoked: bool },
    /// Step 3: q's payout routes, `AccountPolicy` and `FeeSpend` deleted.
    Routes,
    /// Step 3's P65 walk (P61, rule version 10, with P65's row): q's
    /// PtdhGrantAt entry at `index` read, none when the list had run out,
    /// and the grant it names `ended` as PTDH_REVOKE ends one, unless it
    /// was ENDED already.
    PtdhGrant { index: Option<u32>, ended: bool },
    /// Step 4: q's last rating of a matter moved to p.
    Rating { matter: u8, what: Moved },
    /// Step 5: p's rating at `index` read, and deleted when it names q or
    /// one of q's aliases.
    OwnRating { matter: u8, index: u32, deleted: Option<B32> },
    /// Step 5's first unit of a matter that finds p with no rating of it:
    /// it moves the matter on, free, and is not the block's first unit
    /// (draft C).
    EmptyWalk { matter: u8 },
    /// Step 5's last unit: p's new `mergedFrom`.
    MergedFrom(Vec<B32>),
    /// Step 7 of a rule version 10 merge (P61, identity merges): one of
    /// q's 64 statement slots read, its Statement deleted when present.
    Statement { slot: u8, deleted: bool },
    /// Step 7: q's handle reserved, its profile deleted.
    Handle(String),
    /// Step 8: q MERGED, and its aliases' `mergedInto` rewritten.
    Closed { aliases: u64 },
}

/// What step 4 did with one of q's ratings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Moved {
    /// It named p or one of p's aliases.
    Deleted,
    /// p had no rating of that target: a new one.
    Moved,
    /// Added to p's rating of the same target.
    Added,
}

/// What the step, the queue's KEEP_DUE and MERGE_WORK report, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    PassStart(u32),
    PassEnd(u32),
    Rule(RuleNote),
    KeepDue {
        principal: B32,
        day: u32,
        outcome: KeepDue,
    },
    Merge(MergeUnit),
    /// A unit of step 4 or 5 waits for a reduction begun before the merge.
    MergeWaits,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::AddressBinding;
    use chain_state::State;

    const P: B32 = [0xa1; 32];
    const Q: B32 = [0xb2; 32];
    const C1: B32 = [0xc1; 32];
    const C2: B32 = [0xc2; 32];

    fn w(b: u8) -> [u8; 20] {
        [b; 20]
    }

    #[test]
    fn bind_appends_to_bound_at_and_unbind_swaps_the_last_in() {
        // CHAIN-SPEC 5.7, "Bound wallets".
        let mut s = State::new();
        let pr = Principal { kind: 1, status: 1, anchor: w(1), ..Principal::default() };
        typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
        let asset = chain_tx::ids::asset_fake6529();
        let bal = |h: keys::HolderKind, id: &B32| keys::balance(h, id, &asset);
        typed::put(&mut s, &bal(keys::HolderKind::Address, &address_word(&w(2))), &Balance { amount: 7 }).unwrap();
        for (i, x) in [w(1), w(2), w(3)].iter().enumerate() {
            bind(&mut s, &P, x, if i == 0 { 1 } else { 2 }, C1, 4, 9, &chain_tx::ids::asset_fake6529()).unwrap();
        }
        let binding = |s: &State, x: [u8; 20]| typed::get::<AddressBinding, _>(s, &keys::address_binding(&x)).unwrap();
        assert_eq!(bound_wallets(&s, &P).unwrap(), vec![w(1), w(2), w(3)]);
        assert_eq!(binding(&s, w(3)), AddressBinding { principal_id: P, via: 2, cid: C1, bound_cycle: 4, index: 2 });
        assert!(records::exists(&s, &keys::principal_address(&P, &w(2))).unwrap());
        // Binding proves nothing: no Receivable.
        assert!(!records::exists(&s, &keys::receivable(&w(2))).unwrap());
        // w(2)'s address balance moved to P.
        assert_eq!(typed::get::<Balance, _>(&s, &bal(keys::HolderKind::Principal, &P)).unwrap().amount, 7);
        assert!(!records::exists(&s, &bal(keys::HolderKind::Address, &address_word(&w(2)))).unwrap());
        // w(1) leaves: the last entry, w(3), takes index 0.
        unbind(&mut s, &P, &w(1), 0, &crate::tdh::HeldLists::new()).unwrap();
        assert_eq!(bound_wallets(&s, &P).unwrap(), vec![w(3), w(2)]);
        assert_eq!(binding(&s, w(3)).index, 0);
        assert!(!records::exists(&s, &keys::bound_at(&P, 2)).unwrap());
        assert!(!records::exists(&s, &keys::address_binding(&w(1))).unwrap());
        assert!(!records::exists(&s, &keys::principal_address(&P, &w(1))).unwrap());
        // Its number stays.
        assert_eq!(numbers::number_of(&s, numbers::kind::BOUND_ADDRESS, &P, &address_word(&w(1))), Ok(Some(1)));
        assert!(!records::exists(&s, &keys::receivable(&w(1))).unwrap());
        // The last entry leaves with no swap.
        unbind(&mut s, &P, &w(2), 0, &crate::tdh::HeldLists::new()).unwrap();
        assert_eq!(bound_wallets(&s, &P).unwrap(), vec![w(3)]);
        assert_eq!(binding(&s, w(3)).index, 0);
        // Bound again: the end of the list, its old number.
        bind(&mut s, &P, &w(1), 2, C2, 5, 10, &chain_tx::ids::asset_fake6529()).unwrap();
        assert_eq!(bound_wallets(&s, &P).unwrap(), vec![w(3), w(1)]);
        assert_eq!(numbers::number_of(&s, numbers::kind::BOUND_ADDRESS, &P, &address_word(&w(1))), Ok(Some(1)));
        assert_eq!(typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap().wallets, 2);
        // A wallet not bound to P can't leave it.
        assert!(matches!(unbind(&mut s, &P, &w(9), 0, &crate::tdh::HeldLists::new()), Err(ExecError::Invariant(_))));
        assert!(matches!(unbind(&mut s, &Q, &w(3), 0, &crate::tdh::HeldLists::new()), Err(ExecError::Invariant(_))));
    }

    #[test]
    fn an_unbinding_rewrites_the_identitys_validator_weight() {
        // [L] 8.1: P, with a ValidatorAuth of weight 150 from wallets 1 and
        // 2 (100 and 50), unbinds wallet 2: its weight becomes the cap over
        // wallet 1 alone on the TDH day in force, 100, with that weightDay,
        // so wallet 2's address account and P never both count its 50. A
        // principal with no ValidatorAuth gets none.
        use crate::tdh::{HeldLists, TdhLeaf};
        use crate::typed::{Meta, TdhDay, ValidatorAuth};
        let mut s = State::new();
        let pr = Principal { kind: 1, status: 1, anchor: w(1), ..Principal::default() };
        typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
        for x in [w(1), w(2)] {
            bind(&mut s, &P, &x, AddressBinding::ANCHOR, [0; 32], 4, 9, &chain_tx::ids::asset_fake6529()).unwrap();
        }
        let mut lists = HeldLists::new();
        let leaf = |x: [u8; 20], t: u64| TdhLeaf {
            wallet: x,
            cid: address_word(&x),
            identity_tdh: t,
            wallet_tdh: t,
            wallet_count: 1,
        };
        let (wallet_root, changes_root) = lists.insert(9, vec![leaf(w(1), 100), leaf(w(2), 50)], vec![]).unwrap();
        let day = TdhDay { wallet_root, wallet_count: 2, changes_root, ..TdhDay::default() };
        typed::put(&mut s, &keys::tdh_day(9), &day).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
        let none = s.copy_full();
        let va = ValidatorAuth { keys: 1, weight: 150, weight_day: 8, ..ValidatorAuth::default() };
        typed::put(&mut s, &keys::validator_auth(&P), &va).unwrap();
        unbind(&mut s, &P, &w(2), 0, &lists).unwrap();
        let got = typed::get::<ValidatorAuth, _>(&s, &keys::validator_auth(&P)).unwrap();
        assert_eq!((got.weight, got.weight_day), (100, 9));
        let mut t = none;
        unbind(&mut t, &P, &w(2), 0, &lists).unwrap();
        assert!(!records::exists(&t, &keys::validator_auth(&P)).unwrap());
    }

    #[test]
    fn an_unbinding_that_finds_its_list_broken_stops() {
        // The swap reads the last BoundAt entry and its binding, which
        // must exist: a missing one is a broken invariant, never an entry
        // of zeros.
        let mut s = State::new();
        typed::put(&mut s, &keys::principal(&P), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        for x in [w(1), w(2)] {
            bind(&mut s, &P, &x, 2, C1, 4, 9, &chain_tx::ids::asset_fake6529()).unwrap();
        }
        let mut gone_at = s.copy_full();
        records::remove(&mut gone_at, &keys::bound_at(&P, 1)).unwrap();
        let e = Err(ExecError::Invariant("a BoundAt index below wallets with no record"));
        assert_eq!(unbind(&mut gone_at, &P, &w(1), 0, &crate::tdh::HeldLists::new()), e);
        let mut gone_binding = s.copy_full();
        records::remove(&mut gone_binding, &keys::address_binding(&w(2))).unwrap();
        assert_eq!(
            unbind(&mut gone_binding, &P, &w(1), 0, &crate::tdh::HeldLists::new()),
            Err(ExecError::Invariant("a BoundAt entry with no binding"))
        );
    }
    #[test]
    fn an_unbinding_reduces_the_policy_that_names_the_wallet() {
        // CHAIN-SPEC 1.9: when 5.7 unbinds a wallet the policy in
        // force names, its pending change goes and the policy becomes ALL
        // over its members still bound (seq + 1), or is deleted with none
        // left; a wallet only the pending change names takes the change
        // with it; a due change is in force and moves in first.
        use crate::typed::PendingPolicy;
        use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
        let over = |xs: &[[u8; 20]]| {
            let members = xs.iter().map(|x| PolicyMember { kind: 1, id: address_word(x) }).collect();
            let m = |i: u8| PolicyNode::new(1, vec![], vec![i]);
            let any = PolicyNode::new(3, (0..xs.len() as u8).collect(), vec![]);
            let nodes: Vec<PolicyNode> = (0..xs.len() as u8).map(m).chain([any]).collect();
            Policy::from_rules(members, vec![(1, nodes.clone()), (2, nodes)])
        };
        let all_of = |xs: &[[u8; 20]]| over(xs).reduced(|_| true).unwrap();
        let world = |rec: &AccountPolicy| {
            let mut s = State::new();
            typed::put(&mut s, &keys::principal(&P), &Principal { kind: 1, status: 1, ..Principal::default() })
                .unwrap();
            for x in [w(1), w(2), w(3), w(4)] {
                bind(&mut s, &P, &x, 2, C1, 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
            }
            typed::put(&mut s, &keys::account_policy(&P), rec).unwrap();
            s
        };
        let rec = |s: &State| policy::record(s, &P).unwrap();
        let in_force = AccountPolicy { policy: over(&[w(1), w(2), w(3)]), pending: None, seq: 3 };
        let weaker = |members: &[[u8; 20]], at: u64| PendingPolicy {
            kind: PendingPolicy::WEAKENING,
            policy: over(members),
            applies_at_ms: at,
        };
        // A wallet neither names: the record stays as it is, a due change
        // still pending.
        let due_elsewhere = AccountPolicy { pending: Some(weaker(&[w(1), w(2)], 5)), ..in_force.clone() };
        let mut s = world(&due_elsewhere);
        unbind(&mut s, &P, &w(4), 9, &crate::tdh::HeldLists::new()).unwrap();
        assert_eq!(rec(&s), Some(due_elsewhere.clone()));
        // A member: ALL over the two still bound, in their order, seq 4,
        // the pending change gone.
        let mut s = world(&AccountPolicy { pending: Some(weaker(&[w(1), w(4)], 99)), ..in_force.clone() });
        unbind(&mut s, &P, &w(2), 9, &crate::tdh::HeldLists::new()).unwrap();
        assert_eq!(rec(&s), Some(AccountPolicy { policy: all_of(&[w(1), w(3)]), pending: None, seq: 4 }));
        // Again: one member left, a MEMBER node; then none, deleted.
        unbind(&mut s, &P, &w(1), 9, &crate::tdh::HeldLists::new()).unwrap();
        assert_eq!(rec(&s), Some(AccountPolicy { policy: all_of(&[w(3)]), pending: None, seq: 5 }));
        unbind(&mut s, &P, &w(3), 9, &crate::tdh::HeldLists::new()).unwrap();
        assert_eq!(rec(&s), None);
        // Only the pending change names it, not yet due: the change goes,
        // the policy and seq stay.
        let mut s = world(&AccountPolicy { pending: Some(weaker(&[w(1), w(4)], 99)), ..in_force.clone() });
        unbind(&mut s, &P, &w(4), 9, &crate::tdh::HeldLists::new()).unwrap();
        assert_eq!(rec(&s), Some(in_force.clone()));
        // The same change due: it is in force, moves in (seq 4) and is
        // reduced (seq 5).
        let mut s = world(&AccountPolicy { pending: Some(weaker(&[w(1), w(4)], 9)), ..in_force.clone() });
        unbind(&mut s, &P, &w(4), 9, &crate::tdh::HeldLists::new()).unwrap();
        assert_eq!(rec(&s), Some(AccountPolicy { policy: all_of(&[w(1)]), pending: None, seq: 5 }));
    }

    #[test]
    fn a_bound_at_entry_below_wallets_is_never_read_as_zero() {
        // p's BoundAt list has an entry for each index below `wallets`; a
        // missing one stops the block rather than read as the zero
        // address.
        let mut s = State::new();
        typed::put(&mut s, &keys::principal(&P), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        for x in [w(1), w(2)] {
            bind(&mut s, &P, &x, 2, C1, 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        }
        assert_eq!(bound_wallets(&s, &P), Ok(vec![w(1), w(2)]));
        records::remove(&mut s, &keys::bound_at(&P, 1)).unwrap();
        assert!(matches!(bound_wallets(&s, &P), Err(ExecError::Invariant(_))));
    }

    #[test]
    fn an_anchor_that_leaves_moves_to_the_lowest_number() {
        let mut s = State::new();
        let pr = Principal { kind: 1, status: 1, anchor: w(1), ..Principal::default() };
        typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
        for x in [w(1), w(2), w(3)] {
            bind(&mut s, &P, &x, 2, C1, 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        }
        assert_eq!(fix_anchor(&mut s, &P), Ok(false), "still bound");
        unbind(&mut s, &P, &w(1), 0, &crate::tdh::HeldLists::new()).unwrap();
        unbind(&mut s, &P, &w(2), 0, &crate::tdh::HeldLists::new()).unwrap();
        bind(&mut s, &P, &w(2), 2, C1, 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        // w(3) moved to index 0 when w(1) left; w(2) is back at index 1
        // with its number, 2, below w(3)'s 3.
        assert_eq!(bound_wallets(&s, &P).unwrap(), vec![w(3), w(2)]);
        assert_eq!(fix_anchor(&mut s, &P), Ok(true));
        let pr = typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap();
        assert_eq!(pr.anchor, w(2));
        let b = typed::get::<AddressBinding, _>(&s, &keys::address_binding(&w(2))).unwrap();
        assert_eq!(b.via, AddressBinding::ANCHOR);
        // Nothing bound: the anchor stays.
        unbind(&mut s, &P, &w(2), 0, &crate::tdh::HeldLists::new()).unwrap();
        unbind(&mut s, &P, &w(3), 0, &crate::tdh::HeldLists::new()).unwrap();
        assert_eq!(fix_anchor(&mut s, &P), Ok(false));
        assert_eq!(typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap().anchor, w(2));
        let _ = C2;
    }

    #[test]
    fn a_bound_wallet_with_no_number_stops_the_anchors_move() {
        // Every bound wallet has its BOUND_ADDRESS number (1.6): one
        // without stops the block, and never counts as the lowest.
        let mut s = State::new();
        let pr = Principal { kind: 1, status: 1, anchor: w(1), ..Principal::default() };
        typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
        for x in [w(1), w(2), w(3)] {
            bind(&mut s, &P, &x, 2, C1, 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        }
        unbind(&mut s, &P, &w(1), 0, &crate::tdh::HeldLists::new()).unwrap();
        let k = keys::id_to_number(numbers::kind::BOUND_ADDRESS, &P, &address_word(&w(3)));
        records::remove(&mut s, &k).unwrap();
        assert!(matches!(fix_anchor(&mut s, &P), Err(ExecError::Invariant(_))));
    }
}
