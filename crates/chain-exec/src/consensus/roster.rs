//! The day's roster (CHAIN-SPEC 8.1): the candidate
//! list and its scan of the accounts' weights (`scan_step`), the roster fix
//! by entries and its oracle the fix by records, their totals, the exact
//! shortcut for a gap block's later fixes, and the roster's leaves and
//! root.
//!
//! **The fix** of day D runs in the epoch processing of the first epoch of
//! day D - 1 that starts at or after `rosterFixMs` (`slot::fix_day`),
//! under the rule values in force at that epoch's first slot. In order:
//! 1. **Candidates,** from the list's last down, one CandidateAt entry
//!    each: an entry whose `max(authorizedMs, lastVoteMs) + leaseMs` is at
//!    or before the lease time, the slot time of the last block before the
//!    fix, `leaseMs` the one in force at that time's slot, is passed over
//!    and marked for the lapse sweep, which removes it (`consensus::lapse`),
//!    so a gap freezes leases (`FixAt`). One with weight 0, or an address
//!    account whose wallet is bound (BOUND), stays listed and is left out.
//! 2. **Admission by seats** (`admit`): an account's seats are its NAMED
//!    keys, at most one a `max(minVoteWeight, 1)` of weight (`seats`).
//!    First each account the day before's roster carried gets back as many
//!    as its entries there; then the seats left go by descending weight,
//!    ties by ascending account, the first that would pass `maxRosterKeys`
//!    ending it. An account whose entry's `excludedUntilDay`, its
//!    Incident's, is at or after D is passed over and stays listed.
//! 3. **The day's min, the seat, then the cap** (`cid_seats`, identity
//!    weight). Before the groups and the parties, each
//!    admitted address account counts the smaller of its stored weight
//!    and its 8.1 weight on the day execution reads: the leaf's
//!    `identityTDH` for a leaf of at most 16 wallets, its `walletTDH` for
//!    a leaf above 16, 0 with no leaf; before the first TDH day applies,
//!    its stored weight. Of those whose leaves of at most 16 wallets share
//!    a cid only the cluster's seat counts, the greatest CandidateAt
//!    `authorizedMs`, ties to the ascending account; from rule version 2
//!    on, under either currency, the greatest AuthSource
//!    (`refBlockNumber`, `authVersion`) first, read for a cid of two or
//!    more alone (the reference lines 49564-49596, `cid_seats_by`).
//!    An account whose
//!    count is 0, a non-seat or one with no leaf, is left out before the
//!    slices, its keys not read. Then the cap (`cap::cap_accounts_by`):
//!    an address account whose leaf has at most 16 wallets is in its
//!    cid's group, if the table lists one of the cid's wallets (`group_of`,
//!    `cap::cid_groups`, each listed wallet's leaf read), else in its cid's
//!    party; a leaf of more than 16 wallets and an account with no leaf go
//!    by their own wallet, each a party of its own outside the groups, and
//!    so does an identity by its wallets.
//! 4. **Slices:** an account's seats go to its NAMED keys of the largest
//!    `share`, ties to ascending keyId (`seated`), and its counted weight
//!    over them by `share`, by largest remainders, ties to ascending keyId.
//!    A slice of 0, or below `minVoteWeight`, is left out.
//! 5. **The totals** (`totals`).
//! 6. **A fix that leaves no key** keeps the day before's roster with
//!    KEPT: its list, each entry's first-day and active flags with it, its
//!    X and F, and its CAP_INACTIVE bit (`finish`).
//!
//! Then the retention (`retention`): the Roster records from
//! `oldestRoster` up to `D - faultWindowDays - 2` go, each with its
//! FaultDay, stopping at the first day whose class-S raise has not
//! finished (`FaultDay.safety` 1).
//!
//! **A gap block's later fixes** read from memory what its first read
//! (`Reads`, `fix_with`), and take the exact shortcut whenever its four
//! gates hold (`settled`, `fix_settled`).
//!
//! **Work,** a performance statement outside every budget (`Fixed::work`),
//! at 8.1's rows for the rule set in force (`crate::prices::Prices`): an
//! entry of the day before's roster, a candidate's entry, an admitted
//! account's AccountKeys, each NAMED key there, an admitted address
//! account's leaf, and each LapseBits record a pass under way makes the
//! fix read (rule version 1: 3,700, 4,200, 3,700, 500, 3,700 and 3,700).
//! The fix by records prices its own reads (`RecordsPrices`), the shortcut
//! its gates' (`Prices::settled_work`).

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::{Abi, B32};

use super::cap::{self, Group};
use super::ffg::Weights;
use super::{entries, lapse};
use super::{Cx8, RosterEntry};
use crate::error::ExecError;
use crate::prices::Prices;
use crate::tdh::TdhInputs;
use crate::typed::{
    self, AccountKeys, AuthSource, BindingScan, CandidateAt, FaultDay, KeyAuth, KeyAuthAt, Meta, NamedKey, Roster,
    RosterScan, ValidatorAuth,
};

/// `FaultDay.safety` while a day's class-S raise has not finished (8.5).
pub const SAFETY_RAISING: u8 = 1;

/// Whether an account is active at a fix's time `fix_ms` (8.1, step 5):
/// its `lastVoteMs` is 1 or more and `lastVoteMs + activeWindowMs` is at or
/// after the fix's time, a test that adds and subtracts nothing past 3.2's
/// bounds.
pub fn active(last_vote_ms: u64, fix_ms: u64, active_window_ms: u64) -> bool {
    chain_tx::consensus::x_active(last_vote_ms, fix_ms, active_window_ms)
}

/// fix8c: whether an account's entries are active, in X at the fix's time
/// `fix_ms`: not first-day, and active in the window (`active`).
pub fn in_x(first: bool, last_vote_ms: u64, fix_ms: u64, active_window_ms: u64) -> bool {
    !first && active(last_vote_ms, fix_ms, active_window_ms)
}

/// The fix's totals (8.1, step 5): W, the sum of the weights the roster
/// keeps; F, the part of W held by accounts on their first roster day;
/// and X, the part of W - F held by accounts active at the fix's time
/// (`active`), the weight active in the last 24 hours. `accounts` gives
/// each kept account's weight, the sum of its kept slices, with its
/// `lastVoteMs` and whether it is first-day. A vote with `w` above 0 is
/// activity, and so is the anchor's authorization, at T0; a later
/// authorization is not. W past 2^64 stops the block: a roster's W is a
/// uint64.
pub fn totals(
    accounts: impl IntoIterator<Item = (u64, u64, bool)>,
    fix_ms: u64,
    active_window_ms: u64,
) -> Result<Weights, ExecError> {
    let past = || ExecError::Invariant("a roster's W past 2^64");
    let mut t = Weights::default();
    for (weight, last_vote_ms, first) in accounts {
        t.w = t.w.checked_add(weight).ok_or_else(past)?;
        if first {
            t.f = t.f.checked_add(weight).ok_or_else(past)?;
        } else if active(last_vote_ms, fix_ms, active_window_ms) {
            t.x = t.x.checked_add(weight).ok_or_else(past)?;
        }
    }
    Ok(t)
}

/// A roster entry's leaf: `(H("6529.ChainRosterLeaf.v1", bytes32 keyId,
/// bytes32 account, uint64 weight, uint8 first, uint8 active), weight)`.
pub fn leaf(e: &RosterEntry) -> (B32, u64) {
    let h = Abi::tagged("6529.ChainRosterLeaf.v1")
        .bytes32(&e.key_id)
        .bytes32(&e.account)
        .uint(e.weight.into())
        .uint(u8::from(e.first).into())
        .uint(u8::from(e.active).into())
        .hash();
    (h, e.weight)
}

/// P28 §3.4's LT-sum top of `leaves`, `(hash, sum)`, with `SUMNODE(l, r) =
/// H("6529.MerkleSumNode.v1", l.hash, uint64 l.sum, r.hash, uint64 r.sum)`;
/// an odd last entry moves up unchanged, and the empty top is `(0, 0)`.
pub fn sum_top(leaves: &[(B32, u64)]) -> Result<(B32, u64), ExecError> {
    if leaves.is_empty() {
        return Ok(([0; 32], 0));
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for p in level.chunks(2) {
            next.push(match p {
                [l, r] => {
                    let s = l.1.checked_add(r.1).ok_or(ExecError::Invariant("a roster's W past 2^64"))?;
                    let h = Abi::tagged("6529.MerkleSumNode.v1")
                        .bytes32(&l.0)
                        .uint(l.1.into())
                        .bytes32(&r.0)
                        .uint(r.1.into())
                        .hash();
                    (h, s)
                }
                _ => p[0],
            });
        }
        level = next;
    }
    Ok(level[0])
}

/// `rosterRoot = H("6529.ChainRosterRoot.v1", uint32 day, uint32 keys,
/// bytes32 top, uint64 W, uint64 X, uint64 F)`.
pub fn root(day: u32, keys: u32, top: &B32, w: u64, x: u64, f: u64) -> B32 {
    Abi::tagged("6529.ChainRosterRoot.v1")
        .uint(day.into())
        .uint(keys.into())
        .bytes32(top)
        .uint(w.into())
        .uint(x.into())
        .uint(f.into())
        .hash()
}

/// Whether `entries` is the list day `day`'s Roster record `record`
/// commits (8.1): ascending by keyId, each keyId its pubkey's (the leaf
/// binds the keyId, not the pubkey); `top` the LT-sum top over their
/// leaves, which binds each keyId, account, weight and both flags, and `W`
/// its sum; `keys` and `accounts` their counts; no entry both first-day
/// and active; `F` the first-day entries' weight and `X` the active
/// entries' (fix8c: the leaf binds both flags, so X and F are summed from
/// the list); and `rosterRoot` over all of it. The node checks so once a
/// list that enters its store from outside a block it executed, a
/// restart's load or state sync. A block reads the store's list under its
/// record's root (`slot::Committed`).
pub fn verify_list(day: u32, record: &Roster, entries: &[RosterEntry]) -> Result<(), ExecError> {
    let fail = |why| Err(ExecError::Invariant(why));
    if !entries.windows(2).all(|p| p[0].key_id < p[1].key_id) {
        return fail("a roster list not ascending by keyId");
    }
    if entries.iter().any(|e| chain_tx::consensus::validator_key_id(&e.pubkey) != e.key_id) {
        return fail("a roster entry whose keyId is not its pubkey's");
    }
    let leaves: Vec<(B32, u64)> = entries.iter().map(leaf).collect();
    let (top, w) = sum_top(&leaves)?;
    if (top, w) != (record.top, record.w) {
        return fail("a roster list whose LT-sum top or W is not its record's");
    }
    let accounts = entries.iter().map(|e| e.account).collect::<std::collections::BTreeSet<_>>().len();
    if u32::try_from(entries.len()).ok() != Some(record.keys) || u32::try_from(accounts).ok() != Some(record.accounts) {
        return fail("a roster list whose keys or accounts are not its record's");
    }
    flag_sums(record, entries)?;
    if root(day, record.keys, &top, w, record.x, record.f) != record.roster_root {
        return fail("a Roster record whose rosterRoot is not over its fields");
    }
    Ok(())
}

/// The LT-sum top of `entries`' leaves (8.1): a Roster record's `top`, and
/// a NETWORK proposal's `snapshotRoot` (rule version 19).
pub fn top_of(entries: &[RosterEntry]) -> Result<B32, ExecError> {
    let leaves: Vec<(B32, u64)> = entries.iter().map(leaf).collect();
    Ok(sum_top(&leaves)?.0)
}

/// What a NETWORK proposal keeps of its snapshot day's Roster record (rule
/// version 19, "The network account and the Main Stage"): the day, `top`
/// as `snapshotRoot`, `keys` as `snapshotKeys`, W - F as `snapshotTotal`
/// and X as `snapshotActive`. A node keeps the day's list while a proposal
/// names it, past 8.1's retention.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Snapshot {
    pub day: u32,
    pub top: B32,
    pub keys: u32,
    pub total: u64,
    pub active: u64,
}

/// Whether `entries`, kept under `(snapshot.day, root)`, is the list
/// `snapshot` names: `verify_list` against the record the snapshot implies,
/// W the entries' weight, F that W less `total`, X `active`. The top binds
/// each entry, so this proves the list once its Roster record is gone, as a
/// restart loads it.
pub fn verify_kept(root: &B32, snapshot: &Snapshot, entries: &[RosterEntry]) -> Result<(), ExecError> {
    let mut w = 0u64;
    for e in entries {
        w = w.checked_add(e.weight).ok_or(ExecError::Invariant("a roster's W past 2^64"))?;
    }
    let below = ExecError::Invariant("a kept roster list whose W is below its snapshot's W - F");
    let f = w.checked_sub(snapshot.total).ok_or(below)?;
    let accounts = entries.iter().map(|e| e.account).collect::<std::collections::BTreeSet<_>>().len();
    let accounts = u32::try_from(accounts).map_err(|_| ExecError::Invariant("a roster list past 2^32 accounts"))?;
    let record = Roster {
        roster_root: *root,
        top: snapshot.top,
        keys: snapshot.keys,
        accounts,
        w,
        x: snapshot.active,
        f,
        flags: 0,
    };
    verify_list(snapshot.day, &record, entries)
}

/// `verify_list`'s flag checks: no entry both first-day and active, `F`
/// the first-day entries' weight and `X` the active entries'.
fn flag_sums(record: &Roster, entries: &[RosterEntry]) -> Result<(), ExecError> {
    let fail = |why| Err(ExecError::Invariant(why));
    if entries.iter().any(|e| e.first && e.active) {
        return fail("a roster entry both first-day and active");
    }
    let (mut f, mut x) = (0u64, 0u64);
    for e in entries {
        let to = if e.first {
            &mut f
        } else if e.active {
            &mut x
        } else {
            continue;
        };
        *to = to.checked_add(e.weight).ok_or(ExecError::Invariant("a roster's F or X past 2^64"))?;
    }
    if f != record.f {
        return fail("a roster list whose F is not its record's");
    }
    if x != record.x {
        return fail("a roster list whose X is not its active entries' weight");
    }
    Ok(())
}

/// RosterScan, all zero when absent.
pub fn scan<V: StateView + ?Sized>(view: &V) -> Result<RosterScan, ExecError> {
    typed::get::<RosterScan, _>(view, &keys::roster_scan())
}

fn auth<V: StateView + ?Sized>(view: &V, account: &B32) -> Result<ValidatorAuth, ExecError> {
    typed::get_present::<ValidatorAuth, _>(
        view,
        &keys::validator_auth(account),
        "a listed account with no ValidatorAuth",
    )
}

/// `account` joins the candidate list's end (8.1, an authorization's step
/// 5) with its whole entry (`entries::entry_of`): `CandidateAt[n]`, its
/// `candidateAt` n + 1, and one more candidate.
/// `through_bindings` as `entries::flags` takes it, and `fences` as
/// `entries::entry_in`: from rule version 12 the entry carries its
/// wallet's fence.
pub fn candidate_add(
    s: &mut dyn StateWrite,
    account: &B32,
    through_bindings: bool,
    fences: bool,
) -> Result<(), ExecError> {
    let sc = scan(&*s)?;
    let n = sc.candidates;
    let e = entries::entry_in(&*s, account, through_bindings, fences)?;
    typed::put(s, &keys::candidate_at(n), &e)?;
    let va = auth(&*s, account)?;
    let at = n.checked_add(1).ok_or(ExecError::Invariant("a candidate list past 2^32"))?;
    typed::put(s, &keys::validator_auth(account), &ValidatorAuth { candidate_at: at, ..va })?;
    typed::put(s, &keys::roster_scan(), &RosterScan { candidates: at, ..sc })
}

/// `account` leaves the candidate list: the list's last entry moves whole
/// into its place, and a scan under way never points past the end (`next`
/// the smaller of it and the new length). A lapse sweep's cursor stays:
/// the hole's index keeps its mark, and the step that reaches it reads the
/// moved entry (draft A, `lapse::sweep`).
pub fn candidate_remove(s: &mut dyn StateWrite, account: &B32) -> Result<(), ExecError> {
    let sc = scan(&*s)?;
    let va = auth(&*s, account)?;
    let (Some(i), Some(last)) = (va.candidate_at.checked_sub(1), sc.candidates.checked_sub(1)) else {
        return Err(ExecError::Invariant("an account leaving a candidate list it is not on"));
    };
    if i != last {
        let moved =
            typed::get_present::<CandidateAt, _>(&*s, &keys::candidate_at(last), "a candidate list with a gap")?;
        let la = moved.account;
        typed::put(s, &keys::candidate_at(i), &moved)?;
        let lv = auth(&*s, &la)?;
        typed::put(s, &keys::validator_auth(&la), &ValidatorAuth { candidate_at: i + 1, ..lv })?;
    }
    records::remove(s, &keys::candidate_at(last))?;
    typed::put(s, &keys::validator_auth(account), &ValidatorAuth { candidate_at: 0, ..va })?;
    // Rule version 12's fence cursor stays as it is: its chunk starts at
    // the smaller of it and the list's length (`entries::fence_step`).
    typed::put(s, &keys::roster_scan(), &RosterScan { candidates: last, next: sc.next.min(last), ..sc })
}

/// Whether `account` is an address account: its first 12 bytes zero and
/// no Principal record.
pub fn is_address_account<V: StateView + ?Sized>(view: &V, account: &B32) -> Result<bool, ExecError> {
    Ok(account[..12] == [0; 12] && !records::exists(view, &keys::principal(account))?)
}

fn address_of(account: &B32) -> [u8; 20] {
    account[12..].try_into().expect("20 bytes")
}

/// The account `account` reads as (7.2, 8.1): an address account whose
/// wallet is bound reads as its principal. Under native membership
/// (`through_bindings` false) it reads as itself, whatever its wallet's
/// binding (1.14).
pub fn effective<V: StateView + ?Sized>(view: &V, account: &B32, through_bindings: bool) -> Result<B32, ExecError> {
    if through_bindings && is_address_account(view, account)? {
        if let Some(b) = crate::bindings::binding_of(view, &address_of(account))? {
            return Ok(b.principal_id);
        }
    }
    Ok(*account)
}

/// The wallets an account weighs and groups by: a principal's bound
/// wallets, or an address account's one wallet.
pub fn wallets<V: StateView + ?Sized>(view: &V, account: &B32) -> Result<Vec<[u8; 20]>, ExecError> {
    if is_address_account(view, account)? {
        return Ok(vec![address_of(account)]);
    }
    crate::bindings::bound_wallets(view, account)
}

/// An account's list walked: its NAMED keys, ascending by keyId, with
/// their KeyAuth, and how many entries it holds that are not NAMED.
fn listed_keys<V: StateView + ?Sized>(
    view: &V,
    account: &B32,
    listed: u8,
) -> Result<(Vec<(B32, KeyAuth)>, u64), ExecError> {
    let mut keys = Vec::new();
    let mut dropped = 0u64;
    for j in 0..listed {
        let kid =
            typed::get_present::<KeyAuthAt, _>(view, &keys::key_auth_at(account, j), "a key list with a gap")?.key_id;
        let rec = typed::get_present::<KeyAuth, _>(view, &keys::key_auth(&kid), "a listed key with no KeyAuth")?;
        if rec.status == KeyAuth::NAMED {
            keys.push((kid, rec));
        } else {
            dropped += 1;
        }
    }
    keys.sort_by_key(|a| a.0);
    Ok((keys, dropped))
}

/// An account's seats (8.1 step 2): the entries it can keep, its NAMED
/// keys, at most one a unit of weight, a unit `max(minVoteWeight, 1)`,
/// since a kept slice is at least that and the slices sum to the weight.
pub fn seats(keys: u8, weight: u64, min_vote_weight: u64) -> u64 {
    u64::from(keys).min(weight / min_vote_weight.max(1))
}

/// A live candidate as the admission ranks it: its account, weight and
/// NAMED keys.
type Live = (B32, u64, u8);

/// 8.1 step 2's admission over the live candidates `live`, by descending
/// weight: first each account day D - 1's roster carried gets back as
/// many seats as its entries there (`carried`), its seats allowing; then
/// the seats left go to the rest, the first that would pass
/// `maxRosterKeys` ending it. An account `excluded_until` gives D or later
/// is passed over, each read once as the admission first reaches it.
/// Returns each admitted account's seats and how many accounts it reached.
fn admit(
    live: &[Live],
    carried: &std::collections::BTreeMap<B32, u64>,
    day: u32,
    rules: &chain_tx::rules::Rules,
    excluded_until: &mut dyn FnMut(&B32) -> Result<u32, ExecError>,
) -> Result<(std::collections::BTreeMap<B32, u64>, u64), ExecError> {
    let max = u64::from(rules.max_roster_keys);
    let mut granted = std::collections::BTreeMap::new();
    let mut excluded = std::collections::BTreeSet::new();
    let (mut nkeys, mut reached) = (0u64, 0u64);
    for (a, w, k) in live {
        let Some(c) = carried.get(a) else { continue };
        reached += 1;
        if excluded_until(a)? >= day {
            excluded.insert(*a);
            continue;
        }
        let g = (*c).min(seats(*k, *w, rules.min_vote_weight));
        if g > 0 {
            granted.insert(*a, g);
            nkeys += g;
        }
    }
    if nkeys > max {
        return Err(ExecError::Invariant("the day before's entries pass maxRosterKeys"));
    }
    for (a, w, k) in live {
        if excluded.contains(a) {
            continue;
        }
        if !carried.contains_key(a) {
            reached += 1;
            if excluded_until(a)? >= day {
                continue;
            }
        }
        let more = seats(*k, *w, rules.min_vote_weight).saturating_sub(granted.get(a).copied().unwrap_or(0));
        if more == 0 {
            continue;
        }
        if nkeys + more > max {
            break;
        }
        *granted.entry(*a).or_default() += more;
        nkeys += more;
    }
    Ok((granted, reached))
}

/// `seats` of the NAMED keys `keys`, ascending by keyId: those of the
/// largest share, ties to ascending keyId, again ascending by keyId.
fn seated<T: Clone>(keys: &[(B32, T)], share: impl Fn(&T) -> u16, seats: u64) -> Vec<(B32, T)> {
    let mut order: Vec<usize> = (0..keys.len()).collect();
    order.sort_by(|x, y| share(&keys[*y].1).cmp(&share(&keys[*x].1)).then(keys[*x].0.cmp(&keys[*y].0)));
    order.truncate(usize::try_from(seats).unwrap_or(usize::MAX));
    order.sort_unstable();
    order.into_iter().map(|j| keys[j].clone()).collect()
}

/// What 8.1 step 3 reads of an admitted account's wallet's leaf, in the
/// wallet list of `Meta.tdhCycleCurrent`, the day execution reads: its
/// party and its weight on that day (`weight::address_weight`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// [L] An identity: its own party, at its stored weight.
    Identity,
    /// An address account before the first TDH day applies
    /// (`Meta.tdhCycleCurrent` 0): no wallet list, so its own party at its
    /// stored weight, the genesis file's.
    NoDay,
    /// An address account with no leaf on the day, its weight 0.
    NoLeaf,
    /// An address account whose leaf is of a cluster above 16 wallets, a
    /// cluster of its own (5.2): its party is its account, its weight its
    /// `walletTDH`.
    Alone(u64),
    /// An address account in cluster `cid`, the party, its weight the
    /// leaf's `identityTDH`.
    Cluster(B32, u64),
}

impl Place {
    /// The cap's party of `a` at this place: a cluster's cid, else `a`.
    pub fn party(self, a: &B32) -> B32 {
        match self {
            Place::Cluster(cid, _) => cid,
            _ => *a,
        }
    }
}

/// An address account's place, read once by each fix (8.1 step 3).
fn leaf_place<V: StateView + ?Sized>(view: &V, tdh: &dyn TdhInputs, a: &B32) -> Result<Place, ExecError> {
    let Some(day) = crate::tdh::current_day(view)? else { return Ok(Place::NoDay) };
    Ok(match tdh.leaf(&day, &address_of(a))? {
        None => Place::NoLeaf,
        Some(l) if crate::tdh::reads_alone(&l) => Place::Alone(l.wallet_tdh),
        Some(l) => Place::Cluster(l.cid, l.identity_tdh),
    })
}

/// 8.1 step 3's groups by cluster (the draft rules lines
/// 49523-49531, the spec review's H1): the leaf on the
/// day execution reads of every wallet the group table lists, each cid of
/// at most 16 wallets mapped to its group and flag (`cap::cid_groups`).
/// Before the first TDH day applies there is no list and no cid.
fn by_cid<V: StateView + ?Sized>(view: &V, tdh: &dyn TdhInputs, groups: &[Group]) -> Result<cap::CidGroups, ExecError> {
    let Some(day) = crate::tdh::current_day(view)? else { return Ok(Default::default()) };
    cap::cid_groups(groups, &mut |w| Ok(tdh.leaf(&day, w)?.filter(|l| !crate::tdh::reads_alone(l)).map(|l| l.cid)))
}

/// Section 8.1, step 3. Find the group of an admitted account. An
/// address account whose leaf has at most 16 wallets is in its cid's
/// group, if any (`by_cid`), so a wallet the table does not list, holding
/// a listed cluster's seat, counts in that cluster's group. An address
/// account with a leaf above 16 wallets or no leaf, or before the first
/// TDH day, goes by its own wallet, and [L] an identity by its wallets
/// (`cap::account_group`).
///
/// Assumption (the draft rules lines 49525-49531 and
/// 49544-49546): before the first TDH day applies, `Meta.tdhCycleCurrent`
/// 0, the fix holds no wallet list, so no leaf and no cid: an address
/// account goes by its own wallet, at its stored weight, the genesis
/// file's. So a genesis-seated wallet the table does not list, of a
/// cluster with a listed wallet, counts outside that group until the
/// first TDH day applies. The text says the same: the group by cid reads
/// leaves on that day, and with none the account goes by its own wallet.
/// It matters only for fixes in a gap after genesis, before that day.
pub fn group_of(
    place: Place,
    wallets: &[[u8; 20]],
    cids: &cap::CidGroups,
    groups: &[Group],
) -> Option<(usize, cap::Flag)> {
    match place {
        Place::Cluster(cid, _) => cids.get(&cid).copied(),
        // The Assumption above: no list before the first TDH day.
        Place::NoDay => cap::account_group(wallets, groups),
        Place::Alone(_) | Place::NoLeaf | Place::Identity => cap::account_group(wallets, groups),
    }
}

/// An admitted account as 8.1 step 3 reads it: its stored weight, its
/// CandidateAt `authorizedMs`, and its place (`leaf_place`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatIn {
    pub account: B32,
    pub weight: u64,
    pub authorized_ms: u64,
    pub place: Place,
}

/// Section 8.1, step 3. Calculate identity weight for `admitted` before
/// processing groups and parties (P61 decisions, row 31).
/// 1. The day's min (lines 49537-49544): each address account counts the
///    smaller of its stored weight and its 8.1 weight on the day execution
///    reads, from the leaf the fix reads for its party: the `identityTDH`
///    of a leaf of at most 16 wallets, the `walletTDH` of a leaf above 16,
///    0 with no leaf. So a weight the scan has not reached never counts
///    more than the day gives, when a cluster splits, grows past 16
///    wallets or loses a wallet.
/// 2. Before any wallet list (lines 49544-49546): before the first
///    TDH day applies, `Meta.tdhCycleCurrent` 0, the fix holds no wallet list
///    and counts the stored weights, the genesis file's.
/// 3. The seat (lines 49546-49550 and 49563-49575): the address
///    accounts whose leaves of at most 16 wallets share a cid count one, the
///    cluster's seat, at its count from 1; every other account of the cid
///    counts 0. In rule version 1 the seat is the greatest `authorizedMs` (the
///    latest applied authorization), ties to the ascending account
///    (`cid_seats`); from rule version 2 on, under either currency, the
///    greatest AuthSource (`refBlockNumber`, `authVersion`) first
///    (`cid_seats_by`).
/// 4. Left out (lines 49550-49553): an account whose count is 0, a
///    non-seat or one with no leaf, is left out of this roster before the
///    slices, as weight 0 is: its AccountKeys and leaf are read, its keys
///    are not, and the slices charge nothing for them.
/// 5. The sum (lines 49600-49602): every count is at most the fix
///    day's 8.1 weight, and tdh-v1.4 makes no leaf above 16 wallets (5.2), so
///    the roster's counted weights add up to at most that day's TDH. [L] An
///    identity keeps its stored weight, its 5.5 cap.
///
/// Returns, by account, the weight each account step 3 keeps counts, none
/// of them 0.
///
/// Assumption (the draft rules lines 49553-49561, vector
/// `seats`): the seat is taken after admission, among the admitted
/// accounts. Step 2 ranks each authorized wallet of a cid at its stored
/// weight, I, so at `maxRosterKeys` a cluster's other wallets take
/// admission seats they then do not use, crowding a lighter account out
/// and leaving the roster short by their seats; only a holder signing each
/// wallet's authorization with keys of its own can do that (and under
/// rule version 2 anyone holding another wallet's older grant, sent as a
/// kind 2). A lapsed account (step 1) or an excluded one (step 2) is not
/// admitted, so the cluster's next admitted account takes the seat.
///
/// A seat that moves to another wallet is on its first roster day there, in F
/// (lines 49561-49563), by step 5's first-day rule: the day
/// before's roster does not carry the new seat's account.
///
/// Rule version 1 (lines 49563-49565): the
/// seat follows `authorizedMs`, which in rule version 1 only the wallet's own
/// signed authorization sets, and which the fix reads already (`cid_seats`).
/// From rule version 2 on, under either currency, the seat is the greatest
/// AuthSource (`refBlockNumber`, `authVersion`), P53 5.3's order across a
/// cluster's wallets, then the greatest `authorizedMs`, then the ascending
/// account, the fix reading AuthSource only for a cid with two or more
/// admitted address accounts, each at `WORK_FIX_SEAT` (the reference lines
/// 49564-49596, the work row at line 49781, vector `grantJoin`'s seatOrder,
/// seatRefs and seatAfterSwitch; `cid_seats_by`, `seat_key`). Rule version 2's
/// AUTH kinds 2 and 3 let others set `authorizedMs`, and one set before the
/// switch stays after it, so the order is a fix rule, not a join rule: it
/// holds on $6529 too, never gated on the join rules' $fake6529.
pub fn cid_seats(admitted: &[SeatIn]) -> std::collections::BTreeMap<B32, u64> {
    match seats_with::<core::convert::Infallible>(admitted, None, None) {
        Ok(m) => m,
        Err(e) => match e {},
    }
}

/// A seat order's read of an admitted account's key part, its AuthSource
/// (`refBlockNumber`, `authVersion`) (`cid_seats_by`, `seat_key`).
pub type SourceOf<'a> = ReadOf<'a, ExecError>;

/// `SourceOf` under any error (`seats_with`).
type ReadOf<'a, E> = &'a mut dyn FnMut(&B32) -> Result<(u64, u64), E>;

/// A cid's seat key from rule version 2 on: the read, the greatest
/// `authorizedMs`, then the lower account.
type SeatKey = ((u64, u64), u64, core::cmp::Reverse<B32>);

/// `cid_seats` with rule version 2's order when `source_of` is given (the
/// fix at a rule version of 2 or more): a cid of two or more admitted
/// address accounts seats the greatest `source_of(account)`, its
/// AuthSource (`refBlockNumber`, `authVersion`), then the greatest
/// `authorizedMs`, then the ascending account. `source_of` is called once
/// for each account of such a cid and for no other, so its calls are the
/// fix's AuthSource reads (the reference lines 49579-49580), each at
/// the work row's WORK_FIX_SEAT (line 49781).
pub fn cid_seats_by(
    admitted: &[SeatIn],
    source_of: Option<SourceOf<'_>>,
) -> Result<std::collections::BTreeMap<B32, u64>, ExecError> {
    seats_with(admitted, source_of, None)
}

/// What the fix reads of an admitted address account's identity from rule
/// version 12 (P61 "Identity validator seat: rule version 12", 8.1 step 3):
/// the identity its wallet is bound to at the fix, whether that identity
/// has an AccountPolicy record, and with one the account its ValidatorSeat
/// names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeatIdentity {
    /// The identity the account's wallet is bound to, `None` unbound.
    pub bound: Option<B32>,
    /// That identity has an AccountPolicy record.
    pub policy: bool,
    /// With a policy, the account its ValidatorSeat names, if any.
    pub named: Option<B32>,
    /// The binding is newer than the TDH day the fix reads: its
    /// `boundCycle` at or above `Meta.tdhCycleCurrent`, so the wallet joined
    /// after that list's snapshot.
    pub fresh: bool,
    /// The account's wallet is fenced at the fix's time (`wallet::Fence`):
    /// its own key is out of its rules, so it never seats. Read from its
    /// CandidateAt entry, so no read of its own; it still counts as bound
    /// to its identity.
    pub fenced: bool,
    /// Its identity holds this one wallet alone (`Principal.wallets` 1), read
    /// only where the single-wallet default can apply: a policy, no
    /// ValidatorSeat record, and the fence's cursor done.
    pub single: bool,
}

/// A seat rule's read of an admitted account's identity (`cid_seats_named`).
pub type IdentityOf<'a> = IdOf<'a, ExecError>;

/// `IdentityOf` under any error (`seats_with`).
type IdOf<'a, E> = &'a mut dyn FnMut(&B32) -> Result<SeatIdentity, E>;

/// Rule version 12's reads for `seats_with`: each admitted account's
/// identity (`IdOf`) and whether it is fenced at the fix's time.
type Named<'a, E> = (IdOf<'a, E>, &'a dyn Fn(&B32) -> bool);

/// The fix's read of admitted address account `account`'s identity
/// (`SeatIdentity`): its wallet's AddressBinding, then its identity's
/// AccountPolicy (for its existence), then with one its ValidatorSeat, and
/// with none named and `defaults` (the single-wallet default can apply)
/// its identity's Principal for the wallet count, each a read at
/// WORK_FIX_SEAT_IDENTITY, counted in `reads`. `day` is
/// `Meta.tdhCycleCurrent`, the TDH day whose list the fix reads: a binding
/// whose `boundCycle` is at or above it is `fresh`.
pub fn seat_identity<V: StateView + ?Sized>(
    view: &V,
    account: &B32,
    day: u32,
    defaults: bool,
    reads: &mut u64,
) -> Result<SeatIdentity, ExecError> {
    *reads += 1;
    let Some(b) = crate::bindings::binding_of(view, &address_of(account))? else {
        return Ok(SeatIdentity::default());
    };
    let (p, fresh) = (b.principal_id, b.bound_cycle >= day);
    *reads += 1;
    if !records::exists(view, &keys::account_policy(&p))? {
        return Ok(SeatIdentity { bound: Some(p), policy: false, named: None, fresh, fenced: false, single: false });
    }
    *reads += 1;
    let named = crate::validator_seat::of(view, &p)?.map(|v| v.account);
    // The single-wallet default's one more read, its identity's wallet
    // count, only where the default can apply (`defaults`: the fence's
    // cursor done) and no seat is named.
    let single = match defaults && named.is_none() {
        true => {
            *reads += 1;
            crate::membership::principal(view, &p)?.wallets == 1
        }
        false => false,
    };
    Ok(SeatIdentity { bound: Some(p), policy: true, named, fresh, fenced: false, single })
}

/// Why rule version 12's seat leaves an admitted account of a cid out
/// (`cid_verdict`), the API's reasons for the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeatBlock {
    /// Its identity has a policy and names another account.
    NotNamed,
    /// Its identity has a policy and names no account.
    NoneNamed,
    /// The cid's admitted accounts are bound to two or more identities, one
    /// with a policy.
    TwoIdentities,
    /// In a cluster's cid, its wallet joined its identity after the TDH
    /// list's snapshot: it waits a TDH day.
    JoinedSinceTdh,
    /// In a cluster's cid, its wallet is bound to no identity: it left the
    /// identity whose TDH the leaf carries.
    UnboundStale,
    /// Its wallet's own key is out of its wallet's rules (fenced): no
    /// seat until it is a full member again.
    KeyFenced,
    /// Its leaf is of a cluster above 16 wallets: from rule version 12 no
    /// such leaf seats.
    ClusterTooLarge,
}

/// Rule version 12's verdict over one cid's admitted address accounts and
/// their identities (`cid_seats_named`'s rules 1 to 4, the one copy of
/// them that the fix and the API share).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CidVerdict {
    /// A policy decides the cid: `Some(the seat, or none)`, the seat the
    /// named account when it is among the cid's accounts with no reason of
    /// its own. `None` when no policy is in it and rule version 2's order
    /// runs over `order`.
    pub named: Option<Option<B32>>,
    /// With no policy, the accounts left for rule version 2's order.
    pub order: Vec<B32>,
    /// Each account and the reason it can't seat, if one: `None` for the
    /// named account and for every account rule version 2's order judges.
    pub blocks: Vec<(B32, Option<SeatBlock>)>,
}

/// Rule version 12's single-wallet default (P61 "Identity validator seat:
/// rule version 12"): whether an admitted account, as the fix reads it,
/// may seat as identity `p`'s default when `p` has a policy and no
/// ValidatorSeat record: `p` holds this one wallet alone (`single`), bound
/// to `p`, not since the TDH list's snapshot (`fresh`), and not fenced. A
/// second wallet of `p`, a stolen one included, ends the default until `p`
/// names its seat or the wallet leaves. The one copy of the predicate: the fix by
/// entries and by records (`cid_verdict`), the API's reason and the
/// identity read (`default_seat_of`) read it.
pub fn default_eligible(i: &SeatIdentity, p: &B32) -> bool {
    i.single && i.bound == Some(*p) && !i.fresh && !i.fenced
}

/// Rule version 12's verdict over cid `cid` (`CidVerdict`): its admitted
/// address accounts with their identities, as `seat_identity` reads them.
/// In a cluster's cid (not the wallet's own, `tdh::lone_cid`) a binding
/// newer than the list counts as none, and an account bound to no identity
/// never seats; then a cid bound to two or more identities, any with a
/// policy, seats none, and one bound to a single identity with a policy
/// seats only its named account when admitted. With no ValidatorSeat
/// record that identity seats its single-wallet default
/// (`default_eligible`): the one account bound to it that nothing holds
/// back, when exactly one is; with two or more, none.
pub fn cid_verdict(cid: &B32, xs: &[(B32, SeatIdentity)]) -> CidVerdict {
    use std::collections::BTreeSet;
    let lone = |a: &B32| *cid == crate::tdh::lone_cid(&address_of(a));
    let eff: Vec<SeatIdentity> =
        xs.iter().map(|(a, i)| if i.fresh && !lone(a) { SeatIdentity::default() } else { *i }).collect();
    let bound: BTreeSet<B32> = eff.iter().filter_map(|i| i.bound).collect();
    let policy = eff.iter().any(|i| i.policy);
    let named = match (policy, bound.len()) {
        (true, 1) => eff.iter().find_map(|i| i.named).or_else(|| {
            let p = *bound.first()?;
            let mut eligible = xs.iter().filter(|(_, raw)| default_eligible(raw, &p));
            let one = eligible.next()?;
            eligible.next().is_none().then_some(one.0)
        }),
        _ => None,
    };
    let blocks: Vec<(B32, Option<SeatBlock>)> = xs
        .iter()
        .map(|(a, raw)| {
            let why = if !lone(a) && raw.bound.is_none() {
                Some(SeatBlock::UnboundStale)
            } else if !lone(a) && raw.fresh {
                Some(SeatBlock::JoinedSinceTdh)
            } else if policy && bound.len() > 1 {
                Some(SeatBlock::TwoIdentities)
            } else if raw.fenced {
                // Before the name: naming a fenced account seats nothing.
                Some(SeatBlock::KeyFenced)
            } else if policy && named.is_none() {
                Some(SeatBlock::NoneNamed)
            } else if policy && named != Some(*a) {
                Some(SeatBlock::NotNamed)
            } else {
                None
            };
            (*a, why)
        })
        .collect();
    if policy {
        // The named account seats only when nothing holds it back itself:
        // in a cluster's cid it must be bound, and not since the list's
        // snapshot (rule 3), whatever its name says.
        let seat = named.filter(|n| blocks.iter().any(|(a, why)| a == n && why.is_none()));
        return CidVerdict { named: Some(seat), order: Vec::new(), blocks };
    }
    let order = xs
        .iter()
        .zip(&eff)
        .filter(|((a, raw), i)| (i.bound.is_some() || lone(a)) && !raw.fenced)
        .map(|((a, _), _)| *a)
        .collect();
    CidVerdict { named: None, order, blocks }
}

/// Rule version 12's reason for `account` (`SeatBlock`) and, with
/// JoinedSinceTdh, the TDH day that counts its binding, as the fix would
/// judge it now: its cid's verdict (`cid_verdict`) over the cid's accounts
/// on the candidate list that name keys, each read as the fix reads it
/// (`seat_identity`). The cid is its wallet's leaf in the list of
/// `Meta.tdhCycleCurrent` (`tdh`); with no list here, no leaf, or a leaf
/// above 16 wallets, it is judged as a wallet alone, so only its own
/// KeyFenced and its identity's NotNamed and NoneNamed can come out. (The fix seats none
/// for a leaf above 16 wallets, which no chain running the rule lists:
/// an identity holds at most 16 wallets.) A read for the API: the
/// fix itself judges the admitted accounts, which admission at
/// `maxRosterKeys` can narrow.
pub fn seat_reason<V: StateView + ?Sized>(
    view: &V,
    tdh: Option<&dyn TdhInputs>,
    account: &B32,
    at: SeatAt,
) -> Result<(Option<SeatBlock>, Option<u32>), ExecError> {
    let t_ms = at.fence_ms;
    let day = typed::get::<Meta, _>(view, &keys::meta())?.tdh_cycle_current;
    let mut reads = 0;
    let w = address_of(account);
    // Each account's fence at `t_ms`, from its wallet's record.
    let fenced = |wallet: &[u8; 20]| -> Result<bool, ExecError> { Ok(crate::wallet::fence_of(view, wallet)?.at(t_ms)) };
    let defaults = crate::consensus::entries::fence_cursor(view)?.is_none();
    let own = SeatIdentity { fenced: fenced(&w)?, ..seat_identity(view, account, day, defaults, &mut reads)? };
    let mut cid = crate::tdh::lone_cid(&w);
    let mut xs = vec![(*account, own)];
    // The list's day only with the lists to read it: with none the account
    // is judged alone, and nothing of the day is read.
    let lists = if tdh.is_some() { crate::tdh::current_day(view)? } else { None };
    if let (Some(tdh), Some(lists)) = (tdh, lists) {
        if let Some(leaf) = tdh.leaf(&lists, &w)? {
            // A leaf above 16 wallets seats none (`seats_with`).
            if crate::tdh::reads_alone(&leaf) {
                return Ok((Some(SeatBlock::ClusterTooLarge), None));
            }
            cid = leaf.cid;
            for other in crate::tdh::cluster_of(tdh, &lists, &leaf)? {
                let a = chain_tx::hash::address_word(&other.wallet);
                if a == *account {
                    continue;
                }
                let vk = keys::validator_auth(&a);
                if !records::exists(view, &vk)? {
                    continue;
                }
                let va = typed::get::<ValidatorAuth, _>(view, &vk)?;
                if admits_at(view, &a, &va, at)? {
                    let id = seat_identity(view, &a, day, defaults, &mut reads)?;
                    xs.push((a, SeatIdentity { fenced: fenced(&other.wallet)?, ..id }));
                }
            }
        }
    }
    let why = cid_verdict(&cid, &xs).blocks.into_iter().find(|(a, _)| a == account).and_then(|(_, why)| why);
    let from = match why {
        Some(SeatBlock::JoinedSinceTdh) => {
            crate::bindings::binding_of(view, &w)?.map(|b| b.bound_cycle.saturating_add(1))
        }
        _ => None,
    };
    Ok((why, from))
}

/// Whether the fix at `at` would take admitted account `a` (its
/// ValidatorAuth `va`) as a candidate, for the API (`seat_reason`,
/// `default_seat_of`): listed, naming keys, with weight, its lease running
/// at the fix's lease time and not excluded from the roster day.
/// Admission's `maxRosterKeys` stays unread here.
pub fn admits_at<V: StateView + ?Sized>(view: &V, a: &B32, va: &ValidatorAuth, at: SeatAt) -> Result<bool, ExecError> {
    Ok(va.keys > 0
        && va.candidate_at != 0
        && va.weight > 0
        && !super::lapse::ended(va.authorized_ms, va.last_vote_ms, at.lease_at_ms, at.lease_ms)
        && crate::settle::incident(view, a)?.excluded_until_day < at.roster_day)
}

/// Rule version 12's single-wallet default of identity `p` as the API
/// reads it (`data.seatDefault`), by the fix's own predicate
/// (`seat_identity`, `default_eligible`): `p` with a policy, no
/// ValidatorSeat record and one wallet alone, whose account the fix at `at`
/// would take (`admits_at`), not fresh and not fenced at `at.fence_ms`,
/// and whose cid's verdict gives it no block (`seat_reason`), so the
/// default is never promised where the fix seats none: a cid also holding
/// another identity's admitted account (TwoIdentities), or a leaf of a
/// cluster above 16 wallets. Else `None`, and `None` while the fence's
/// cursor runs, as the fix gives no default then. With no lists (`tdh`
/// `None`) the wallet is judged alone, as `seat_reason` judges it.
pub fn default_seat_of<V: StateView + ?Sized>(
    view: &V,
    tdh: Option<&dyn TdhInputs>,
    p: &B32,
    at: SeatAt,
) -> Result<Option<B32>, ExecError> {
    if crate::consensus::entries::fence_cursor(view)?.is_some() {
        return Ok(None);
    }
    let [w] = crate::bindings::bound_wallets(view, p)?[..] else { return Ok(None) };
    let a = chain_tx::hash::address_word(&w);
    let vk = keys::validator_auth(&a);
    if !records::exists(view, &vk)? || !admits_at(view, &a, &typed::get::<ValidatorAuth, _>(view, &vk)?, at)? {
        return Ok(None);
    }
    let day = typed::get::<Meta, _>(view, &keys::meta())?.tdh_cycle_current;
    let id = SeatIdentity {
        fenced: crate::wallet::fence_of(view, &w)?.at(at.fence_ms),
        ..seat_identity(view, &a, day, true, &mut 0)?
    };
    if !(id.policy && id.named.is_none() && default_eligible(&id, p)) {
        return Ok(None);
    }
    Ok(seat_reason(view, tdh, &a, at)?.0.is_none().then_some(a))
}

/// The day whose roster fix the API judges on day `day` (`seat_reason`,
/// `default_seat_of`): `day` until that day's fix has made the next day's
/// Roster record, then the next day, so a read after the fix judges the
/// fix still to come, never one already made.
pub fn next_fix_day<V: StateView + ?Sized>(view: &V, day: u32) -> Result<u32, ExecError> {
    let next = day.saturating_add(1);
    Ok(if records::exists(view, &keys::roster(next))? { next } else { day })
}

/// When `seat_reason` judges: the fence's time (`wallet::Fence::at`), the
/// fix's lease time and `leaseMs` (8.1 step 1), and the roster day the
/// fix makes, whose exclusions it reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatAt {
    pub fence_ms: u64,
    pub lease_at_ms: u64,
    pub lease_ms: u64,
    pub roster_day: u32,
}

/// `cid_seats_by` with rule version 12's seat (P61 "Identity validator
/// seat: rule version 12", 8.1 step 3), for each cid, one admitted account
/// included, reading each admitted account's identity once
/// (`identity_of`), in this order:
/// 1. Its admitted accounts bound to two or more identities, any of them
///    with a policy: no seat.
/// 2. Bound to one identity p, with a policy (beside unbound accounts):
///    only the account ValidatorSeat[p] names seats, when it is admitted;
///    with none named, or it not admitted, no seat: the seat fails
///    closed, to the named account only.
/// 3. An admitted account whose leaf is of a cluster of two or more
///    wallets (its cid not its wallet's own, `tdh::lone_cid`) and whose
///    wallet is bound to no identity at the fix never seats: it left the
///    identity whose TDH the leaf carries. Nor does one whose binding is
///    fresh (`SeatIdentity::fresh`): it joined after the list's snapshot,
///    so the leaf's cluster is not its identity's; and it counts for no
///    identity in rules 1 and 2. In a wallet's own cid both count as
///    read.
/// 4. Otherwise, no policy anywhere: rule version 2's order over the rest,
///    `source_of` read for each when two or more remain.
///
/// A leaf of a cluster above 16 wallets (`Place::Alone`) seats none: its
/// cluster's identities are not read, so the seat fails closed.
///
/// `fenced` says which admitted address accounts are fenced at the fix's
/// time, from their entries (`wallet::Fence`): such an account never
/// seats, a wallet alone before the first TDH day included, and it still
/// counts as bound in rules 1 and 2.
pub fn cid_seats_named(
    admitted: &[SeatIn],
    source_of: SourceOf<'_>,
    identity_of: IdentityOf<'_>,
    fenced: &dyn Fn(&B32) -> bool,
) -> Result<std::collections::BTreeMap<B32, u64>, ExecError> {
    seats_with(admitted, Some(source_of), Some((identity_of, fenced)))
}

/// The seat's key part of an admitted account (8.1 step 3, the network
/// draft B lines 49567-49569 and 50303-50307): its AuthSource
/// (`refBlockNumber`, `authVersion`), or (2^64 - 1, 0) with no record, a
/// kind 1 under rule version 1, which ranks above every block. One read,
/// AuthSource's alone: the account is admitted, so it has its
/// ValidatorAuth, and the absent record reads CHAIN without reading it
/// (the reference's `auth_ref`, `AuthSource::seat_ref`).
pub fn seat_key<V: StateView + ?Sized>(view: &V, account: &B32) -> Result<(u64, u64), ExecError> {
    AuthSource::seat_ref(view, account)
}

/// The seats, rule version 1's order with no `source_of`, rule version
/// 2's with one (`cid_seats_by`), and rule version 12's with
/// `identity_of` too (`cid_seats_named`).
fn seats_with<E>(
    admitted: &[SeatIn],
    mut source_of: Option<ReadOf<'_, E>>,
    mut identity_of: Option<Named<'_, E>>,
) -> Result<std::collections::BTreeMap<B32, u64>, E> {
    let mut out = std::collections::BTreeMap::new();
    let mut cids: std::collections::BTreeMap<B32, Vec<&SeatIn>> = std::collections::BTreeMap::new();
    for x in admitted {
        let cid = match x.place {
            Place::Identity => {
                out.insert(x.account, x.weight);
                continue;
            }
            Place::NoDay => {
                // From rule version 12 a fenced wallet seats none, alone too.
                if !identity_of.as_ref().is_some_and(|(_, fenced)| fenced(&x.account)) {
                    out.insert(x.account, x.weight);
                }
                continue;
            }
            Place::NoLeaf => {
                out.insert(x.account, 0);
                continue;
            }
            Place::Alone(own) => {
                // From rule version 12 (`identity_of`) a leaf of a cluster
                // above 16 wallets seats none: its cluster's identities are
                // not read, so the seat fails closed (the reference, the
                // seat at the roster fix). tdh-v1.4 makes no such leaf, but
                // no chain rule caps a leaf's walletCount below 255 (5.2), so
                // a debug build takes this path as a release build does.
                if identity_of.is_none() {
                    out.insert(x.account, x.weight.min(own));
                }
                continue;
            }
            Place::Cluster(cid, _) => cid,
        };
        cids.entry(cid).or_default().push(x);
    }
    for (cid, mut xs) in cids {
        // Rule version 12: a cluster under a policy seats its named account
        // alone, and a stale unbound wallet of a cluster never seats.
        if let Some((ident, fenced)) = identity_of.as_mut() {
            let mut ids = Vec::with_capacity(xs.len());
            for x in &xs {
                let id = (*ident)(&x.account)?;
                ids.push((x.account, SeatIdentity { fenced: (*fenced)(&x.account), ..id }));
            }
            let verdict = cid_verdict(&cid, &ids);
            if let Some(seat) = verdict.named {
                if let Some(SeatIn { account, weight, place: Place::Cluster(_, identity), .. }) =
                    seat.and_then(|n| xs.iter().copied().find(|x| x.account == n))
                {
                    out.insert(*account, (*weight).min(*identity));
                }
                continue;
            }
            xs.retain(|x| verdict.order.contains(&x.account));
        }
        let seat = match source_of.as_mut() {
            Some(read) if xs.len() > 1 => {
                let mut best: Option<(SeatKey, &SeatIn)> = None;
                for x in &xs {
                    let key = ((*read)(&x.account)?, x.authorized_ms, core::cmp::Reverse(x.account));
                    if best.as_ref().is_none_or(|(k, _)| key > *k) {
                        best = Some((key, *x));
                    }
                }
                best.map(|(_, x)| x)
            }
            _ => xs.iter().copied().max_by_key(|x| (x.authorized_ms, core::cmp::Reverse(x.account))),
        };
        if let Some(SeatIn { account, weight, place: Place::Cluster(_, identity), .. }) = seat {
            out.insert(*account, (*weight).min(*identity));
        }
    }
    out.retain(|_, w| *w > 0);
    Ok(out)
}

/// Whether the fix at `slot` orders a cid's seat by AuthSource first
/// (the reference lines 49566-49569): from rule version 2 on, under
/// either currency. A fix rule, not a join rule, so the join rules' gate
/// on $fake6529 is not here.
fn seat_by_source(sched: &chain_tx::schedule::Schedule, slot: u64) -> Result<bool, ExecError> {
    let rules = sched.rules_at(slot).ok_or(ExecError::Invariant("a slot past the rule schedule"))?;
    Ok(rules.version >= chain_tx::rules::JOIN_RULE_VERSION)
}

/// Whether the fix at `slot` takes rule version 12's seat
/// (`cid_seats_named`): the rule set in force at the fix's slot runs the
/// validator seat (`Rules::validator_seat`). No rule set before it reads
/// an identity for the seat, so its fixes, work and reads stay.
pub fn seat_named(sched: &chain_tx::schedule::Schedule, slot: u64) -> Result<bool, ExecError> {
    let rules = sched.rules_at(slot).ok_or(ExecError::Invariant("a slot past the rule schedule"))?;
    Ok(rules.validator_seat())
}

/// An admitted account's fence at the fix's time `fix_ms` (rule version
/// 12's fence, `wallet::Fence`). An address account's entry at or above the
/// activation's cursor carries it (`entry`, no read); one below it, which
/// the cursor hasn't reached, is read from the wallet's record, counted in
/// `reads`: at most one an admitted account, and only while the cursor
/// runs. The fix by records (`entry` none) reads the record always and
/// counts as the fix by entries does. An identity has no fence.
fn fence_at_fix<V: StateView + ?Sized>(
    view: &V,
    a: &B32,
    entry: Option<&CandidateAt>,
    below: bool,
    fix_ms: u64,
    reads: &mut u64,
) -> Result<bool, ExecError> {
    if entry.is_some_and(|e| e.flags & CandidateAt::ADDRESS == 0) {
        return Ok(false);
    }
    if below {
        *reads += 1;
    }
    let f = match entry {
        Some(e) if !below => e.fence(),
        _ => crate::wallet::fence_of(view, &address_of(a))?,
    };
    Ok(f.at(fix_ms))
}

/// What a gap block's fixes read, read once and held for the block's later
/// fixes (8.1, "A gap block's later fixes"): the candidate list's entries,
/// each admitted account's AccountKeys and each address account's place
/// (`leaf_place`: its cap party and its weight on the day). Slot
/// processing writes none of them: a gap has no AUTH, no scan, no TDH
/// apply and no Incident change, epoch processing writes FFG's records,
/// the switch step section 7's, and a fix writes Roster records,
/// FaultDay deletions and LapseSweep but removes no entry (draft C: the
/// lapse sweep, system work, does). So the reads hold only within one
/// block's slot processing (`slot::Later::MEMORY`), and a fix with fresh
/// reads is the full fix. Rule version 12's seat reads (an admitted
/// address account's AddressBinding, its identity's AccountPolicy and
/// ValidatorSeat, `seat_identity`) are not held here: each fix reads them
/// through the state and charges them, as it does AuthSource.
#[derive(Clone, Debug, Default)]
pub struct Reads {
    /// The candidate list's entries, CandidateAt[i] at i.
    entries: Option<Vec<CandidateAt>>,
    keys: std::collections::HashMap<B32, AccountKeys>,
    party: std::collections::HashMap<B32, Place>,
    /// The group table a fix passed and its listed wallets' cids and
    /// groups (`cap::cid_groups`), read again for another table.
    groups: Option<(Vec<Group>, cap::CidGroups)>,
}

impl Reads {
    fn entries<V: StateView + ?Sized>(&mut self, view: &V) -> Result<&[CandidateAt], ExecError> {
        let n = scan(view)?.candidates;
        if self.entries.as_ref().is_none_or(|l| l.len() != n as usize) {
            let mut l = Vec::with_capacity(n as usize);
            for i in 0..n {
                l.push(typed::get_present::<CandidateAt, _>(
                    view,
                    &keys::candidate_at(i),
                    "a candidate list with a gap",
                )?);
            }
            self.entries = Some(l);
        }
        Ok(self.entries.as_deref().expect("read"))
    }

    fn account_keys<V: StateView + ?Sized>(&mut self, view: &V, a: &B32) -> Result<&AccountKeys, ExecError> {
        if !self.keys.contains_key(a) {
            let k = typed::get_present::<AccountKeys, _>(
                view,
                &keys::account_keys(a),
                "an admitted account with no AccountKeys",
            )?;
            self.keys.insert(*a, k);
        }
        Ok(&self.keys[a])
    }

    /// The groups of the cids the table `groups` lists wallets of, on the
    /// day execution reads (`by_cid`): held for that table, and read again
    /// when a fix passes another.
    fn groups<V: StateView + ?Sized>(
        &mut self,
        view: &V,
        tdh: &dyn TdhInputs,
        groups: &[Group],
    ) -> Result<&cap::CidGroups, ExecError> {
        if self.groups.as_ref().is_none_or(|(table, _)| table.as_slice() != groups) {
            self.groups = Some((groups.to_vec(), by_cid(view, tdh, groups)?));
        }
        Ok(&self.groups.as_ref().expect("read").1)
    }

    /// An address account's place (`leaf_place`): its wallet's leaf on the
    /// day execution reads, its cap party and its weight on that day.
    fn party<V: StateView + ?Sized>(&mut self, view: &V, tdh: &dyn TdhInputs, a: &B32) -> Result<Place, ExecError> {
        if !self.party.contains_key(a) {
            self.party.insert(*a, leaf_place(view, tdh, a)?);
        }
        Ok(self.party[a])
    }
}

/// A fixed roster: its day, its record, its list, ascending by keyId,
/// which the node keeps beside the state while the record exists, the days
/// whose Roster records the retention deleted, and the fix's work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fixed {
    pub day: u32,
    pub record: Roster,
    pub entries: Vec<RosterEntry>,
    pub dropped: Vec<u32>,
    /// The fix's work at 8.1's prices for the rule set in force
    /// (`prices::Prices`), a performance statement outside every budget:
    /// the fix by entries' rows, the exact shortcut's (`fix_settled`), or
    /// the fix by records' (`fix_by_records`). No state, budget or root
    /// reads it.
    pub work: u64,
    /// The AuthSource records the seat's order read (8.1 step 3): from
    /// rule version 2 on, one for each admitted address account of a cid
    /// with two or more, each priced in `work` at WORK_FIX_SEAT (the
    /// vectors' `seatSourcesRead`). 0 under rule version 1, and for the
    /// exact shortcut, which reads none.
    pub seat_reads: u64,
    /// The identity records rule version 12's seat read (8.1 step 3,
    /// `seat_identity`): each admitted address account's AddressBinding,
    /// its identity's AccountPolicy, and with one its ValidatorSeat, each
    /// priced in `work` at WORK_FIX_SEAT_IDENTITY; and, while rule version
    /// 12's fence cursor runs, each admitted address account's wallet
    /// record below it (`fence_at_fix`), at the same price. 0 before rule
    /// version 12, and for the exact shortcut, which reads none.
    pub identity_reads: u64,
    /// Whether the exact shortcut made it (`fix_settled`).
    pub settled: bool,
}

/// Which fix: of day `day` at slot `slot`, its leases run against
/// `lease_ms`, and whether it is the anchor's fix of the activation day,
/// which starts the retention at that day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixAt {
    pub day: u32,
    pub slot: u64,
    /// The lease time (8.1 step 1): the slot time of the last block before
    /// the fix, the parent of the block that runs it, so a gap freezes
    /// every lease. A fix run with no block behind it, the anchor's or a
    /// vector's, gives its own slot's time.
    pub lease_ms: u64,
    pub anchor: bool,
}

impl FixAt {
    /// The fix of `day` at `slot` with no block behind it, a vector's or a
    /// bench's: its leases run against its own slot's time.
    pub fn alone(sched: &chain_tx::schedule::Schedule, day: u32, slot: u64) -> Result<FixAt, ExecError> {
        let lease_ms = sched.slot_start_ms(slot).ok_or(ExecError::Invariant("a slot past the rule schedule"))?;
        Ok(FixAt { day, slot, lease_ms, anchor: false })
    }
}

/// The fix of `at.day` at `at.slot` (above), with `groups` the rule
/// version's designated groups (`cap::groups_v1` on a chain) and `tdh` the
/// TDH lists, whose wallet list of `Meta.tdhCycleCurrent` gives an address
/// account's party (step 3). Writes the Roster record, LapseSweep and
/// RosterScan's `oldestRoster`.
pub fn fix(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    tdh: &dyn TdhInputs,
    at: FixAt,
    groups: &[Group],
) -> Result<Fixed, ExecError> {
    fix_with(s, cx, tdh, at, groups, &mut Reads::default())
}

/// The fix by entries (8.1, draft C): one CandidateAt entry a candidate,
/// one AccountKeys record an admitted account, the day before's list, each
/// admitted address account's leaf, and no other record but the KEPT
/// case's Roster record and the retention's; `fix_by_records` is its
/// oracle. Its reads of the entries, AccountKeys and parties come from
/// `reads` and join it: a gap block's later fixes read them from memory.
/// Each fix's work is the full fix's, whatever it reads from memory.
pub fn fix_with(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    tdh: &dyn TdhInputs,
    at: FixAt,
    groups: &[Group],
    reads: &mut Reads,
) -> Result<Fixed, ExecError> {
    let FixAt { day, slot, lease_ms, anchor } = at;
    let gap = || ExecError::Invariant("a slot past the rule schedule");
    let rules = cx.sched.rules_at(slot).ok_or_else(gap)?.clone();
    let prices = Prices::of(&rules).fix();
    let now = cx.sched.slot_start_ms(slot).ok_or_else(gap)?;
    let sc = scan(&*s)?;
    if u64::from(sc.candidates) > rules.max_candidates() {
        return Err(ExecError::Invariant("the candidate list passes maxCandidates"));
    }
    let mut work = 0u64;
    // The first-day rule (8.1): an account no entry of the day before's
    // roster carries is on its first roster day. The anchor's accounts are
    // not: day N0 has none before it, and they are active at T0. Each
    // carried account's entries there are the seats it gets back first.
    let (before, carried) = day_before(cx, day, anchor)?;
    if before.is_some() {
        work += prices.previous() * cx.rosters.len(day - 1).map(u64::from)?;
    }
    // 1. Candidates, from the list's last down, each entry read once. A
    // lapsed one, by the leaseMs in force at the lease time's slot, is
    // passed over and marked, and stays listed until the lapse sweep
    // removes it; a weight of 0 or a BOUND address account is left out.
    let lease_for = lapse::lease_ms_at(cx.sched, lease_ms)?;
    let mut live: Vec<(B32, CandidateAt)> = Vec::new();
    let mut lapsed = Vec::new();
    // Each admitted account's index, for the fence's cursor: rule version
    // 12's seat alone reads it.
    let seat = seat_named(cx.sched, slot)?;
    let mut index = std::collections::BTreeMap::new();
    for (i, e) in reads.entries(&*s)?.iter().enumerate().rev() {
        work += prices.candidate();
        if lapse::ended(e.authorized_ms, e.last_vote_ms, lease_ms, lease_for) {
            lapsed.push(i as u32);
            continue;
        }
        // Under native membership nothing sets BOUND (1.14); read so too.
        if e.weight == 0 || (rules.reads_through_bindings() && e.flags & CandidateAt::BOUND != 0) {
            continue;
        }
        if seat {
            index.insert(e.account, i as u32);
        }
        live.push((e.account, e.clone()));
    }
    // LapseBits through the state, never `reads`: an earlier fix of the
    // block may have rewritten them.
    work += Prices::of(&rules).fix_chunk() * lapse::mark(s, &lapsed, lease_ms, &rules)?;
    // 2. Admission, by seats, each entry's `excludedUntilDay` its Incident's.
    live.sort_by(|x, y| y.1.weight.cmp(&x.1.weight).then(x.0.cmp(&y.0)));
    let ranked: Vec<Live> = live.iter().map(|(a, e)| (*a, e.weight, e.keys)).collect();
    let excluded: std::collections::BTreeMap<B32, u32> = live.iter().map(|(a, e)| (*a, e.excluded_until_day)).collect();
    let (granted, _) = admit(&ranked, &carried, day, &rules, &mut |a| Ok(excluded[a]))?;
    let admitted: Vec<(B32, CandidateAt)> = live.into_iter().filter(|(a, _)| granted.contains_key(a)).collect();
    // Each admitted account's AccountKeys, once (8.1 step 2's end), and
    // each admitted address account's leaf on the day execution reads.
    let mut held = std::collections::BTreeMap::new();
    let mut party = std::collections::BTreeMap::new();
    for (a, e) in &admitted {
        held.insert(*a, reads.account_keys(&*s, a)?.clone());
        work += prices.account();
        if e.flags & CandidateAt::ADDRESS != 0 {
            work += prices.party();
            party.insert(*a, reads.party(&*s, tdh, a)?);
        }
    }
    // 3. Before the groups and the parties, each address account at most
    // its weight on the day, one seat a cid (`cid_seats`): the others are
    // left out.
    let seats_in: Vec<SeatIn> = admitted
        .iter()
        .map(|(a, e)| SeatIn {
            account: *a,
            weight: e.weight,
            authorized_ms: e.authorized_ms,
            place: party.get(a).copied().unwrap_or(Place::Identity),
        })
        .collect();
    // From rule version 2 on, a cid of two or more seats by AuthSource's
    // (refBlockNumber, authVersion) first, each read at WORK_FIX_SEAT
    // (the reference lines 49564-49596 and the work row, line 49781).
    let (mut seat_reads, mut identity_reads, mut fence_reads) = (0u64, 0u64, 0u64);
    let counts = if seat {
        // Rule version 12: a cluster under a policy seats its named
        // account alone (`cid_seats_named`).
        let sv: &dyn StateView = &*s;
        // The fence at the fix's time, from each admitted entry at or above
        // the activation's cursor (no read), or from the wallet's record for
        // one the cursor hasn't reached (`fence_at_fix`).
        let fix_ms = cx.sched.slot_start_ms(slot).ok_or(ExecError::Invariant("a slot past the rule schedule"))?;
        let cursor = entries::fence_cursor(sv)?.unwrap_or(0);
        let mut fenced = std::collections::BTreeSet::new();
        for (a, e) in &admitted {
            let below = index.get(a).is_some_and(|i| *i < cursor);
            if fence_at_fix(sv, a, Some(e), below, fix_ms, &mut fence_reads)? {
                fenced.insert(*a);
            }
        }
        let mut source = |a: &B32| -> Result<(u64, u64), ExecError> {
            seat_reads += 1;
            seat_key(sv, a)
        };
        let day = typed::get::<Meta, _>(sv, &keys::meta())?.tdh_cycle_current;
        // The single-wallet default only once the fence's cursor is done:
        // on a day it isn't, the fix reads the fences instead.
        let defaults = cursor == 0;
        let mut identity = |a: &B32| seat_identity(sv, a, day, defaults, &mut identity_reads);
        cid_seats_named(&seats_in, &mut source, &mut identity, &|a| fenced.contains(a))?
    } else if seat_by_source(cx.sched, slot)? {
        let sv: &dyn StateView = &*s;
        let mut source = |a: &B32| -> Result<(u64, u64), ExecError> {
            seat_reads += 1;
            seat_key(sv, a)
        };
        cid_seats_by(&seats_in, Some(&mut source))?
    } else {
        cid_seats(&seats_in)
    };
    let identity_reads = identity_reads + fence_reads;
    work += prices.seat() * seat_reads + prices.seat_identity() * identity_reads;
    let admitted: Vec<(B32, CandidateAt)> = admitted
        .into_iter()
        .filter_map(|(a, e)| counts.get(&a).map(|w| (a, CandidateAt { weight: *w, ..e })))
        .collect();
    // The groups by cluster: every listed wallet's leaf, each fix (H1).
    let cids = reads.groups(&*s, tdh, groups)?.clone();
    work += prices.party() * cap::listed_wallets(groups);
    // The cap, each account in its cid's group or by its own wallets, else
    // in its party: an address account's wallet's cluster, by the cid of
    // its leaf on the day execution reads, else itself; an identity's
    // wallets from AccountKeys.
    let mut parties = Vec::with_capacity(admitted.len());
    for (a, e) in &admitted {
        let address = e.flags & CandidateAt::ADDRESS != 0;
        let wallets = if address { vec![address_of(a)] } else { held[a].wallets.clone() };
        parties.push((*a, e.weight, wallets));
    }
    let place = |a: &B32| party.get(a).copied().unwrap_or(Place::Identity);
    let party_of = |a: &B32| place(a).party(a);
    let group = |a: &B32, w: &[[u8; 20]]| group_of(place(a), w, &cids, groups);
    let (counted, inactive) =
        cap::cap_accounts_by(&parties, groups, rules.cap_bps, rules.cap_min_parties, &party_of, &group);
    // 4. Slices, and 5. the totals.
    let mut entries = Vec::new();
    let mut kept_by = Vec::new();
    for ((a, e), (_, _, wallets)) in admitted.iter().zip(&parties) {
        // AccountKeys lists the NAMED keys ascending by keyId, so the
        // account's seats go to its keys of the largest share, ties to the
        // earlier place, and its counted weight is sliced over them.
        let named: Vec<(B32, NamedKey)> =
            held[a].keys.iter().map(|k| (chain_tx::consensus::validator_key_id(&k.pubkey.0), *k)).collect();
        work += prices.key() * named.len() as u64;
        let keys = seated(&named, |k| k.share, granted[a]);
        let shares: Vec<u64> = keys.iter().map(|k| u64::from(k.1.share)).collect();
        let slices = cap::apportion(counted.get(a).copied().unwrap_or(0), &shares);
        let first = first_day(&before, a, wallets, e.last_vote_ms, now, &rules);
        let in_x = in_x(first, e.last_vote_ms, now, rules.active_window_ms);
        let mut kept = 0u64;
        for ((kid, k), w) in keys.iter().zip(slices) {
            if w > 0 && w >= rules.min_vote_weight {
                entries.push(RosterEntry {
                    key_id: *kid,
                    pubkey: k.pubkey.0,
                    account: *a,
                    weight: w,
                    first,
                    active: in_x,
                });
                kept += w;
            }
        }
        kept_by.push((kept, e.last_vote_ms, first));
    }
    finish(s, cx, day, anchor, &rules, entries, kept_by, inactive, now, work).map(|f| Fixed {
        seat_reads,
        identity_reads,
        ..f
    })
}

/// The day before's accounts and each one's entries there, `None` for the
/// anchor's fix.
type DayBefore = (Option<std::collections::BTreeSet<B32>>, std::collections::BTreeMap<B32, u64>);

fn day_before(cx: &Cx8<'_>, day: u32, anchor: bool) -> Result<DayBefore, ExecError> {
    let mut carried = std::collections::BTreeMap::new();
    if anchor {
        return Ok((None, carried));
    }
    let d = day.checked_sub(1).ok_or(ExecError::Invariant("a fix of day 0"))?;
    let mut set = std::collections::BTreeSet::new();
    for j in 0..cx.rosters.len(d)? {
        let a = cx.rosters.entry(d, j)?.account;
        set.insert(a);
        *carried.entry(a).or_default() += 1;
    }
    Ok((Some(set), carried))
}

/// 8.1's first-day rule for an admitted account: not first-day when the day
/// before's roster carries it (or for the anchor's); [L] an identity that
/// the day before's roster carries under one of its bound wallets' address
/// accounts, and that is active at the fix, continues that account, under a
/// rule set whose bindings follow the TDH day (`Rules::bound_validator_rules`:
/// identities, no native membership; under rule version 6 no principal
/// holds a ValidatorAuth, 1.14). Rule versions 1 to 5 and the switch
/// have no identity.
fn first_day(
    before: &Option<std::collections::BTreeSet<B32>>,
    a: &B32,
    wallets: &[[u8; 20]],
    last_vote_ms: u64,
    now: u64,
    rules: &chain_tx::rules::Rules,
) -> bool {
    match before {
        None => false,
        Some(b) if b.contains(a) => false,
        Some(b) if rules.bound_validator_rules() => {
            let carried = wallets.iter().any(|w| b.contains(&chain_tx::hash::address_word(w)));
            !(carried && active(last_vote_ms, now, rules.active_window_ms))
        }
        Some(_) => true,
    }
}

/// Steps 5 and 6 and the retention, the same for both fixes: the totals,
/// the KEPT case, the Roster record and the retention.
#[allow(clippy::too_many_arguments)]
fn finish(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    day: u32,
    anchor: bool,
    rules: &chain_tx::rules::Rules,
    mut entries: Vec<RosterEntry>,
    kept_by: Vec<(u64, u64, bool)>,
    inactive: bool,
    now: u64,
    work: u64,
) -> Result<Fixed, ExecError> {
    let t = totals(kept_by, now, rules.active_window_ms)?;
    entries.sort_by_key(|x| x.key_id);
    let (mut x, mut f) = (t.x, t.f);
    let mut flags = if inactive { Roster::CAP_INACTIVE } else { 0 };
    // 6. A fix that leaves no key keeps the roster in force.
    if entries.is_empty() {
        let before = day.checked_sub(1).ok_or(ExecError::Invariant("a kept roster before day 0"))?;
        let prev = typed::get_present::<Roster, _>(&*s, &keys::roster(before), "a kept roster with none before it")?;
        for j in 0..cx.rosters.len(before)? {
            entries.push(cx.rosters.entry(before, j)?);
        }
        // Its first-day and active flags, X, F and its CAP_INACTIVE bit
        // with it: an account first-day or active the day before stays so
        // on the kept day.
        (x, f) = (prev.x, prev.f);
        flags = (prev.flags & Roster::CAP_INACTIVE) | Roster::KEPT;
    }
    let record = put_roster(s, cx.bls, day, &entries, x, f, flags)?;
    let dropped = retention(s, day, anchor, rules)?;
    Ok(Fixed { day, record, entries, dropped, work, seat_reads: 0, identity_reads: 0, settled: false })
}

/// The fix by records (8.9's guards' oracle, the reference's
/// `fix_by_records`): the same fix reading each candidate's CandidateAt,
/// ValidatorAuth, Principal, AddressBinding and Incident, and each admitted
/// account's whole KeyAuthAt list and its KeyAuth records, as P61 read them
/// before 8.1's entries. Whenever 8.1's invariant holds its result and its
/// writes are `fix`'s; its work is at the oracle's rows.
pub fn fix_by_records(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    tdh: &dyn TdhInputs,
    at: FixAt,
    groups: &[Group],
) -> Result<Fixed, ExecError> {
    let FixAt { day, slot, lease_ms, anchor } = at;
    let gap = || ExecError::Invariant("a slot past the rule schedule");
    let rules = cx.sched.rules_at(slot).ok_or_else(gap)?.clone();
    let p = Prices::of(&rules);
    let now = cx.sched.slot_start_ms(slot).ok_or_else(gap)?;
    let mut work = 0u64;
    let (before, carried) = day_before(cx, day, anchor)?;
    if before.is_some() {
        work += p.fix().previous() * cx.rosters.len(day - 1).map(u64::from)?;
    }
    let lease_for = lapse::lease_ms_at(cx.sched, lease_ms)?;
    let mut live = Vec::new();
    let mut lapsed = Vec::new();
    // Each admitted account's index, for the fence's cursor: rule version
    // 12's seat alone reads it.
    let seat = seat_named(cx.sched, slot)?;
    let mut index = std::collections::BTreeMap::new();
    let mut i = scan(&*s)?.candidates;
    while i > 0 {
        i -= 1;
        let a =
            typed::get_present::<CandidateAt, _>(&*s, &keys::candidate_at(i), "a candidate list with a gap")?.account;
        let va = auth(&*s, &a)?;
        work += p.records().candidate();
        if lapse::ended(va.authorized_ms, va.last_vote_ms, lease_ms, lease_for) {
            lapsed.push(i);
            continue;
        }
        if va.weight == 0 || effective(&*s, &a, rules.reads_through_bindings())? != a {
            continue;
        }
        if seat {
            index.insert(a, i);
        }
        live.push((a, va));
    }
    work += p.fix_chunk() * lapse::mark(s, &lapsed, lease_ms, &rules)?;
    live.sort_by(|x, y| y.1.weight.cmp(&x.1.weight).then(x.0.cmp(&y.0)));
    let ranked: Vec<Live> = live.iter().map(|(a, va)| (*a, va.weight, va.keys)).collect();
    let view: &dyn StateView = &*s;
    let (granted, reached) =
        admit(&ranked, &carried, day, &rules, &mut |a| Ok(crate::settle::incident(view, a)?.excluded_until_day))?;
    work += p.records().incident() * reached;
    let admitted: Vec<(B32, ValidatorAuth)> = live.into_iter().filter(|(a, _)| granted.contains_key(a)).collect();
    let mut party = std::collections::BTreeMap::new();
    for (a, _) in &admitted {
        if is_address_account(&*s, a)? {
            work += p.fix().party();
            party.insert(*a, leaf_place(&*s, tdh, a)?);
        }
    }
    // 8.1 step 3, before the groups and the parties: each address account
    // at most its weight on the day, one seat a cid.
    let seats_in: Vec<SeatIn> = admitted
        .iter()
        .map(|(a, va)| SeatIn {
            account: *a,
            weight: va.weight,
            authorized_ms: va.authorized_ms,
            place: party.get(a).copied().unwrap_or(Place::Identity),
        })
        .collect();
    let (mut seat_reads, mut identity_reads, mut fence_reads) = (0u64, 0u64, 0u64);
    let counts = if seat {
        let sv: &dyn StateView = &*s;
        // The fence at the fix's time, from each admitted address account's
        // wallet record: the oracle's read of what the entries carry, its
        // reads counted as the fix by entries counts them, for an entry
        // below the activation's cursor.
        let fix_ms = cx.sched.slot_start_ms(slot).ok_or(ExecError::Invariant("a slot past the rule schedule"))?;
        let cursor = entries::fence_cursor(sv)?.unwrap_or(0);
        let mut fenced = std::collections::BTreeSet::new();
        for x in &seats_in {
            let below = index.get(&x.account).is_some_and(|i| *i < cursor);
            if !matches!(x.place, Place::Identity)
                && fence_at_fix(sv, &x.account, None, below, fix_ms, &mut fence_reads)?
            {
                fenced.insert(x.account);
            }
        }
        let mut source = |a: &B32| -> Result<(u64, u64), ExecError> {
            seat_reads += 1;
            seat_key(sv, a)
        };
        let day = typed::get::<Meta, _>(sv, &keys::meta())?.tdh_cycle_current;
        // The single-wallet default only once the fence's cursor is done:
        // on a day it isn't, the fix reads the fences instead.
        let defaults = cursor == 0;
        let mut identity = |a: &B32| seat_identity(sv, a, day, defaults, &mut identity_reads);
        cid_seats_named(&seats_in, &mut source, &mut identity, &|a| fenced.contains(a))?
    } else if seat_by_source(cx.sched, slot)? {
        let sv: &dyn StateView = &*s;
        let mut source = |a: &B32| -> Result<(u64, u64), ExecError> {
            seat_reads += 1;
            seat_key(sv, a)
        };
        cid_seats_by(&seats_in, Some(&mut source))?
    } else {
        cid_seats(&seats_in)
    };
    let identity_reads = identity_reads + fence_reads;
    work += p.fix().seat() * seat_reads + p.fix().seat_identity() * identity_reads;
    let admitted: Vec<(B32, ValidatorAuth)> = admitted
        .into_iter()
        .filter_map(|(a, va)| counts.get(&a).map(|w| (a, ValidatorAuth { weight: *w, ..va })))
        .collect();
    // The groups by cluster: every listed wallet's leaf (H1).
    let cids = by_cid(&*s, tdh, groups)?;
    work += p.fix().party() * cap::listed_wallets(groups);
    let mut parties = Vec::with_capacity(admitted.len());
    for (a, va) in &admitted {
        parties.push((*a, va.weight, wallets(&*s, a)?));
    }
    let place = |a: &B32| party.get(a).copied().unwrap_or(Place::Identity);
    let party_of = |a: &B32| place(a).party(a);
    let group = |a: &B32, w: &[[u8; 20]]| group_of(place(a), w, &cids, groups);
    let (counted, inactive) =
        cap::cap_accounts_by(&parties, groups, rules.cap_bps, rules.cap_min_parties, &party_of, &group);
    let mut entries = Vec::new();
    let mut kept_by = Vec::new();
    for ((a, va), (_, _, wallets)) in admitted.iter().zip(&parties) {
        let (keys, dropped) = listed_keys(&*s, a, va.listed)?;
        work += p.records().key() * keys.len() as u64 + p.records().dropped() * dropped;
        let keys = seated(&keys, |k| k.share, granted[a]);
        let shares: Vec<u64> = keys.iter().map(|k| u64::from(k.1.share)).collect();
        let slices = cap::apportion(counted.get(a).copied().unwrap_or(0), &shares);
        let first = first_day(&before, a, wallets, va.last_vote_ms, now, &rules);
        let in_x = in_x(first, va.last_vote_ms, now, rules.active_window_ms);
        let mut kept = 0u64;
        for ((kid, rec), w) in keys.iter().zip(slices) {
            if w > 0 && w >= rules.min_vote_weight {
                entries.push(RosterEntry {
                    key_id: *kid,
                    pubkey: rec.pubkey.0,
                    account: *a,
                    weight: w,
                    first,
                    active: in_x,
                });
                kept += w;
            }
        }
        kept_by.push((kept, va.last_vote_ms, first));
    }
    finish(s, cx, day, anchor, &rules, entries, kept_by, inactive, now, work).map(|f| Fixed {
        seat_reads,
        identity_reads,
        ..f
    })
}

/// The fix's Roster record over `entries`, X and F, written; then its
/// keys named to `Bls::keep_roster`, which keeps nothing (the node keeps
/// the head's set through `points::sync`).
fn put_roster(
    s: &mut dyn StateWrite,
    bls: &dyn super::Bls,
    day: u32,
    entries: &[RosterEntry],
    x: u64,
    f: u64,
    flags: u8,
) -> Result<Roster, ExecError> {
    let leaves: Vec<(B32, u64)> = entries.iter().map(leaf).collect();
    let (top, w) = sum_top(&leaves)?;
    let n = u32::try_from(entries.len()).map_err(|_| ExecError::Invariant("a roster past 2^32 keys"))?;
    let accounts = entries.iter().map(|e| e.account).collect::<std::collections::BTreeSet<_>>().len() as u32;
    let record = Roster { roster_root: root(day, n, &top, w, x, f), top, keys: n, accounts, w, x, f, flags };
    typed::put(s, &keys::roster(day), &record)?;
    bls.keep_roster(&entries.iter().map(|e| e.pubkey).collect::<Vec<_>>());
    Ok(record)
}

/// The fix's retention: the Roster records from `oldestRoster` up to `D -
/// faultWindowDays - 2` go, each with its FaultDay, stopping at the first
/// day whose class-S raise has not finished. Returns the days dropped.
fn retention(
    s: &mut dyn StateWrite,
    day: u32,
    anchor: bool,
    rules: &chain_tx::rules::Rules,
) -> Result<Vec<u32>, ExecError> {
    let sc = scan(&*s)?;
    let oldest = if anchor { day } else { sc.oldest_roster };
    let keep = day.saturating_sub(u32::from(rules.fault_window_days)).saturating_sub(1);
    let mut d = oldest;
    let mut dropped = Vec::new();
    while d < keep {
        let fk = keys::fault_day(d);
        let fd = records::exists(&*s, &fk)?.then(|| typed::get::<FaultDay, _>(&*s, &fk)).transpose()?;
        if fd.as_ref().is_some_and(|f| f.safety == SAFETY_RAISING) {
            break;
        }
        if records::exists(&*s, &keys::roster(d))? {
            records::remove(s, &keys::roster(d))?;
            dropped.push(d);
        }
        if fd.is_some() {
            records::remove(s, &fk)?;
        }
        d += 1;
    }
    typed::put(s, &keys::roster_scan(), &RosterScan { oldest_roster: oldest.max(d), ..sc })?;
    Ok(dropped)
}

/// 8.1's exact shortcut for a gap block's later fix of `day` at
/// `slot`: whether it holds, by its five gates. `last` is this block's
/// fix before it, with its slot.
/// 1. This block ran the fix of day - 1, and day - 2's roster is held.
/// 2. Day - 1's list gives each account as many entries as day - 2's.
/// 3. The rule set in force at this fix is that one's, its rule version
///    and every value (`Rules`' equality), so an entry that raises only
///    the rule version ends the shortcut.
/// 4. No candidate's exclusion ends with day - 1 (`excludedUntilDay`).
/// 5. Under a rule set that runs the validator seat, the fence's cursor
///    is done (no FenceScan) and no candidate's entry turns its fence
///    between the two fixes: no `fenceFlipMs` after the fix before's slot
///    time and at or before this fix's. The fix judges each fence at its
///    own slot's time (`wallet::Fence::at`), and a waiting change comes
///    due with no event, so a fence can turn inside a gap; below the
///    cursor the fix reads the wallet's record, whose waiting change can
///    turn it too.
///
/// Leases are frozen at the parent's time and a gap has no AUTH, scan, TDH
/// apply or Incident change, so this fix then reads what the one before
/// read and admits the same entries (`gap_fix_settled`).
/// Step 3's seat (`cid_seats`) needs no separate check. It reads the
/// admitted accounts, their stored weights
/// and CandidateAt `authorizedMs`, which only AUTH, the scan and [L] an
/// unbinding write, and their leaves on `Meta.tdhCycleCurrent`, which only
/// TDH apply moves, none of them in a gap; and from rule version 2 on the
/// seat's order key, AuthSource, which AUTH writes and, once, rule version
/// 2's activation (`slot::activate_seat_refs`), at the first slot of rule
/// version 2, where gate 3 fails, so the first fix after it runs in full.
/// From rule version 12 the seat also reads each admitted address
/// account's AddressBinding, its identity's AccountPolicy and ValidatorSeat
/// (`seat_identity`), which only transactions and system items write
/// (IDENTITY_JOIN, IDENTITY_REMOVE, POLICY_SET, VALIDATOR_SEAT_SET,
/// CONTROL_DUE and MERGE_WORK's step 3), each after the block's slot
/// processing, so never between one block's fixes; and the activation of
/// rule version 12 changes the rule set, where gate 3 fails, so the first
/// fix under it runs in full. Its fence, judged at each fix's time, can
/// turn by time alone, which gate 5 catches. So with the same admission
/// and the same fences it seats the same accounts at the same counts. A
/// seat that moves in a gap moves with admission or a fence, which gates
/// 2, 4 and 5 catch.
pub fn settled<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    day: u32,
    slot: u64,
    last: Option<(&Fixed, u64)>,
) -> Result<bool, ExecError> {
    let gap = || ExecError::Invariant("a slot past the rule schedule");
    let Some((prev, prev_slot)) = last else { return Ok(false) };
    let Some(two) = day.checked_sub(2) else { return Ok(false) };
    if prev.day != day - 1 || !records::exists(view, &keys::roster(two))? {
        return Ok(false);
    }
    let count = |es: &mut dyn Iterator<Item = B32>| {
        let mut m = std::collections::BTreeMap::new();
        for a in es {
            *m.entry(a).or_insert(0u32) += 1;
        }
        m
    };
    let mut older = Vec::new();
    for j in 0..cx.rosters.len(two)? {
        older.push(cx.rosters.entry(two, j)?.account);
    }
    if count(&mut prev.entries.iter().map(|e| e.account)) != count(&mut older.into_iter()) {
        return Ok(false);
    }
    let rules = cx.sched.rules_at(slot).ok_or_else(gap)?;
    if rules != cx.sched.rules_at(prev_slot).ok_or_else(gap)? {
        return Ok(false);
    }
    // Gate 5, under the seat alone: the cursor done, and the times of the
    // fix before and of this one, between which no fence may turn.
    let turns = match rules.validator_seat() {
        true => {
            if entries::fence_cursor(view)?.is_some() {
                return Ok(false);
            }
            let t = |x: u64| cx.sched.slot_start_ms(x).ok_or_else(gap);
            Some((t(prev_slot)?, t(slot)?))
        }
        false => None,
    };
    for i in 0..scan(view)?.candidates {
        // The entry's excludedUntilDay, its Incident's (8.1's invariant),
        // and under the seat its fenceFlipMs.
        let e = typed::get_present::<CandidateAt, _>(view, &keys::candidate_at(i), "a candidate list with a gap")?;
        let turned = turns.is_some_and(|(t1, t2)| e.fence_flip_ms > t1 && e.fence_flip_ms <= t2);
        if e.excluded_until_day == day - 1 || turned {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The fix of `day` at `slot` when `settled` holds (`fix_roster_settled`):
/// day - 1's entries `prev` again, each account's first-day flag 0 (every
/// account is on the day before's list) and its active flag taken anew by
/// its `lastVoteMs` at this fix's time; then X, F, the root and the
/// retention as the full fix. A KEPT day before stays KEPT, its flags, X
/// and F with it.
pub fn fix_settled(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    day: u32,
    slot: u64,
    prev: &Fixed,
) -> Result<Fixed, ExecError> {
    let gap = || ExecError::Invariant("a slot past the rule schedule");
    let rules = cx.sched.rules_at(slot).ok_or_else(gap)?.clone();
    let now = cx.sched.slot_start_ms(slot).ok_or_else(gap)?;
    let was = &prev.record;
    let (entries, record) = if was.flags & Roster::KEPT != 0 {
        let entries = prev.entries.clone();
        let record = put_roster(s, cx.bls, day, &entries, was.x, was.f, was.flags)?;
        (entries, record)
    } else {
        let mut act = std::collections::BTreeMap::new();
        let mut entries = prev.entries.clone();
        for e in entries.iter_mut() {
            let on = match act.get(&e.account) {
                Some(on) => *on,
                None => {
                    let va = auth(&*s, &e.account)?;
                    let on = active(va.last_vote_ms, now, rules.active_window_ms);
                    act.insert(e.account, on);
                    on
                }
            };
            (e.first, e.active) = (false, on);
        }
        let x = entries.iter().filter(|e| e.active).try_fold(0u64, |t, e| t.checked_add(e.weight));
        let x = x.ok_or(ExecError::Invariant("a roster's X past 2^64"))?;
        let record = put_roster(s, cx.bls, day, &entries, x, 0, was.flags & Roster::CAP_INACTIVE)?;
        (entries, record)
    };
    let candidates = scan(&*s)?.candidates;
    let dropped = retention(s, day, false, &rules)?;
    // 8.1's price of the shortcut, a performance statement: gate
    // 2's two lists, gate 4's candidates' entries, and one ValidatorAuth an
    // account for the active flag.
    let older = match day.checked_sub(2) {
        Some(two) if records::exists(&*s, &keys::roster(two))? => cx.rosters.len(two)?,
        _ => 0,
    };
    // Day - 1's list is `prev`'s, the fix this block ran.
    let lists = prev.entries.len() as u64 + u64::from(older);
    let accounts = prev.entries.iter().map(|e| e.account).collect::<std::collections::BTreeSet<_>>().len() as u64;
    let work = Prices::of(&rules).settled_work(lists, u64::from(candidates), accounts);
    Ok(Fixed { day, record, entries, dropped, work, seat_reads: 0, identity_reads: 0, settled: true })
}

/// What a block's roster scan did (8.1): its work, inside the system
/// budget, and each account it weighed, `(account, weight, work)`, in
/// its order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scanned {
    pub work: u64,
    pub accounts: Vec<(B32, u64, u64)>,
}

/// The roster scan (8.1), system work after the rating scan, within
/// `budget`. No scan is under way while `scanDay` is 0. Once
/// `Meta.tdhCycleCurrent` is above `finishedDay` and the binding step has
/// finished that day's pass, a scan starts with `scanDay` that day and
/// `next` the list's length. Each step takes the account at `next - 1`,
/// writes its weight on the day execution reads (`weight::account_weight`:
/// an address account's cluster's `identityTDH`), with that day as
/// `weightDay`, and lowers `next`. When `next`
/// reaches 0, `finishedDay` becomes `scanDay` and `scanDay` 0. A step costs
/// `Prices::scan_account` plus `scan_wallet` a wallet the cap reads (rule
/// version 1: 12,600 and 7,400; rule set L: 3,000 and 1,000); the block's
/// first always runs, and a later one only while the budget has room for
/// its cost. 8.1's hook writes the step's entry's `weight`; its writes are
/// outside RU under 5.4's write rule.
pub fn scan_step(
    s: &mut dyn StateWrite,
    inputs: &dyn TdhInputs,
    prices: &Prices,
    budget: u64,
) -> Result<Scanned, ExecError> {
    let mut out = Scanned::default();
    let mut sc = scan(&*s)?;
    let meta = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
    if sc.scan_day == 0 {
        let bound = typed::get::<BindingScan, _>(&*s, &keys::binding_scan())?.finished_day;
        if meta > sc.finished_day && bound >= meta {
            sc = RosterScan { scan_day: meta, next: sc.candidates, ..sc };
            typed::put(s, &keys::roster_scan(), &sc)?;
        } else {
            return Ok(out);
        }
    }
    while sc.next > 0 {
        let a =
            typed::get_present::<CandidateAt, _>(&*s, &keys::candidate_at(sc.next - 1), "a candidate list with a gap")?
                .account;
        let ws = wallets(&*s, &a)?;
        let cost = prices.scan_account() + prices.scan_wallet() * ws.len() as u64;
        if !out.accounts.is_empty() && out.work.saturating_add(cost) > budget {
            break;
        }
        let w = super::weight::account_weight(&*s, inputs, &a)?;
        let va = auth(&*s, &a)?;
        typed::put(s, &keys::validator_auth(&a), &ValidatorAuth { weight: w, weight_day: meta, ..va })?;
        entries::set(s, &a, |e| e.weight = w)?;
        out.accounts.push((a, w, cost));
        out.work += cost;
        sc.next -= 1;
        typed::put(s, &keys::roster_scan(), &sc)?;
    }
    if sc.next == 0 {
        typed::put(s, &keys::roster_scan(), &RosterScan { finished_day: sc.scan_day, scan_day: 0, ..sc })?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::fixture::{roster, sched, N0, T0};
    use crate::consensus::NoBls;
    use crate::settle::EveryHolder;
    use crate::typed::{Incident, LapseSweep};
    use chain_state::State;
    use chain_tx::consensus::validator_key_id;
    use chain_tx::rules::Rules;

    /// The hooks' stand-in for a test that writes their inputs directly
    /// (`entries::refresh`), for accounts 0 to 7, then 8.1's invariant.
    fn hooks(s: &mut State) {
        let all: Vec<B32> = (0..8).map(account).collect();
        entries::refresh(s, &all).unwrap();
        super::super::invariant::check(&*s).unwrap();
    }

    /// Two one-key address accounts on the candidate list, weights 300
    /// and 200, each authorized at `authorized[i]`, never voted.
    fn two(authorized: [u64; 2]) -> State {
        let mut s = State::new();
        for (i, (w, at)) in [(300u64, authorized[0]), (200, authorized[1])].into_iter().enumerate() {
            let a = account(i);
            let kid = validator_key_id(&[i as u8; 48]);
            let va = ValidatorAuth {
                keys: 1,
                listed: 1,
                candidate_at: i as u32 + 1,
                weight: w,
                authorized_ms: at,
                ..ValidatorAuth::default()
            };
            typed::put(&mut s, &keys::validator_auth(&a), &va).unwrap();
            typed::put(&mut s, &keys::key_auth_at(&a, 0), &KeyAuthAt { key_id: kid }).unwrap();
            let ka = KeyAuth {
                account: a,
                pubkey: typed::BlsKey([i as u8; 48]),
                share: 1,
                status: KeyAuth::NAMED,
                ..KeyAuth::default()
            };
            typed::put(&mut s, &keys::key_auth(&kid), &ka).unwrap();
            let e = CandidateAt { account: a, ..CandidateAt::default() };
            typed::put(&mut s, &keys::candidate_at(i as u32), &e).unwrap();
        }
        typed::put(
            &mut s,
            &keys::roster_scan(),
            &RosterScan { candidates: 2, oldest_roster: N0, ..RosterScan::default() },
        )
        .unwrap();
        hooks(&mut s);
        s
    }

    fn account(i: usize) -> B32 {
        let mut a = [0u8; 32];
        a[12..].copy_from_slice(&[0xA0 + i as u8; 20]);
        a
    }

    /// The fix of day N0 + 1 at slot 2, 12:00 of N0, after the hooks'
    /// stand-in, the invariant holding after it.
    fn fix_at(s: &mut State) -> Fixed {
        hooks(s);
        let (sc, r) = (sched(2), roster());
        let cx = Cx8 {
            slot: 2,
            parent_slot: 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &r,
        };
        let f = fix(s, &cx, &crate::tdh::HeldLists::new(), FixAt::alone(cx.sched, N0 + 1, 2).unwrap(), &[]).unwrap();
        super::super::invariant::check(&*s).unwrap();
        f
    }

    /// The fix of day N0 + 1 at slot 2 with day N0's list `before`.
    fn fix_after(s: &mut State, before: &crate::consensus::fixture::Day) -> Fixed {
        fix_under(s, before, &sched(2))
    }

    /// The logs' clock under rule version 1's own rule set, not rule set L.
    fn sched_v1() -> chain_tx::schedule::Schedule {
        use crate::consensus::fixture::NID;
        let mut r = Rules::v1(NID);
        r.slot_ms = 21_600_000;
        r.slots_per_epoch = 2;
        r.committee_cap = 3;
        r.max_committees_per_slot = 4;
        let t0 = u64::from(N0) * chain_tx::rules::DAY_MS;
        chain_tx::schedule::Schedule::new(vec![chain_tx::schedule::Entry::new(1, r.params(), 0, t0)], NID)
    }

    fn fix_under(s: &mut State, before: &crate::consensus::fixture::Day, sc: &chain_tx::schedule::Schedule) -> Fixed {
        hooks(s);
        let cx = Cx8 {
            slot: 2,
            parent_slot: 1,
            parent_root: [0; 32],
            sched: sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: before,
        };
        let f = fix(s, &cx, &crate::tdh::HeldLists::new(), FixAt::alone(cx.sched, N0 + 1, 2).unwrap(), &[]).unwrap();
        super::super::invariant::check(&*s).unwrap();
        f
    }

    #[test]
    fn an_account_the_day_before_does_not_carry_is_first_day() {
        // 8.1's first-day rule: account(0), which day N0's list carries, is
        // not first-day and its weight is in X; account(1), which it does
        // not, is: its entries carry `first`, its weight is F, outside W - F
        // and X however active. The leaf binds `first`, the root F.
        let mut s = two([T0, T0]);
        for a in 0..2 {
            let k = keys::validator_auth(&account(a));
            let va = typed::get::<ValidatorAuth, _>(&s, &k).unwrap();
            typed::put(&mut s, &k, &ValidatorAuth { last_vote_ms: T0, ..va }).unwrap();
        }
        let carried = |a: B32| RosterEntry {
            key_id: [0x51; 32],
            pubkey: [1; 48],
            account: a,
            weight: 5,
            first: false,
            active: true,
        };
        let before = crate::consensus::fixture::Day(vec![carried(account(0))]);
        // Rule version 1's own rule set gives the same flags: it has no
        // identity to continue an address account.
        let f1 = fix_under(&mut s.copy_full(), &before, &sched_v1());
        let f = fix_after(&mut s, &before);
        // By account: the list is ascending by keyId.
        let by_account = |f: &Fixed| {
            let mut x: Vec<(B32, bool, bool)> = f.entries.iter().map(|e| (e.account, e.first, e.active)).collect();
            x.sort_unstable();
            x
        };
        let firsts = by_account(&f);
        assert_eq!(
            firsts,
            vec![(account(0), false, true), (account(1), true, false)],
            "a first-day entry is never active"
        );
        assert_eq!(by_account(&f1), firsts);
        let r = f.record;
        assert_eq!((r.w, r.x, r.f), (500, 300, 200));
        let leaves: Vec<(B32, u64)> = f.entries.iter().map(leaf).collect();
        let (top, w) = sum_top(&leaves).unwrap();
        assert_eq!(r.roster_root, root(N0 + 1, 2, &top, w, 300, 200));
        let at = |a: usize| f.entries.iter().position(|e| e.account == account(a)).unwrap();
        let (e0, e1) = (f.entries[at(0)], f.entries[at(1)]);
        assert_ne!(leaf(&e1), leaf(&RosterEntry { first: false, ..e1 }), "the leaf binds first");
        assert_ne!(leaf(&e0), leaf(&RosterEntry { active: false, ..e0 }), "and active");
        assert_eq!(flag_sums(&r, &f.entries), Ok(()));
        assert_ne!(root(N0 + 1, 2, &top, w, 300, 200), root(N0 + 1, 2, &top, w, 300, 0), "the root binds F");
        // draft C: the day before's entry, each candidate's entry, each
        // admitted account's AccountKeys and NAMED key, and each admitted
        // address account's leaf, for its party, at rule set L's rows.
        let p = Prices::table(chain_tx::rules::RuleSetKind::L).fix();
        assert_eq!(f.work, p.previous() + 2 * p.candidate() + 2 * p.account() + 2 * p.key() + 2 * p.party());
        // The same fix under rule version 1's rule set, at its rows.
        let v = Prices::table(chain_tx::rules::RuleSetKind::V1).fix();
        assert_eq!(f1.work, v.previous() + 2 * v.candidate() + 2 * v.account() + 2 * v.key() + 2 * v.party());
        // With no list the day before, every account is first-day: W - F 0.
        let mut s2 = two([T0, T0]);
        let f = fix_after(&mut s2, &crate::consensus::fixture::Day(vec![]));
        assert_eq!((f.record.w, f.record.x, f.record.f), (500, 0, 500));
    }

    #[test]
    fn a_kept_roster_keeps_the_first_day_and_active_flags_x_and_f() {
        // 8.1 step 6: a fix that leaves no key keeps the day before's list
        // whole, its entries' `first` and `active` among them, with its X
        // and F: an active entry, a first-day one and a dormant one.
        let mut s = State::new();
        let prev = Roster { keys: 3, accounts: 3, w: 37, x: 10, f: 20, flags: 0, ..Roster::default() };
        typed::put(&mut s, &keys::roster(N0), &prev).unwrap();
        let e = |k: u8, weight: u64, first: bool, active: bool| RosterEntry {
            key_id: [k; 32],
            pubkey: [k; 48],
            account: [k; 32],
            weight,
            first,
            active,
        };
        let before =
            crate::consensus::fixture::Day(vec![e(1, 10, false, true), e(2, 20, true, false), e(3, 7, false, false)]);
        let f = fix_after(&mut s, &before);
        assert_eq!(f.entries, before.0);
        assert_eq!((f.record.w, f.record.x, f.record.f, f.record.flags), (37, 10, 20, Roster::KEPT));
    }

    #[test]
    fn an_entry_is_active_when_its_account_is_in_x_at_the_fix() {
        // fix8c 8.1: active is exactly "in X": not first-day, and a
        // counted vote within activeWindowMs of the fix's time. Account 0
        // last voted at T0 and is active at N0 + 1's fix; account 1, its
        // lastVoteMs 0 (an authorization alone), is dormant: carried, not
        // first-day, its weight in W - F and not in X. X is the active
        // entries' weight, and the list verifies against its record.
        let mut s = two([T0, T0]);
        let k = keys::validator_auth(&account(0));
        let va = typed::get::<ValidatorAuth, _>(&s, &k).unwrap();
        typed::put(&mut s, &k, &ValidatorAuth { last_vote_ms: T0, ..va }).unwrap();
        let k = keys::validator_auth(&account(1));
        let va = typed::get::<ValidatorAuth, _>(&s, &k).unwrap();
        typed::put(&mut s, &k, &ValidatorAuth { last_vote_ms: 0, ..va }).unwrap();
        let carried = |a: B32, key: u8| RosterEntry {
            key_id: [key; 32],
            pubkey: [1; 48],
            account: a,
            weight: 5,
            first: false,
            active: true,
        };
        let before = crate::consensus::fixture::Day(vec![carried(account(0), 0x51), carried(account(1), 0x52)]);
        let f = fix_after(&mut s, &before);
        let mut flags: Vec<(B32, bool, bool)> = f.entries.iter().map(|e| (e.account, e.first, e.active)).collect();
        flags.sort_unstable();
        assert_eq!(flags, vec![(account(0), false, true), (account(1), false, false)]);
        let r = f.record.clone();
        assert_eq!((r.w, r.x, r.f), (500, 300, 0));
        let active: u64 = f.entries.iter().filter(|e| e.active).map(|e| e.weight).sum();
        assert_eq!(active, r.x);
        // verify_list's flag checks: the list passes; one whose flags are
        // not the record's fails.
        assert_eq!(flag_sums(&r, &f.entries), Ok(()));
        // Account 0's entry is active, account 1's dormant.
        let at = |a: usize| f.entries.iter().position(|e| e.account == account(a)).unwrap();
        let (i0, i1) = (at(0), at(1));
        let mut flipped = f.entries.clone();
        flipped[i1].active = true;
        let why = ExecError::Invariant("a roster list whose X is not its active entries' weight");
        assert_eq!(flag_sums(&r, &flipped), Err(why));
        let mut both = f.entries.clone();
        both[i0].first = true;
        assert_eq!(flag_sums(&r, &both), Err(ExecError::Invariant("a roster entry both first-day and active")));
        let mut first = f.entries.clone();
        (first[i0].first, first[i0].active) = (true, false);
        assert_eq!(flag_sums(&r, &first), Err(ExecError::Invariant("a roster list whose F is not its record's")));
    }

    #[test]
    fn a_bound_address_account_and_a_zero_slice_are_left_out() {
        // 8.1 step 1: an address account whose wallet is bound reads as its
        // principal, whose own authorization lists the keys: it stays
        // listed and is left out. Step 4: a slice of 0 is left out.
        let mut s = two([T0, T0]);
        let b = crate::typed::AddressBinding { principal_id: [0x77; 32], ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&[0xA0; 20]), &b).unwrap();
        let f = fix_at(&mut s);
        assert_eq!(f.entries.iter().map(|e| e.account).collect::<Vec<_>>(), vec![account(1)]);
        assert_eq!(scan(&s).unwrap().candidates, 2);
        // Account 1 with weight 1 over two keys of shares 1 and 10,000: the
        // first key's slice is 0.
        let mut s = two([T0, T0]);
        let a = account(1);
        let va = typed::get::<ValidatorAuth, _>(&s, &keys::validator_auth(&a)).unwrap();
        typed::put(&mut s, &keys::validator_auth(&a), &ValidatorAuth { keys: 2, listed: 2, weight: 1, ..va }).unwrap();
        let k2 = validator_key_id(&[9; 48]);
        typed::put(&mut s, &keys::key_auth_at(&a, 1), &KeyAuthAt { key_id: k2 }).unwrap();
        let ka = KeyAuth {
            account: a,
            pubkey: typed::BlsKey([9; 48]),
            share: 10_000,
            status: KeyAuth::NAMED,
            index: 1,
            ..KeyAuth::default()
        };
        typed::put(&mut s, &keys::key_auth(&k2), &ka).unwrap();
        let f = fix_at(&mut s);
        let mine: Vec<(B32, u64)> = f.entries.iter().filter(|e| e.account == a).map(|e| (e.key_id, e.weight)).collect();
        assert_eq!(mine, vec![(k2, 1)]);
        let p = Prices::table(chain_tx::rules::RuleSetKind::L).fix();
        assert_eq!(
            f.work,
            12 * p.previous() + 2 * p.candidate() + 2 * p.account() + 2 * p.party() + 3 * p.key(),
            "a NAMED key past the account's seats still costs; the day before's 12 entries are read"
        );
    }

    /// 1.14 (INTERFACES finding 1, N3): under native membership an address
    /// account whose wallet the import binds stays listed and is seated as
    /// itself, by the fix and by the fix by records alike, as with no
    /// binding at all. Its entry carries no BOUND, which rule set L's
    /// reading would set (`a_bound_address_account_and_a_zero_slice_are_left_out`).
    #[test]
    fn under_native_membership_a_validator_whose_wallet_is_bound_stays_seated() {
        let native = sched(2).map_rule_sets(|r| r.clone().into_row6_preview());
        let r = roster();
        let cx = Cx8 {
            slot: 2,
            parent_slot: 1,
            parent_root: [0; 32],
            sched: &native,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &r,
        };
        let seated = |s: &mut State| {
            let all: Vec<B32> = (0..8).map(account).collect();
            entries::refresh_in(s, &all, false).unwrap();
            super::super::invariant::check_in(&*s, false).unwrap();
            let mut by_records = s.copy_full();
            let held = crate::tdh::HeldLists::new();
            let f = fix(s, &cx, &held, FixAt::alone(cx.sched, N0 + 1, 2).unwrap(), &[]).unwrap();
            let g =
                fix_by_records(&mut by_records, &cx, &held, FixAt::alone(cx.sched, N0 + 1, 2).unwrap(), &[]).unwrap();
            let ids = |x: &Fixed| x.entries.iter().map(|e| (e.account, e.weight)).collect::<Vec<_>>();
            assert_eq!(ids(&f), ids(&g), "the fix by records agrees");
            ids(&f)
        };
        let mut plain = two([T0, T0]);
        let want = seated(&mut plain);
        let mut seats: Vec<B32> = want.iter().map(|e| e.0).collect();
        seats.sort_unstable();
        assert_eq!(seats, vec![account(0), account(1)]);
        let mut bound = two([T0, T0]);
        let p: B32 = [0x77; 32];
        let pr = crate::typed::Principal { kind: 1, status: 1, anchor: [0xA0; 20], wallets: 1, ..Default::default() };
        typed::put(&mut bound, &keys::principal(&p), &pr).unwrap();
        crate::membership::write_binding_blind(&mut bound, &p, &[0xA0; 20], crate::membership::VIA_IMPORTED, 0, 1)
            .unwrap();
        assert!(super::super::invariant::check(&bound).is_err(), "read through the binding, the entry would be BOUND");
        assert_eq!(seated(&mut bound), want);
        let e = typed::get::<CandidateAt, _>(&bound, &keys::candidate_at(0)).unwrap();
        assert_eq!(e.flags & CandidateAt::BOUND, 0);
        assert_eq!(effective(&bound, &account(0), false), Ok(account(0)));
        assert_eq!(effective(&bound, &account(0), true), Ok(p), "rule set L's reading");
    }

    /// `two`'s accounts with TDH day 8 applied, each wallet a cluster of
    /// its own, and the binding step through `bound`.
    fn scanned(bound: u32) -> (State, crate::tdh::HeldLists) {
        use crate::tdh::{HeldLists, Lists, TdhLeaf};
        let mut s = two([T0, T0]);
        let leaf = |w: u8, tdh: u64| TdhLeaf {
            wallet: [w; 20],
            cid: [w; 32],
            identity_tdh: tdh,
            wallet_tdh: tdh,
            wallet_count: 1,
        };
        let lists =
            Lists { leaves: vec![leaf(0xA0, 310), leaf(0xA1, 120)], changes: vec![], pairs: vec![], actors: vec![] };
        let mut held = HeldLists::new();
        let d = held.insert_lists(8, lists).unwrap();
        typed::put(&mut s, &keys::tdh_day(8), &d.tdh_day()).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 8 }).unwrap();
        typed::put(&mut s, &keys::binding_scan(), &BindingScan { finished_day: bound, ..BindingScan::default() })
            .unwrap();
        (s, held)
    }

    /// 8.1 (the reference, identity weight): an address account's
    /// weight is its cluster's identityTDH, its own leaf's. Account 0's
    /// wallet is one of a three-wallet cluster whose identityTDH is 200:
    /// the scan writes 200, where the share it wrote before, floor(200 x
    /// 100 / 160), is 125 and 5.5's cap, the min, 100. Account 1's wallet
    /// is alone, its identityTDH 120.
    #[test]
    fn the_scan_weighs_an_address_account_by_its_clusters_identity_tdh() {
        use crate::tdh::{HeldLists, Lists, TdhLeaf};
        let mut s = two([T0, T0]);
        let leaf = |w: [u8; 20], cid: u8, identity: u64, own: u64, count: u8| TdhLeaf {
            wallet: w,
            cid: [cid; 32],
            identity_tdh: identity,
            wallet_tdh: own,
            wallet_count: count,
        };
        let leaves = vec![
            leaf([0xA0; 20], 0xC0, 200, 100, 3),
            leaf([0xA1; 20], 0xC1, 120, 120, 1),
            leaf([0xB0; 20], 0xC0, 200, 50, 3),
            leaf([0xB1; 20], 0xC0, 200, 10, 3),
        ];
        let mut held = HeldLists::new();
        let d = held.insert_lists(8, Lists { leaves, ..Lists::default() }).unwrap();
        typed::put(&mut s, &keys::tdh_day(8), &d.tdh_day()).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 8 }).unwrap();
        typed::put(&mut s, &keys::binding_scan(), &BindingScan { finished_day: 8, ..BindingScan::default() }).unwrap();
        let ran = scan_step(&mut s, &held, &Prices::table(chain_tx::rules::RuleSetKind::L), 1_000_000).unwrap();
        assert_eq!(ran.accounts, vec![(account(1), 120, 4_000), (account(0), 200, 4_000)]);
        let va = typed::get::<ValidatorAuth, _>(&s, &keys::validator_auth(&account(0))).unwrap();
        assert_eq!((va.weight, va.weight_day), (200, 8));
        let e = entries::entry_of(&s, &account(0), true).unwrap();
        assert_eq!(e.weight, 200, "8.1's hook writes the entry's weight");
    }

    #[test]
    fn the_scan_weighs_the_candidates_from_the_lists_end() {
        // 8.1: once the binding step has finished day 8's pass, a scan of
        // day 8 starts at the list's end; a step costs 3,000 and 1,000 a
        // wallet, and the block's first always runs.
        let (mut s, held) = scanned(7);
        assert_eq!(
            scan_step(&mut s, &held, &Prices::table(chain_tx::rules::RuleSetKind::L), 1_000_000).unwrap(),
            Scanned::default(),
            "the binding step lags"
        );
        let (mut s, held) = scanned(8);
        let w = |s: &State, i: usize| {
            let va = typed::get::<ValidatorAuth, _>(s, &keys::validator_auth(&account(i))).unwrap();
            (va.weight, va.weight_day)
        };
        let one = scan_step(&mut s, &held, &Prices::table(chain_tx::rules::RuleSetKind::L), 100).unwrap();
        assert_eq!(one, Scanned { work: 4_000, accounts: vec![(account(1), 120, 4_000)] });
        assert_eq!((w(&s, 1), w(&s, 0)), ((120, 8), (300, 0)));
        let sc = scan(&s).unwrap();
        assert_eq!((sc.scan_day, sc.next, sc.finished_day), (8, 1, 0));
        let two_ = scan_step(&mut s, &held, &Prices::table(chain_tx::rules::RuleSetKind::L), 100).unwrap();
        assert_eq!(two_.accounts, vec![(account(0), 310, 4_000)]);
        let sc = scan(&s).unwrap();
        assert_eq!((sc.scan_day, sc.next, sc.finished_day), (0, 0, 8));
        assert_eq!(
            scan_step(&mut s, &held, &Prices::table(chain_tx::rules::RuleSetKind::L), 1_000_000).unwrap(),
            Scanned::default(),
            "day 8 is done"
        );
        // Room for both in one block; an account that leaves the list
        // during the scan clamps `next` to the new length.
        let (mut s, held) = scanned(8);
        assert_eq!(
            scan_step(&mut s, &held, &Prices::table(chain_tx::rules::RuleSetKind::L), 8_000).unwrap().accounts.len(),
            2
        );
        let (mut s, held) = scanned(8);
        scan_step(&mut s, &held, &Prices::table(chain_tx::rules::RuleSetKind::L), 100).unwrap();
        candidate_remove(&mut s, &account(1)).unwrap();
        candidate_remove(&mut s, &account(0)).unwrap();
        assert_eq!((scan(&s).unwrap().next, scan(&s).unwrap().candidates), (0, 0));
        assert_eq!(
            scan_step(&mut s, &held, &Prices::table(chain_tx::rules::RuleSetKind::L), 100).unwrap().accounts,
            vec![]
        );
        assert_eq!(scan(&s).unwrap().finished_day, 8);
    }

    #[test]
    fn the_retention_stops_at_a_raise_under_way() {
        // 8.1: the fix of N0 + 1, faultWindowDays 5, deletes the Roster
        // records from oldestRoster below N0 - 5, each with its FaultDay,
        // and stops at the first day whose class-S raise has not finished,
        // which becomes oldestRoster.
        let mut s = two([T0, T0]);
        for d in N0 - 10..=N0 {
            typed::put(&mut s, &keys::roster(d), &Roster { roster_root: [1; 32], ..Roster::default() }).unwrap();
        }
        let sc = scan(&s).unwrap();
        typed::put(&mut s, &keys::roster_scan(), &RosterScan { oldest_roster: N0 - 10, ..sc }).unwrap();
        typed::put(&mut s, &keys::fault_day(N0 - 9), &FaultDay { weight: 1, ..FaultDay::default() }).unwrap();
        let raising = FaultDay { weight: 1, safety: SAFETY_RAISING, bits: vec![1] };
        typed::put(&mut s, &keys::fault_day(N0 - 8), &raising).unwrap();
        let f = fix_at(&mut s);
        assert_eq!(f.dropped, vec![N0 - 10, N0 - 9]);
        assert!(!records::exists(&s, &keys::fault_day(N0 - 9)).unwrap());
        assert!(
            records::exists(&s, &keys::fault_day(N0 - 8)).unwrap()
                && records::exists(&s, &keys::roster(N0 - 8)).unwrap()
        );
        assert_eq!(scan(&s).unwrap().oldest_roster, N0 - 8);
        // With the raise finished, the fix reaches N0 - 6.
        typed::put(&mut s, &keys::fault_day(N0 - 8), &FaultDay { safety: 2, ..raising }).unwrap();
        let f = fix_at(&mut s);
        assert_eq!(f.dropped, (N0 - 8..N0 - 5).collect::<Vec<_>>());
        assert_eq!(scan(&s).unwrap().oldest_roster, N0 - 5);
    }

    #[test]
    fn a_lease_ends_at_the_fix_and_an_exclusion_on_its_last_day() {
        // 8.1 step 1: a lease that ends exactly at the fix's time
        // passes the account over, and it stays listed until the lapse
        // sweep removes it; one that ends a millisecond later keeps it. The
        // fix that passed one over starts the sweep, from the list's end,
        // with its lease time; a fix that meets none ends it.
        let now = T0 + 12 * 3_600_000;
        let lease = Rules::with_later_ops([0; 32]).lease_ms;
        let mut s = two([now - lease, now - lease + 1]);
        let f = fix_at(&mut s);
        assert_eq!(f.entries.iter().map(|e| e.account).collect::<Vec<_>>(), vec![account(1)]);
        assert_eq!(scan(&s).unwrap().candidates, 2, "a lapsed entry stays listed");
        let sweep = typed::get::<LapseSweep, _>(&s, &keys::lapse_sweep()).unwrap();
        assert_eq!(sweep, LapseSweep { lease_at_ms: now, next: 2 });
        let p = Prices::table(chain_tx::rules::RuleSetKind::L).fix();
        assert_eq!(
            f.work,
            12 * p.previous() + 2 * p.candidate() + p.account() + p.party() + p.key(),
            "the lapsed entry is read"
        );
        // draft A: its mark, index 0 of chunk 0; and the next fix, finding
        // the pass under way, reads every chunk to rewrite the marks.
        let bits = typed::get::<crate::typed::LapseBits, _>(&s, &keys::lapse_bits(0)).unwrap().bits;
        assert_eq!(bits, vec![1]);
        let again = fix_at(&mut s);
        let chunks = u64::from(super::super::lapse::chunks(sched(2).rules_at(2).unwrap()));
        assert!(chunks >= 1);
        assert_eq!(
            again.work,
            f.work + Prices::table(chain_tx::rules::RuleSetKind::L).fix_chunk() * chunks,
            "a pass under way's chunks"
        );
        assert_eq!(typed::get::<crate::typed::LapseBits, _>(&s, &keys::lapse_bits(0)).unwrap().bits, vec![1]);
        let mut s = two([now - lease + 1, now - lease + 1]);
        typed::put(&mut s, &keys::lapse_sweep(), &LapseSweep { lease_at_ms: 1, next: 1 }).unwrap();
        // A pass under way's mark at index 0, which the fix finds and
        // deletes with the pass (the review's L3).
        typed::put(&mut s, &keys::lapse_bits(0), &crate::typed::LapseBits { bits: vec![1] }).unwrap();
        fix_at(&mut s);
        assert!(!records::exists(&s, &keys::lapse_sweep()).unwrap(), "no entry lapsed: the sweep ends");
        assert!(!records::exists(&s, &keys::lapse_bits(0)).unwrap(), "and its stale chunk goes");
        // Step 2: an exclusion through day N0 + 1 passes the account over,
        // and it stays listed; one through N0 does not.
        for (until, kept) in [(N0 + 1, false), (N0, true)] {
            let mut s = two([T0, T0]);
            let rec = Incident { excluded_until_day: until, ..Incident::default() };
            typed::put(&mut s, &keys::incident(&account(0)), &rec).unwrap();
            let f = fix_at(&mut s);
            assert_eq!(f.entries.iter().any(|e| e.account == account(0)), kept, "excluded until {until}");
            assert_eq!(scan(&s).unwrap().candidates, 2);
        }
    }

    /// `n` candidates of weight 100 + i whose leases all end at the fix of
    /// N0 + 1 at slot 2, its pass started and every index marked.
    fn all_marked(n: usize) -> State {
        let now = T0 + 12 * 3_600_000;
        let lease = Rules::with_later_ops([0; 32]).lease_ms;
        let mut s = many(&vec![now - lease; n]);
        typed::put(&mut s, &keys::roster(N0), &Roster { keys: 12, accounts: 7, w: 998, x: 998, ..Roster::default() })
            .unwrap();
        fix_at(&mut s);
        s
    }

    /// The sweep at slot `slot` under `sc` within `budget`, at `sc`'s
    /// rule set's prices.
    fn sweep_at(
        s: &mut State,
        sc: &chain_tx::schedule::Schedule,
        slot: u64,
        budget: u64,
    ) -> super::super::lapse::Swept {
        let r = roster();
        let cx = Cx8 {
            slot,
            parent_slot: slot - 1,
            parent_root: [0; 32],
            sched: sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &r,
        };
        super::super::lapse::sweep(s, &cx, budget).unwrap()
    }

    #[test]
    fn the_sweep_has_room_by_the_ru() {
        // draft A 8.1, the review's L1, at rule version 1's prices: the
        // first step always runs (a chunk, an entry, a removal: 18,500),
        // and another while what is left has room for one that reads a
        // chunk and removes, 18,500, though the chunk is held: so a budget
        // of the first step, k later removals at 14,800 and 18,499 runs
        // k + 1 removals, and one RU more k + 2.
        let v = Prices::table(chain_tx::rules::RuleSetKind::V1);
        let step = v.sweep_chunk() + v.sweep_entry() + v.sweep_removal();
        assert_eq!((step, v.sweep_entry() + v.sweep_removal()), (18_500, 14_800));
        let sc = sched_v1();
        for k in 0..3u64 {
            let budget = step + k * 14_800 + (step - 1);
            let mut s = all_marked(6);
            let got = sweep_at(&mut s, &sc, 3, budget);
            assert_eq!(got.removed.len() as u64, k + 1, "k {k}");
            assert_eq!(got.work, step + k * 14_800);
            let mut s = all_marked(6);
            let got = sweep_at(&mut s, &sc, 3, budget + 1);
            assert_eq!(got.removed.len() as u64, k + 2, "k {k}, one RU more");
            assert_eq!(got.work, step + (k + 1) * 14_800);
        }
    }

    #[test]
    fn the_sweep_judges_a_lease_by_the_lease_mss_at_its_lease_time() {
        // draft A 8.1 step 1, the review's L2: the fix of N0 + 1 at slot 2
        // marks two candidates whose leases ended at its lease time under
        // the leaseMs then in force. An entry from slot 4 doubles leaseMs;
        // the sweep at slot 5 still judges by the leaseMs at the lease
        // time's slot and removes both. By the block's own leaseMs neither
        // lease would have ended.
        use chain_tx::schedule::{Entry, Schedule};
        let base = sched(2).rules_at(0).unwrap().clone();
        let longer = Rules { lease_ms: 2 * base.lease_ms, ..base.clone() };
        let slot_ms = u64::from(base.slot_ms);
        let t0 = u64::from(N0) * chain_tx::rules::DAY_MS;
        let sc = Schedule::new_l(
            vec![Entry::new(1, base.params(), 0, t0), Entry::new(1, longer.params(), 4, t0 + 4 * slot_ms)],
            crate::consensus::fixture::NID,
        );
        let mut s = all_marked(2);
        assert_eq!(super::super::lapse::lease_ms_at(&sc, sc.slot_start_ms(2).unwrap()).unwrap(), base.lease_ms);
        let got = sweep_at(&mut s, &sc, 5, u64::MAX);
        assert_eq!(got.removed.len(), 2, "both leases ended at the fix's lease time under its leaseMs");
        assert_eq!(scan(&s).unwrap().candidates, 0);
        super::super::invariant::check(&s).unwrap();
    }

    #[test]
    fn rule_version_1s_fix_and_sweep_at_its_prices() {
        // The review's L4: one fix and one sweep under rule version 1's own
        // rule set, their work at v1Prices' rows: the fix by entries'
        // 3,700, 4,200, 3,700, 500 and 3,700, the sweep's 3,700 an entry,
        // 11,100 a removal and 3,700 a chunk.
        let v = Prices::table(chain_tx::rules::RuleSetKind::V1);
        let (f, cands) = (v.fix(), 2u64);
        let mut s = two([T0, T0]);
        let got = fix_under(&mut s, &crate::consensus::fixture::Day(vec![]), &sched_v1());
        // No list the day before; two candidates, each admitted with one
        // NAMED key and its party.
        assert_eq!(got.work, f.candidate() * cands + cands * (f.account() + f.key() + f.party()));
        let now = T0 + 12 * 3_600_000;
        let lease = Rules::v1([0; 32]).lease_ms;
        let mut s = two([now - lease, T0]);
        let _ = fix_under(&mut s, &crate::consensus::fixture::Day(vec![]), &sched_v1());
        let got = sweep_at(&mut s, &sched_v1(), 3, u64::MAX);
        assert_eq!(got.removed, vec![account(0)]);
        assert_eq!(got.work, v.sweep_chunk() + v.sweep_entry() + v.sweep_removal());
        assert_eq!((v.sweep_chunk(), v.sweep_entry(), v.sweep_removal()), (3_700, 3_700, 11_100));
    }

    #[test]
    fn the_sweep_keeps_an_entry_renewed_since_the_fix() {
        // 8.1: both leases end at the fix of N0 + 1, which marks both;
        // account 0 votes after it, so its lease runs again. Under draft D's
        // renewal rule (check 12's rule (c)) that vote clears account 0's own
        // mark, so the sweep reaches account 1 alone, removes it, and the
        // pass ends with no mark left; account 0 stays.
        let now = T0 + 12 * 3_600_000;
        let lease = Rules::with_later_ops([0; 32]).lease_ms;
        let mut s = two([now - lease, now - lease]);
        // Day N0's Roster record, which the fix that leaves no key keeps.
        typed::put(&mut s, &keys::roster(N0), &Roster { keys: 12, accounts: 7, w: 998, x: 998, ..Roster::default() })
            .unwrap();
        fix_at(&mut s);
        assert_eq!(typed::get::<crate::typed::LapseBits, _>(&s, &keys::lapse_bits(0)).unwrap().bits, vec![3]);
        super::super::votes::raise_last_vote(&mut s, &account(0), now + 1, false, &mut Default::default()).unwrap();
        let (sc, r) = (sched(2), roster());
        let cx = Cx8 {
            slot: 3,
            parent_slot: 2,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &r,
        };
        let swept = super::super::lapse::sweep(&mut s, &cx, u64::MAX).unwrap();
        assert_eq!(swept.removed, vec![account(1)], "the renewed entry stays");
        assert_eq!(scan(&s).unwrap().candidates, 1);
        assert!(!records::exists(&s, &keys::lapse_sweep()).unwrap(), "the pass ends");
        assert!(!records::exists(&s, &keys::lapse_bits(0)).unwrap(), "its marks with it");
        // Chunk 0 read once and account 1's mark reached and removed: account
        // 0's mark, cleared by its vote, is never reached.
        let l = Prices::table(chain_tx::rules::RuleSetKind::L);
        assert_eq!(swept.work, l.sweep_chunk() + l.sweep_entry() + l.sweep_removal());
        super::super::invariant::check(&s).unwrap();
    }

    #[test]
    fn the_invariant_catches_a_stale_entry_or_account_keys() {
        // 8.1's guards: an input written with no hook leaves its entry or
        // AccountKeys stale, and the invariant names it.
        use super::super::invariant::check;
        let s = two([T0, T0]);
        assert_eq!(check(&s), Ok(()));
        let mut stale = s.copy_full();
        let k = keys::validator_auth(&account(0));
        let va = typed::get::<ValidatorAuth, _>(&stale, &k).unwrap();
        typed::put(&mut stale, &k, &ValidatorAuth { weight: va.weight + 1, ..va }).unwrap();
        assert_eq!(check(&stale), Err(ExecError::Invariant("8.1's invariant: a stale CandidateAt entry")));
        let mut stale = s.copy_full();
        let ak = keys::account_keys(&account(1));
        let rec = typed::get::<AccountKeys, _>(&stale, &ak).unwrap();
        typed::put(&mut stale, &ak, &AccountKeys { wallets: vec![[9; 20]], ..rec }).unwrap();
        assert_eq!(check(&stale), Err(ExecError::Invariant("8.1's invariant: a stale AccountKeys record")));
        let mut stray = s.copy_full();
        typed::put(&mut stray, &keys::candidate_at(2), &CandidateAt { account: account(5), ..CandidateAt::default() })
            .unwrap();
        assert!(check(&stray).is_err(), "an entry past the list's end");
    }

    #[test]
    fn the_invariant_holds_placed_and_the_sweeps_marks() {
        // draft E 8.1's fifth list rule, Placed: each KeyAuth not BARRED
        // sits in its account's list at its index. A KeyAuth past the
        // list, a DROPPED one past it, one whose index holds another key,
        // one at the list's end over a stale KeyAuthAt, and one of an
        // account with no ValidatorAuth are each refused; a BARRED one off
        // the list is not. And the sweep's marks rule's three parts: a
        // LapseBits record only while a pass is under way, each record
        // with a mark (its last byte not zero), every mark below `next`.
        use super::super::invariant::check;
        use crate::typed::{BlsKey, LapseBits, LapseSweep};
        let s = two([T0, T0]);
        assert_eq!(check(&s), Ok(()));
        let a = account(0);
        let off = Err(ExecError::Invariant("8.1's invariant: a KeyAuth off its account's list"));
        let pk = [0x77; 48];
        let kid = validator_key_id(&pk);
        let ka = KeyAuth { account: a, pubkey: BlsKey(pk), share: 1, status: KeyAuth::NAMED, ..KeyAuth::default() };
        let with = |rec: KeyAuth, at: Option<u8>| {
            let mut t = s.copy_full();
            typed::put(&mut t, &keys::key_auth(&kid), &rec).unwrap();
            if let Some(j) = at {
                typed::put(&mut t, &keys::key_auth_at(&a, j), &KeyAuthAt { key_id: kid }).unwrap();
            }
            check(&t)
        };
        assert_eq!(with(KeyAuth { index: 5, ..ka }, None), off, "past a's list of 1");
        assert_eq!(with(KeyAuth { index: 5, status: KeyAuth::DROPPED, ..ka }, None), off, "DROPPED is not BARRED");
        assert_eq!(with(KeyAuth { index: 0, ..ka }, None), off, "index 0 holds a's own key");
        assert_eq!(with(KeyAuth { index: 1, ..ka }, Some(1)), off, "index 1 is a's listed, past its list");
        let mut t = s.copy_full();
        typed::put(&mut t, &keys::key_auth(&kid), &KeyAuth { account: account(9), ..ka }).unwrap();
        typed::put(&mut t, &keys::key_auth_at(&account(9), 0), &KeyAuthAt { key_id: kid }).unwrap();
        assert_eq!(check(&t), off, "an account with no ValidatorAuth, a KeyAuthAt planted");
        assert_eq!(
            with(KeyAuth { index: 5, status: KeyAuth::BARRED, ..ka }, None),
            Ok(()),
            "a BARRED key leaves its list"
        );
        // The marks.
        let sweep = |t: &mut State, next: u32| {
            typed::put(t, &keys::lapse_sweep(), &LapseSweep { lease_at_ms: T0, next }).unwrap();
        };
        let marked = |next: Option<u32>, bits: Vec<u8>| {
            let mut t = s.copy_full();
            if let Some(n) = next {
                sweep(&mut t, n);
            }
            typed::put(&mut t, &keys::lapse_bits(0), &LapseBits { bits }).unwrap();
            check(&t)
        };
        let no_pass = Err(ExecError::Invariant("8.1's invariant: a lapse mark with no sweep under way"));
        let no_mark = Err(ExecError::Invariant("8.1's invariant: a LapseBits record with no mark in its last byte"));
        let above = Err(ExecError::Invariant("8.1's invariant: a lapse mark at or above the sweep's cursor"));
        assert_eq!(marked(None, vec![1]), no_pass, "a mark with no pass under way");
        assert_eq!(marked(Some(9), vec![0]), no_mark, "a record of no mark");
        assert_eq!(marked(Some(9), vec![1, 0]), no_mark, "a trailing zero byte");
        assert_eq!(marked(Some(5), vec![1 << 5]), above, "a mark at next");
        assert_eq!(marked(Some(5), vec![1 << 4]), Ok(()), "a mark below next");
    }

    #[test]
    fn x_holds_the_weight_active_in_the_window() {
        // A fix at time 100 with a window of 30: activity at 70 counts, at
        // 69 not; an account with no activity (0) never counts, even when
        // the window reaches back to time 0. A first-day account's weight
        // is in F, outside X however active (8.1).
        let got = totals([(5, 70, false), (7, 69, false), (11, 100, false), (13, 0, false)], 100, 30).unwrap();
        assert_eq!(got, Weights { w: 36, x: 16, f: 0 });
        assert_eq!(totals([(5, 0, false), (7, 1, false)], 10, 30).unwrap(), Weights { w: 12, x: 7, f: 0 });
        let got = totals([(5, 70, true), (7, 100, false), (11, 0, true)], 100, 30).unwrap();
        assert_eq!((got, got.counted()), (Weights { w: 23, x: 7, f: 16 }, 7));
        assert!(totals([(u64::MAX, 1, false), (1, 1, false)], 10, 30).is_err());
    }

    /// Lists by day, for the shortcut's gates.
    struct Days(std::collections::BTreeMap<u32, Vec<RosterEntry>>);

    impl crate::consensus::RosterLists for Days {
        fn len(&self, day: u32) -> Result<u32, ExecError> {
            self.0.get(&day).map(|l| l.len() as u32).ok_or(ExecError::Invariant("no list"))
        }
        fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
            self.0.get(&day).and_then(|l| l.get(i as usize)).copied().ok_or(ExecError::Invariant("no entry"))
        }
    }

    fn entry(a: usize, k: u8, weight: u64, first: bool, active: bool) -> RosterEntry {
        RosterEntry { key_id: [k; 32], pubkey: [k; 48], account: account(a), weight, first, active }
    }

    /// The fix of N0 + 1 a gap block ran before, over `entries`.
    fn prev_fix(entries: Vec<RosterEntry>, flags: u8) -> Fixed {
        let record = Roster { flags, ..Roster::default() };
        Fixed {
            day: N0 + 1,
            record,
            entries,
            dropped: Vec::new(),
            work: 0,
            seat_reads: 0,
            identity_reads: 0,
            settled: false,
        }
    }

    #[test]
    fn the_shortcut_holds_only_by_its_four_gates() {
        // 8.1's exact shortcut for the fix of N0 + 2 at slot 6, after
        // this block's fix of N0 + 1 at slot 2: accounts 0 and 1 hold a key
        // each on both lists.
        let sc = sched(2);
        let one = vec![entry(0, 1, 300, false, true), entry(1, 2, 200, false, true)];
        let days = Days([(N0, one.clone())].into());
        let cx = Cx8 {
            slot: 6,
            parent_slot: 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &days,
        };
        let mut s = two([T0, T0]);
        // Day N0's Roster record, held (an all-zero record is no record).
        typed::put(&mut s, &keys::roster(N0), &Roster { keys: 2, accounts: 2, w: 500, ..Roster::default() }).unwrap();
        let prev = prev_fix(one.clone(), 0);
        let held = |s: &State, cx: &Cx8<'_>, last: Option<(&Fixed, u64)>| settled(s, cx, N0 + 2, 6, last).unwrap();
        assert!(held(&s, &cx, Some((&prev, 2))), "all four hold");
        // 1. This block ran the fix of day - 1, and day - 2's roster is held.
        assert!(!held(&s, &cx, None), "1: a block's first fix runs in full");
        let older = Fixed { day: N0, ..prev.clone() };
        assert!(!held(&s, &cx, Some((&older, 2))), "1: the fix before is not of day - 1");
        let mut gone = s.copy_full();
        records::remove(&mut gone, &keys::roster(N0)).unwrap();
        assert!(!held(&gone, &cx, Some((&prev, 2))), "1: day - 2's roster is gone");
        // 2. Each account as many entries on day - 1 as on day - 2.
        let two_keys = Days([(N0, vec![entry(0, 1, 150, false, true), entry(0, 3, 150, false, true), one[1]])].into());
        assert!(!held(&s, &Cx8 { rosters: &two_keys, ..cx }, Some((&prev, 2))), "2: account 0 had two entries");
        let other = Days([(N0, vec![one[0], entry(2, 2, 200, false, true)])].into());
        assert!(!held(&s, &Cx8 { rosters: &other, ..cx }, Some((&prev, 2))), "2: another account");
        // 3. The rule set in force at both fixes, not the entry: a second
        // entry from slot 4 with other values fails it, with the same
        // values holds it, and one that raises only the rule version fails
        // it (the reference, the rule version among the rule set).
        let base = sc.rules_at(0).unwrap().clone();
        let slot_ms = u64::from(base.slot_ms);
        for (mvw, holds) in [(base.min_vote_weight + 1, false), (base.min_vote_weight, true)] {
            let later = Rules { min_vote_weight: mvw, ..base.clone() };
            let entries = vec![
                chain_tx::schedule::Entry::new(1, base.params(), 0, T0),
                chain_tx::schedule::Entry::new(1, later.params(), 4, T0 + 4 * slot_ms),
            ];
            let two_entries = chain_tx::schedule::Schedule::new_l(entries, crate::consensus::fixture::NID);
            let got = held(&s, &Cx8 { sched: &two_entries, ..cx }, Some((&prev, 2)));
            assert_eq!(got, holds, "3: minVoteWeight {mvw} from slot 4");
        }
        let raised = vec![
            chain_tx::schedule::Entry::new(1, base.params(), 0, T0),
            chain_tx::schedule::Entry::new(2, vec![], 4, T0 + 4 * slot_ms),
        ];
        let raised = chain_tx::schedule::Schedule::new_l(raised, crate::consensus::fixture::NID);
        assert_eq!(raised.rules_at(4).map(|r| r.version), Some(2));
        assert!(
            !held(&s, &Cx8 { sched: &raised, ..cx }, Some((&prev, 2))),
            "3: rule version 2 from slot 4, no value moved"
        );
        // 4. No candidate's exclusion ends with day - 1; one through the
        // fix's own day, or one that ended before, leaves both fixes alike.
        for (until, holds) in [(N0 + 1, false), (N0 + 2, true), (N0, true)] {
            let mut s = s.copy_full();
            let rec = Incident { excluded_until_day: until, ..Incident::default() };
            typed::put(&mut s, &keys::incident(&account(1)), &rec).unwrap();
            hooks(&mut s);
            assert_eq!(held(&s, &cx, Some((&prev, 2))), holds, "4: excluded until {until}");
        }
    }

    #[test]
    fn the_shortcut_carries_the_entries_and_takes_the_flags_anew() {
        // fix_roster_settled at slot 6, 12:00 of N0 + 1: day N0 + 1's entries
        // again, none first-day, each active by its account's lastVoteMs at
        // this fix's time, one at the window's start and one a millisecond
        // before it; X their active weight, F 0, CAP_INACTIVE kept, KEPT
        // not set. A KEPT day before stays KEPT, its X, F and flags with it.
        let sc = sched(2);
        let now = sc.slot_start_ms(6).unwrap();
        let window = sc.rules_at(6).unwrap().active_window_ms;
        let mut s = two([T0, T0]);
        for (a, last) in [(0, now - window), (1, now - window - 1)] {
            let k = keys::validator_auth(&account(a));
            let va = typed::get::<ValidatorAuth, _>(&s, &k).unwrap();
            typed::put(&mut s, &k, &ValidatorAuth { last_vote_ms: last, ..va }).unwrap();
        }
        hooks(&mut s);
        let days = Days(Default::default());
        let cx = Cx8 {
            slot: 6,
            parent_slot: 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &days,
        };
        let prev = prev_fix(vec![entry(0, 1, 300, true, false), entry(1, 2, 200, false, true)], Roster::CAP_INACTIVE);
        let f = fix_settled(&mut s, &cx, N0 + 2, 6, &prev).unwrap();
        assert!(f.settled);
        let flags: Vec<_> = f.entries.iter().map(|e| (e.account, e.weight, e.first, e.active)).collect();
        assert_eq!(flags, vec![(account(0), 300, false, true), (account(1), 200, false, false)]);
        assert_eq!((f.record.w, f.record.x, f.record.f, f.record.flags), (500, 300, 0, Roster::CAP_INACTIVE));
        assert_eq!(typed::get::<Roster, _>(&s, &keys::roster(N0 + 2)).unwrap(), f.record);
        assert_eq!(flag_sums(&f.record, &f.entries), Ok(()));
        let kept_flags = Roster::KEPT | Roster::CAP_INACTIVE;
        let kept = Fixed { record: Roster { x: 123, f: 77, flags: kept_flags, ..Roster::default() }, ..prev.clone() };
        let f = fix_settled(&mut s.copy_full(), &cx, N0 + 2, 6, &kept).unwrap();
        assert_eq!(f.entries, kept.entries);
        assert_eq!((f.record.x, f.record.f, f.record.flags), (123, 77, kept_flags));
    }

    /// `n` candidates of weight 100 + i, one key each, each authorized at
    /// `authorized[i]`.
    fn many(authorized: &[u64]) -> State {
        let mut s = State::new();
        for (i, at) in authorized.iter().enumerate() {
            let a = account(i);
            let kid = validator_key_id(&[i as u8; 48]);
            let va = ValidatorAuth {
                keys: 1,
                listed: 1,
                candidate_at: i as u32 + 1,
                weight: 100 + i as u64,
                authorized_ms: *at,
                ..ValidatorAuth::default()
            };
            typed::put(&mut s, &keys::validator_auth(&a), &va).unwrap();
            typed::put(&mut s, &keys::key_auth_at(&a, 0), &KeyAuthAt { key_id: kid }).unwrap();
            let ka = KeyAuth {
                account: a,
                pubkey: typed::BlsKey([i as u8; 48]),
                share: 1,
                status: KeyAuth::NAMED,
                ..KeyAuth::default()
            };
            typed::put(&mut s, &keys::key_auth(&kid), &ka).unwrap();
            let e = CandidateAt { account: a, ..CandidateAt::default() };
            typed::put(&mut s, &keys::candidate_at(i as u32), &e).unwrap();
        }
        let n = authorized.len() as u32;
        typed::put(
            &mut s,
            &keys::roster_scan(),
            &RosterScan { candidates: n, oldest_roster: N0, ..RosterScan::default() },
        )
        .unwrap();
        hooks(&mut s);
        s
    }

    fn list_of(s: &State) -> Vec<B32> {
        (0..scan(s).unwrap().candidates)
            .map(|i| typed::get::<CandidateAt, _>(s, &keys::candidate_at(i)).unwrap().account)
            .collect()
    }

    #[test]
    fn the_reads_hold_the_list_a_fix_never_changes() {
        // A gap block's fixes from memory (`Reads`) hold the candidate
        // list's entries, which no fix changes: a lapsed entry is
        // passed over and stays. Accounts 1 and 4 of six have leases that
        // end at the first fix's lease time, 0 and 2 at the second's.
        let (sc, r) = (sched(2), roster());
        let lease = Rules::with_later_ops([0; 32]).lease_ms;
        let (t1, t2) = (T0 + 6 * 3_600_000, T0 + 30 * 3_600_000);
        let at = [t2 - lease, t1 - lease, t2 - lease, t1 + 1, t1 - lease, t1 + 1];
        let mut s = many(&at);
        let cx = Cx8 {
            slot: 2,
            parent_slot: 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &r,
        };
        let tdh = crate::tdh::HeldLists::new();
        let mut reads = Reads::default();
        let all: Vec<B32> = (0..6).map(account).collect();
        for (slot, lease_ms, kept) in [(2u64, t1, [0, 2, 3, 5].as_slice()), (6, t2, [3, 5].as_slice())] {
            let at = FixAt { day: N0 + 1, slot, lease_ms, anchor: false };
            let f = fix_with(&mut s, &Cx8 { slot, ..cx }, &tdh, at, &[], &mut reads).unwrap();
            let mut got: Vec<B32> = f.entries.iter().map(|e| e.account).collect();
            got.sort_unstable();
            assert_eq!(got, kept.iter().map(|i| account(*i)).collect::<Vec<_>>(), "lease time {lease_ms}");
            assert_eq!(list_of(&s), all, "the list stays as it was");
            let held: Vec<B32> = reads.entries.as_ref().unwrap().iter().map(|e| e.account).collect();
            assert_eq!(held, all, "the held list is state's, in order");
            assert_eq!(
                typed::get::<LapseSweep, _>(&s, &keys::lapse_sweep()).unwrap(),
                LapseSweep { lease_at_ms: lease_ms, next: 6 }
            );
            super::super::invariant::check(&s).unwrap();
        }
    }

    /// A leaf of TDH day 8: wallet `0xA0 + i` (account `i`'s), cluster
    /// `cid`, its identityTDH, walletTDH and walletCount.
    fn leaf_of(i: usize, cid: u8, identity: u64, own: u64, count: u8) -> crate::tdh::TdhLeaf {
        crate::tdh::TdhLeaf {
            wallet: [0xA0 + i as u8; 20],
            cid: [cid; 32],
            identity_tdh: identity,
            wallet_tdh: own,
            wallet_count: count,
        }
    }

    /// TDH day 8's lists `leaves`, current (`Meta.tdhCycleCurrent` 8).
    fn day_8(s: &mut State, mut leaves: Vec<crate::tdh::TdhLeaf>) -> crate::tdh::HeldLists {
        use crate::tdh::{HeldLists, Lists};
        leaves.sort_by_key(|l| l.wallet);
        let mut held = HeldLists::new();
        let d = held.insert_lists(8, Lists { leaves, ..Lists::default() }).unwrap();
        typed::put(s, &keys::tdh_day(8), &d.tdh_day()).unwrap();
        typed::put(s, &keys::meta(), &Meta { tdh_cycle_current: 8 }).unwrap();
        held
    }

    /// The fix of `at.day` at `at.slot` with TDH day 8's `leaves`, by
    /// entries and by records, the two alike in entries, record, work and
    /// state; then 8.1's invariant.
    fn fix_both(s: &mut State, leaves: Vec<crate::tdh::TdhLeaf>, rosters: &dyn crate::consensus::RosterLists) -> Fixed {
        fix_both_in(s, leaves, rosters, &[])
    }

    /// `fix_both` under the group table `groups`.
    fn fix_both_in(
        s: &mut State,
        leaves: Vec<crate::tdh::TdhLeaf>,
        rosters: &dyn crate::consensus::RosterLists,
        groups: &[Group],
    ) -> Fixed {
        fix_pair_in(s, leaves, rosters, groups).0
    }

    /// `fix_both_in`'s two fixes, by entries and by records.
    fn fix_pair_in(
        s: &mut State,
        leaves: Vec<crate::tdh::TdhLeaf>,
        rosters: &dyn crate::consensus::RosterLists,
        groups: &[Group],
    ) -> (Fixed, Fixed) {
        fix_pair_under(s, leaves, rosters, groups, &sched(2))
    }

    /// `fix_pair_in` under schedule `sc`, the fix at its slot 2.
    fn fix_pair_under(
        s: &mut State,
        leaves: Vec<crate::tdh::TdhLeaf>,
        rosters: &dyn crate::consensus::RosterLists,
        groups: &[Group],
        sc: &chain_tx::schedule::Schedule,
    ) -> (Fixed, Fixed) {
        let held = day_8(s, leaves);
        hooks(s);
        let cx =
            Cx8 { slot: 2, parent_slot: 1, parent_root: [0; 32], sched: sc, names: &EveryHolder, bls: &NoBls, rosters };
        let at = FixAt::alone(cx.sched, N0 + 1, 2).unwrap();
        let mut r = s.copy_full();
        let f = fix(s, &cx, &held, at, groups).unwrap();
        let g = fix_by_records(&mut r, &cx, &held, at, groups).unwrap();
        assert_eq!((&f.entries, &f.record), (&g.entries, &g.record), "the fix by records agrees");
        assert_eq!(s.roots(), r.roots(), "both write the same state");
        super::super::invariant::check(&*s).unwrap();
        (f, g)
    }

    /// Each kept account and its counted weight, ascending by account.
    fn counted(f: &Fixed) -> Vec<(B32, u64)> {
        let mut m = std::collections::BTreeMap::new();
        for e in &f.entries {
            *m.entry(e.account).or_insert(0u64) += e.weight;
        }
        m.into_iter().collect()
    }

    /// `authVersion` for account `i`, which no fix reads.
    fn version(s: &mut State, i: usize, v: u64) {
        let k = keys::validator_auth(&account(i));
        let va = typed::get::<ValidatorAuth, _>(s, &k).unwrap();
        typed::put(s, &k, &ValidatorAuth { auth_version: v, ..va }).unwrap();
    }

    /// Account `i`'s AuthSource, GRANT of Ethereum block `block` at
    /// `authVersion` `v`: the seat's key from rule version 2 on.
    fn source(s: &mut State, i: usize, block: u64, v: u64) {
        let r = AuthSource { source: AuthSource::GRANT, ref_block_number: block, auth_version: v };
        typed::put(s, &keys::auth_source(&account(i)), &r).unwrap();
    }

    #[test]
    fn the_fix_counts_one_seat_a_cid() {
        // the reference 8.1 step 3 (identity weight): accounts 0 to 2,
        // stored weights 100 to 102, are three wallets of cluster 0xC0, its
        // identityTDH 500; account 3, weight 103, is alone. The seat is the
        // greatest authorizedMs: accounts 1 and 2 tie at T0 + 9, so the
        // ascending account, 1, takes it at min(101, 500); accounts 0 and 2
        // are left out. Neither authVersion nor AuthSource is the key in
        // rule version 1: account 0's are the greatest. Account 3 counts its
        // own weight.
        let mut s = many(&[T0 + 5, T0 + 9, T0 + 9, T0]);
        for (i, v) in [(0, 9), (1, 1), (2, 2), (3, 1)] {
            version(&mut s, i, v);
        }
        source(&mut s, 0, 300, 9);
        let leaves = vec![
            leaf_of(0, 0xC0, 500, 300, 3),
            leaf_of(1, 0xC0, 500, 150, 3),
            leaf_of(2, 0xC0, 500, 50, 3),
            leaf_of(3, 0xC3, 103, 103, 1),
        ];
        let f = fix_both(&mut s, leaves, &roster());
        assert_eq!(counted(&f), vec![(account(1), 101), (account(3), 103)]);
        assert_eq!(scan(&s).unwrap().candidates, 4, "the others stay listed");
        // The work: every admitted account's AccountKeys and leaf, as
        // before the seat, and the named keys of the two kept.
        let p = Prices::table(chain_tx::rules::RuleSetKind::L).fix();
        assert_eq!(f.work, 12 * p.previous() + 4 * p.candidate() + 4 * p.account() + 4 * p.party() + 2 * p.key());
    }

    #[test]
    fn the_seat_counts_at_most_the_fix_days_identity_tdh() {
        // 8.1 step 3: the seat counts the smaller of its stored weight and
        // its leaf's identityTDH on the day execution reads, so a cluster
        // that splits while the scan lags counts each part at most its own
        // TDH. Accounts 0 and 1 (stored 100 and 101) were one cluster;
        // day 8 has split it, 0 now with identityTDH 60, 1 with 400 of a
        // cluster of its own, both of two wallets.
        let mut s = many(&[T0, T0]);
        let leaves = vec![leaf_of(0, 0xC0, 60, 60, 2), leaf_of(1, 0xC1, 400, 300, 2)];
        let f = fix_both(&mut s, leaves, &roster());
        assert_eq!(counted(&f), vec![(account(0), 60), (account(1), 101)]);
    }

    #[test]
    fn the_seat_is_taken_among_the_admitted() {
        // 8.1 step 3: a lapsed (step 1) or excluded (step 2) account is not
        // admitted, so the cluster's next admitted account takes the seat.
        // Accounts 0 to 2 are cluster 0xC0's, identityTDH 500. Account 1,
        // the latest authorized, is excluded through the fix's day: the seat
        // is account 2, at 102. Taken before admission, it would be account
        // 1, and the cluster would count nothing.
        let mut s = many(&[T0 + 5, T0 + 9, T0 + 7]);
        let rec = Incident { excluded_until_day: N0 + 1, ..Incident::default() };
        typed::put(&mut s, &keys::incident(&account(1)), &rec).unwrap();
        let leaves = vec![leaf_of(0, 0xC0, 500, 1, 3), leaf_of(1, 0xC0, 500, 1, 3), leaf_of(2, 0xC0, 500, 1, 3)];
        let f = fix_both(&mut s, leaves.clone(), &roster());
        assert_eq!(counted(&f), vec![(account(2), 102)]);
        // Account 2 authorized last, but its lease ends at the fix's lease
        // time (step 1); accounts 0 and 1, authorized before it, vote, so
        // their leases run: account 1, the later of the two, takes the seat.
        let lease = Rules::with_later_ops([0; 32]).lease_ms;
        let lease_time = sched(2).slot_start_ms(2).unwrap();
        let mut s = many(&[lease_time - lease - 30, lease_time - lease - 20, lease_time - lease]);
        for i in [0, 1] {
            let k = keys::validator_auth(&account(i));
            let va = typed::get::<ValidatorAuth, _>(&s, &k).unwrap();
            typed::put(&mut s, &k, &ValidatorAuth { last_vote_ms: T0, ..va }).unwrap();
        }
        let f = fix_both(&mut s, leaves, &roster());
        assert_eq!(counted(&f), vec![(account(1), 101)]);
        assert_eq!(typed::get::<LapseSweep, _>(&s, &keys::lapse_sweep()).unwrap().lease_at_ms, lease_time);
    }

    #[test]
    fn a_leaf_above_16_wallets_and_no_leaf_count_at_most_their_days_weight() {
        // 8.1 step 3: a leaf of a cluster above 16 wallets is a cluster of
        // its own (5.2), whose party is its account, with no seat; it
        // counts the smaller of its stored weight and its walletTDH. An
        // account with no leaf on the day counts 0. Accounts 0 and 1 share
        // cid 0xC0 in leaves of 17 wallets, walletTDH 5 and 700; account 2
        // has no leaf; account 3 is alone, identityTDH 900.
        let mut s = many(&[T0, T0, T0, T0]);
        let leaves =
            vec![leaf_of(0, 0xC0, 9_000, 5, 17), leaf_of(1, 0xC0, 9_000, 700, 17), leaf_of(3, 0xC3, 900, 900, 1)];
        let f = fix_both(&mut s, leaves, &roster());
        assert_eq!(counted(&f), vec![(account(0), 5), (account(1), 101), (account(3), 103)]);
    }

    #[test]
    fn stale_stored_weights_count_at_most_the_fix_days_tdh() {
        // Review (b)'s two probes of draft F's step 3, whose text bounds
        // only the seat. Eight wallets of one cluster, each stored at the
        // cluster's identityTDH before it grew past 16 wallets (stored 100
        // to 107, 828 in all), walletTDH 1 each on the fix's day: each
        // counts 1, 8 in all, the day's TDH.
        let mut s = many(&[T0; 8]);
        let leaves: Vec<_> = (0..8).map(|i| leaf_of(i, 0xC0, 8, 1, 17)).collect();
        let f = fix_both(&mut s, leaves, &roster());
        assert_eq!(counted(&f).iter().map(|x| x.1).sum::<u64>(), 8);
        assert_eq!(counted(&f).len(), 8);
        // Seven wallets with no leaf on the fix's day and a seat whose
        // cluster's identityTDH is 100 (stored 100 to 107, 828): the seat
        // counts 100, the seven 0.
        let mut s = many(&[T0; 8]);
        let f = fix_both(&mut s, vec![leaf_of(0, 0xC0, 100, 100, 1)], &roster());
        assert_eq!(counted(&f), vec![(account(0), 100)]);
    }

    #[test]
    fn an_account_counting_0_is_left_out_before_the_slices() {
        // the reference 8.1 step 3 (lines 49550-49553): an account
        // whose count is 0, a non-seat or one with no leaf, is left out
        // before the slices: its AccountKeys and leaf are read, its keys
        // are not. Account 0, of three keys, has no leaf on the fix's day;
        // then it is a non-seat of cluster 0xC0 beside account 1, the
        // seat. Both fixes cost the same: four accounts' AccountKeys and
        // leaves, and only the kept accounts' keys, one each.
        let three = |s: &mut State| {
            let a = account(0);
            let k = keys::validator_auth(&a);
            let va = typed::get::<ValidatorAuth, _>(&*s, &k).unwrap();
            typed::put(s, &k, &ValidatorAuth { keys: 3, listed: 3, ..va }).unwrap();
            for j in 1..3u8 {
                let kid = validator_key_id(&[0x40 + j; 48]);
                typed::put(s, &keys::key_auth_at(&a, j), &KeyAuthAt { key_id: kid }).unwrap();
                let ka = KeyAuth {
                    account: a,
                    pubkey: typed::BlsKey([0x40 + j; 48]),
                    share: 1,
                    status: KeyAuth::NAMED,
                    index: j,
                    ..KeyAuth::default()
                };
                typed::put(s, &keys::key_auth(&kid), &ka).unwrap();
            }
        };
        let p = Prices::table(chain_tx::rules::RuleSetKind::L).fix();
        let want = 12 * p.previous() + 4 * p.candidate() + 4 * p.account() + 4 * p.party() + 3 * p.key();
        let rest = vec![leaf_of(1, 0xC0, 500, 1, 2), leaf_of(2, 0xC2, 102, 102, 1), leaf_of(3, 0xC3, 103, 103, 1)];
        let mut s = many(&[T0, T0 + 9, T0, T0]);
        three(&mut s);
        let leafless = fix_both(&mut s, rest.clone(), &roster());
        assert_eq!(counted(&leafless), vec![(account(1), 101), (account(2), 102), (account(3), 103)]);
        assert_eq!(leafless.work, want, "no leaf: its three keys are not read");
        let mut s = many(&[T0, T0 + 9, T0, T0]);
        three(&mut s);
        let mut leaves = rest;
        leaves.push(leaf_of(0, 0xC0, 500, 1, 2));
        let non_seat = fix_both(&mut s, leaves, &roster());
        assert_eq!(counted(&non_seat), counted(&leafless));
        assert_eq!(non_seat.work, want, "a non-seat: its three keys are not read");
    }

    /// Account `i`'s stored weight `w`.
    fn weigh(s: &mut State, i: usize, w: u64) {
        let k = keys::validator_auth(&account(i));
        let va = typed::get::<ValidatorAuth, _>(&*s, &k).unwrap();
        typed::put(s, &k, &ValidatorAuth { weight: w, ..va }).unwrap();
    }

    /// H1's world: account 0's unlisted wallet holds the seat of the
    /// cluster of wallet 0xB0 at 1,000, account 1 is alone at 1,000 and
    /// accounts 2 to 6 at 100; group table G lists 0xB0 and account 1's
    /// wallet, cut, and table H account 1's wallet alone.
    fn seated_for_a_group() -> (State, Vec<crate::tdh::TdhLeaf>, Vec<Group>, Vec<Group>) {
        use cap::Flag::Cut;
        let mut s = many(&[T0; 7]);
        weigh(&mut s, 0, 1_000);
        weigh(&mut s, 1, 1_000);
        for i in 2..7 {
            weigh(&mut s, i, 100);
        }
        let mut leaves = vec![
            leaf_of(0, 0xC0, 1_000, 0, 2),
            crate::tdh::TdhLeaf {
                wallet: [0xB0; 20],
                cid: [0xC0; 32],
                identity_tdh: 1_000,
                wallet_tdh: 1_000,
                wallet_count: 2,
            },
            leaf_of(1, 0xC1, 1_000, 1_000, 1),
        ];
        leaves.extend((2..7).map(|i| leaf_of(i, 0xC0 + i as u8, 100, 100, 1)));
        let g = vec![Group { name: "G".into(), wallets: vec![([0xB0; 20], Cut), ([0xA1; 20], Cut)] }];
        let h = vec![Group { name: "H".into(), wallets: vec![([0xA1; 20], Cut)] }];
        (s, leaves, g, h)
    }

    #[test]
    fn a_blocks_fixes_read_each_tables_own_groups() {
        // A gap block's fixes hold their reads (`Reads`), the groups by cid
        // among them, for the table a fix passes. Two fixes from one Reads
        // with two tables: G, which lists account 0's cluster, counts it
        // with account 1, 62 each; H, which lists account 1 alone, leaves
        // account 0 its own party, seven parties, 166 each. G's map held for
        // H would put account 0 in H.
        let (mut s, leaves, g, h) = seated_for_a_group();
        let held = day_8(&mut s, leaves);
        hooks(&mut s);
        let (sc, r) = (sched(2), roster());
        let cx = Cx8 {
            slot: 2,
            parent_slot: 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &r,
        };
        let at = FixAt::alone(cx.sched, N0 + 1, 2).unwrap();
        let mut reads = Reads::default();
        let mut s2 = s.copy_full();
        let first = fix_with(&mut s, &cx, &held, at, &g, &mut reads).unwrap();
        assert_eq!(&counted(&first)[..2], &[(account(0), 62), (account(1), 62)]);
        let second = fix_with(&mut s2, &cx, &held, at, &h, &mut reads).unwrap();
        assert_eq!(&counted(&second)[..2], &[(account(0), 166), (account(1), 166)]);
        // The same table again is held: the same fix.
        let mut s3 = s2.copy_full();
        let third = fix_with(&mut s3, &cx, &held, at, &h, &mut reads).unwrap();
        assert_eq!(counted(&third), counted(&second));
    }

    #[test]
    fn an_unlisted_wallet_seated_for_a_listed_cluster_counts_in_its_group() {
        // the reference 8.1 step 3 (lines 49523-49531, the spec
        // review's H1): the group test follows the cluster. Group
        // G, cut, lists wallet 0xB0 and account 1's wallet. Account 0's
        // wallet, unlisted, is 0xB0's cluster's other wallet, and holds its
        // seat at identityTDH 1,000; account 1 is alone at 1,000; accounts 2
        // to 6 are alone at 100. Account 0 counts in G with account 1, one
        // party of 2,000 among six, the cap active: its level is 124, which
        // G splits pro rata, 62 each. By its own wallet account 0 would be a
        // party of its own, seven parties, a level of 166 for each of the
        // two. Each fix reads G's two listed wallets' leaves.
        let (mut s, leaves, g, _) = seated_for_a_group();
        let f = fix_both_in(&mut s, leaves, &roster(), &g);
        let mut want = vec![(account(0), 62), (account(1), 62)];
        want.extend((2..7).map(|i| (account(i), 100)));
        assert_eq!(counted(&f), want);
        assert_eq!(f.record.flags & Roster::CAP_INACTIVE, 0, "six parties: the cap is active");
        let p = Prices::table(chain_tx::rules::RuleSetKind::L).fix();
        assert_eq!(
            f.work,
            12 * p.previous() + 7 * p.candidate() + 7 * p.account() + 7 * p.party() + 7 * p.key() + 2 * p.party(),
            "each listed wallet's leaf is read"
        );
    }

    #[test]
    fn a_cids_group_is_the_first_listing_it_at_its_strongest_flag() {
        // the reference 8.1 step 3 (lines 49520-49531, `cap::cid_groups`):
        // each listed wallet's leaf
        // is read, in the table's order. Cid 1 has wallets 1 to 3: group 0
        // lists 1 as full and 2 as cut, so cid 1 is group 0's, cut, the
        // strongest; group 1 lists 3, cut, and also 5, of cid 5 alone, so
        // cid 5 is group 1's. Group 2 lists 6, cut, then 7, exempt, both of
        // cid 6: cut. Wallet 8 has a leaf above 16 wallets and 9 none: they
        // map no cid.
        use cap::Flag::{Cut, Exempt, Full};
        let g = |name: &str, ws: &[(u8, cap::Flag)]| Group {
            name: name.into(),
            wallets: ws.iter().map(|(w, f)| ([*w; 20], *f)).collect(),
        };
        let groups = vec![
            g("g0", &[(1, Full), (2, Cut), (8, Cut)]),
            g("g1", &[(3, Cut), (5, Full)]),
            g("g2", &[(6, Cut), (7, Exempt), (9, Full)]),
        ];
        let cid = |w: u8| -> Option<B32> {
            match w {
                1..=3 => Some([1; 32]),
                5 => Some([5; 32]),
                6 | 7 => Some([6; 32]),
                _ => None,
            }
        };
        let mut read = Vec::new();
        let got = cap::cid_groups::<()>(&groups, &mut |w| {
            read.push(w[0]);
            Ok(cid(w[0]))
        })
        .unwrap();
        assert_eq!(read, vec![1, 2, 8, 3, 5, 6, 7, 9], "every listed wallet, in the table's order");
        assert_eq!(cap::listed_wallets(&groups), 8);
        let want: cap::CidGroups = [([1; 32], (0, Cut)), ([5; 32], (1, Full)), ([6; 32], (2, Cut))].into();
        assert_eq!(got, want);
        // Cut listed first, then full: still cut.
        let swapped = vec![g("g0", &[(2, Cut), (1, Full)])];
        let got = cap::cid_groups::<()>(&swapped, &mut |w| Ok(cid(w[0]))).unwrap();
        assert_eq!(got.get(&[1; 32]), Some(&(0, Cut)));
        assert_eq!(cap::listed_wallets(&cap::groups_v1()), 17, "rule version 1's table");
    }

    #[test]
    fn a_wallet_two_groups_list_is_one_read() {
        // the reference 8.1 step 3 (the draft rules lines 49525-49527 and
        // 49780): each fix reads the table's distinct listed wallets. Table
        // T lists wallet 0xB0 in G, cut, and again in K, full, beside
        // account 1's wallet in G: two distinct wallets, three listings.
        // 0xB0's leaf is read once, its cid maps to G, the first group, and
        // both fixes cost what they cost under G alone, with the same
        // counts.
        use cap::Flag::{Cut, Full};
        let (mut s, leaves, g, _) = seated_for_a_group();
        let mut t = g.clone();
        t.push(Group { name: "K".into(), wallets: vec![([0xB0; 20], Full)] });
        assert_eq!(cap::listed_wallets(&t), 2);
        let mut reads = Vec::new();
        let by = cap::cid_groups::<()>(&t, &mut |w| {
            reads.push(w[0]);
            Ok((w[0] == 0xB0).then_some([0xC0; 32]))
        })
        .unwrap();
        assert_eq!(reads, vec![0xB0, 0xA1], "one read a distinct wallet");
        assert_eq!(by, [([0xC0; 32], (0, Cut))].into());
        let mut s2 = s.copy_full();
        let (f, r) = fix_pair_in(&mut s, leaves.clone(), &roster(), &t);
        let (f1, r1) = fix_pair_in(&mut s2, leaves, &roster(), &g);
        assert_eq!(counted(&f), counted(&f1));
        assert_eq!((f.work, r.work), (f1.work, r1.work), "the duplicate listing costs nothing");
        let p = Prices::table(chain_tx::rules::RuleSetKind::L).fix();
        assert_eq!(
            f.work,
            12 * p.previous() + 7 * p.candidate() + 7 * p.account() + 7 * p.party() + 7 * p.key() + 2 * p.party()
        );
    }

    #[test]
    fn group_of_goes_by_the_cluster_or_by_the_own_wallet() {
        // the reference 8.1 step 3 (lines 49523-49531): an address
        // account whose leaf has at most 16
        // wallets is in its cid's group, whatever its own wallet; a leaf
        // above 16 wallets, no leaf, a fix before the first TDH day and [L]
        // an identity go by their own wallets (`cap::account_group`).
        use cap::Flag::{Cut, Full};
        let groups = vec![Group { name: "g".into(), wallets: vec![([0xB0; 20], Cut), ([0xB1; 20], Full)] }];
        let cids: cap::CidGroups = [([0xC0; 32], (0, Cut))].into();
        let unlisted = [[0xA0u8; 20]];
        let listed = [[0xB1u8; 20]];
        assert_eq!(group_of(Place::Cluster([0xC0; 32], 9), &unlisted, &cids, &groups), Some((0, Cut)));
        assert_eq!(group_of(Place::Cluster([0xC9; 32], 9), &unlisted, &cids, &groups), None);
        for p in [Place::Alone(9), Place::NoLeaf, Place::NoDay, Place::Identity] {
            assert_eq!(group_of(p, &unlisted, &cids, &groups), None, "{p:?}");
            assert_eq!(group_of(p, &listed, &cids, &groups), Some((0, Full)), "{p:?}");
        }
    }

    /// `sched(2)`'s clock with rule version 2 from slot 1, on $fake6529, and
    /// with `switch` rule version 3 from slot 2, the switch to $6529, as
    /// grantJoin's vectors have it under rule set L
    /// (`GRANT_JOIN_SWITCH_RULE_VERSION`; the first chain's is 5).
    fn sched_v2(switch: bool) -> chain_tx::schedule::Schedule {
        use chain_tx::schedule::{Entry, Schedule};
        let r1 = sched(2).rules_at(0).unwrap().clone();
        let (t0, slot_ms) = (u64::from(N0) * chain_tx::rules::DAY_MS, u64::from(r1.slot_ms));
        // Rule version 2 keeps minTxRuleVersion 1 (8.1); the switch after it
        // is rule version 3 on $6529, grantJoin's.
        let r2 = Rules { version: chain_tx::rules::JOIN_RULE_VERSION, ..r1.clone() };
        let mut es = vec![Entry::new(1, r1.params(), 0, t0), Entry::new(r2.version, r2.params(), 1, t0 + slot_ms)];
        if switch {
            let r3 = Rules {
                version: chain_tx::rules::GRANT_JOIN_SWITCH_RULE_VERSION,
                min_tx_rule_version: chain_tx::rules::GRANT_JOIN_SWITCH_RULE_VERSION,
                currency_asset: chain_tx::ids::asset_6529(),
                issuance_start_day: N0,
                ..r1
            };
            es.push(Entry::new(r3.version, r3.params(), 2, t0 + 2 * slot_ms));
        }
        Schedule::new_l(es, crate::consensus::fixture::NID)
    }

    #[test]
    fn from_rule_version_2_the_seat_is_the_greatest_auth_source() {
        // the reference 8.1 step 3 (lines 49564-49596, and the work row
        // at line 49781; rc.17 item 8): from rule version 2 on, under either
        // currency, a cid of two or more admitted address accounts seats the
        // greatest AuthSource (refBlockNumber, authVersion), then the
        // greatest authorizedMs, then the ascending account, reading
        // AuthSource only for such a cid, each at WORK_FIX_SEAT, and no
        // ValidatorAuth for it. Accounts 0 to 2 are cluster 0xC0's
        // (identityTDH 500), authorized at T0 + 9, + 5 and + 5, account 0's
        // AuthSource of block 100 at authVersion 9 and accounts 1's and 2's
        // of block 200 at authVersion 1; account 3 is alone. Rule version 1
        // seats account 0, the latest, and reads no AuthSource. Rule version
        // 2 seats account 1: block 200 above 100 whatever the authVersion,
        // then account 2's tie on the pair and on authorizedMs to the
        // ascending account, three reads and none for account 3's cid of
        // one. After the switch, at rule version 3 on $6529, the same. Then:
        // account 2 at authVersion 2 of the same block takes it; account 2
        // authorized later, at T0 + 7, takes it at an equal pair; and account
        // 0 with no record, a kind 1 under rule version 1, ranks above every
        // block.
        let leaves = vec![
            leaf_of(0, 0xC0, 500, 1, 3),
            leaf_of(1, 0xC0, 500, 1, 3),
            leaf_of(2, 0xC0, 500, 1, 3),
            leaf_of(3, 0xC3, 103, 103, 1),
        ];
        let world = |at: [u64; 4], sources: &[(usize, u64, u64)]| {
            let mut s = many(&at);
            for &(i, block, v) in sources {
                source(&mut s, i, block, v);
            }
            s
        };
        let base = [(0, 100, 9), (1, 200, 1), (2, 200, 1), (3, 50, 1)];
        let at = [T0 + 9, T0 + 5, T0 + 5, T0];
        let p = Prices::table(chain_tx::rules::RuleSetKind::L).fix();
        let (f1, r1) = fix_pair_under(&mut world(at, &base), leaves.clone(), &roster(), &[], &sched(2));
        assert_eq!(counted(&f1), vec![(account(0), 100), (account(3), 103)], "rule version 1: authorizedMs");
        let (f2, r2) = fix_pair_under(&mut world(at, &base), leaves.clone(), &roster(), &[], &sched_v2(false));
        assert_eq!(counted(&f2), vec![(account(1), 101), (account(3), 103)], "rule version 2: the block first");
        assert_eq!(f2.work, f1.work + 3 * p.seat(), "the cid of three's AuthSources, none for a cid of one");
        assert_eq!(r2.work, r1.work + 3 * p.seat(), "the fix by records charges the same reads");
        assert_eq!((f1.seat_reads, f2.seat_reads, r2.seat_reads), (0, 3, 3), "the reads the fixes report");
        let (f3, _) = fix_pair_under(&mut world(at, &base), leaves.clone(), &roster(), &[], &sched_v2(true));
        assert_eq!(
            sched_v2(true).rules_at(2).map(|r| (r.version, r.currency_asset)),
            Some((3, chain_tx::ids::asset_6529()))
        );
        assert_eq!((counted(&f3), f3.work), (counted(&f2), f2.work), "the order holds after the switch");
        let version = [(0, 100, 9), (1, 200, 1), (2, 200, 2), (3, 50, 1)];
        let (f4, _) = fix_pair_under(&mut world(at, &version), leaves.clone(), &roster(), &[], &sched_v2(false));
        assert_eq!(counted(&f4), vec![(account(2), 102), (account(3), 103)], "one block: authVersion");
        let later = [T0 + 9, T0 + 5, T0 + 7, T0];
        let (f5, _) = fix_pair_under(&mut world(later, &base), leaves.clone(), &roster(), &[], &sched_v2(false));
        assert_eq!(counted(&f5), vec![(account(2), 102), (account(3), 103)], "an equal pair: authorizedMs");
        let chain = [(1, 200, 1), (2, 200, 1), (3, 50, 1)];
        let (f6, _) = fix_pair_under(&mut world(at, &chain), leaves, &roster(), &[], &sched_v2(false));
        assert_eq!(counted(&f6), vec![(account(0), 100), (account(3), 103)], "no record: above every block");
    }

    #[test]
    fn a_fix_before_the_first_tdh_day_counts_the_genesis_weights() {
        // 8.1 step 3 (the reference lines 49544-49546): before the first
        // TDH day applies, `Meta.tdhCycleCurrent` 0, the fix holds no wallet
        // list and counts the stored weights, the genesis file's. Three
        // address accounts at 100 to 102 each keep theirs, each its own
        // party; read as accounts with no leaf, they would count 0 and the
        // fix would keep the day before's roster.
        let mut s = many(&[T0, T0, T0]);
        hooks(&mut s);
        let held = crate::tdh::HeldLists::new();
        let sc = sched(2);
        let r = roster();
        let cx = Cx8 {
            slot: 2,
            parent_slot: 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &r,
        };
        assert_eq!(typed::get::<Meta, _>(&s, &keys::meta()).unwrap().tdh_cycle_current, 0);
        let at = FixAt::alone(cx.sched, N0 + 1, 2).unwrap();
        let mut by_records = s.copy_full();
        let f = fix(&mut s, &cx, &held, at, &[]).unwrap();
        let g = fix_by_records(&mut by_records, &cx, &held, at, &[]).unwrap();
        assert_eq!(counted(&f), vec![(account(0), 100), (account(1), 101), (account(2), 102)]);
        assert_eq!((&f.entries, f.record.flags & Roster::KEPT), (&g.entries, 0));
    }

    #[test]
    fn the_seats_inputs_alone() {
        // `cid_seats` itself: the greatest authorizedMs, ties to the
        // ascending account, at min(weight, identityTDH); a leaf above 16
        // at min(weight, walletTDH); an identity and an account before the
        // first TDH day at their weight; one with no leaf counts 0 and is
        // left out, as a non-seat is.
        let a = |i: u8| {
            let mut x = [0u8; 32];
            x[31] = i;
            x
        };
        let c = |i: u8| Place::Cluster([i; 32], 50);
        let xs = [
            SeatIn { account: a(3), weight: 70, authorized_ms: 9, place: c(1) },
            SeatIn { account: a(2), weight: 40, authorized_ms: 9, place: c(1) },
            SeatIn { account: a(1), weight: 90, authorized_ms: 8, place: c(1) },
            SeatIn { account: a(4), weight: 30, authorized_ms: 1, place: c(2) },
            SeatIn { account: a(5), weight: 9, authorized_ms: 1, place: Place::NoLeaf },
            SeatIn { account: a(6), weight: 9, authorized_ms: 1, place: Place::Alone(4) },
            SeatIn { account: a(7), weight: 9, authorized_ms: 1, place: Place::Alone(40) },
            SeatIn { account: a(8), weight: 9, authorized_ms: 1, place: Place::Identity },
            SeatIn { account: a(9), weight: 9, authorized_ms: 1, place: Place::NoDay },
        ];
        let got: Vec<(B32, u64)> = cid_seats(&xs).into_iter().collect();
        assert_eq!(got, vec![(a(2), 40), (a(4), 30), (a(6), 4), (a(7), 9), (a(8), 9), (a(9), 9)]);
        let one = [SeatIn { account: a(3), weight: 70, authorized_ms: 9, place: c(1) }];
        assert_eq!(cid_seats(&one).into_iter().collect::<Vec<_>>(), vec![(a(3), 50)]);
    }

    #[test]
    fn a_gap_that_changes_the_seat_takes_the_full_fix() {
        // 8.1's shortcut and the seat: in a gap block no AUTH runs, so no
        // authorizedMs moves, and no TDH apply, so `Meta.tdhCycleCurrent`
        // and the leaves stay; the seat moves only with admission, which
        // the four gates already hold. Accounts 0 and 1 are cluster 0xC0's,
        // account 1 the latest authorized and excluded through N0 + 1: the
        // fix of N0 + 1 seats account 0. For N0 + 2 its exclusion has ended
        // with day - 1, so gate 4 refuses the shortcut, and the full fix
        // seats account 1.
        let mut s = many(&[T0, T0 + 9]);
        let rec = Incident { excluded_until_day: N0 + 1, ..Incident::default() };
        typed::put(&mut s, &keys::incident(&account(1)), &rec).unwrap();
        let leaves = vec![leaf_of(0, 0xC0, 500, 1, 2), leaf_of(1, 0xC0, 500, 1, 2)];
        let first = fix_both(&mut s, leaves, &roster());
        assert_eq!(counted(&first), vec![(account(0), 100)]);
        let sc = sched(2);
        // Day N0's list as N0 + 1's, so gates 1 to 3 hold.
        let days = Days([(N0, first.entries.clone()), (N0 + 1, first.entries.clone())].into());
        let cx = Cx8 {
            slot: 6,
            parent_slot: 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &days,
        };
        typed::put(&mut s, &keys::roster(N0), &Roster { keys: 1, accounts: 1, w: 1, ..Roster::default() }).unwrap();
        assert!(!settled(&s, &cx, N0 + 2, 6, Some((&first, 2))).unwrap(), "gate 4: the exclusion ended with day - 1");
        let mut on = s.copy_full();
        let rec = Incident { excluded_until_day: N0 + 2, ..Incident::default() };
        typed::put(&mut on, &keys::incident(&account(1)), &rec).unwrap();
        hooks(&mut on);
        assert!(settled(&on, &cx, N0 + 2, 6, Some((&first, 2))).unwrap(), "excluded through N0 + 2: the seat stays");
        let tdh = day_8(&mut s, vec![leaf_of(0, 0xC0, 500, 1, 2), leaf_of(1, 0xC0, 500, 1, 2)]);
        let at = FixAt { day: N0 + 2, slot: 6, lease_ms: sc.slot_start_ms(1).unwrap(), anchor: false };
        let f = fix(&mut s, &cx, &tdh, at, &[]).unwrap();
        assert_eq!(counted(&f), vec![(account(1), 101)]);
        // The seat moved to another wallet: its first roster day, in F
        // (the reference lines 49561-49563).
        assert!(f.entries.iter().all(|e| e.first && !e.active));
        assert_eq!((f.record.f, f.record.x), (101, 0));
    }

    // ---- rule version 12: the identity's validator seat (P61 "Identity
    // validator seat: rule version 12", 8.1 step 3)

    /// An admitted address account of cid `cid` (its leaf's identityTDH
    /// 500) at weight 100 + i, authorized at T0 + i.
    fn seat_in(i: usize, cid: B32) -> SeatIn {
        SeatIn {
            account: account(i),
            weight: 100 + i as u64,
            authorized_ms: T0 + i as u64,
            place: Place::Cluster(cid, 500),
        }
    }

    /// `cid_seats_named` over `xs`, each account's identity from `ids`
    /// (unbound when absent) and its AuthSource from `refs` ((0, 0) when
    /// absent); the seats and the reads, AuthSource's and the identities'.
    fn named_rule(xs: &[SeatIn], ids: &[(usize, SeatIdentity)], refs: &[(usize, (u64, u64))]) -> (Vec<B32>, u64, u64) {
        let ids: std::collections::BTreeMap<B32, SeatIdentity> = ids.iter().map(|(i, x)| (account(*i), *x)).collect();
        let refs: std::collections::BTreeMap<B32, (u64, u64)> = refs.iter().map(|(i, r)| (account(*i), *r)).collect();
        let (mut source_reads, mut id_reads) = (0u64, 0u64);
        let mut source = |a: &B32| -> Result<(u64, u64), ExecError> {
            source_reads += 1;
            Ok(refs.get(a).copied().unwrap_or((0, 0)))
        };
        let mut identity = |a: &B32| -> Result<SeatIdentity, ExecError> {
            id_reads += 1;
            Ok(ids.get(a).copied().unwrap_or_default())
        };
        let m = cid_seats_named(xs, &mut source, &mut identity, &|a| ids.get(a).is_some_and(|i| i.fenced)).unwrap();
        (m.into_keys().collect(), source_reads, id_reads)
    }

    const P12: B32 = [0x71; 32];
    const Q12: B32 = [0x72; 32];

    fn of_p(policy: bool, named: Option<usize>) -> SeatIdentity {
        SeatIdentity { bound: Some(P12), policy, named: named.map(account), fresh: false, fenced: false, single: false }
    }

    // ---- rule version 12's fence: a wallet whose own key is out of its
    // rules (`wallet::Fence`) never seats

    /// Account `i`'s wallet with its own key at `own` in its rules, and a
    /// change to `next` waiting until its time when given; `fix_native`
    /// gives the entries their fences from the records.
    fn wallet_rules(s: &mut State, i: usize, own: Option<u8>, next: Option<(Option<u8>, u64)>) {
        let w = address_of(&account(i));
        crate::wallet::put(s, &w, &crate::wallet::fence_record(&w, own, next), false).unwrap();
    }

    fn seated(f: &Fixed) -> Vec<B32> {
        counted_but(f, 2).into_iter().map(|(a, _)| a).collect()
    }

    #[test]
    fn rule_version_12_seats_a_wallet_only_while_its_own_key_is_a_full_member() {
        use chain_tx::shared::{MEMBER_HELPER, MEMBER_WALLET};
        let (v11, v12) = (sched_rv(false), sched_rv(true));
        let lone = || vec![lone_leaf(0, 300), lone_leaf(1, 200), lone_leaf(2, 102)];
        let world = |own: Option<Option<u8>>| {
            let mut s = many(&[T0, T0, T0]);
            if let Some(own) = own {
                wallet_rules(&mut s, 0, own, None);
            }
            s
        };
        let both = vec![account(0), account(1)];
        // No record, or its key a full member: it seats, as before.
        assert_eq!(seated(&fix_native(&mut world(None), lone(), &v12).0), both, "no record");
        assert_eq!(seated(&fix_native(&mut world(Some(Some(MEMBER_WALLET))), lone(), &v12).0), both, "a member");
        // Dropped, or a helper only: no seat from rule version 12; its
        // authorization stands. Before it, as ever.
        for own in [None, Some(MEMBER_HELPER)] {
            assert_eq!(seated(&fix_native(&mut world(Some(own)), lone(), &v12).0), vec![account(1)], "{own:?}");
            assert_eq!(seated(&fix_native(&mut world(Some(own)), lone(), &v11).0), both, "{own:?} at 11");
        }
        // A helper made a full member again: the next fix seats it, with
        // no new authorization.
        let mut s = world(Some(Some(MEMBER_HELPER)));
        assert_eq!(seated(&fix_native(&mut s, lone(), &v12).0), vec![account(1)]);
        wallet_rules(&mut s, 0, Some(MEMBER_WALLET), None);
        assert_eq!(seated(&fix_native(&mut s, lone(), &v12).0), both, "back once a full member");
        // A waiting change counts from its appliesAtMs, by entries and by
        // records alike (`fix_native` checks both), with no event at that
        // time.
        let fix_ms = v12.slot_start_ms(2).unwrap();
        for (at, due) in [(fix_ms + 1, false), (fix_ms, true)] {
            let one = vec![account(1)];
            let mut s = many(&[T0, T0, T0]);
            wallet_rules(&mut s, 0, Some(MEMBER_WALLET), Some((None, at)));
            let want = if due { one.clone() } else { both.clone() };
            assert_eq!(seated(&fix_native(&mut s, lone(), &v12).0), want, "dropped from {at}");
            let mut s = many(&[T0, T0, T0]);
            wallet_rules(&mut s, 0, None, Some((Some(MEMBER_WALLET), at)));
            let want = if due { both.clone() } else { one };
            assert_eq!(seated(&fix_native(&mut s, lone(), &v12).0), want, "back from {at}");
        }
    }

    #[test]
    fn a_fenced_wallet_of_a_no_policy_identity_leaves_the_seat_to_another() {
        // Accounts 0 and 1 are cluster 0xC0's, both bound to P12, which
        // has no policy (a wallet with its own rules bars one, 0x2212):
        // account 1, the latest authorized, seats by rule version 2's
        // order. Fenced, it seats none and account 0 takes the seat; it
        // still counts as P12's.
        use chain_tx::shared::MEMBER_HELPER;
        let v12 = sched_rv(true);
        let leaves = || vec![leaf_of(0, 0xC0, 500, 1, 2), leaf_of(1, 0xC0, 500, 1, 2), lone_leaf(2, 102)];
        let world = |fenced: bool| {
            let mut s = many(&[T0, T0 + 9, T0]);
            bind_all(&mut s, &P12, &[0, 1]);
            if fenced {
                wallet_rules(&mut s, 1, Some(MEMBER_HELPER), None);
            }
            s
        };
        assert_eq!(seated(&fix_native(&mut world(false), leaves(), &v12).0), vec![account(1)]);
        assert_eq!(seated(&fix_native(&mut world(true), leaves(), &v12).0), vec![account(0)]);
        // In the rule: a fenced account counts as bound, so beside another
        // identity with a policy the cid still seats none.
        let c: B32 = [0xC0; 32];
        let fenced_p = SeatIdentity { fenced: true, ..of_p(false, None) };
        let q =
            SeatIdentity { bound: Some(Q12), policy: true, named: None, fresh: false, fenced: false, single: false };
        let v = cid_verdict(&c, &[(account(0), q), (account(1), fenced_p)]);
        assert_eq!(v.blocks[1].1, Some(SeatBlock::TwoIdentities));
        let v = cid_verdict(
            &c,
            &[(account(0), of_p(true, Some(1))), (account(1), SeatIdentity { fenced: true, ..of_p(true, Some(1)) })],
        );
        assert_eq!((v.named, v.blocks[1].1), (Some(None), Some(SeatBlock::KeyFenced)), "the named account, fenced");
        // Alone before the first TDH day, too.
        let alone = [SeatIn { account: account(0), weight: 9, authorized_ms: T0, place: Place::NoDay }];
        let mut source = |_: &B32| -> Result<(u64, u64), ExecError> { Ok((0, 0)) };
        let mut identity = |_: &B32| -> Result<SeatIdentity, ExecError> { Ok(SeatIdentity::default()) };
        assert!(cid_seats_named(&alone, &mut source, &mut identity, &|_| true).unwrap().is_empty());
        assert_eq!(cid_seats_named(&alone, &mut source, &mut identity, &|_| false).unwrap().len(), 1);
    }

    #[test]
    fn rule_version_12s_activation_marks_every_listed_fenced_wallet_once() {
        // Wallets 0 and 2 fenced their keys under rule versions 9 to 11,
        // whose entries carry no fence; wallet 1 keeps its key, and 3 has
        // no rules. The activation's pass reads each address entry's
        // wallet record once and writes the two fenced entries, a waiting
        // change's stamp included.
        use chain_tx::shared::{MEMBER_HELPER, MEMBER_WALLET};
        let mut s = many(&[T0, T0, T0, T0]);
        let all: Vec<B32> = (0..4).map(account).collect();
        entries::refresh_in(&mut s, &all, false).unwrap();
        wallet_rules(&mut s, 0, Some(MEMBER_HELPER), None);
        wallet_rules(&mut s, 1, Some(MEMBER_WALLET), None);
        wallet_rules(&mut s, 2, Some(MEMBER_WALLET), Some((None, T0 + 5)));
        assert!(super::super::invariant::check_fenced(&s, false, true).is_err(), "unmarked before the pass");
        // The cursor written, then one chunk: the cursor and RosterScan
        // read, 4 entries and their 4 records, 2 entries written and the
        // cursor gone.
        assert_eq!(entries::fence_pass(&mut s).unwrap(), (10, 4));
        super::super::invariant::check_fenced(&s, false, true).unwrap();
        let fence = |i: u32| typed::get::<CandidateAt, _>(&s, &keys::candidate_at(i)).unwrap().fence();
        let f = crate::wallet::Fence::default();
        assert_eq!(
            [fence(0), fence(1), fence(2), fence(3)],
            [
                crate::wallet::Fence { fenced: true, flip_ms: 0 },
                f,
                crate::wallet::Fence { fenced: false, flip_ms: T0 + 5 },
                f
            ]
        );
        // The pass runs once, from the activation; run again it reads the
        // same and writes nothing but its own cursor, gone again.
        let roots = s.roots();
        assert_eq!(entries::fence_pass(&mut s).unwrap(), (10, 2));
        assert_eq!(s.roots(), roots, "the same entries");
    }

    #[test]
    fn the_list_and_every_entry_write_carry_the_fence() {
        // Account 2's wallet is fenced and its entry says so. The list's
        // swap moves its entry whole; a hook's write (a grant's or an
        // authorization's weight, keys and times) keeps the fence; an
        // entry made again reads it from the wallet's record, so a grant
        // that lists the account again never unfences it.
        use chain_tx::shared::MEMBER_HELPER;
        let mut s = many(&[T0, T0, T0]);
        wallet_rules(&mut s, 2, Some(MEMBER_HELPER), None);
        let all: Vec<B32> = (0..3).map(account).collect();
        entries::refresh_with(&mut s, &all, false, true).unwrap();
        let fenced = crate::wallet::Fence { fenced: true, flip_ms: 0 };
        let entry_of = |s: &State, a: usize| {
            let va = typed::get::<ValidatorAuth, _>(s, &keys::validator_auth(&account(a))).unwrap();
            typed::get::<CandidateAt, _>(s, &keys::candidate_at(va.candidate_at - 1)).unwrap()
        };
        candidate_remove(&mut s, &account(0)).unwrap();
        assert_eq!(entry_of(&s, 2).fence(), fenced, "swapped into place whole");
        entries::set(&mut s, &account(2), |e| {
            e.weight = 7;
            e.keys = 2;
            e.authorized_ms = T0 + 3;
        })
        .unwrap();
        assert_eq!(entry_of(&s, 2).fence(), fenced, "a hook's write keeps it");
        candidate_remove(&mut s, &account(2)).unwrap();
        candidate_add(&mut s, &account(2), false, true).unwrap();
        assert_eq!(entry_of(&s, 2).fence(), fenced, "listed again: still fenced");
    }

    /// The API's judging time in these worlds: the fix of N0 + 1 at slot
    /// 2, its lease time slot 1's (`fix_native`).
    fn at_fix() -> SeatAt {
        let sc = sched_rv(true);
        SeatAt {
            fence_ms: sc.slot_start_ms(2).unwrap(),
            lease_at_ms: sc.slot_start_ms(1).unwrap(),
            lease_ms: sc.rules_at(2).unwrap().lease_ms,
            roster_day: N0 + 1,
        }
    }

    #[test]
    fn the_apis_reason_counts_only_the_cluster_accounts_the_fix_would_admit() {
        // Owner o, account 0, is named by p's policy; w, account 1, bound
        // to q in the same cid, lapsed long ago. The fix seats o alone, and
        // the reason is none, not two_identities. Excluded instead of
        // lapsed, the same.
        let v12 = sched_rv(true);
        let leaves = || vec![leaf_of(0, 0xC0, 500, 1, 2), leaf_of(1, 0xC0, 500, 1, 2), lone_leaf(2, 102)];
        let world = |lapsed: bool| {
            let mut s = many(&[T0, if lapsed { 1 } else { T0 }, T0]);
            bind_all(&mut s, &P12, &[0]);
            bind_all(&mut s, &Q12, &[1]);
            policy_for(&mut s, &P12);
            let v = crate::typed::ValidatorSeat { account: account(0), set_height: 1 };
            typed::put(&mut s, &keys::validator_seat(&P12), &v).unwrap();
            s
        };
        let mut s = world(true);
        assert_eq!(seated(&fix_native(&mut s, leaves(), &v12).0), vec![account(0)], "the fix seats o");
        let held = day_8(&mut s, leaves());
        let tdh: Option<&dyn crate::tdh::TdhInputs> = Some(&held);
        assert_eq!(seat_reason(&s, tdh, &account(0), at_fix()).unwrap(), (None, None), "lapsed w left out");
        let mut s = world(false);
        let held = day_8(&mut s, leaves());
        let tdh: Option<&dyn crate::tdh::TdhInputs> = Some(&held);
        assert_eq!(seat_reason(&s, tdh, &account(0), at_fix()).unwrap().0, Some(SeatBlock::TwoIdentities), "live w");
        let k = keys::incident(&account(1));
        let inc = crate::typed::Incident { excluded_until_day: N0 + 5, ..crate::typed::Incident::default() };
        typed::put(&mut s, &k, &inc).unwrap();
        assert_eq!(seat_reason(&s, tdh, &account(0), at_fix()).unwrap(), (None, None), "excluded w left out");
    }

    #[test]
    fn the_identity_reads_default_holds_only_where_the_fix_would_seat_it() {
        // P12 holds account 0's wallet alone, with a policy and no seat
        // named; its cid 0xC0 also holds account 1, bound to Q12. Account 1
        // lapsed: the default is account 0, and the fix seats it. Account 1
        // live: two identities in the cid, the fix seats none of it, and
        // seatDefault is null. Judged with no lists the wallet stands
        // alone.
        let v12 = sched_rv(true);
        let leaves = || vec![leaf_of(0, 0xC0, 500, 1, 2), leaf_of(1, 0xC0, 500, 1, 2), lone_leaf(2, 102)];
        for (lapsed, want) in [(true, Some(account(0))), (false, None)] {
            let mut s = many(&[T0, if lapsed { 1 } else { T0 }, T0]);
            bind_all(&mut s, &P12, &[0]);
            bind_all(&mut s, &Q12, &[1]);
            policy_for(&mut s, &P12);
            let mut fixed = s.copy_full();
            let seats = seated(&fix_native(&mut fixed, leaves(), &v12).0);
            assert_eq!(seats.contains(&account(0)), want.is_some(), "lapsed {lapsed}: the fix");
            let held = day_8(&mut s, leaves());
            let tdh: Option<&dyn crate::tdh::TdhInputs> = Some(&held);
            assert_eq!(default_seat_of(&s, tdh, &P12, at_fix()).unwrap(), want, "lapsed {lapsed}: seatDefault");
            assert_eq!(default_seat_of(&s, None, &P12, at_fix()).unwrap(), Some(account(0)), "the wallet alone");
        }
    }

    #[test]
    fn the_api_judges_the_fix_still_to_come() {
        // Before day 8's fix the API judges it; once it has made day 9's
        // Roster record, the next one, day 9's.
        let mut s = many(&[T0]);
        assert_eq!(next_fix_day(&s, 8).unwrap(), 8);
        typed::put(&mut s, &keys::roster(9), &crate::typed::Roster { keys: 1, ..Default::default() }).unwrap();
        assert_eq!(next_fix_day(&s, 8).unwrap(), 9);
    }

    #[test]
    fn the_apis_reason_names_a_fenced_key_and_a_cluster_above_16_wallets() {
        use chain_tx::shared::MEMBER_HELPER;
        let mut s = many(&[T0, T0]);
        wallet_rules(&mut s, 0, Some(MEMBER_HELPER), None);
        let held = day_8(&mut s, vec![lone_leaf(0, 300), lone_leaf(1, 200)]);
        let tdh: Option<&dyn crate::tdh::TdhInputs> = Some(&held);
        assert_eq!(seat_reason(&s, tdh, &account(0), at_fix()).unwrap(), (Some(SeatBlock::KeyFenced), None));
        assert_eq!(seat_reason(&s, tdh, &account(1), at_fix()).unwrap(), (None, None));
        // A policy identity's one wallet, fenced, no seat named: key_fenced,
        // not none_named, since naming it would seat nothing.
        let mut one = s.copy_full();
        bind_all(&mut one, &P12, &[0]);
        policy_for(&mut one, &P12);
        assert_eq!(seat_reason(&one, tdh, &account(0), at_fix()).unwrap(), (Some(SeatBlock::KeyFenced), None));
        let mut s = many(&[T0, T0]);
        let held = day_8(&mut s, vec![leaf_of(0, 0xC0, 500, 40, 17), lone_leaf(1, 200)]);
        let tdh: Option<&dyn crate::tdh::TdhInputs> = Some(&held);
        assert_eq!(seat_reason(&s, tdh, &account(0), at_fix()).unwrap(), (Some(SeatBlock::ClusterTooLarge), None));
    }

    /// Six listed accounts whose entries carry no fence yet, as rule
    /// version 11 left them: wallets 1 and 4 fenced, wallet 2's change
    /// waiting to fence it at T0 + 5, the rest with no rules.
    fn unstamped_six() -> State {
        use chain_tx::shared::{MEMBER_HELPER, MEMBER_WALLET};
        let mut s = many(&[T0; 6]);
        let all: Vec<B32> = (0..6).map(account).collect();
        entries::refresh_in(&mut s, &all, false).unwrap();
        wallet_rules(&mut s, 1, Some(MEMBER_HELPER), None);
        wallet_rules(&mut s, 4, None, None);
        wallet_rules(&mut s, 2, Some(MEMBER_WALLET), Some((None, T0 + 5)));
        s
    }

    fn fence_of_entry(s: &State, a: usize) -> crate::wallet::Fence {
        let va = typed::get::<ValidatorAuth, _>(s, &keys::validator_auth(&account(a))).unwrap();
        typed::get::<CandidateAt, _>(s, &keys::candidate_at(va.candidate_at - 1)).unwrap().fence()
    }

    #[test]
    fn the_fence_cursor_walks_down_a_chunk_a_block_across_a_removal_and_a_write() {
        // Rule version 12's cursor from the list's end, two entries a
        // block. A removal below it swaps the last, already stamped, entry
        // down and clamps nothing; a wallet's write below it stamps its own
        // entry; the invariant holds at and above the cursor after every
        // block, and in full once it goes.
        use chain_tx::shared::MEMBER_HELPER;
        let mut s = unstamped_six();
        let check = |s: &State| super::super::invariant::check_fenced(s, false, true).unwrap();
        assert_eq!(entries::fence_start(&mut s).unwrap(), 1);
        assert_eq!(entries::fence_cursor(&s).unwrap(), Some(6));
        check(&s);
        // Block 1: entries 5 and 4, account 4 fenced, written.
        assert_eq!(entries::fence_step(&mut s, 2, u32::MAX).unwrap(), (6, 2));
        assert_eq!(entries::fence_cursor(&s).unwrap(), Some(4));
        assert_eq!(fence_of_entry(&s, 4), crate::wallet::Fence { fenced: true, flip_ms: 0 });
        check(&s);
        // Account 1 leaves, below the cursor: the last entry, account 5,
        // stamped, moves into its place; the cursor stays at 4.
        candidate_remove(&mut s, &account(1)).unwrap();
        assert_eq!(entries::fence_cursor(&s).unwrap(), Some(4));
        check(&s);
        // Account 0's wallet takes rules that fence it, below the cursor:
        // the hook stamps its entry at once.
        crate::wallet::put(
            &mut s,
            &address_of(&account(0)),
            &crate::wallet::fence_record(&address_of(&account(0)), Some(MEMBER_HELPER), None),
            true,
        )
        .unwrap();
        assert_eq!(fence_of_entry(&s, 0), crate::wallet::Fence { fenced: true, flip_ms: 0 });
        check(&s);
        // Blocks 2 and 3 finish; the cursor goes.
        while entries::fence_cursor(&s).unwrap().is_some() {
            entries::fence_step(&mut s, 2, u32::MAX).unwrap();
            check(&s);
        }
        assert_eq!(fence_of_entry(&s, 2), crate::wallet::Fence { fenced: false, flip_ms: T0 + 5 });
        assert!(!records::exists(&s, &keys::fence_scan()).unwrap());
    }

    #[test]
    fn a_removal_leaves_the_cursor_and_the_chunk_starts_at_the_lists_length() {
        // Accounts 5 and 4 leave from above the cursor: it stays at 6, past
        // the list of 4, and a removal reads it under no rule set. The next
        // chunk starts at 4: the cursor and RosterScan, entries 3 and 2 and
        // their records read, account 2's flip written, the cursor at 2.
        // The list emptied, the next chunk reads the two and the cursor goes.
        let mut s = unstamped_six();
        let check = |s: &State| super::super::invariant::check_fenced(s, false, true).unwrap();
        entries::fence_start(&mut s).unwrap();
        for a in [5, 4] {
            candidate_remove(&mut s, &account(a)).unwrap();
        }
        assert_eq!(entries::fence_cursor(&s).unwrap(), Some(6));
        check(&s);
        assert_eq!(entries::fence_step(&mut s, 2, u32::MAX).unwrap(), (6, 2));
        assert_eq!(entries::fence_cursor(&s).unwrap(), Some(2));
        assert_eq!(fence_of_entry(&s, 2), crate::wallet::Fence { fenced: false, flip_ms: T0 + 5 });
        check(&s);
        for a in [0, 1, 2, 3] {
            candidate_remove(&mut s, &account(a)).unwrap();
        }
        check(&s);
        assert_eq!(entries::fence_step(&mut s, 2, u32::MAX).unwrap(), (2, 1));
        assert_eq!(entries::fence_cursor(&s).unwrap(), None);
    }

    #[test]
    fn a_chunk_out_of_writes_leaves_the_next_fenced_entry_for_the_next_block() {
        // W = 1 and two fenced entries in a row at the top: the chunk
        // stamps the first and stops below the second, never passing it;
        // the next block stamps it.
        use chain_tx::shared::MEMBER_HELPER;
        let mut s = many(&[T0; 4]);
        let all: Vec<B32> = (0..4).map(account).collect();
        entries::refresh_in(&mut s, &all, false).unwrap();
        wallet_rules(&mut s, 3, Some(MEMBER_HELPER), None);
        wallet_rules(&mut s, 2, Some(MEMBER_HELPER), None);
        entries::fence_start(&mut s).unwrap();
        assert_eq!(entries::fence_step(&mut s, u32::MAX, 1).unwrap(), (6, 2));
        assert_eq!(entries::fence_cursor(&s).unwrap(), Some(3), "stopped below entry 2, which needs a write");
        assert_eq!(fence_of_entry(&s, 2), crate::wallet::Fence::default(), "not passed unstamped");
        assert_eq!(entries::fence_step(&mut s, u32::MAX, 1).unwrap(), (8, 2));
        assert_eq!(fence_of_entry(&s, 2), crate::wallet::Fence { fenced: true, flip_ms: 0 });
        assert_eq!(entries::fence_cursor(&s).unwrap(), None);
        super::super::invariant::check_fenced(&s, false, true).unwrap();
        // Every listed wallet fenced: each chunk writes FENCE_CHUNK_WRITES
        // and the cursor's own record, no more.
        let mut s = many(&[T0; 8]);
        let all: Vec<B32> = (0..8).map(account).collect();
        entries::refresh_in(&mut s, &all, false).unwrap();
        for i in 0..8 {
            wallet_rules(&mut s, i, Some(MEMBER_HELPER), None);
        }
        entries::fence_start(&mut s).unwrap();
        let mut blocks = 0;
        while entries::fence_cursor(&s).unwrap().is_some() {
            let (_, w) = entries::fence_step(&mut s, entries::FENCE_CHUNK_ENTRIES, 3).unwrap();
            assert!(w <= 3 + 1);
            blocks += 1;
        }
        assert_eq!(blocks, 3, "8 fenced entries at 3 writes a block");
        assert_eq!((entries::FENCE_CHUNK_ENTRIES, entries::FENCE_CHUNK_WRITES), (5_500, 170));
    }

    #[test]
    fn the_fence_cursor_resumes_from_state_alone() {
        // A node that stops mid-pass and starts again holds only the state:
        // the pass resumed from a copy ends where the uninterrupted one
        // does.
        let mut s = unstamped_six();
        entries::fence_start(&mut s).unwrap();
        entries::fence_step(&mut s, 2, u32::MAX).unwrap();
        let mut restarted = s.copy_full();
        while entries::fence_cursor(&s).unwrap().is_some() {
            entries::fence_step(&mut s, 2, u32::MAX).unwrap();
        }
        while entries::fence_cursor(&restarted).unwrap().is_some() {
            entries::fence_step(&mut restarted, 3, u32::MAX).unwrap();
        }
        assert_eq!(s.roots(), restarted.roots());
    }

    #[test]
    fn a_fix_with_the_cursor_half_done_seats_as_one_with_it_done() {
        // Below the cursor the fix reads each admitted address account's
        // wallet record, once, at the seat's identity price; at or above
        // it, the entry. Both fixes seat the same.
        let v12 = sched_rv(true);
        let lone = || (0..6).map(|i| lone_leaf(i, 100 + i as u64)).collect::<Vec<_>>();
        let mut half = unstamped_six();
        entries::fence_start(&mut half).unwrap();
        entries::fence_step(&mut half, 2, u32::MAX).unwrap();
        let mut done = unstamped_six();
        entries::fence_pass(&mut done).unwrap();
        let (h, _) = fix_native_with(&mut half, lone(), &v12, false);
        let (d, _) = fix_native_with(&mut done, lone(), &v12, false);
        assert_eq!(counted(&h), counted(&d));
        assert!(!counted(&d).iter().any(|(a, _)| *a == account(1) || *a == account(4)), "fenced, none seated");
        assert_eq!(h.identity_reads, d.identity_reads + 4, "four admitted accounts below the cursor");
    }

    /// The fence cursor's chunk at its launch values, measured: 5,500
    /// listed address accounts, every wallet with rules and every one
    /// fenced, so the chunk reads 5,500 entries and records and stops at
    /// FENCE_CHUNK_WRITES. Run on a box, release:
    /// `cargo test --release -p chain-exec fence_chunk_measured -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn fence_chunk_measured() {
        use chain_tx::shared::{MEMBER_HELPER, MEMBER_WALLET};
        let n = entries::FENCE_CHUNK_ENTRIES;
        let build = |kind: u8| {
            let mut s = State::new();
            for i in 0..n {
                let mut a = [0u8; 32];
                a[24..28].copy_from_slice(&(i + 1).to_be_bytes());
                a[31] = 0x5A;
                let va = ValidatorAuth { keys: 1, weight: 1, candidate_at: i + 1, ..ValidatorAuth::default() };
                typed::put(&mut s, &keys::validator_auth(&a), &va).unwrap();
                let e = CandidateAt {
                    account: a,
                    weight: 1,
                    keys: 1,
                    flags: CandidateAt::ADDRESS,
                    ..CandidateAt::default()
                };
                typed::put(&mut s, &keys::candidate_at(i), &e).unwrap();
                let w = address_of(&a);
                crate::wallet::put(&mut s, &w, &crate::wallet::fence_record(&w, Some(kind), None), false).unwrap();
            }
            typed::put(&mut s, &keys::roster_scan(), &RosterScan { candidates: n, ..RosterScan::default() }).unwrap();
            entries::fence_start(&mut s).unwrap();
            s
        };
        for (kind, what) in [(MEMBER_HELPER, "every wallet fenced"), (MEMBER_WALLET, "none fenced")] {
            let mut s = build(kind);
            let t = std::time::Instant::now();
            let (r, w) = entries::fence_step(&mut s, n, entries::FENCE_CHUNK_WRITES).unwrap();
            let took = t.elapsed();
            assert!(w <= u64::from(entries::FENCE_CHUNK_WRITES) + 1);
            eprintln!("fence chunk, {what}: {r} reads, {w} writes in {took:?}");
        }
    }

    #[test]
    fn rule_version_12_seats_no_leaf_of_a_cluster_above_16_wallets() {
        // Account 0's leaf is of a cluster above 16 wallets, read alone
        // (5.2); account 1 is cluster 0xC0's, bound to Q12 with no policy.
        // Before rule version 12 the wide leaf seats at its own walletTDH;
        // from 12 its cluster's identities aren't read and it seats none,
        // whatever its identity names. Its identity is never read.
        let wide = SeatIn { account: account(0), weight: 90, authorized_ms: T0, place: Place::Alone(40) };
        let xs = [wide, seat_in(1, [0xC0; 32])];
        let before: Vec<(B32, u64)> = cid_seats_by(&xs, None).unwrap().into_iter().collect();
        assert_eq!(before, vec![(account(0), 40), (account(1), 101)]);
        let q =
            SeatIdentity { bound: Some(Q12), policy: false, named: None, fresh: false, fenced: false, single: false };
        assert_eq!(named_rule(&xs, &[(0, of_p(true, Some(0))), (1, q)], &[]), (vec![account(1)], 0, 1));
        assert_eq!(named_rule(&xs[..1], &[(0, of_p(false, None))], &[]), (vec![], 0, 0));
    }

    #[test]
    fn a_rule_version_12_fix_over_a_leaf_above_16_wallets_seats_it_none_in_any_build() {
        // The whole fix, by entries and by records, over a day list that
        // holds a leaf of a cluster of 17 wallets (account 0's, walletTDH
        // 90), which no chain rule forbids (5.2: nothing caps a leaf's
        // walletCount below 255). Before rule version 12 it seats at its
        // own walletTDH; from 12 it seats none, as the reference's seat
        // at the roster fix says, in a debug build as in a release one.
        // Account 1 is a wallet alone, bound to no one, and seats both
        // times.
        let leaves = vec![leaf_of(0, 0xC0, 500, 90, 17), lone_leaf(1, 103)];
        let world = || {
            let mut s = many(&[T0, T0 + 1]);
            source(&mut s, 0, 100, 1);
            source(&mut s, 1, 50, 1);
            s
        };
        let (v11, v12) = (sched_rv(false), sched_rv(true));
        assert!(!v11.rules_at(2).unwrap().validator_seat() && v12.rules_at(2).unwrap().validator_seat());
        let (f11, g11) = fix_native(&mut world(), leaves.clone(), &v11);
        assert_eq!(counted(&f11), vec![(account(0), 90), (account(1), 101)], "rule version 11");
        assert_eq!(counted(&g11), counted(&f11));
        let (f12, g12) = fix_native(&mut world(), leaves, &v12);
        assert_eq!(counted(&f12), vec![(account(1), 101)], "rule version 12: the wide leaf seats none");
        assert_eq!(counted(&g12), counted(&f12));
    }

    #[test]
    fn rule_version_12s_single_wallet_default_seats_an_identitys_one_wallet() {
        // The rule over one cid (`cid_verdict`): a policy identity with no
        // ValidatorSeat record and one wallet alone (`single`) seats that
        // wallet's admitted account, unless fresh or fenced; with two
        // wallets, none (none_named); a record always wins; two policy
        // identities in a cid seat none, as before.
        let c: B32 = [0xC0; 32];
        let one = SeatIdentity { single: true, ..of_p(true, None) };
        let seats = |xs: &[SeatIn], ids: &[(usize, SeatIdentity)]| named_rule(xs, ids, &[]).0;
        assert_eq!(seats(&[seat_in(0, c)], &[(0, one)]), vec![account(0)], "one wallet alone");
        let fresh = SeatIdentity { fresh: true, ..one };
        let fenced = SeatIdentity { fenced: true, ..one };
        assert_eq!(seats(&[seat_in(0, c)], &[(0, fresh)]), Vec::<B32>::new(), "fresh");
        assert_eq!(seats(&[seat_in(0, c)], &[(0, fenced)]), Vec::<B32>::new(), "fenced");
        // Two wallets of p's (`single` false), one of them a thief's that
        // authorized while the owner runs no validator: none, none_named.
        let two_wallets = of_p(true, None);
        assert_eq!(seats(&[seat_in(1, c)], &[(1, two_wallets)]), Vec::<B32>::new(), "a second wallet ends it");
        let v = cid_verdict(&c, &[(account(1), two_wallets)]);
        assert_eq!((v.named, v.blocks[0].1), (Some(None), Some(SeatBlock::NoneNamed)));
        // A record wins, also when its account isn't admitted.
        let named = SeatIdentity { named: Some(account(5)), ..of_p(true, None) };
        assert_eq!(seats(&[seat_in(0, c)], &[(0, named)]), Vec::<B32>::new(), "a record, not admitted");
        // Two policy identities in one cid: none.
        let q = SeatIdentity { bound: Some(Q12), policy: true, single: true, ..SeatIdentity::default() };
        let two = [seat_in(0, c), seat_in(1, c)];
        assert_eq!(seats(&two, &[(0, one), (1, q)]), Vec::<B32>::new(), "two policy identities");
        // The default-seated account carries no reason.
        assert_eq!(cid_verdict(&c, &[(account(0), one)]).blocks[0].1, None);
        assert!(default_eligible(&one, &P12) && !default_eligible(&fenced, &P12) && !default_eligible(&fresh, &P12));
        assert!(!default_eligible(&two_wallets, &P12));
    }

    /// P12 with a policy and wallets `idx` bound to it, accounts as listed;
    /// account 1 lapsed long ago when `lapsed_1`.
    fn default_world(idx: &[usize], lapsed_1: bool) -> State {
        let mut s = many(&[T0, if lapsed_1 { 1 } else { T0 }, T0]);
        bind_all(&mut s, &P12, idx);
        policy_for(&mut s, &P12);
        s
    }

    #[test]
    fn the_default_by_entries_and_by_records_and_back_once_a_record_is_cleared() {
        // P12 has a policy and one wallet, account 0's, admitted. With no
        // record the default seats it, by entries and by records alike
        // (`fix_native`); a record naming another account seats none (it
        // isn't admitted); cleared, the default is back. The fix reads
        // P12's Principal once more for it.
        let v12 = sched_rv(true);
        let leaves = || vec![lone_leaf(0, 300), lone_leaf(1, 200), lone_leaf(2, 102)];
        let (f, _) = fix_native(&mut default_world(&[0], false), leaves(), &v12);
        assert_eq!(seated(&f), vec![account(0), account(1)], "the default, beside account 1 alone");
        let mut s = default_world(&[0], false);
        let v = crate::typed::ValidatorSeat { account: account(1), set_height: 1 };
        typed::put(&mut s, &keys::validator_seat(&P12), &v).unwrap();
        assert_eq!(seated(&fix_native(&mut s, leaves(), &v12).0), vec![account(1)], "a record naming another");
        crate::validator_seat::gone(&mut s, &P12).unwrap();
        assert_eq!(seated(&fix_native(&mut s, leaves(), &v12).0), vec![account(0), account(1)], "cleared");
    }

    #[test]
    fn a_second_wallet_ends_the_default_and_its_removal_brings_it_back() {
        // Two wallets, one stolen: W1 (account 0) runs no validator and W2
        // (account 1), stolen, authorizes: two wallets, no seat. W2 fenced:
        // still two wallets, no seat until named. W2 removed: one wallet,
        // and W1, admitted, seats by default.
        // A wallet joining a single-wallet identity ends its default, and
        // the identity read's seatDefault with it.
        use chain_tx::shared::MEMBER_HELPER;
        let v12 = sched_rv(true);
        let leaves = || vec![lone_leaf(0, 300), lone_leaf(1, 200), lone_leaf(2, 102)];
        let mut thief = default_world(&[0, 1], false);
        let k = keys::validator_auth(&account(0));
        let va = typed::get::<ValidatorAuth, _>(&thief, &k).unwrap();
        typed::put(&mut thief, &k, &ValidatorAuth { weight: 0, ..va }).unwrap();
        assert_eq!(seated(&fix_native(&mut thief, leaves(), &v12).0), Vec::<B32>::new(), "only W2 authorizes: none");
        let mut fenced = default_world(&[0, 1], false);
        wallet_rules(&mut fenced, 1, Some(MEMBER_HELPER), None);
        assert_eq!(seated(&fix_native(&mut fenced, leaves(), &v12).0), Vec::<B32>::new(), "W2 fenced: none");
        let mut removed = default_world(&[0], false);
        assert_eq!(seated(&fix_native(&mut removed, leaves(), &v12).0), vec![account(0), account(1)], "W2 gone");
        // seatDefault, the identity read's, follows the same predicate.
        let at = at_fix();
        assert_eq!(default_seat_of(&removed, None, &P12, at).unwrap(), Some(account(0)));
        let mut joined = default_world(&[0], false);
        bind_all(&mut joined, &P12, &[0, 2]);
        assert_eq!(default_seat_of(&joined, None, &P12, at).unwrap(), None, "a second wallet joined");
        assert_eq!(
            seated(&fix_native(&mut joined, leaves(), &v12).0),
            vec![account(1)],
            "and the fix seats none of P12's"
        );
        // One wallet that doesn't authorize: none.
        let mut idle = default_world(&[1], true);
        assert_eq!(seated(&fix_native(&mut idle, leaves(), &v12).0), vec![account(0)], "account 0, no identity, alone");
        assert_eq!(default_seat_of(&idle, None, &P12, at).unwrap(), None);
    }

    #[test]
    fn no_default_on_a_fix_the_fence_cursor_hasnt_finished() {
        // The cursor not done at the fix: no default seat that day, the
        // fences read instead; once it is done, the next fix seats it. The
        // identity read promises nothing while the cursor runs.
        let v12 = sched_rv(true);
        let leaves = || vec![lone_leaf(0, 300), lone_leaf(1, 200), lone_leaf(2, 102)];
        let mut s = default_world(&[0], false);
        let all: Vec<B32> = (0..3).map(account).collect();
        entries::refresh_in(&mut s, &all, false).unwrap();
        entries::fence_start(&mut s).unwrap();
        assert_eq!(default_seat_of(&s, None, &P12, at_fix()).unwrap(), None, "no promise while the cursor runs");
        let (f, _) = fix_native_with(&mut s, leaves(), &v12, false);
        assert_eq!(seated(&f), vec![account(1)], "no default that day");
        assert!(f.identity_reads >= 3, "the fences read below the cursor");
        entries::fence_pass(&mut s).unwrap();
        assert_eq!(default_seat_of(&s, None, &P12, at_fix()).unwrap(), Some(account(0)));
        let (f, _) = fix_native_with(&mut s, leaves(), &v12, false);
        assert_eq!(seated(&f), vec![account(0), account(1)], "the default once it is done");
    }

    #[test]
    fn rule_version_12_seats_the_named_account_alone_under_a_policy() {
        let c: B32 = [0xC0; 32];
        // A policy identity holding two wallets, none named, and a thief's
        // lone authorization from the stolen one: no seat, since a second
        // wallet ends the single-wallet default.
        assert_eq!(named_rule(&[seat_in(0, c)], &[(0, of_p(true, None))], &[]), (vec![], 0, 1));
        // Two admitted, none named: no seat, whatever their AuthSources.
        let two = [seat_in(0, c), seat_in(1, c)];
        let ids = [(0, of_p(true, None)), (1, of_p(true, None))];
        assert_eq!(named_rule(&two, &ids, &[(0, (9, 1)), (1, (5, 1))]), (vec![], 0, 2));
        // Named and admitted: it seats, beside a thief's newer one.
        let ids = [(0, of_p(true, Some(1))), (1, of_p(true, Some(1)))];
        assert_eq!(named_rule(&two, &ids, &[(0, (9, 1)), (1, (5, 1))]), (vec![account(1)], 0, 2));
        // The owner's named account lapsed (not admitted) and a thief's
        // authorized: the thief gets nothing; the cluster has no seat.
        assert_eq!(named_rule(&[seat_in(0, c)], &[(0, of_p(true, Some(1)))], &[]), (vec![], 0, 1));
        // Two identities in one cluster, one with a policy: no seat.
        let q = SeatIdentity { bound: Some(Q12), ..SeatIdentity::default() };
        let mixed = [(0, of_p(true, Some(0))), (1, q)];
        assert_eq!(named_rule(&two, &mixed, &[]).0, Vec::<B32>::new());
        // One policy identity beside an unbound wallet of its cluster: the
        // named account still seats, the unbound one never.
        let beside = [(0, SeatIdentity::default()), (1, of_p(true, Some(1)))];
        assert_eq!(named_rule(&two, &beside, &[(0, (9, 1))]).0, vec![account(1)]);
    }

    #[test]
    fn rule_version_12s_reasons_name_each_case() {
        let c: B32 = [0xC0; 32];
        let verdict = |xs: &[(usize, SeatIdentity)], cid: B32| {
            cid_verdict(&cid, &xs.iter().map(|(i, s)| (account(*i), *s)).collect::<Vec<_>>())
        };
        let why = |v: &CidVerdict, i: usize| v.blocks.iter().find(|(a, _)| *a == account(i)).expect("listed").1;
        // A policy, none named, two eligible: none_named.
        let none = verdict(&[(0, of_p(true, None)), (1, of_p(true, None))], c);
        assert_eq!((none.named, why(&none, 0)), (Some(None), Some(SeatBlock::NoneNamed)));
        // Another named: not_named; the named one, no reason.
        let other = verdict(&[(0, of_p(true, Some(1))), (1, of_p(true, Some(1)))], c);
        assert_eq!(
            (other.named, why(&other, 0), why(&other, 1)),
            (Some(Some(account(1))), Some(SeatBlock::NotNamed), None)
        );
        // Two identities, one with a policy: both two_identities.
        let q = SeatIdentity { bound: Some(Q12), ..SeatIdentity::default() };
        let two = verdict(&[(0, of_p(true, Some(0))), (1, q)], c);
        assert_eq!(
            (two.named, why(&two, 0), why(&two, 1)),
            (Some(None), Some(SeatBlock::TwoIdentities), Some(SeatBlock::TwoIdentities))
        );
        // In a cluster's cid: a fresh binding joined_since_tdh, an unbound
        // wallet unbound_stale, and the named owner seats.
        let fresh = SeatIdentity { bound: Some(Q12), fresh: true, ..SeatIdentity::default() };
        let mixed = verdict(&[(0, of_p(true, Some(0))), (1, fresh), (2, SeatIdentity::default())], c);
        assert_eq!(mixed.named, Some(Some(account(0))));
        assert_eq!(
            (why(&mixed, 0), why(&mixed, 1), why(&mixed, 2)),
            (None, Some(SeatBlock::JoinedSinceTdh), Some(SeatBlock::UnboundStale))
        );
        // The named account itself in p's cid but unbound, or bound since
        // the snapshot: no seat, and its own reason, while another wallet of
        // p is there.
        let named_one = verdict(&[(0, of_p(true, Some(1))), (1, SeatIdentity::default())], c);
        assert_eq!((named_one.named, why(&named_one, 1)), (Some(None), Some(SeatBlock::UnboundStale)));
        let fresh_p = SeatIdentity { fresh: true, ..of_p(true, Some(1)) };
        let fresh_one = verdict(&[(0, of_p(true, Some(1))), (1, fresh_p)], c);
        assert_eq!((fresh_one.named, why(&fresh_one, 1)), (Some(None), Some(SeatBlock::JoinedSinceTdh)));
        // In its own cid, alone: no cluster reason; no policy, so rule
        // version 2's order, which takes it.
        let lone = crate::tdh::lone_cid(&address_of(&account(1)));
        let alone = verdict(&[(1, fresh)], lone);
        assert_eq!((alone.named, alone.order.clone(), why(&alone, 1)), (None, vec![account(1)], None));
        // No policy in a cluster's cid: the stale wallet is left out of
        // the order with its reason, the bound ones stay without one.
        let plain = verdict(&[(0, q), (1, SeatIdentity::default())], c);
        assert_eq!((plain.named, plain.order.clone()), (None, vec![account(0)]));
        assert_eq!((why(&plain, 0), why(&plain, 1)), (None, Some(SeatBlock::UnboundStale)));
    }

    #[test]
    fn rule_version_12_keeps_the_newest_with_no_policy_but_never_a_stale_unbound_wallet() {
        let c: B32 = [0xC0; 32];
        let two = [seat_in(0, c), seat_in(1, c)];
        let bound_q = SeatIdentity { bound: Some(Q12), ..SeatIdentity::default() };
        // No policy anywhere: rule version 2's order, the greatest
        // AuthSource, as before.
        let (seats, sources, ids) = named_rule(&two, &[(0, bound_q), (1, bound_q)], &[(0, (9, 1)), (1, (5, 1))]);
        assert_eq!((seats, sources, ids), (vec![account(0)], 2, 2));
        // A wallet of a cluster of two or more, unbound at the fix, never
        // seats: it left the identity whose TDH its leaf carries. So the
        // bound one seats, though the unbound one's AuthSource is greater.
        let (seats, sources, _) = named_rule(&two, &[(1, bound_q)], &[(0, (9, 1)), (1, (5, 1))]);
        assert_eq!((seats, sources), (vec![account(1)], 0), "one left, read no AuthSource");
        // A wallet alone, its leaf of its own cid, unbound: it seats.
        let lone = crate::tdh::lone_cid(&address_of(&account(2)));
        assert_eq!(named_rule(&[seat_in(2, lone)], &[], &[]).0, vec![account(2)]);
        // The same wallet in a cluster's cid, unbound: never.
        assert_eq!(named_rule(&[seat_in(2, c)], &[], &[]).0, Vec::<B32>::new());
    }

    #[test]
    fn rule_version_12_treats_a_binding_newer_than_the_list_as_none() {
        // A thief removed a stolen wallet after the TDH day's snapshot and,
        // a rejoin wait later, joined it to its own identity Q12 with no
        // policy: the leaf still carries P12's cluster, its binding is
        // newer than the list (`fresh`). With the owner absent it doesn't
        // seat on P12's weight.
        let c: B32 = [0xC0; 32];
        let fresh_q = SeatIdentity { bound: Some(Q12), fresh: true, ..SeatIdentity::default() };
        assert_eq!(named_rule(&[seat_in(1, c)], &[(1, fresh_q)], &[]).0, Vec::<B32>::new());
        // With the owner's named account admitted, it counts for no
        // identity: no second identity in the cid, so the owner still
        // seats (no denial of the owner's seat).
        let two = [seat_in(0, c), seat_in(1, c)];
        let ids = [(0, of_p(true, Some(0))), (1, fresh_q)];
        assert_eq!(named_rule(&two, &ids, &[]).0, vec![account(0)]);
        // In its own cid, a wallet alone, the binding counts as read.
        let lone = crate::tdh::lone_cid(&address_of(&account(1)));
        assert_eq!(named_rule(&[seat_in(1, lone)], &[(1, fresh_q)], &[]).0, vec![account(1)]);
    }

    /// The control row (rule version 11's preview) from slot 1, over
    /// `sched(2)`'s rule set L at slot 0; with `seat`, rule version 12's
    /// validator seat over it.
    fn sched_rv(seat: bool) -> chain_tx::schedule::Schedule {
        sched_v2(false).map_rule_sets(move |r| match r.version >= chain_tx::rules::JOIN_RULE_VERSION {
            true if seat => r.clone().into_control_preview(0).with_seat(),
            true => r.clone().into_control_preview(0),
            false => r.clone(),
        })
    }

    /// A one-member policy for identity `p`.
    fn policy_for(s: &mut State, p: &B32) {
        let rule = || vec![chain_tx::shared::PolicyNode::new(1, vec![], vec![0])];
        let pol = chain_tx::shared::Policy::from_rules(
            vec![chain_tx::shared::PolicyMember { kind: 1, id: account(0) }],
            vec![(1, rule()), (2, rule())],
        );
        crate::policy::put(s, p, &crate::typed::AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    }

    /// Identity `p` with accounts `idx`'s wallets bound, in order.
    fn bind_all(s: &mut State, p: &B32, idx: &[usize]) {
        let pr = crate::typed::Principal {
            kind: 1,
            status: 1,
            anchor: address_of(&account(idx[0])),
            wallets: idx.len() as u8,
            ..Default::default()
        };
        typed::put(s, &keys::principal(p), &pr).unwrap();
        for (n, i) in idx.iter().enumerate() {
            let w = address_of(&account(*i));
            crate::membership::write_binding_blind(s, p, &w, crate::membership::VIA_IMPORTED, n as u8, 1).unwrap();
        }
    }

    /// The fix of N0 + 1 at slot 2 under `sc` (native membership), by
    /// entries and by records: the two alike in entries, record, state,
    /// and reads; then 8.1's invariant, read as native membership does.
    /// Returns both.
    fn fix_native(
        s: &mut State,
        leaves: Vec<crate::tdh::TdhLeaf>,
        sc: &chain_tx::schedule::Schedule,
    ) -> (Fixed, Fixed) {
        fix_native_with(s, leaves, sc, true)
    }

    /// `fix_native`, the entries refreshed (with the fence under rule
    /// version 12) when `refresh`, else taken as they are.
    fn fix_native_with(
        s: &mut State,
        leaves: Vec<crate::tdh::TdhLeaf>,
        sc: &chain_tx::schedule::Schedule,
        refresh: bool,
    ) -> (Fixed, Fixed) {
        let held = day_8(s, leaves);
        let all: Vec<B32> = (0..8).map(account).collect();
        let fences = sc.rules_at(2).is_some_and(|r| r.validator_seat());
        if refresh {
            entries::refresh_with(s, &all, false, fences).unwrap();
        }
        let r = roster();
        let cx = Cx8 {
            slot: 2,
            parent_slot: 1,
            parent_root: [0; 32],
            sched: sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &r,
        };
        let at = FixAt::alone(cx.sched, N0 + 1, 2).unwrap();
        let mut by_records = s.copy_full();
        let f = fix(s, &cx, &held, at, &[]).unwrap();
        let g = fix_by_records(&mut by_records, &cx, &held, at, &[]).unwrap();
        assert_eq!((&f.entries, &f.record), (&g.entries, &g.record), "the fix by records agrees");
        assert_eq!(s.roots(), by_records.roots(), "both write the same state");
        assert_eq!((f.seat_reads, f.identity_reads), (g.seat_reads, g.identity_reads), "both read the same");
        super::super::invariant::check_fenced(&*s, false, fences).unwrap();
        (f, g)
    }

    #[test]
    fn the_same_world_under_rule_versions_11_and_12_differs_in_the_seat_alone() {
        // Accounts 0 to 2 are cluster 0xC0's, every wallet bound to P12,
        // which has a policy and names account 2's; account 1 holds the
        // greatest AuthSource. Account 3 is a wallet alone, its own cid,
        // bound to no one.
        let c = 0xC0;
        let lone3 = crate::tdh::lone_cid(&address_of(&account(3)));
        let leaves = vec![
            leaf_of(0, c, 500, 1, 3),
            leaf_of(1, c, 500, 1, 3),
            leaf_of(2, c, 500, 1, 3),
            crate::tdh::TdhLeaf { cid: lone3, ..leaf_of(3, 0, 103, 103, 1) },
        ];
        let world = |named: Option<usize>| {
            let mut s = many(&[T0 + 9, T0 + 5, T0 + 5, T0]);
            for (i, block) in [(0, 100), (1, 200), (2, 150), (3, 50)] {
                source(&mut s, i, block, 1);
            }
            bind_all(&mut s, &P12, &[0, 1, 2]);
            policy_for(&mut s, &P12);
            if let Some(i) = named {
                let v = crate::typed::ValidatorSeat { account: account(i), set_height: 1 };
                typed::put(&mut s, &keys::validator_seat(&P12), &v).unwrap();
            }
            s
        };
        let (v11, v12) = (sched_rv(false), sched_rv(true));
        assert!(!v11.rules_at(2).unwrap().validator_seat() && v12.rules_at(2).unwrap().validator_seat());
        let (f11, g11) = fix_native(&mut world(Some(2)), leaves.clone(), &v11);
        assert_eq!(counted(&f11), vec![(account(1), 101), (account(3), 103)], "rule version 11: the greatest");
        assert_eq!((f11.seat_reads, f11.identity_reads), (3, 0));
        let (f12, g12) = fix_native(&mut world(Some(2)), leaves.clone(), &v12);
        assert_eq!(counted(&f12), vec![(account(2), 102), (account(3), 103)], "rule version 12: the named one");
        // Accounts 0 to 2: AddressBinding, AccountPolicy and ValidatorSeat;
        // account 3: its AddressBinding, absent. No AuthSource read.
        assert_eq!((f12.seat_reads, f12.identity_reads), (0, 10));
        let p = Prices::of(v12.rules_at(2).unwrap()).fix();
        assert_eq!(f12.work, f11.work - 3 * p.seat() + 10 * p.seat_identity(), "only the seat's reads differ");
        assert_eq!(g12.work, g11.work - 3 * p.seat() + 10 * p.seat_identity(), "the fix by records charges the same");
        // None named: the cluster has no seat; account 3 keeps its own.
        let (none, _) = fix_native(&mut world(None), leaves.clone(), &v12);
        assert_eq!(counted(&none), vec![(account(3), 103)]);
        // The named account not admitted (excluded through the fix's day):
        // no seat either, and no other account of the cluster takes it.
        let mut off = world(Some(2));
        let rec = Incident { excluded_until_day: N0 + 1, ..Incident::default() };
        typed::put(&mut off, &keys::incident(&account(2)), &rec).unwrap();
        let (gone, _) = fix_native(&mut off, leaves, &v12);
        assert_eq!(counted(&gone).iter().filter(|(a, _)| *a != account(3)).count(), 0);
    }

    /// Account `i`'s leaf as a wallet alone, its own cid, at TDH `own`.
    fn lone_leaf(i: usize, own: u64) -> crate::tdh::TdhLeaf {
        crate::tdh::TdhLeaf { cid: crate::tdh::lone_cid(&address_of(&account(i))), ..leaf_of(i, 0, own, own, 1) }
    }

    /// `counted` without account `by`, a bystander alone that keeps the
    /// roster from being empty: a fix that leaves no key keeps the day
    /// before's roster, which these worlds don't hold.
    fn counted_but(f: &Fixed, by: usize) -> Vec<(B32, u64)> {
        counted(f).into_iter().filter(|(a, _)| *a != account(by)).collect()
    }

    #[test]
    fn rule_version_12_worlds_with_no_policy_a_stale_wallet_and_a_fresh_one() {
        // Cluster 0xC0 of accounts 0 to 2, no policy anywhere, under rule
        // version 12.
        let leaves = vec![
            leaf_of(0, 0xC0, 500, 1, 3),
            leaf_of(1, 0xC0, 500, 1, 3),
            leaf_of(2, 0xC0, 500, 1, 3),
            lone_leaf(3, 103),
        ];
        let v12 = sched_rv(true);
        let base = |binds: &[(B32, usize)]| {
            let mut s = many(&[T0 + 9, T0 + 5, T0 + 5, T0]);
            for (i, block) in [(0, 100), (1, 200), (2, 150)] {
                source(&mut s, i, block, 1);
            }
            for (p, i) in binds {
                bind_all(&mut s, p, &[*i]);
            }
            s
        };
        // Two identities with no policy: rule version 2's order, the
        // greatest AuthSource (account 1), as before.
        let (two, _) = fix_native(&mut base(&[(P12, 0), (Q12, 1)]), leaves.clone(), &v12);
        assert_eq!(counted_but(&two, 3), vec![(account(1), 101)]);
        // Account 1's wallet bound to no one, a stale wallet of the
        // cluster: it never seats though its AuthSource is the greatest;
        // account 2, bound, next by AuthSource, does.
        let mut s = many(&[T0 + 9, T0 + 5, T0 + 5, T0]);
        for (i, block) in [(0, 100), (1, 200), (2, 150)] {
            source(&mut s, i, block, 1);
        }
        bind_all(&mut s, &P12, &[0, 2]);
        let (stale, _) = fix_native(&mut s, leaves.clone(), &v12);
        assert_eq!(counted_but(&stale, 3), vec![(account(2), 102)]);
        // P12 has a policy and names account 0; account 1's wallet was
        // joined to Q12 after the list's snapshot (boundCycle 8, the day
        // the fix reads): it counts for no identity, so account 0 seats.
        let rejoined = |bound_cycle: u32| {
            let mut s = many(&[T0 + 9, T0 + 5, T0 + 5, T0]);
            bind_all(&mut s, &P12, &[0]);
            policy_for(&mut s, &P12);
            let v = crate::typed::ValidatorSeat { account: account(0), set_height: 1 };
            typed::put(&mut s, &keys::validator_seat(&P12), &v).unwrap();
            bind_all(&mut s, &Q12, &[1]);
            let k = keys::address_binding(&address_of(&account(1)));
            let b = typed::get::<crate::typed::AddressBinding, _>(&s, &k).unwrap();
            typed::put(&mut s, &k, &crate::typed::AddressBinding { bound_cycle, ..b }).unwrap();
            s
        };
        let (fresh, _) = fix_native(&mut rejoined(8), leaves.clone(), &v12);
        assert_eq!(counted_but(&fresh, 3), vec![(account(0), 100)]);
        // The same wallet bound before the snapshot (boundCycle 7): two
        // identities, one with a policy: no seat.
        let (old, _) = fix_native(&mut rejoined(7), leaves, &v12);
        assert_eq!(counted_but(&old, 3), Vec::<(B32, u64)>::new());
    }

    #[test]
    fn a_stolen_wallet_removed_after_the_snapshot_seats_only_as_itself_from_the_next_tdh_day() {
        // A thief removes a stolen wallet, account 1's, from the victim
        // P12 after the TDH day's snapshot and leaves it bound to no one;
        // it authorizes. Account 0 is the victim's own validator, P12's
        // other wallet.
        let v12 = sched_rv(true);
        let world = |policy: bool, owner: bool| {
            let mut s = many(&[T0, T0 + 9, T0]);
            source(&mut s, 0, 100, 1);
            source(&mut s, 1, 200, 1);
            bind_all(&mut s, &P12, &[0]);
            if policy {
                policy_for(&mut s, &P12);
                let v = crate::typed::ValidatorSeat { account: account(0), set_height: 1 };
                typed::put(&mut s, &keys::validator_seat(&P12), &v).unwrap();
            }
            if !owner {
                // The victim runs no validator: its account lapsed long ago.
                let k = keys::validator_auth(&account(0));
                let va = typed::get::<ValidatorAuth, _>(&s, &k).unwrap();
                typed::put(&mut s, &k, &ValidatorAuth { weight: 0, ..va }).unwrap();
            }
            s
        };
        // That day the list still has the wallet in the victim's cluster:
        // it never seats there, with a policy or without.
        let same_day = vec![leaf_of(0, 0xC0, 500, 1, 2), leaf_of(1, 0xC0, 500, 1, 2), lone_leaf(2, 102)];
        for policy in [true, false] {
            let (f, _) = fix_native(&mut world(policy, true), same_day.clone(), &v12);
            assert_eq!(counted_but(&f, 2), vec![(account(0), 100)], "policy {policy}: the victim's own seat");
            let (alone, _) = fix_native(&mut world(policy, false), same_day.clone(), &v12);
            assert_eq!(counted_but(&alone, 2), Vec::<(B32, u64)>::new(), "policy {policy}: no seat for the thief");
        }
        // From the next TDH day its leaf is a cluster of its own, at its
        // own TDH: it may seat as itself, at that weight, never the
        // victim's.
        let next_day = vec![lone_leaf(0, 400), lone_leaf(1, 77), lone_leaf(2, 102)];
        for policy in [true, false] {
            let (f, _) = fix_native(&mut world(policy, false), next_day.clone(), &v12);
            assert_eq!(counted_but(&f, 2), vec![(account(1), 77)], "policy {policy}: its own TDH alone");
        }
    }

    #[test]
    fn rule_version_12s_reason_for_the_api_reads_the_cluster_from_the_lists() {
        // Accounts 0 and 1 are cluster 0xC0's, both on the candidate list
        // with keys; P12 has a policy and names account 0.
        let leaves = vec![leaf_of(0, 0xC0, 500, 1, 2), leaf_of(1, 0xC0, 500, 1, 2)];
        let world = |second: Option<(B32, u32)>| {
            let mut s = many(&[T0, T0]);
            bind_all(&mut s, &P12, &[0]);
            policy_for(&mut s, &P12);
            let v = crate::typed::ValidatorSeat { account: account(0), set_height: 1 };
            typed::put(&mut s, &keys::validator_seat(&P12), &v).unwrap();
            if let Some((q, cycle)) = second {
                bind_all(&mut s, &q, &[1]);
                let k = keys::address_binding(&address_of(&account(1)));
                let b = typed::get::<crate::typed::AddressBinding, _>(&s, &k).unwrap();
                typed::put(&mut s, &k, &crate::typed::AddressBinding { bound_cycle: cycle, ..b }).unwrap();
            }
            let held = day_8(&mut s, leaves.clone());
            (s, held)
        };
        let reason = |s: &State, held: &crate::tdh::HeldLists, i: usize, lists: bool| {
            let tdh: Option<&dyn TdhInputs> = if lists { Some(held) } else { None };
            seat_reason(s, tdh, &account(i), at_fix()).unwrap()
        };
        // Account 1 bound to no one: unbound_stale with the lists; with
        // none it is judged alone, and has no identity: no reason.
        let (s, held) = world(None);
        assert_eq!(reason(&s, &held, 1, true), (Some(SeatBlock::UnboundStale), None));
        assert_eq!(reason(&s, &held, 1, false), (None, None));
        assert_eq!(reason(&s, &held, 0, true), (None, None), "the named account");
        // Joined to Q12 since the snapshot (boundCycle 8): joined_since_tdh,
        // counted from TDH day 9; the owner still has no reason.
        let (s, held) = world(Some((Q12, 8)));
        assert_eq!(reason(&s, &held, 1, true), (Some(SeatBlock::JoinedSinceTdh), Some(9)));
        assert_eq!(reason(&s, &held, 0, true), (None, None));
        // Bound to Q12 before it (boundCycle 7): two identities, one with a
        // policy: both two_identities.
        let (s, held) = world(Some((Q12, 7)));
        assert_eq!(reason(&s, &held, 1, true), (Some(SeatBlock::TwoIdentities), None));
        assert_eq!(reason(&s, &held, 0, true), (Some(SeatBlock::TwoIdentities), None));
        // Judged alone, without the lists: only the identity's reasons.
        assert_eq!(reason(&s, &held, 0, false), (None, None));
        // No seat named: P12 holds account 0's wallet alone, so the
        // single-wallet default names it; with a second wallet, none.
        let (mut s, held) = world(None);
        records::remove(&mut s, &keys::validator_seat(&P12)).unwrap();
        assert_eq!(reason(&s, &held, 0, false), (None, None), "the single-wallet default");
        let pr = crate::membership::principal(&s, &P12).unwrap();
        typed::put(&mut s, &keys::principal(&P12), &crate::typed::Principal { wallets: 2, ..pr }).unwrap();
        assert_eq!(reason(&s, &held, 0, false), (Some(SeatBlock::NoneNamed), None));
        let v = crate::typed::ValidatorSeat { account: account(1), set_height: 1 };
        typed::put(&mut s, &keys::validator_seat(&P12), &v).unwrap();
        assert_eq!(reason(&s, &held, 0, false), (Some(SeatBlock::NotNamed), None));
    }

    #[test]
    fn a_gap_across_rule_version_12s_activation_runs_its_first_fix_in_full() {
        // Gate 3 compares the whole rule set: the activation changes it, so
        // the first fix under rule version 12 is the full fix, which reads
        // the identities.
        let sc = sched_rv(true);
        let (before, after) = (sc.rules_at(0).unwrap(), sc.rules_at(2).unwrap());
        assert!(!before.validator_seat() && after.validator_seat() && before != after);
        let one = vec![entry(0, 1, 300, false, true)];
        let days = Days([(N0, one.clone())].into());
        let cx = Cx8 {
            slot: 2,
            parent_slot: 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &days,
        };
        let mut s = two([T0, T0]);
        typed::put(&mut s, &keys::roster(N0), &Roster { keys: 1, accounts: 1, w: 300, ..Roster::default() }).unwrap();
        let prev = prev_fix(one, 0);
        assert!(!settled(&s, &cx, N0 + 2, 2, Some((&prev, 0))).unwrap(), "the rule set changed between the fixes");
    }
}
