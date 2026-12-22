//! Committees, slot weights and the proposer (CHAIN-SPEC 8.2;
//! since draft A epochs 0 and 1 draw from `genesisMix`). Each epoch every key of its day's roster sits
//! in one committee of one slot, drawn from the RANDAO mix of epoch e - 2,
//! so the draw is fixed an epoch ahead; the proposer of a slot is the
//! roster entry whose share of W holds a draw from the same mix. From rule
//! version 3 (D180), while proposerWindowEpochs is above
//! 0, the draw runs over the keys whose votes the chain included in the
//! epoch's window, while they hold more than half of W, and one slot of
//! every fourth epoch, a roster slot, draws at a fixed point over the
//! whole roster by account (`draw`): the epoch's first slot, and from rule
//! version 4 its second. From rule version 4, while backupDelayMs is above
//! 0, each slot but an epoch's first also has a backup maker, drawn from
//! the same seed mix with its own tag over the keys the window saw voting,
//! less the proposer's account (`Draw::backup`).

use std::collections::BTreeSet;

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateView;
use chain_tx::consensus as cc;
use chain_tx::hash::{Abi, B32};
use chain_tx::rules::Rules;

use super::ffg::{self, Finality};
use super::{Cx8, RosterEntry};
use crate::error::ExecError;
use crate::typed::{self, Participation, RandaoMix, RandaoState};

/// `seed(e) = H("6529.ChainCommittees.v1", NETWORK_ID, uint64 e,
/// seedMix(e))`.
pub fn seed(network_id: &B32, epoch: u64, seed_mix: &B32) -> B32 {
    Abi::tagged("6529.ChainCommittees.v1").bytes32(network_id).uint(epoch.into()).bytes32(seed_mix).hash()
}

/// Fisher-Yates from the last index down: each i from n - 1 to 1 takes draw
/// m = n - 1 - i, the big-endian uint64 at bytes `8 x (m mod 4)` of
/// `H("6529.ChainShuffle.v1", seed, uint64 m div 4)`, and swaps entries i
/// and `draw mod (i + 1)`.
pub fn shuffle(seed: &B32, n: u32) -> Vec<u32> {
    let mut perm: Vec<u32> = (0..n).collect();
    let mut block: Option<(u64, B32)> = None;
    for i in (1..n).rev() {
        let m = u64::from(n - 1 - i);
        let h = match block {
            Some((b, h)) if b == m / 4 => h,
            _ => {
                let h = Abi::tagged("6529.ChainShuffle.v1").bytes32(seed).uint((m / 4).into()).hash();
                block = Some((m / 4, h));
                h
            }
        };
        let at = 8 * (m % 4) as usize;
        let draw = u64::from_be_bytes(h[at..at + 8].try_into().expect("8 bytes"));
        let j = (draw % (u64::from(i) + 1)) as usize;
        perm.swap(i as usize, j);
    }
    perm
}

/// `k = min(max(ceil(n / (slotsPerEpoch x committeeCap)), 1),
/// maxCommitteesPerSlot)`: committees a slot.
pub fn per_slot(n: u32, slots_per_epoch: u16, committee_cap: u16, max_per_slot: u16) -> u32 {
    let seats = u64::from(slots_per_epoch) * u64::from(committee_cap);
    let k = if seats == 0 { 1 } else { u64::from(n).div_ceil(seats).max(1) };
    k.min(u64::from(max_per_slot)) as u32
}

/// Slot j's committees of an epoch, in committee order: committee q holds
/// `perm[floor(n x q / C) .. floor(n x (q + 1) / C) - 1]`, C = k x
/// slotsPerEpoch, and slot j has q = j x k to j x k + k - 1.
pub fn slot_committees(perm: &[u32], k: u32, slots_per_epoch: u16, j: u32) -> Vec<Vec<u32>> {
    let n = perm.len() as u64;
    let c = u64::from(k) * u64::from(slots_per_epoch);
    (0..k)
        .map(|i| {
            let q = u64::from(j) * u64::from(k) + u64::from(i);
            perm[(n * q / c) as usize..(n * (q + 1) / c) as usize].to_vec()
        })
        .collect()
}

/// `seedMix(e)` (8.2, 4.5): `RandaoState.genesisMix`, the anchor's mix,
/// which no block changes, for epochs 0 and 1, so their committees and
/// proposers are fixed from genesis; else `RandaoMix[e - 2]`, or
/// `RandaoState.mix` while e - 2 is above `RandaoState.lastEpoch`, no
/// block having reached it yet.
pub fn seed_mix<V: StateView + ?Sized>(view: &V, epoch: u64) -> Result<B32, ExecError> {
    let st = typed::get_present::<RandaoState, _>(view, &keys::randao_state(), "a draw with no RandaoState")?;
    if epoch < 2 {
        return Ok(st.genesis_mix);
    }
    let e = epoch - 2;
    if e > st.last_epoch {
        return Ok(st.mix);
    }
    let k = keys::randao_mix(e);
    if !records::exists(view, &k)? {
        return Err(ExecError::Invariant("a RandaoMix the draw reads that is not kept"));
    }
    Ok(typed::get::<RandaoMix, _>(view, &k)?.mix)
}

/// One slot's committees and how many a slot has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotCommittees {
    pub k: u32,
    /// Roster indices, committee by committee, in committee order.
    pub members: Vec<Vec<u32>>,
}

/// The day, epoch and first slot of `slot`, and the rule values in force
/// at its epoch's first slot.
fn place(cx: &Cx8<'_>, slot: u64) -> Result<(u32, u64, u64, chain_tx::rules::Rules), ExecError> {
    let gap = || ExecError::Invariant("a slot past the rule schedule");
    let e = cx.sched.epoch(slot).ok_or_else(gap)?;
    // The epoch's first slot: an epoch holds at most a day's slots.
    let mut first = slot;
    while first > 0 && cx.sched.epoch(first - 1) == Some(e) {
        first -= 1;
    }
    let day = cx.sched.cycle_day(slot).ok_or_else(gap)? as u32;
    let rules = cx.sched.rules_at(first).ok_or_else(gap)?.clone();
    Ok((day, e, first, rules))
}

/// An epoch's committee draw (8.2): the epoch, its first slot, the day
/// whose roster it draws from, the rule values that cut it
/// (`slotsPerEpoch`, and `k`, committees a slot), the roster's length, and
/// `seed(e)`. `of_slot`, `epoch_weights` and so 7.2's `W_s`, VOTES' checks
/// and slot processing all cut committees through it. The node's awards
/// archive keeps it (`SlotRan::draws`) to say who was due to vote, with no
/// copy of the draw: `committees` and `due` are the same shuffle and cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochDraw {
    pub epoch: u64,
    pub first_slot: u64,
    pub day: u32,
    pub slots_per_epoch: u16,
    pub n: u32,
    pub k: u32,
    pub seed: B32,
}

impl EpochDraw {
    /// The draw of the epoch that holds `slot`, from the view's RANDAO
    /// records and the roster of `slot`'s day: `place`, the roster's
    /// length, then `seedMix(e)`, the reads `of_slot` and `epoch_weights`
    /// always made. It answers a slot up to an epoch past the view's own:
    /// `seedMix(e)` reads epoch e - 2's mix, fixed once a block of epoch
    /// e - 1 exists.
    pub fn of<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>, slot: u64) -> Result<EpochDraw, ExecError> {
        let (day, e, first_slot, rules) = place(cx, slot)?;
        let n = cx.rosters.len(day)?;
        let seed = seed(&rules.network_id, e, &seed_mix(view, e)?);
        let k = per_slot(n, rules.slots_per_epoch, rules.committee_cap, rules.max_committees_per_slot);
        Ok(EpochDraw { epoch: e, first_slot, day, slots_per_epoch: rules.slots_per_epoch, n, k, seed })
    }

    /// Every slot's committees from one shuffle: the epoch's slot j at
    /// index j, committee by committee, each a list of roster indices.
    /// Slot 0's members are there, as the draw places them.
    pub fn committees(&self) -> Vec<Vec<Vec<u32>>> {
        let perm = shuffle(&self.seed, self.n);
        (0..u32::from(self.slots_per_epoch)).map(|j| slot_committees(&perm, self.k, self.slots_per_epoch, j)).collect()
    }

    /// Who is due to vote in `slot`: its committees' members, flattened in
    /// committee order. Empty for slot 0, the anchor's, whose committees
    /// cast no vote (8.2, 8.3); `None` for a slot outside the epoch.
    ///
    /// Each call shuffles the epoch again (`committees`), n / 4 hashes,
    /// 3,449 at the roster limit of 13,796 keys. A reader of a whole epoch,
    /// the node's awards pages among them, calls `committees` once per epoch
    /// and takes each slot from it, never `due` once per slot.
    pub fn due(&self, slot: u64) -> Option<Vec<u32>> {
        let j = self.place_of(slot)?;
        if slot == 0 {
            return Some(Vec::new());
        }
        Some(self.committees().swap_remove(j).concat())
    }

    /// `slot`'s place in the epoch, `None` outside it.
    fn place_of(&self, slot: u64) -> Option<usize> {
        let j = slot.checked_sub(self.first_slot)?;
        (j < u64::from(self.slots_per_epoch)).then_some(j as usize)
    }
}

/// Slot `slot`'s committees (8.2), from the view's RANDAO records and the
/// roster of its day: its epoch's draw (`EpochDraw::of`), cut by
/// `EpochDraw::committees`. It answers a slot up to an epoch past the
/// view's own, as the draw does.
pub fn of_slot<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>, slot: u64) -> Result<SlotCommittees, ExecError> {
    let d = EpochDraw::of(view, cx, slot)?;
    let j = d.place_of(slot).ok_or(ExecError::Invariant("a slot outside its own epoch"))?;
    Ok(SlotCommittees { k: d.k, members: d.committees().swap_remove(j) })
}

/// `W_s` (8.2): the weights of slot s's committees' members; 0 for slot
/// 0, the anchor's, which casts no vote.
pub fn slot_weight<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>, slot: u64) -> Result<u64, ExecError> {
    if slot == 0 {
        return Ok(0);
    }
    let (day, ..) = place(cx, slot)?;
    let mut w = 0u64;
    for i in of_slot(view, cx, slot)?.members.into_iter().flatten() {
        w = w.checked_add(cx.rosters.entry(day, i)?.weight).ok_or(ExecError::Invariant("a slot's weight past 2^64"))?;
    }
    Ok(w)
}

/// `W_s` of every slot of the epoch that holds `slot`, from its first
/// slot, with one draw for the epoch: `(slot, W_s)`, slot 0's 0. Slot
/// processing after a gap weighs each slot it passes this way, an epoch
/// at a time.
pub fn epoch_weights<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>, slot: u64) -> Result<Vec<(u64, u64)>, ExecError> {
    Ok(epoch_draw_weights(view, cx, slot)?.1)
}

/// `epoch_weights` with the draw it cut them by (`SlotRan::draws`).
pub fn epoch_draw_weights<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    slot: u64,
) -> Result<(EpochDraw, Vec<(u64, u64)>), ExecError> {
    let d = EpochDraw::of(view, cx, slot)?;
    let mut weights = vec![0u64; d.n as usize];
    for (i, w) in weights.iter_mut().enumerate() {
        *w = cx.rosters.entry(d.day, i as u32)?.weight;
    }
    let mut out = Vec::with_capacity(usize::from(d.slots_per_epoch));
    for (j, members) in d.committees().into_iter().enumerate() {
        let s = d.first_slot + j as u64;
        let mut w = 0u64;
        if s != 0 {
            for i in members.into_iter().flatten() {
                w = w.checked_add(weights[i as usize]).ok_or(ExecError::Invariant("a slot's weight past 2^64"))?;
            }
        }
        out.push((s, w));
    }
    Ok((d, out))
}

/// The proposer's hash of slot s: `H("6529.ChainProposer.v1", NETWORK_ID,
/// uint64 s, seedMix(e))`.
pub fn proposer_hash(network_id: &B32, slot: u64, seed_mix: &B32) -> B32 {
    Abi::tagged("6529.ChainProposer.v1").bytes32(network_id).uint(slot.into()).bytes32(seed_mix).hash()
}

/// The backup's hash of slot s (8.2 from rule version 4):
/// `H("6529.ChainBackupProposer.v1", NETWORK_ID, uint64 s, seedMix(e))`,
/// the proposer's seed mix under a tag of its own.
pub fn backup_hash(network_id: &B32, slot: u64, seed_mix: &B32) -> B32 {
    Abi::tagged("6529.ChainBackupProposer.v1").bytes32(network_id).uint(slot.into()).bytes32(seed_mix).hash()
}

/// `uint256(h) mod m`, m above 0.
pub fn hash_mod(h: &B32, m: u64) -> u64 {
    h.iter().fold(0u128, |r, b| ((r << 8) | u128::from(*b)) % u128::from(m)) as u64
}

/// From rule version 3, while proposerWindowEpochs is above 0, one slot of
/// every fourth epoch is a roster slot (8.2, D180). The 4 is a rule of rule
/// version 3, not a schedule value, so raising P does not space them out.
pub const ROSTER_SLOT_EPOCHS: u64 = 4;

/// The slot of an epoch whose first slot is `first` that is its roster
/// slot when the epoch's number is a multiple of 4, under `rules`, the
/// values in force at `first` (8.2, the reference's `roster_slot_at`): the
/// first slot under rule version 3, and the second from rule version 4,
/// whose rule set registers backupDelayMs (at 0 too), so that a backup can
/// fill it, an epoch's first slot having none.
pub fn roster_slot_at(rules: &Rules, first: u64) -> u64 {
    if rules.registered().contains(&chain_tx::params::BACKUP_DELAY_MS) {
        first + 1
    } else {
        first
    }
}

/// When slot `slot` of an epoch whose first slot is `first` may get its
/// backup's block, ms into the slot (8.2 from rule version 4, the
/// reference's `backup_delay`): `backupDelayMs` in force at `first`
/// (`rules`), and 0, no backup, at the epoch's first slot, whose block is
/// the epoch's checkpoint (8.4): a backup's block there would reach most of
/// the slot's committee after its deadline, so their votes would name the
/// parent as the target.
pub fn backup_delay_at(rules: &Rules, first: u64, slot: u64) -> u32 {
    if slot == first {
        0
    } else {
        rules.backup_delay()
    }
}

/// `floor(2^64 / phi)`, odd: the roster slots' points step round the
/// circle by the golden ratio, so any run of them leaves gaps of at most
/// three sizes.
pub const ROSTER_GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;

/// The roster slots' offset c: the first 8 bytes, big-endian, of
/// `H("6529.ChainRosterSlot.v1", NETWORK_ID)`.
pub fn roster_slot_offset(network_id: &B32) -> u64 {
    let h = Abi::tagged("6529.ChainRosterSlot.v1").bytes32(network_id).hash();
    u64::from_be_bytes(h[..8].try_into().expect("8 bytes"))
}

/// The point of epoch e's roster slot: `x_k = (k x ROSTER_GOLDEN + c) mod
/// 2^64`, k = e div 4. It reads no seed mix and no roster, so neither
/// withheld blocks nor the next day's roster move it.
pub fn roster_slot_point(network_id: &B32, epoch: u64) -> u64 {
    (epoch / ROSTER_SLOT_EPOCHS).wrapping_mul(ROSTER_GOLDEN).wrapping_add(roster_slot_offset(network_id))
}

/// A roster slot's r: `floor(W x x / 2^64)`, a 64-by-64-bit product
/// before the shift; below W.
pub fn roster_slot_r(w: u64, x: u64) -> u64 {
    ((u128::from(w) * u128::from(x)) >> 64) as u64
}

/// Epoch e's proposer window (8.2 from rule version 3), under `rules`, the
/// values in force at e's first slot, with `oldest` Finality's
/// oldestEpoch: epochs e - I - P - 1 to e - I - 2, P epochs, the last
/// final at the end of e - 3, an epoch before seedMix(e) is. `None` when
/// e's draw is rule version 1's: P is 0 or not registered, or the window
/// is not wholly kept, its first epoch below epoch 0 or below `oldest`.
///
/// The window's first epoch is 8.4's retention floor at e
/// (`ffg::retention_floor`, D180), so the check against the floor below
/// always holds. It is kept for a change to the floor: a floor above the
/// window's first epoch deletes the window's first records, and the draw
/// must then be rule version 1's, not one that reads them as no votes.
/// spec_proposer's `the_window_starts_at_the_retention_floor` ties the two.
pub fn window(rules: &Rules, e: u64, oldest: u64) -> Option<(u64, u64)> {
    let p = u64::from(rules.proposer_window());
    if p == 0 {
        return None;
    }
    let first = e.checked_sub(u64::from(rules.vote_inclusion_epochs) + p + 1)?;
    (first >= oldest.max(ffg::retention_floor(rules, e))).then_some((first, first + p - 1))
}

/// Epoch e's eligible entries (8.2 from rule version 3), the reference's
/// `proposer_window`, `proposer_seen` and `proposer_eligible`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Eligibility {
    /// The window (`window`); `None`, and rule version 1's draw, without one.
    pub window: Option<(u64, u64)>,
    /// seen(e): for each epoch v of the window and each bit j that
    /// Participation[v] sets, the keyId of entry j of the roster of v's
    /// day, ascending. `None` without a window.
    pub seen: Option<Vec<B32>>,
    /// The entries of e's roster whose keyId is seen, as roster indices,
    /// ascending, and V_e, their weight, when the draw runs over them: V_e
    /// above half of W (the half floor). `None` for rule version 1's draw
    /// over the whole roster.
    pub eligible: Option<(Vec<u32>, u64)>,
}

/// `Eligibility` of epoch e, under `rules`, of the roster `entries` of e's
/// day, W `w`.
fn eligibility_in<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    e: u64,
    rules: &Rules,
    entries: &[RosterEntry],
    w: u64,
) -> Result<Eligibility, ExecError> {
    if rules.proposer_window() == 0 {
        return Ok(Eligibility::default());
    }
    let oldest = typed::get::<Finality, _>(view, &keys::finality())?.oldest_epoch;
    let Some((first, last)) = window(rules, e, oldest) else {
        return Ok(Eligibility::default());
    };
    let gap = || ExecError::Invariant("a window epoch past the rule schedule");
    let mut seen = BTreeSet::new();
    for v in first..=last {
        let bits = typed::get::<Participation, _>(view, &keys::participation(v))?.bits;
        if bits.iter().all(|b| *b == 0) {
            continue;
        }
        // Bit j names entry j of the roster of v's day, which the window,
        // within a day, finds on e's day or the one before (8.1 keeps it).
        let day = cx.sched.cycle_day(cx.sched.epoch_first_slot(v).ok_or_else(gap)?).ok_or_else(gap)? as u32;
        for j in 0..cx.rosters.len(day)? {
            if cc::participates(&bits, j) {
                seen.insert(cx.rosters.entry(day, j)?.key_id);
            }
        }
    }
    let idx: Vec<u32> = (0..).zip(entries).filter(|(_, x)| seen.contains(&x.key_id)).map(|(i, _)| i).collect();
    let v: u64 = idx.iter().map(|&i| entries[i as usize].weight).sum();
    let runs = v > 0 && u128::from(v) * 2 > u128::from(w);
    Ok(Eligibility {
        window: Some((first, last)),
        seen: Some(seen.into_iter().collect()),
        eligible: runs.then_some((idx, v)),
    })
}

/// Epoch e's `Eligibility`, e the epoch of `slot`, under the rule values in
/// force at its first slot.
pub fn eligibility<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>, slot: u64) -> Result<Eligibility, ExecError> {
    let (day, e, _, rules) = place(cx, slot)?;
    let (entries, w) = roster_of(cx, day)?;
    eligibility_in(view, cx, e, &rules, &entries, w)
}

/// The roster of `day`, ascending by keyId, and W, above 0.
fn roster_of(cx: &Cx8<'_>, day: u32) -> Result<(Vec<RosterEntry>, u64), ExecError> {
    let n = cx.rosters.len(day)?;
    let mut entries = Vec::with_capacity(n as usize);
    let mut w = 0u64;
    for i in 0..n {
        let x = cx.rosters.entry(day, i)?;
        w = w.checked_add(x.weight).ok_or(ExecError::Invariant("a roster's W past 2^64"))?;
        entries.push(x);
    }
    if w == 0 {
        return Err(ExecError::Invariant("a roster with no weight"));
    }
    Ok((entries, w))
}

/// A slot's backup draw in full (8.2 from rule version 4), the reference's
/// `backup_draw`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupDraw {
    /// `H("6529.ChainBackupProposer.v1", NETWORK_ID, uint64 s, seedMix(e))`.
    pub h: B32,
    /// V_b: the weight of the backup's set less the proposer's account.
    pub v: u64,
    /// h mod V_b.
    pub r: u64,
    /// The roster index the draw picks.
    pub index: u32,
    /// r's offset into that entry's weight.
    pub offset: u64,
    /// That entry.
    pub entry: RosterEntry,
}

/// A slot's draw in full (8.2), the reference's `proposer_draw`, with its
/// backup's (`backup_draw`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Draw {
    /// A roster slot: from rule version 3, while P is above 0, the first
    /// slot of an epoch that is a multiple of 4, its second from rule
    /// version 4 (`roster_slot_at`).
    pub roster_slot: bool,
    /// `H("6529.ChainProposer.v1", NETWORK_ID, uint64 s, seedMix(e))`, or a
    /// roster slot's point x_k, big-endian in the low 8 bytes.
    pub h: B32,
    /// W, the weight of the slot's day's roster.
    pub w: u64,
    /// V_e when the draw runs over the eligible entries; `None` at a
    /// roster slot and under rule version 1's draw.
    pub v: Option<u64>,
    /// The draw's offset into its total: h mod V_e, h mod W, or a roster
    /// slot's `floor(W x x_k / 2^64)`.
    pub r: u64,
    /// The roster index the draw picks.
    pub index: u32,
    /// r's offset into that entry's weight.
    pub offset: u64,
    /// That entry.
    pub entry: RosterEntry,
    /// The slot's backup (8.2 from rule version 4): `None` while the slot
    /// has no backup time (`backup_delay_at`: rule versions 1 to 3,
    /// backupDelayMs 0, or an epoch's first slot), or V_b is 0.
    pub backup: Option<BackupDraw>,
}

/// The draw of slot s, of epoch e and day d (8.2), with the rule values in
/// force at e's first slot:
/// - from rule version 3, while P is above 0, at the roster slot of an
///   epoch that is a multiple of 4 (`roster_slot_at`: its first slot, its
///   second from rule version 4): r = `floor(W_d x x_k / 2^64)` over the
///   whole roster by account, ascending, and within an account by keyId;
/// - else, when e's eligible entries hold more than half of W_d, r =
///   `uint256(H("6529.ChainProposer.v1", NETWORK_ID, uint64 s,
///   seedMix(e))) mod V_e` over them, ascending by keyId;
/// - else rule version 1's draw: that hash mod W_d over the whole roster,
///   ascending by keyId.
///
/// The entry picked is the one whose share holds r.
///
/// The backup, while the slot has a backup time (`backup_delay_at`): the
/// entries of e's roster whose keyId the window saw voting (`seen(e)`)
/// whenever there are any, below the half floor too, since the proposer
/// draw then covers the whole roster and the backup locks no one out; with
/// none seen, or no window, the whole roster; at a roster slot the same.
/// Every entry of the proposer's account is left out, so the backup is
/// never the proposer. r_b = `uint256(H("6529.ChainBackupProposer.v1",
/// NETWORK_ID, uint64 s, seedMix(e))) mod V_b` over those left, ascending
/// by keyId, V_b their weight; none when V_b is 0.
pub fn draw<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>, slot: u64) -> Result<Draw, ExecError> {
    let (day, e, first, rules) = place(cx, slot)?;
    let (entries, w) = roster_of(cx, day)?;
    let all = || (0..entries.len() as u32).collect::<Vec<u32>>();
    let roster_slot =
        rules.proposer_window() > 0 && e % ROSTER_SLOT_EPOCHS == 0 && slot == roster_slot_at(&rules, first);
    let backup_on = backup_delay_at(&rules, first, slot) > 0;
    // seedMix(e) and e's eligibility: the proposer's draw reads them but at
    // a roster slot, and the backup's always.
    let read = if !roster_slot || backup_on {
        Some((seed_mix(view, e)?, eligibility_in(view, cx, e, &rules, &entries, w)?))
    } else {
        None
    };
    let (h, r, v, order) = match &read {
        _ if roster_slot => {
            let x = roster_slot_point(&rules.network_id, e);
            let mut h = [0u8; 32];
            h[24..].copy_from_slice(&x.to_be_bytes());
            let mut order = all();
            order.sort_unstable_by_key(|&i| (entries[i as usize].account, entries[i as usize].key_id));
            (h, roster_slot_r(w, x), None, order)
        }
        Some((mix, el)) => {
            let h = proposer_hash(&rules.network_id, slot, mix);
            match &el.eligible {
                Some((idx, v)) => (h, hash_mod(&h, *v), Some(*v), idx.clone()),
                None => (h, hash_mod(&h, w), None, all()),
            }
        }
        None => return Err(ExecError::Invariant("a slot's draw without its seed mix")),
    };
    let (index, offset) = walk(order.iter().map(|&i| (i, entries[i as usize].weight)), r)
        .ok_or(ExecError::Invariant("a draw past its total"))?;
    let entry = entries[index as usize];
    let backup = match &read {
        Some((mix, el)) if backup_on => {
            backup_in(&rules.network_id, slot, mix, &entries, el.seen.as_deref(), &entry.account)?
        }
        _ => None,
    };
    Ok(Draw { roster_slot, h, w, v, r, index, offset, entry, backup })
}

/// The backup's draw of slot `slot` over the roster `entries` of its day
/// (`draw`'s doc), `seen` the keyIds the window saw voting, ascending,
/// `None` without a window, and `account` the proposer's account.
fn backup_in(
    network_id: &B32,
    slot: u64,
    mix: &B32,
    entries: &[RosterEntry],
    seen: Option<&[B32]>,
    account: &B32,
) -> Result<Option<BackupDraw>, ExecError> {
    let voted: Vec<u32> = match seen {
        Some(keys) => {
            (0..).zip(entries).filter(|(_, x)| keys.binary_search(&x.key_id).is_ok()).map(|(i, _)| i).collect()
        }
        None => Vec::new(),
    };
    let set = if voted.is_empty() { (0..entries.len() as u32).collect() } else { voted };
    let left: Vec<u32> = set.into_iter().filter(|&i| entries[i as usize].account != *account).collect();
    // Within W, which `roster_of` holds below 2^64.
    let v: u64 = left.iter().map(|&i| entries[i as usize].weight).sum();
    if v == 0 {
        return Ok(None);
    }
    let h = backup_hash(network_id, slot, mix);
    let r = hash_mod(&h, v);
    let (index, offset) = walk(left.iter().map(|&i| (i, entries[i as usize].weight)), r)
        .ok_or(ExecError::Invariant("a backup draw past its total"))?;
    Ok(Some(BackupDraw { h, v, r, index, offset, entry: entries[index as usize] }))
}

/// The proposer of slot s (8.2): the roster entry `draw` picks. The frame
/// compares header field 6 with its keyId (0x2C0B NOT_PROPOSER).
pub fn proposer<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>, slot: u64) -> Result<RosterEntry, ExecError> {
    Ok(draw(view, cx, slot)?.entry)
}

/// The backup of slot s (8.2 from rule version 4): the roster entry
/// `draw`'s backup picks, `None` when the slot has none. Header field 6
/// may name it (0x2C0B otherwise).
pub fn backup<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>, slot: u64) -> Result<Option<RosterEntry>, ExecError> {
    Ok(draw(view, cx, slot)?.backup.map(|b| b.entry))
}

/// Slot s's two makers (8.2): the proposer, and from rule version 4 the
/// backup when the slot has one, from one draw.
pub fn makers<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    slot: u64,
) -> Result<(RosterEntry, Option<RosterEntry>), ExecError> {
    let d = draw(view, cx, slot)?;
    Ok((d.entry, d.backup.map(|b| b.entry)))
}

/// The entry whose share holds draw `r`, walking `(index, weight)` in the
/// order given: the i with `w_0 + ... + w_(i-1) <= r < w_0 + ... + w_i`,
/// and r's offset into w_i. `None` for r at or past the total.
pub fn walk(order: impl IntoIterator<Item = (u32, u64)>, r: u64) -> Option<(u32, u64)> {
    let mut off = r;
    for (i, w) in order {
        if off < w {
            return Some((i, off));
        }
        off -= w;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{NoBls, RosterLists};
    use crate::settle::EveryHolder;
    use chain_state::State;
    use chain_tx::rules::Rules;
    use chain_tx::schedule::{Entry, Schedule};

    struct Day(Vec<RosterEntry>);

    impl RosterLists for Day {
        fn len(&self, _: u32) -> Result<u32, ExecError> {
            Ok(self.0.len() as u32)
        }
        fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
            Ok(self.0[i as usize])
        }
    }

    fn roster() -> Day {
        Day((0..12u8)
            .map(|i| RosterEntry {
                key_id: [i; 32],
                pubkey: [i; 48],
                account: [i; 32],
                weight: 10 + u64::from(i),
                first: false,
                active: true,
            })
            .collect())
    }

    /// Rule version 1 from time 0: 30-second slots, eight to an epoch.
    fn sched() -> Schedule {
        let r = Rules::v1([0; 32]);
        Schedule::new(vec![Entry::new(1, r.params(), 0, 0)], [0; 32])
    }

    fn with<T>(slot: u64, f: impl FnOnce(&Cx8<'_>) -> T) -> T {
        let (sc, r) = (sched(), roster());
        f(&Cx8 {
            slot,
            parent_slot: 0,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &r,
        })
    }

    /// The state 4.5's block ends leave at epoch `last`: the anchor's mix
    /// 0xEE, a block in each epoch from 1 to `last - 1`, epoch e's mix
    /// `e + 1`, then a block of epoch `last` whose mix is `running`, which
    /// RandaoMix[last] holds too.
    fn at_epoch(last: u64, running: u8) -> State {
        let mut s = State::new();
        chain_state::randao::anchor(&mut s, &[0xEE; 32]).unwrap();
        for e in 1..last {
            chain_state::randao::block_end(&mut s, e, &[e as u8 + 1; 32], 0).unwrap();
        }
        chain_state::randao::block_end(&mut s, last, &[running; 32], 0).unwrap();
        s
    }

    #[test]
    fn the_draw_is_fixed_one_epoch_ahead_and_no_further() {
        // 8.2: seedMix(e) is RandaoMix[e - 2]. From a state at epoch 5,
        // epoch 6's committees and proposers read RandaoMix[4], fixed: a
        // later block of epoch 5 changing the running mix changes neither.
        // Epoch 7's read RandaoMix[5], which each block of epoch 5
        // rewrites, so they move: the lookahead is one epoch, and a view
        // refuses a vote past it (`votes::lookahead`).
        let (a, b) = (at_epoch(5, 0x50), at_epoch(5, 0x51));
        let next = 6 * 8 + 3;
        let ca = with(next, |cx| of_slot(&a, cx, next)).unwrap();
        assert_eq!(ca, with(next, |cx| of_slot(&b, cx, next)).unwrap());
        assert_eq!(with(next, |cx| proposer(&a, cx, next)), with(next, |cx| proposer(&b, cx, next)));
        let members: usize = ca.members.iter().map(Vec::len).sum();
        assert!(members > 0, "slot 3 of 8 holds some of the 12 keys");
        let beyond = 7 * 8 + 3;
        assert_ne!(with(beyond, |cx| of_slot(&a, cx, beyond)), with(beyond, |cx| of_slot(&b, cx, beyond)));
        assert_eq!(seed_mix(&a, 7), Ok([0x50; 32]), "RandaoMix[5], the block's own mix");
        // Epoch 5's own slots, read at epoch 5, take the running mix only
        // for an epoch whose e - 2 no block has reached.
        assert_eq!(seed_mix(&a, 5), Ok([4; 32]), "RandaoMix[3]");
        assert_eq!(seed_mix(&a, 8), Ok([0x50; 32]), "e - 2 = 6, past the last epoch: the running mix");
        assert_eq!(seed_mix(&a, 1), Ok([0xEE; 32]), "epochs 0 and 1 read genesisMix");
        assert_eq!(seed_mix(&a, 0), Ok([0xEE; 32]));
    }

    /// L3's measurement, run in release: one epoch's draw and weights at
    /// the roster limit, 13,796 keys, the cost a gap pays per epoch.
    #[test]
    #[ignore]
    fn measure_an_epochs_draw_at_the_roster_limit() {
        struct Big(Vec<RosterEntry>);
        impl RosterLists for Big {
            fn len(&self, _: u32) -> Result<u32, ExecError> {
                Ok(self.0.len() as u32)
            }
            fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
                Ok(self.0[i as usize])
            }
        }
        let big = Big((0..13_796u32)
            .map(|i| {
                let mut k = [0u8; 32];
                k[..4].copy_from_slice(&i.to_be_bytes());
                RosterEntry {
                    key_id: k,
                    pubkey: [0; 48],
                    account: k,
                    weight: 1_000 + u64::from(i),
                    first: false,
                    active: true,
                }
            })
            .collect());
        let s = at_epoch(5, 0x50);
        let sc = sched();
        let cx = Cx8 {
            slot: 8 * 9,
            parent_slot: 0,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &big,
        };
        let t = std::time::Instant::now();
        let n = 50;
        for e in 6..6 + n {
            epoch_weights(&s, &cx, e * 8).unwrap();
        }
        let per = t.elapsed() / n as u32;
        eprintln!("one epoch's draw at 13,796 keys: {per:?}; 10,800 epochs: {:?}", per * 10_800);
    }

    #[test]
    fn committees_a_slot_round_up_within_their_bound() {
        // 8.2: k = min(max(ceil(n / (slotsPerEpoch x committeeCap)), 1),
        // maxCommitteesPerSlot).
        assert_eq!(per_slot(7, 2, 3, 4), 2, "7 / 6 rounds up");
        assert_eq!(per_slot(6, 2, 3, 4), 1);
        assert_eq!(per_slot(0, 8, 200, 16), 1, "never below one");
        assert_eq!(per_slot(1_000, 8, 200, 16), 1);
        assert_eq!(per_slot(25_601, 8, 200, 16), 16, "17 capped at 16");
    }

    #[test]
    fn the_proposer_is_the_entry_whose_share_holds_the_draw() {
        let w = [(0, 10), (1, 20), (2, 30)];
        let at = |r| walk(w, r);
        assert_eq!(
            (at(0), at(9), at(10), at(29), at(30), at(59)),
            (Some((0, 0)), Some((0, 9)), Some((1, 0)), Some((1, 19)), Some((2, 0)), Some((2, 29)))
        );
        assert_eq!(at(60), None, "past W");
        // In the order given: a roster slot walks by account, the eligible
        // draw over some entries.
        assert_eq!(walk([(2, 30), (0, 10)], 35), Some((0, 5)));
    }

    #[test]
    fn an_epochs_committees_seat_every_key_once_and_weigh_w() {
        // 8.2: every key of the roster sits in one committee of one slot
        // of the epoch, so the epoch's W_s add up to W.
        let s = at_epoch(5, 0x50);
        let mut seen = std::collections::BTreeSet::new();
        let mut w = 0;
        for slot in 6 * 8..7 * 8 {
            for i in with(slot, |cx| of_slot(&s, cx, slot)).unwrap().members.into_iter().flatten() {
                assert!(seen.insert(i), "{i} twice");
            }
            w += with(slot, |cx| slot_weight(&s, cx, slot)).unwrap();
        }
        assert_eq!(seen.len(), 12);
        assert_eq!(w, roster().0.iter().map(|e| e.weight).sum::<u64>());
        assert_eq!(with(0, |cx| slot_weight(&s, cx, 0)), Ok(0), "slot 0, the anchor's");
    }

    #[test]
    fn an_epochs_weights_are_its_slots() {
        // epoch_weights gives each slot of the epoch its W_s, as
        // slot_weight does one slot at a time, whichever slot names it.
        let s = at_epoch(5, 0x50);
        for e in [0u64, 1, 4, 6, 8] {
            let want: Vec<(u64, u64)> =
                (e * 8..e * 8 + 8).map(|x| (x, with(x, |cx| slot_weight(&s, cx, x)).unwrap())).collect();
            for x in [e * 8, e * 8 + 5] {
                assert_eq!(with(x, |cx| epoch_weights(&s, cx, x)).unwrap(), want, "epoch {e} from slot {x}");
            }
        }
    }

    /// `of_slot` as it was before `EpochDraw` (the reference's 8.2,
    /// the code): the oracle the rebuilt one is held to.
    fn oracle_of_slot<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>, slot: u64) -> SlotCommittees {
        let (day, e, first, rules) = place(cx, slot).unwrap();
        let n = cx.rosters.len(day).unwrap();
        let mix = seed_mix(view, e).unwrap();
        let perm = shuffle(&seed(&rules.network_id, e, &mix), n);
        let k = per_slot(n, rules.slots_per_epoch, rules.committee_cap, rules.max_committees_per_slot);
        let members = slot_committees(&perm, k, rules.slots_per_epoch, (slot - first) as u32);
        SlotCommittees { k, members }
    }

    /// `epoch_weights` as it was before `EpochDraw`: the oracle.
    fn oracle_epoch_weights<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>, slot: u64) -> Vec<(u64, u64)> {
        let (day, e, first, rules) = place(cx, slot).unwrap();
        let n = cx.rosters.len(day).unwrap();
        let perm = shuffle(&seed(&rules.network_id, e, &seed_mix(view, e).unwrap()), n);
        let k = per_slot(n, rules.slots_per_epoch, rules.committee_cap, rules.max_committees_per_slot);
        let weights: Vec<u64> = (0..n).map(|i| cx.rosters.entry(day, i).unwrap().weight).collect();
        (0..u64::from(rules.slots_per_epoch))
            .map(|j| {
                let s = first + j;
                let w = if s == 0 {
                    0
                } else {
                    slot_committees(&perm, k, rules.slots_per_epoch, j as u32)
                        .into_iter()
                        .flatten()
                        .map(|i| weights[i as usize])
                        .sum()
                };
                (s, w)
            })
            .collect()
    }

    /// A roster of `n` keys, entry i of weight `1 + i % 97`.
    fn sized(n: u32) -> Day {
        Day((0..n)
            .map(|i| {
                let mut key_id = [0u8; 32];
                key_id[..4].copy_from_slice(&i.to_be_bytes());
                RosterEntry {
                    key_id,
                    pubkey: [0; 48],
                    account: key_id,
                    weight: 1 + u64::from(i % 97),
                    first: false,
                    active: true,
                }
            })
            .collect())
    }

    /// Rule version 1 from time 0 with `slots_per_epoch`, `committee_cap`
    /// and `max_committees_per_slot` set.
    fn sched_with(spe: u16, cap: u16, max: u16) -> Schedule {
        let mut r = Rules::v1([0; 32]);
        (r.slots_per_epoch, r.committee_cap, r.max_committees_per_slot) = (spe, cap, max);
        Schedule::new(vec![Entry::new(1, r.params(), 0, 0)], [0; 32])
    }

    /// The rebuilt draw against the oracles on one state and roster: every
    /// slot of the epoch holding `slot`, `of_slot` and `epoch_weights` the
    /// same, the draw's `committees` and `due` the same members, and the
    /// draw's own fields what its parts say.
    fn draw_is_the_oracles(s: &State, sc: &Schedule, r: &Day, slot: u64) {
        let cx =
            Cx8 { slot, parent_slot: 0, parent_root: [0; 32], sched: sc, names: &EveryHolder, bls: &NoBls, rosters: r };
        let d = EpochDraw::of(s, &cx, slot).unwrap();
        let (day, e, first, rules) = place(&cx, slot).unwrap();
        assert_eq!((d.epoch, d.first_slot, d.day, d.slots_per_epoch), (e, first, day, rules.slots_per_epoch));
        assert_eq!(d.n, r.len(day).unwrap());
        assert_eq!(epoch_weights(s, &cx, slot).unwrap(), oracle_epoch_weights(s, &cx, slot));
        let (d2, w2) = epoch_draw_weights(s, &cx, slot).unwrap();
        assert_eq!((d2, w2), (d, oracle_epoch_weights(s, &cx, slot)));
        let all = d.committees();
        assert_eq!(all.len(), usize::from(rules.slots_per_epoch));
        for j in 0..u64::from(rules.slots_per_epoch) {
            let x = first + j;
            let old = oracle_of_slot(s, &cx, x);
            assert_eq!(of_slot(s, &cx, x).unwrap(), old, "slot {x}");
            assert_eq!(all[j as usize], old.members, "slot {x}: committees()");
            let due = if x == 0 { vec![] } else { old.members.concat() };
            assert_eq!(d.due(x), Some(due), "slot {x}: due()");
        }
        assert_eq!(d.due(first + u64::from(rules.slots_per_epoch)), None, "the next epoch's first slot");
        if first > 0 {
            assert_eq!(d.due(first - 1), None, "the epoch before's last slot");
        }
    }

    #[test]
    fn the_rebuilt_draw_is_the_old_one_at_the_edges() {
        // The property test's random cases seldom reach a roster near the
        // epoch's committee count C = k x slotsPerEpoch (3.6% have n < C).
        // These rows do: with committeeCap 1, k is ceil(n / spe) up to
        // maxCommitteesPerSlot 4, so n of C - 1, C and C + 1 hold committees
        // of 0 and 1 members, k at its maximum for C + 1; and n 0 and 1.
        // slotsPerEpoch 18 gives n of 71 and 73, which 18 doesn't divide.
        // Epochs 0 to 3, slot 0 among them.
        let s = at_epoch(5, 0x50);
        for spe in [8u16, 18] {
            let c = 4 * u32::from(spe);
            let sc = sched_with(spe, 1, 4);
            for n in [0, 1, c - 1, c, c + 1] {
                let r = sized(n);
                for e in 0..4u64 {
                    for at in [0, u64::from(spe) - 1] {
                        draw_is_the_oracles(&s, &sc, &r, e * u64::from(spe) + at);
                    }
                }
                if n == c + 1 {
                    let cx = Cx8 {
                        slot: 1,
                        parent_slot: 0,
                        parent_root: [0; 32],
                        sched: &sc,
                        names: &EveryHolder,
                        bls: &NoBls,
                        rosters: &r,
                    };
                    assert_eq!(EpochDraw::of(&s, &cx, 1).unwrap().k, 4, "k at maxCommitteesPerSlot");
                }
            }
        }
    }

    #[test]
    fn the_rebuilt_draw_two_epochs_past_the_state() {
        // The property test's case the identity devnet lane's runs found
        // (no roster, one slot an epoch, a state at epoch 11, epoch 13's
        // slot) came from a running mix of all zeros: the state keeps no
        // all-zero record, so RandaoMix[11] was unkept and the draw
        // refused. A block's mix is a hash, never that; the property test
        // draws 1 to 255. seedMix(13) is RandaoMix[11], the state's last
        // mix.
        let (sc, r) = (sched_with(1, 1, 1), sized(0));
        assert_eq!(chain_state::randao::mix_of(&at_epoch(11, 0), 11), Ok(None), "an all-zero mix, unkept");
        let s = at_epoch(11, 1);
        assert_eq!(sc.epoch(13), Some(13), "slot 13's epoch");
        assert_eq!(chain_state::randao::mix_of(&s, 11), Ok(Some([1; 32])), "RandaoMix[11]");
        assert_eq!(seed_mix(&s, 13), Ok([1; 32]));
        draw_is_the_oracles(&s, &sc, &r, 13);
    }

    #[test]
    fn the_rebuilt_draw_is_the_old_one_on_the_fixture() {
        // `of_slot` and `epoch_weights` through `EpochDraw` give what they
        // gave before it, on the fixture's twelve keys: epochs 0 to 8 of a
        // state at epoch 5, slot 0 and the anchor's genesis mix among them.
        let (sc, r) = (sched(), roster());
        for running in [0x50, 0x51] {
            let s = at_epoch(5, running);
            for e in 0..=8u64 {
                draw_is_the_oracles(&s, &sc, &r, e * 8 + 3);
            }
        }
    }

    /// Rule versions 1 to 4 on 30-second slots, eight to an epoch: 2 from
    /// slot 8, 3 from slot 16 (epoch 2) with proposerWindowEpochs `p`, 4
    /// from slot 64 (epoch 8) with backupDelayMs `delay`.
    fn sched_v4(p: u16, delay: u32) -> Schedule {
        let r = Rules::v1([0; 32]);
        let ms = |s: u64| s * 30_000;
        let v3 = vec![(0x040C, p.to_be_bytes().to_vec()), (0x090C, 1u16.to_be_bytes().to_vec())];
        let v4 = vec![(0x0105, delay.to_be_bytes().to_vec())];
        Schedule::new(
            vec![
                Entry::new(1, r.params(), 0, 0),
                Entry::new(2, vec![], 8, ms(8)),
                Entry::new(3, v3, 16, ms(16)),
                Entry::new(4, v4, 64, ms(64)),
            ],
            [0; 32],
        )
    }

    /// Six keys ascending by keyId, weights 10 to 60: keys 1 and 2 of
    /// account 0xA1, 3 and 4 of 0xA2, 5 of 0xA3, 6 of 0xA4.
    fn accounts() -> Day {
        let account = [0xA1, 0xA1, 0xA2, 0xA2, 0xA3, 0xA4];
        Day((0..6u8)
            .map(|i| RosterEntry {
                key_id: [i + 1; 32],
                pubkey: [i + 1; 48],
                account: [account[usize::from(i)]; 32],
                weight: 10 * (u64::from(i) + 1),
                first: false,
                active: true,
            })
            .collect())
    }

    fn cx_on<'a>(slot: u64, sc: &'a Schedule, r: &'a Day) -> Cx8<'a> {
        Cx8 { slot, parent_slot: 0, parent_root: [0; 32], sched: sc, names: &EveryHolder, bls: &NoBls, rosters: r }
    }

    /// The backup as 8.2 gives it, apart from `backup_in`: `set` less every
    /// entry of `account`, walked by keyId at h mod V_b; and V_b.
    fn backup_oracle(r: &Day, set: &[u32], account: &B32, h: &B32) -> Option<(u32, u64)> {
        let left: Vec<u32> = set.iter().copied().filter(|&i| r.0[i as usize].account != *account).collect();
        let v: u64 = left.iter().map(|&i| r.0[i as usize].weight).sum();
        if v == 0 {
            return None;
        }
        let mut off = hash_mod(h, v);
        for i in left {
            let w = r.0[i as usize].weight;
            if off < w {
                return Some((i, v));
            }
            off -= w;
        }
        None
    }

    #[test]
    fn the_backup_is_another_accounts_drawn_by_its_own_hash() {
        // 8.2 from rule version 4, no window: the backup's set is the whole
        // roster less the proposer's account, V_b its weight, r_b its own
        // hash of the slot and seedMix(e) mod V_b. Each slot of epoch 9 but
        // the first. Must fail: the backup from the proposer's account (V_b
        // would be W, and some slot would name the proposer's own account),
        // or from the proposer's hash.
        let (sc, r, s) = (sched_v4(0, 15_000), accounts(), at_epoch(5, 0x50));
        let w: u64 = r.0.iter().map(|e| e.weight).sum();
        let all: Vec<u32> = (0..6).collect();
        for slot in 9 * 8 + 1..10 * 8 {
            let cx = cx_on(slot, &sc, &r);
            let d = draw(&s, &cx, slot).unwrap();
            let b = d.backup.unwrap_or_else(|| panic!("slot {slot} has a backup"));
            let mix = seed_mix(&s, 9).unwrap();
            assert_eq!(b.h, backup_hash(&[0; 32], slot, &mix), "slot {slot}: the backup's own tag");
            assert_ne!(b.h, proposer_hash(&[0; 32], slot, &mix), "slot {slot}");
            assert_ne!(b.entry.account, d.entry.account, "slot {slot}: never the proposer's account");
            let own: u64 = r.0.iter().filter(|e| e.account == d.entry.account).map(|e| e.weight).sum();
            assert_eq!(b.v, w - own, "slot {slot}: V_b is W less the proposer's account");
            assert_eq!((b.r, b.offset <= b.r), (hash_mod(&b.h, b.v), true), "slot {slot}");
            assert_eq!(backup_oracle(&r, &all, &d.entry.account, &b.h), Some((b.index, b.v)), "slot {slot}");
            assert_eq!(r.0[b.index as usize], b.entry);
            assert_eq!(backup(&s, &cx, slot).unwrap(), Some(b.entry));
            assert_eq!(makers(&s, &cx, slot).unwrap(), (d.entry, Some(b.entry)));
        }
    }

    #[test]
    fn no_backup_before_rule_version_4_with_backup_delay_0_or_at_an_epochs_first_slot() {
        // Rule version 3 (epochs 2 to 7), rule version 4 with backupDelayMs
        // 0, and every epoch's first slot under rule version 4: no backup.
        // Must fail: a backup under rule version 3, or at a first slot.
        let (r, s) = (accounts(), at_epoch(5, 0x50));
        let on = sched_v4(0, 15_000);
        for slot in [17, 23, 40, 63] {
            assert_eq!(draw(&s, &cx_on(slot, &on, &r), slot).unwrap().backup, None, "rule version 3, slot {slot}");
        }
        for e in 8..12u64 {
            let first = e * 8;
            assert_eq!(draw(&s, &cx_on(first, &on, &r), first).unwrap().backup, None, "epoch {e}'s first slot");
            assert!(draw(&s, &cx_on(first + 1, &on, &r), first + 1).unwrap().backup.is_some(), "epoch {e}'s second");
        }
        let off = sched_v4(0, 0);
        for slot in [65, 70, 77] {
            assert_eq!(draw(&s, &cx_on(slot, &off, &r), slot).unwrap().backup, None, "backupDelayMs 0, slot {slot}");
        }
        assert_eq!(backup_delay_at(on.rules_at(64).unwrap(), 64, 65), 15_000);
        assert_eq!(backup_delay_at(on.rules_at(64).unwrap(), 64, 64), 0);
        assert_eq!(backup_delay_at(on.rules_at(16).unwrap(), 16, 17), 0);
    }

    #[test]
    fn v_b_zero_gives_no_backup() {
        // One account holds every key (a devnet's roster): V_b is 0 and no
        // slot has a backup. Another account of weight 0 changes nothing.
        let (sc, s) = (sched_v4(0, 15_000), at_epoch(5, 0x50));
        let mut one = accounts();
        for e in one.0.iter_mut() {
            e.account = [0xA1; 32];
        }
        for slot in 9 * 8 + 1..10 * 8 {
            assert_eq!(draw(&s, &cx_on(slot, &sc, &one), slot).unwrap().backup, None, "slot {slot}");
        }
        one.0[5].account = [0xA4; 32];
        one.0[5].weight = 0;
        for slot in 9 * 8 + 1..10 * 8 {
            assert_eq!(draw(&s, &cx_on(slot, &sc, &one), slot).unwrap().backup, None, "slot {slot}");
        }
    }

    #[test]
    fn the_backups_set_is_the_seen_entries_below_the_half_floor_too() {
        // proposerWindowEpochs 1: epoch e's window is epoch e - 4. Keys 1, 2
        // and 5 seen (weights 10, 20, 50, 80 of 210, under half): the
        // proposer draws over the whole roster, and the backup over the
        // seen entries less the proposer's account. Keys 3 to 6 seen (180
        // of 210): the proposer draws over them, the backup too. None seen:
        // the whole roster. Must fail: the backup over the whole roster
        // whatever was seen, or under the proposer draw's half floor.
        let (sc, r) = (sched_v4(1, 15_000), accounts());
        let mut s = at_epoch(5, 0x50);
        let bits = |idx: &[u32]| {
            let mut b = vec![0u8; 1];
            for i in idx {
                b[0] |= 1 << i;
            }
            Participation { bits: b }
        };
        for (seen, half) in [(vec![0u32, 1, 4], false), (vec![2, 3, 4, 5], true), (vec![], false)] {
            // Epochs 9 and 10 read the windows of epochs 5 and 6.
            for v in [5u64, 6] {
                typed::put(&mut s, &keys::participation(v), &bits(&seen)).unwrap();
            }
            let set: Vec<u32> = if seen.is_empty() { (0..6).collect() } else { seen.clone() };
            for slot in [9 * 8 + 2, 9 * 8 + 5, 10 * 8 + 3, 10 * 8 + 7] {
                let cx = cx_on(slot, &sc, &r);
                let d = draw(&s, &cx, slot).unwrap();
                assert_eq!(d.v.is_some(), half, "seen {seen:?}, slot {slot}: the proposer's half floor");
                let b = backup_oracle(&r, &set, &d.entry.account, &d.backup.map_or([0; 32], |b| b.h));
                assert_eq!(d.backup.map(|b| (b.index, b.v)), b, "seen {seen:?}, slot {slot}");
                if let Some(b) = d.backup {
                    assert!(set.contains(&b.index), "seen {seen:?}, slot {slot}: a seen entry");
                }
            }
        }
    }

    #[test]
    fn the_roster_slot_is_the_second_slot_from_rule_version_4() {
        // proposerWindowEpochs 1: under rule version 3, epoch 4's first slot
        // is its roster slot; under rule version 4, epoch 8's and 12's
        // second, which has a backup, and their first slots, without one,
        // draw by the hash. Must fail: the roster slot left at the first
        // slot under rule version 4.
        let (sc, r, s) = (sched_v4(1, 15_000), accounts(), at_epoch(5, 0x50));
        let roster = |slot: u64| draw(&s, &cx_on(slot, &sc, &r), slot).unwrap();
        assert!(roster(32).roster_slot && !roster(33).roster_slot, "rule version 3: the first slot");
        for e in [8u64, 12] {
            let (first, second) = (roster(e * 8), roster(e * 8 + 1));
            assert!(!first.roster_slot && first.backup.is_none(), "epoch {e}'s first slot");
            assert!(second.roster_slot, "epoch {e}'s second slot");
            let b = second.backup.expect("a roster slot's backup");
            assert_ne!(b.entry.account, second.entry.account);
        }
        assert_eq!(roster_slot_at(sc.rules_at(32).unwrap(), 32), 32);
        assert_eq!(roster_slot_at(sc.rules_at(64).unwrap(), 64), 65);
        // Rule version 4 with backupDelayMs 0 moves it too: the key's
        // registry, not its value.
        let off = sched_v4(1, 0);
        assert!(draw(&s, &cx_on(65, &off, &r), 65).unwrap().roster_slot);
        assert!(!draw(&s, &cx_on(64, &off, &r), 64).unwrap().roster_slot);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(32))]

        /// The rebuilt draw against the oracles over roster sizes up to
        /// 32,000 keys (3.2's bound on maxRosterKeys), slots per epoch that
        /// divide a day of 30-second slots, committee caps and committees
        /// a slot, mixes (so seeds) and epochs from 0, slot 0 included.
        #[test]
        fn the_rebuilt_draw_is_the_old_one(
            n in 0u32..=32_000,
            spe in proptest::sample::select(vec![1u16, 2, 4, 8, 16, 18]),
            cap in 1u16..=400,
            max in 1u16..=64,
            // A block's mix is a hash, never all zero, and the state
            // keeps no all-zero record (`at_epoch`'s last mix, 0 here,
            // would leave RandaoMix[last] unkept).
            running in 1u8..=255,
            last in 2u64..=12,
            epoch in 0u64..=14,
            at in 0u64..18,
        ) {
            let (sc, r) = (sched_with(spe, cap, max), sized(n));
            let s = at_epoch(last, running);
            let slot = epoch * u64::from(spe) + at % u64::from(spe);
            draw_is_the_oracles(&s, &sc, &r, slot);
        }
    }
}
