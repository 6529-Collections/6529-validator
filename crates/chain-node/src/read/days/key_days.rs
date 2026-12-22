//! Each validator key's days signed and missed, kept from the chain's own
//! award marks before the chain deletes them: what the identity routes'
//! `validators/days` answer from, on a gateway and on a validator alike.
//!
//! **The mark.** A key signed award day d when the chain holds
//! `KeyAttest[(d, keyId)]` (0x0924). TDH_ATTEST writes it for each key it
//! records with a root of TDH day d, in any round, until day d + 1 applies
//! (`chain_exec::awards::mark_attested`). With it the key's award weights
//! for d count; without it they don't. An ABSTAIN writes none. The day's
//! counted list, AttestDay(d) (0x0922) and KeyAttestAt(d, i) (0x0923),
//! names every key that holds one.
//!
//! **Why a copy.** The chain keeps the marks only until the day settles:
//! the settle's start deletes them before rule version 13, and from it the
//! marks' clean-up does once the day's walk is done
//! (`chain_exec::settle::marks`), about a day after d + 1 applies. The
//! award records go the same way (KeyDay), and Bucket keeps only a key's
//! last settle. So the node copies a day's list once d + 1 has applied on
//! the head's chain, when no mark of d can come any more, with the keys of
//! Roster(d), the day's list of validators: n + 3 point reads for n marks,
//! once a day.
//!
//! **Signed and missed.** Over Roster(d)'s keys, active or not (every
//! entry proposes, votes and earns): a key with the mark signed the day,
//! and one without it missed it. A key not on Roster(d) neither signed nor
//! missed d, even with a mark (it attested on a later round's list and
//! earned nothing for d), so a key's signed days never outnumber its
//! listed ones.
//!
//! **What it never says.** A day whose marks the chain had begun to delete
//! when the node first looked (a start after it, a long catch-up), or one
//! the award rule doesn't cover, isn't kept: neither signed nor missed. The
//! day's own records say so, whichever rule set deleted them: a settle's
//! start deletes a day's marks whole, its AttestDay with them, and rule
//! version 13's clean-up from the counted list's end, its AttestDay last.
//! So a day is kept only with its AttestDay and no gap in its list; a
//! covered day that closed always has one, from the keys that passed it.
//!
//! **Final days only.** A read gives a day only once its closing apply
//! (d + 1's) is final: within the index's applied days, when the head's
//! chain's apply is the block the day was copied after and the finalized
//! state holds it; past them, when a read gave it before, or once that
//! block has been found at its height on the finalized chain, checked once
//! (a day read back from the file, or one whose apply the index stopped
//! holding before it was final). So every node that holds a day says the
//! same of it. A day copied on a branch the
//! head's chain left is dropped, and copied again from the new branch while
//! its marks last.
//!
//! **Kept**: the newest [`KEY_DAYS_KEPT`] days, in [`KEYS_FILE`] beside
//! the applied days' file, written when a day is added or dropped, so a
//! restart keeps them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chain_exec::typed::{self, AttestDay, KeyAttestAt, Roster};
use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::hash::{B32, ZERO32};

use super::{put32, put_u32, put_u64, AppliedDay, Cur, DaysChain};

/// The days kept: more than the 41 days a validator page counts.
pub const KEY_DAYS_KEPT: usize = 64;
/// The days' file in the API's index folder, beside the applied days'.
pub const KEYS_FILE: &str = "tdh_keys.bin";
pub(super) const KEYS_MAGIC: &[u8; 8] = b"6529tdhk";
pub(super) const KEYS_VERSION: u16 = 1;
/// The most keys a day's list in the file may claim: a roster's most
/// entries (32,000), with room.
const KEYS_MOST: u32 = 1 << 16;

/// One award day as kept: the keys of its list, and which of them signed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DayKeys {
    pub day: u32,
    /// The block that applied day + 1, after which the day's marks can't
    /// change.
    pub closed_by: B32,
    /// That block's height.
    pub closed_at: u64,
    /// Roster(day)'s keys, ascending.
    pub listed: Vec<B32>,
    /// Bit i (byte i / 8, bit i % 8 from the lowest): `listed[i]` holds the
    /// day's mark.
    pub signed: Vec<u8>,
}

impl DayKeys {
    /// Whether `key` signed the day; `None` when it wasn't on the day's
    /// list.
    pub fn signed_by(&self, key: &B32) -> Option<bool> {
        let i = self.listed.binary_search(key).ok()?;
        Some(self.signed.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0))
    }
}

/// One key over a range of kept days.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyRecord {
    /// The kept days it was on the day's list.
    pub listed: u32,
    /// Of those, the days it signed, ascending.
    pub signed: Vec<u32>,
    /// Of those, the days it didn't sign, ascending.
    pub missed: Vec<u32>,
}

/// The days a read gives: the final ones, ascending by day.
#[derive(Clone, Debug, Default)]
pub struct KeyDaysRead {
    pub days: Vec<Arc<DayKeys>>,
}

/// Two reads are equal when they hold the same days. A day both hold is
/// the same allocation, so a pass compares pointers, not lists.
impl PartialEq for KeyDaysRead {
    fn eq(&self, other: &Self) -> bool {
        self.days.len() == other.days.len()
            && self.days.iter().zip(&other.days).all(|(a, b)| Arc::ptr_eq(a, b) || a == b)
    }
}

impl Eq for KeyDaysRead {}

impl KeyDaysRead {
    /// The newest day held.
    pub fn newest(&self) -> Option<u32> {
        self.days.last().map(|d| d.day)
    }

    /// The days held from `from` to `to`, ascending.
    pub fn held(&self, from: u32, to: u32) -> Vec<u32> {
        self.within(from, to).map(|d| d.day).collect()
    }

    /// Key `key` over the days held from `from` to `to`.
    pub fn of(&self, key: &B32, from: u32, to: u32) -> KeyRecord {
        let mut r = KeyRecord::default();
        for d in self.within(from, to) {
            match d.signed_by(key) {
                Some(true) => r.signed.push(d.day),
                Some(false) => r.missed.push(d.day),
                None => continue,
            }
            r.listed += 1;
        }
        r
    }

    fn within(&self, from: u32, to: u32) -> impl Iterator<Item = &DayKeys> + '_ {
        let start = self.days.partition_point(|d| d.day < from);
        self.days[start..].iter().take_while(move |d| d.day <= to).map(|d| &**d)
    }
}

/// The keeper (the module doc), stepped by the days index on the driver's
/// thread.
#[derive(Debug, Default)]
pub(super) struct KeyDays {
    days: BTreeMap<u32, Arc<DayKeys>>,
    /// Days whose marks the chain had begun to delete when first looked
    /// at: not looked at again.
    gone: BTreeSet<u32>,
    /// Days, with their closing block, known final: a read gave the day
    /// (the finalized state holds the closing apply the head's chain made
    /// in that block), or `step` found the block at its height on the
    /// finalized chain. Known once, since a final block stays final.
    on_final: BTreeSet<(u32, B32)>,
    file: Option<PathBuf>,
    /// A day was added or dropped since the file was written.
    unsaved: bool,
    /// The last write failed: said once, tried again after the throttle.
    save_failing: bool,
    /// The head's time at the last write or try, Unix ms.
    saved_ms: u64,
    last: Arc<KeyDaysRead>,
}

impl KeyDays {
    /// A keeper whose days live in `dir`'s [`KEYS_FILE`], read back now. A
    /// file that doesn't read is left to the next write.
    pub(super) fn in_dir(dir: &Path) -> KeyDays {
        let file = dir.join(KEYS_FILE);
        let days = match crate::store::file::read_checked(&file, KEYS_MAGIC) {
            Ok(Some((KEYS_VERSION, payload))) => decode(&payload).unwrap_or_default(),
            Ok(_) => BTreeMap::new(),
            Err(e) => {
                tracing::warn!("chain: the validator keys' days file doesn't read ({e:?}); it is written again");
                BTreeMap::new()
            }
        };
        KeyDays { days, file: Some(file), ..KeyDays::default() }
    }

    /// A keeper holding `days`, with no file.
    #[cfg(test)]
    pub(super) fn of_days(days: BTreeMap<u32, Arc<DayKeys>>) -> KeyDays {
        KeyDays { days, ..KeyDays::default() }
    }

    /// One pass, once the days index has followed the head and holds no
    /// rebuild: drop a day whose closing apply the head's chain made in
    /// another block (`applied`, the index's applied days), or, past them,
    /// whose closing block isn't the finalized chain's at its height; copy
    /// each day closed since (`current`, the head's `Meta.tdhCycleCurrent`,
    /// is past it) whose marks are whole; and keep the newest
    /// [`KEY_DAYS_KEPT`].
    pub(super) fn step(&mut self, chain: &dyn DaysChain, current: u32, applied: &BTreeMap<u32, AppliedDay>) {
        let lo = current.saturating_sub(KEY_DAYS_KEPT as u32);
        let (_, final_height) = chain.finalized();
        let before = self.days.len();
        let on_final = &mut self.on_final;
        self.days.retain(|d, k| {
            if *d < lo {
                return false;
            }
            if let Some(a) = applied.get(&d.saturating_add(1)) {
                return a.block == k.closed_by;
            }
            // Past the applied days: a block not final yet waits for it.
            if on_final.contains(&(*d, k.closed_by)) || k.closed_at > final_height {
                return true;
            }
            let found = chain.export_at(k.closed_at).is_some_and(|(root, _, _)| root == k.closed_by);
            if found {
                on_final.insert((*d, k.closed_by));
            }
            found
        });
        let mut changed = self.days.len() != before;
        let view = chain.head_state();
        for d in lo..current {
            if self.days.contains_key(&d) || self.gone.contains(&d) || !chain.award_covers(d) {
                continue;
            }
            let Some(a) = applied.get(&(d + 1)) else { continue };
            match copy(chain, view, d, a.block, a.at.height) {
                Some(k) => {
                    self.days.insert(d, Arc::new(k));
                    changed = true;
                }
                None => {
                    self.gone.insert(d);
                }
            }
        }
        while self.days.len() > KEY_DAYS_KEPT {
            self.days.pop_first();
            changed = true;
        }
        self.gone.retain(|d| *d >= lo);
        let days = &self.days;
        self.on_final.retain(|(d, b)| days.get(d).is_some_and(|k| k.closed_by == *b));
        self.unsaved |= changed;
    }

    /// The final days: each whose closing apply the finalized block's
    /// state holds (`finalized_day` its `Meta.tdhCycleCurrent`), made by
    /// the block the day was copied after: the head's chain's apply, for a
    /// day whose closing apply is in the index's applied days (`applied`);
    /// past them, one known final. A day whose closing apply the index
    /// doesn't hold yet (being found again after a reorg), or whose block
    /// isn't checked yet, waits.
    pub(super) fn read(&mut self, finalized_day: u32, applied: &BTreeMap<u32, AppliedDay>) -> Arc<KeyDaysRead> {
        let mut days = Vec::new();
        for (d, k) in self.days.range(..finalized_day) {
            let closes_here = applied.get(&d.saturating_add(1)).is_some_and(|a| a.block == k.closed_by);
            if closes_here || self.on_final.contains(&(*d, k.closed_by)) {
                // Known final from here on: once the index stops holding
                // its closing apply, no pass need look the block up.
                self.on_final.insert((*d, k.closed_by));
                days.push(Arc::clone(k));
            }
        }
        let read = KeyDaysRead { days };
        if *self.last != read {
            self.last = Arc::new(read);
        }
        Arc::clone(&self.last)
    }

    /// Writes the file when a day was added or dropped; after a failed
    /// write, again only once [`super::SAVE_PARTS_EVERY_MS`] of the
    /// chain's time has passed, `now_ms` the head's time.
    pub(super) fn save(&mut self, now_ms: u64) {
        let waited = now_ms >= self.saved_ms.saturating_add(super::SAVE_PARTS_EVERY_MS);
        if !self.unsaved || (self.save_failing && !waited) {
            return;
        }
        let Some(file) = &self.file else {
            self.unsaved = false;
            return;
        };
        self.saved_ms = now_ms;
        match crate::store::file::write_checked(file, KEYS_MAGIC, KEYS_VERSION, &encode(&self.days)) {
            Ok(()) => (self.unsaved, self.save_failing) = (false, false),
            Err(e) => {
                if !self.save_failing {
                    tracing::warn!(
                        "chain: the validator keys' days file can't be written ({e:?}); the routes keep the days \
                         until a restart, and the write is tried again every 10 minutes"
                    );
                }
                self.save_failing = true;
            }
        }
    }
}

/// Day `d`'s list from the head's state `view`: Roster(d)'s keys and the
/// marks AttestDay(d) counts, closed by block `closed_by` at height
/// `closed_at`. `None` when Roster(d) or its list doesn't read, or the
/// day's marks are going (the module doc): no AttestDay, or a gap in the
/// counted list.
fn copy(chain: &dyn DaysChain, view: &dyn StateView, d: u32, closed_by: B32, closed_at: u64) -> Option<DayKeys> {
    let rk = keys::roster(d);
    if !chain_state::records::exists(view, &rk).ok()? {
        return None;
    }
    let rec = typed::get::<Roster, _>(view, &rk).ok()?;
    let mut listed: Vec<B32> = chain.roster_list(d, &rec.roster_root)?.iter().map(|e| e.key_id).collect();
    listed.sort_unstable();
    listed.dedup();
    let mut signed = vec![0u8; listed.len().div_ceil(8)];
    // An absent AttestDay is the day's marks gone, never "no key signed".
    let dk = keys::attest_day(d);
    if !chain_state::records::exists(view, &dk).ok()? {
        return None;
    }
    let n = typed::get::<AttestDay, _>(view, &dk).ok()?.keys;
    for i in 0..n {
        let k = typed::get::<KeyAttestAt, _>(view, &keys::key_attest_at(d, i)).ok()?.key_id;
        if k == ZERO32 {
            return None;
        }
        if let Ok(p) = listed.binary_search(&k) {
            signed[p / 8] |= 1 << (p % 8);
        }
    }
    Some(DayKeys { day: d, closed_by, closed_at, listed, signed })
}

/// The days as the file holds them.
pub(super) fn encode(days: &BTreeMap<u32, Arc<DayKeys>>) -> Vec<u8> {
    let mut o = Vec::new();
    put_u32(&mut o, days.len() as u32);
    for k in days.values() {
        put_u32(&mut o, k.day);
        put32(&mut o, &k.closed_by);
        put_u64(&mut o, k.closed_at);
        put_u32(&mut o, k.listed.len() as u32);
        for key in &k.listed {
            put32(&mut o, key);
        }
        o.extend_from_slice(&k.signed);
    }
    o
}

/// The file's payload; `None` for one that doesn't read whole, or claims
/// more than the keeper ever holds.
pub(super) fn decode(payload: &[u8]) -> Option<BTreeMap<u32, Arc<DayKeys>>> {
    let mut c = Cur(payload);
    let n = c.u32()?;
    if n as usize > KEY_DAYS_KEPT {
        return None;
    }
    let mut out = BTreeMap::new();
    for _ in 0..n {
        let day = c.u32()?;
        let closed_by = c.b32()?;
        let closed_at = c.u64()?;
        let m = c.u32()?;
        if m > KEYS_MOST {
            return None;
        }
        let mut listed = Vec::with_capacity(m as usize);
        for _ in 0..m {
            listed.push(c.b32()?);
        }
        if !listed.windows(2).all(|w| w[0] < w[1]) {
            return None;
        }
        let signed = c.take(listed.len().div_ceil(8))?.to_vec();
        out.insert(day, Arc::new(DayKeys { day, closed_by, closed_at, listed, signed }));
    }
    c.0.is_empty().then_some(out)
}
