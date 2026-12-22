//! A decision's live pauses (P61 1.16, WAVE_PAUSE_SET and the count's
//! opening; OC13): PauseAt holds each pause not yet dropped, with its
//! interval, at `[0, livePauses)`, so the count's opening finds "a pause
//! covers D" with at most `livePauses` reads and no scan of Pause.
//!
//! - A pause has **ended** at time t when its `end` is not 0 and at or
//!   before t.
//! - It **covers** D when `start <= D` and (`end` 0 or `D <= end`).
//! - An entry leaves by swap: the last moves into its place.
//!
//! An add drops the entries ended at its block's time, a count's opening
//! those that ended before D, and WAVE_PAUSE_REMOVE a future pause it
//! removes. A pause not ended is always on the list.

use chain_state::keys;
use chain_state::state::StateWrite;
use chain_tx::hash::B32;

use crate::error::ExecError;
use crate::typed::{self, Decision, PauseAt};

/// Whether a pause ending at `end` has ended at `t`.
pub fn ended(end: u64, t: u64) -> bool {
    end != 0 && end <= t
}

/// Whether a pause covers the result time `d`.
pub fn covers(p: &PauseAt, d: u64) -> bool {
    p.start <= d && (p.end == 0 || d <= p.end)
}

/// PauseAt entry `i` of decision `id`, which the list's count says is
/// there.
pub fn at(s: &dyn StateWrite, id: &B32, i: u32) -> Result<PauseAt, ExecError> {
    typed::get_present(s, &keys::pause_at(id, i), "a PauseAt entry below livePauses")
}

/// Takes entry `i` off the list by swap, `d.livePauses` down by one; the
/// caller writes `d`. Returns whether it read the last entry to move it,
/// which WAVE_PAUSE_REMOVE pays for and the add's sweep and the opening
/// do not (they read every entry already).
pub fn remove(s: &mut dyn StateWrite, id: &B32, d: &mut Decision, i: u32) -> Result<bool, ExecError> {
    let c = u32::from(d.live_pauses).checked_sub(1).ok_or(ExecError::Invariant("a PauseAt removal from none"))?;
    if i > c {
        return Err(ExecError::Invariant("a PauseAt removal past the list"));
    }
    let moved = i < c;
    if moved {
        let last = at(&*s, id, c)?;
        typed::put(s, &keys::pause_at(id, i), &last)?;
    }
    typed::put(s, &keys::pause_at(id, c), &PauseAt::default())?;
    d.live_pauses -= 1;
    Ok(moved)
}

/// The entry naming pause `n`, read from 0: its place, the entry and the
/// entries read. A pause not ended is always on the list, so not finding
/// it is a broken invariant.
pub fn find(s: &dyn StateWrite, id: &B32, d: &Decision, n: u32) -> Result<(u32, PauseAt, u32), ExecError> {
    for i in 0..u32::from(d.live_pauses) {
        let p = at(s, id, i)?;
        if p.pause_id == n {
            return Ok((i, p, i + 1));
        }
    }
    Err(ExecError::Invariant("a pause not ended is on PauseAt"))
}

/// The count's opening walk (1.16, "The count" 1): from the last entry
/// down, an entry that ended before `D` leaves by swap, and the lowest
/// pauseId among the entries covering `D` is returned. Every entry is read
/// once: the entry a swap moves was read before, at its old place. Returns
/// the covering pauseId, if any, and the entries read.
pub fn opening(s: &mut dyn StateWrite, id: &B32, d: &mut Decision, at_d: u64) -> Result<(Option<u32>, u32), ExecError> {
    let n = u32::from(d.live_pauses);
    let mut covering: Option<u32> = None;
    for i in (0..n).rev() {
        let p = at(&*s, id, i)?;
        if p.end != 0 && p.end < at_d {
            remove(s, id, d, i)?;
        } else if covers(&p, at_d) {
            covering = Some(covering.map_or(p.pause_id, |c| c.min(p.pause_id)));
        }
    }
    Ok((covering, n))
}

/// WAVE_PAUSE_SET's add sweep (1.16): reads every entry, counts those not
/// ended at `tau`, and takes the ended ones off by swap from the last
/// down. Returns the entries not ended and the entries read. The caller
/// checks the count against `maxLivePauses` before it writes anything:
/// on 0x2613 the sweep's writes are dropped with the transaction's.
pub fn sweep(s: &mut dyn StateWrite, id: &B32, d: &mut Decision, tau: u64) -> Result<(u32, u32), ExecError> {
    let n = u32::from(d.live_pauses);
    let mut ended_at = Vec::new();
    for i in (0..n).rev() {
        let p = at(&*s, id, i)?;
        if ended(p.end, tau) {
            ended_at.push(i);
        }
    }
    let live = n - ended_at.len() as u32;
    // Descending, so each swap moves an entry from above, never one still
    // to be removed below it.
    for i in ended_at {
        remove(s, id, d, i)?;
    }
    Ok((live, n))
}
