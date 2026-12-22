//! 8.5's staged evidence records in execution (CHAIN-SPEC 8.5, the network
//! draft A; the reference's `staged_live`, `_staged_add`, `staged_expire`):
//! their life, their writes with the expiry queue's entries, and the
//! deletion at the end of FAULTS.
//!
//! ```text
//! ForeignKey[bytes32 keyId]       = (bytes48 pubkey, uint64 slot)
//! EvidencePart[bytes32 partHash]  = (uint64 slot, bytes data)
//! StagedAt[uint32 seq]            = (uint8 what, bytes32 id, uint64 slot)
//! StagedScan                      = (uint32 next, uint32 oldest)
//! ```
//!
//! **The life.** A ForeignKey or EvidencePart lives `LIFE_SLOTS` slots
//! from the slot of the block that wrote it: it is live at `slot` while
//! `record.slot + LIFE_SLOTS > slot`, and past that it reads as absent,
//! here (`foreign_key`, `part`) whether or not the deletion has reached it.
//!
//! **The queue.** Each write appends `StagedAt[next]` with the write's
//! slot and moves `next` on (`put_foreign_key`, `put_part`), so the entries
//! run oldest first. At the end of FAULTS every block deletes expired
//! records by their entries from `oldest`, at most `DELETE_PER_BLOCK`
//! (`expire`). The walk stops at the first entry whose own slot is still
//! in its life. It deletes a record only when the record's slot is the
//! entry's, and always the entry: a record written again after its life,
//! before its deletion, has a later entry of its own, which deletes it in
//! its turn, so the old entry can't hold the queue back. One block writes
//! at most 27 entries (8.5), fewer than 48, so the deletion never falls
//! behind, and after a gap the expired records go at 48 a block.
//!
//! The checks (STAGED_FORM, STAGED_HELD, a key's possession proof) and the
//! work are FAULTS' (`consensus::faults`): the writes here only write.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;

use crate::error::ExecError;
use crate::typed::{self, BlsKey, EvidencePart, ForeignKey, Record, StagedAt, StagedScan};

/// A staged record's life in slots, from its block's slot (8.5): chain-tx's
/// `STAGED_LIFE_SLOTS`, 1,024.
pub const LIFE_SLOTS: u64 = chain_tx::consensus::STAGED_LIFE_SLOTS;

/// The most entries one block's deletion takes (8.5): chain-tx's
/// `STAGED_DELETE`, 48, more than the 27 one block can write.
pub const DELETE_PER_BLOCK: u32 = chain_tx::consensus::STAGED_DELETE;

/// Whether a record written at `written` is live at `slot`:
/// `written + LIFE_SLOTS > slot`, exactly, without the sum's overflow.
pub fn live(written: u64, slot: u64) -> bool {
    slot.saturating_sub(written) < LIFE_SLOTS
}

/// The record at `key` when it is there, `None` when absent. An absent
/// record must not read as its all-zero struct here: slot 0 would be live
/// at every slot below `LIFE_SLOTS`.
fn stored<R: Record, V: StateView + ?Sized>(s: &V, key: &[u8]) -> Result<Option<R>, ExecError> {
    if !records::exists(s, key)? {
        return Ok(None);
    }
    typed::get(s, key).map(Some)
}

/// `ForeignKey[keyId]` when it is live at `slot`; `None` when absent or
/// past its life.
pub fn foreign_key<V: StateView + ?Sized>(s: &V, key_id: &B32, slot: u64) -> Result<Option<ForeignKey>, ExecError> {
    Ok(stored::<ForeignKey, _>(s, &keys::foreign_key(key_id))?.filter(|r| live(r.slot, slot)))
}

/// `EvidencePart[partHash]` when it is live at `slot`; `None` when absent
/// or past its life.
pub fn part<V: StateView + ?Sized>(s: &V, part_hash: &B32, slot: u64) -> Result<Option<EvidencePart>, ExecError> {
    Ok(stored::<EvidencePart, _>(s, &keys::evidence_part(part_hash))?.filter(|r| live(r.slot, slot)))
}

/// Kind 3's write of one key at the block's `slot`: `ForeignKey[keyId] =
/// (pubkey, slot)`, replacing a record past its life, then its StagedAt
/// entry (what 1).
///
/// Assumption: FAULTS has checked the key (its form, that it isn't held
/// live, its possession proof) and `slot` is its block's, above 0, so the
/// record is never all zero and always stored.
pub fn put_foreign_key(s: &mut dyn StateWrite, key_id: &B32, pubkey: &[u8; 48], slot: u64) -> Result<(), ExecError> {
    typed::put(s, &keys::foreign_key(key_id), &ForeignKey { pubkey: BlsKey(*pubkey), slot })?;
    append(s, StagedAt::FOREIGN_KEY, key_id, slot)
}

/// Kind 4's write at the block's `slot`: `EvidencePart[partHash] = (slot,
/// data)`, replacing a record past its life, then its StagedAt entry
/// (what 2).
///
/// Assumption: FAULTS has checked the part (1 to the part bytes in force,
/// at most 4,080; `part_hash` the hash of `data`; not held live). A part's
/// data is never empty, so the record is always stored.
pub fn put_part(s: &mut dyn StateWrite, part_hash: &B32, data: &[u8], slot: u64) -> Result<(), ExecError> {
    typed::put(s, &keys::evidence_part(part_hash), &EvidencePart { slot, data: data.to_vec() })?;
    append(s, StagedAt::PART, part_hash, slot)
}

/// A write's StagedAt entry, at `next`, and `next` moved on (the
/// reference's `_staged_add`).
///
/// Assumption: `next` stays below 2^32: at 27 entries a block that is over
/// 150 million blocks of FAULTS writing their most. Past it the write is a
/// broken invariant, never a wrap.
fn append(s: &mut dyn StateWrite, what: u8, id: &B32, slot: u64) -> Result<(), ExecError> {
    let sk = keys::staged_scan();
    let sc: StagedScan = typed::get(s, &sk)?;
    let next = sc.next.checked_add(1).ok_or(ExecError::Invariant("StagedScan.next past 2^32 - 1"))?;
    typed::put(s, &keys::staged_at(sc.next), &StagedAt { what, id: *id, slot })?;
    typed::put(s, &sk, &StagedScan { next, ..sc })
}

/// The end of FAULTS' deletion at the block's `slot` (the reference's
/// `staged_expire`): from `oldest`, at most `DELETE_PER_BLOCK` entries,
/// stopping at the first entry still live by its own slot. Each entry's
/// record goes when its slot is the entry's, and the entry always goes.
/// StagedScan is written only when an entry went. Returns the entries
/// deleted.
///
/// Assumption: every entry from `oldest` below `next` is there, of what 1
/// or 2, as only `append` writes them; one missing or of another kind is a
/// broken invariant that stops the block.
pub fn expire(s: &mut dyn StateWrite, slot: u64) -> Result<u32, ExecError> {
    let sk = keys::staged_scan();
    let mut sc: StagedScan = typed::get(s, &sk)?;
    let mut done = 0;
    while sc.oldest < sc.next && done < DELETE_PER_BLOCK {
        let ak = keys::staged_at(sc.oldest);
        let at: StagedAt = typed::get_present(s, &ak, "a StagedAt entry between oldest and next")?;
        if live(at.slot, slot) {
            break;
        }
        let (rk, written) = match at.what {
            StagedAt::FOREIGN_KEY => {
                let k = keys::foreign_key(&at.id);
                let w = stored::<ForeignKey, _>(s, &k)?.map(|r| r.slot);
                (k, w)
            }
            StagedAt::PART => {
                let k = keys::evidence_part(&at.id);
                let w = stored::<EvidencePart, _>(s, &k)?.map(|r| r.slot);
                (k, w)
            }
            _ => return Err(ExecError::Invariant("a StagedAt entry of no staged kind")),
        };
        if written == Some(at.slot) {
            records::remove(s, &rk)?;
        }
        records::remove(s, &ak)?;
        sc.oldest += 1;
        done += 1;
    }
    if done > 0 {
        typed::put(s, &sk, &sc)?;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;

    #[test]
    fn the_life_is_1024_slots_from_the_write() {
        assert!(live(4, 4) && live(4, 1_027) && !live(4, 1_028));
        assert!(live(u64::MAX, u64::MAX), "no overflow");
        assert_eq!((LIFE_SLOTS, DELETE_PER_BLOCK), (1_024, 48));
    }

    #[test]
    fn an_entry_of_no_staged_kind_stops_the_block() {
        let mut s = State::new();
        put_part(&mut s, &[1; 32], &[9], 4).unwrap();
        typed::put(&mut s, &keys::staged_at(0), &StagedAt { what: 3, id: [1; 32], slot: 4 }).unwrap();
        assert!(matches!(expire(&mut s, 2_000), Err(ExecError::Invariant(_))));
        let mut gap = State::new();
        typed::put(&mut gap, &keys::staged_scan(), &StagedScan { next: 1, oldest: 0 }).unwrap();
        assert_eq!(expire(&mut gap, 2_000), Err(ExecError::Invariant("a StagedAt entry between oldest and next")));
    }
}
