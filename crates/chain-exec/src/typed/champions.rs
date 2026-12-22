//! Founder-run champions' records (rule version 17):
//! `Champion[champion]` and `ChampionStore[(champion, store)]`, in the app
//! tree. CHAMPION_CREATE writes the Champion, CHAMPION_UPDATE and the
//! freeze rule change it, and admission of a champion's transaction moves
//! its `outDay` and `outToday`; STORE_ROOT_SET writes a store in place.
//! Nothing deletes either. `ChampionAt` lists every champion and
//! `ChampionScan` counts them and runs the daily champion pass. The
//! champion's mark is its Principal's `flags` bit 0
//! (`Principal::is_champion`), a founder's is bit 1
//! (`Principal::is_founder`), and a champion's wallet's is its
//! Receivable's `flags` bit 0 (`champions::is_champion_wallet`).
//! From rule version 18 (champion key creation, proposed)
//! CHAMPION_RELEASE writes `ChampionRelease[champion]` once, and nothing
//! deletes it; the term key's grant writes `ChampionTermKey[(champion,
//! term)]` once a term, never deleted, and deletes
//! `ChampionListLast[champion]`, which CHAMPION_LIST's handler writes.

use chain_state::keys::family as fam;
use chain_tx::champions::Freeze;
use chain_tx::hash::B32;

use super::record;

record! {
    /// `Champion[champion]` (0x1401), keyed by the champion's principal id.
    Champion = fam::CHAMPION;
    /// The founder's principal: the CHAMPION_CREATE's header principal.
    founder: B32 = "founder",
    /// SHA-256 of the charter document.
    charter_hash: B32 = "charterHash",
    /// The most the champion sends in one UTC day, fees included.
    daily_out_cap: u128 = "dailyOutCap",
    /// The UTC day `out_today` counts.
    out_day: u32 = "outDay",
    /// What the champion has sent on `out_day`, fees included.
    out_today: u128 = "outToday",
    /// 1 while the founder has paused it.
    paused: u8 = "paused",
    /// 0 when not frozen.
    frozen_since_ms: u64 = "frozenSinceMs",
    /// 0, or the block time at which a frozen champion unfreezes.
    clear_at_ms: u64 = "clearAtMs",
}

impl Champion {
    /// The record's freeze, for `chain_tx::champions::Freeze`'s rule.
    pub fn freeze(&self) -> Freeze {
        Freeze { frozen_since_ms: self.frozen_since_ms, clear_at_ms: self.clear_at_ms }
    }

    /// The record with `f`'s freeze.
    pub fn with_freeze(self, f: Freeze) -> Champion {
        Champion { frozen_since_ms: f.frozen_since_ms, clear_at_ms: f.clear_at_ms, ..self }
    }

    /// Whether the champion is frozen at `t_ms` (`Freeze::at`).
    pub fn frozen_at(&self, t_ms: u64) -> bool {
        self.freeze().at(t_ms)
    }
}

record! {
    /// `ChampionStore[(champion, store)]` (0x1423): one of a champion's
    /// knowledge stores, 0 to 3.
    ChampionStore = fam::CHAMPION_STORE;
    /// Bit 0, encrypted; fixed by the store's first root.
    flags: u8 = "flags",
    /// 1 at the first root, plus 1 at each.
    version: u32 = "version",
    /// The last root's CID.
    cid: Vec<u8> = "cid",
    /// The last root's size in bytes.
    size_bytes: u64 = "sizeBytes",
    /// The block time of the last root, ms.
    updated_ms: u64 = "updatedMs",
}

record! {
    /// `ChampionAt[i]` (0x1425): the i-th champion marked, from 0.
    ChampionAt = fam::CHAMPION_AT;
    champion: B32 = "champion",
}

record! {
    /// `ChampionScan` (0x1426): the champions' count, and the daily
    /// champion pass's: the TDH day a pass under way checks, 0 when none
    /// is; its cursor, which walks `ChampionAt` down from `count`; and the
    /// last day a pass finished.
    ChampionScan = fam::CHAMPION_SCAN;
    count: u32 = "count",
    scan_day: u32 = "scanDay",
    next: u32 = "next",
    finished_day: u32 = "finishedDay",
}

record! {
    /// `ChampionRelease[champion]` (0x1427, rule version 18): the block
    /// whose CHAMPION_RELEASE released the champion. Its terms count from
    /// `time_ms`.
    ChampionRelease = fam::CHAMPION_RELEASE;
    /// The block's slot.
    slot: u64 = "slot",
    /// The block's time, its slot's start, ms.
    time_ms: u64 = "timeMs",
}

record! {
    /// `ChampionTermKey[(champion, term)]` (0x1428, rule version 18): the
    /// term's key, which the term key's grant stored. Nothing deletes it,
    /// so a revoked key keeps its term.
    ChampionTermKey = fam::CHAMPION_TERM_KEY;
    /// The grantee's keyId.
    key_id: B32 = "keyId",
    /// The grant's grantId.
    grant_id: B32 = "grantId",
    /// The time of the block that stored it, ms.
    time_ms: u64 = "timeMs",
}

record! {
    /// `ChampionListLast[champion]` (0x1429, rule version 18): the window
    /// and day of the last list a champion's roster sent, and a bit for
    /// each roster index that sent one, least significant bit first.
    /// CHAMPION_LIST's handler writes it; the term key's grant deletes it.
    ChampionListLast = fam::CHAMPION_LIST_LAST;
    window: u64 = "window",
    day: u32 = "day",
    sent: Vec<u8> = "sent",
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::check::check;
    use crate::typed::Record;

    #[test]
    fn the_records_fit_their_families() {
        check(Champion {
            founder: [1; 32],
            charter_hash: [2; 32],
            daily_out_cap: 50 * 10u128.pow(18),
            out_day: 20_838,
            out_today: 16 * 10u128.pow(18),
            paused: 1,
            frozen_since_ms: 1_800_582_900_000,
            clear_at_ms: 1_801_191_300_000,
        });
        let mut cid = vec![0x01, 0x55, 0x12, 0x20];
        cid.extend([7; 32]);
        check(ChampionStore { flags: 1, version: 2, cid, size_bytes: 70_000, updated_ms: 1_800_582_300_000 });
        check(ChampionAt { champion: [4; 32] });
        check(ChampionScan { count: 3, scan_day: 20_838, next: 1, finished_day: 20_837 });
        let release = ChampionRelease { slot: 60_000_000, time_ms: 1_800_000_000_000 };
        // CHAMPION_RELEASE's new state, chain-tx's RELEASE_BYTES, is this
        // record: its 34-byte key, its 20-byte value and 64.
        let key = chain_state::keys::champion_release(&[4; 32]);
        let value = chain_state::records::encode_value(fam::CHAMPION_RELEASE, release.to_fields()).unwrap();
        assert_eq!(key.len() as u64 + value.len() as u64 + 64, chain_tx::work::champions::RELEASE_BYTES);
        check(release);
        // The term key's grant's new state, chain-tx's TERM_KEY_BYTES: a
        // 38-byte key, a 76-byte value and 64.
        let term_key = ChampionTermKey { key_id: [5; 32], grant_id: [6; 32], time_ms: 1_802_592_000_000 };
        let key = chain_state::keys::champion_term_key(&[4; 32], 7);
        let value = chain_state::records::encode_value(fam::CHAMPION_TERM_KEY, term_key.to_fields()).unwrap();
        assert_eq!((key.len(), value.len()), (38, 76));
        assert_eq!(key.len() as u64 + value.len() as u64 + 64, chain_tx::work::champions::TERM_KEY_BYTES);
        check(term_key);
        // ChampionListLast at a roster of 32,000 keys: 4,000 bytes of
        // `sent`, a value of 4,020 with its header, under a value's 4,096;
        // one byte more doesn't fit.
        let full = ChampionListLast { window: 9, day: 20_838, sent: vec![0xff; 4_000] };
        let value = chain_state::records::encode_value(fam::CHAMPION_LIST_LAST, full.to_fields()).unwrap();
        assert_eq!(value.len(), 4 + 8 + 4 + 4 + 4_000);
        check(full);
        let over = ChampionListLast { window: 9, day: 20_838, sent: vec![0xff; 4_001] };
        assert!(chain_state::records::encode_value(fam::CHAMPION_LIST_LAST, over.to_fields()).is_err());
    }

    #[test]
    fn the_freeze_reads_and_writes_the_records_two_times() {
        let c = Champion { founder: [1; 32], frozen_since_ms: 5, clear_at_ms: 9, ..Champion::default() };
        assert_eq!(c.freeze(), Freeze { frozen_since_ms: 5, clear_at_ms: 9 });
        assert!(c.frozen_at(8) && !c.frozen_at(9));
        let d = c.clone().with_freeze(Freeze { frozen_since_ms: 12, clear_at_ms: 0 });
        assert_eq!((d.frozen_since_ms, d.clear_at_ms, d.founder), (12, 0, [1; 32]));
        assert!(!Champion::default().frozen_at(0));
    }
}
