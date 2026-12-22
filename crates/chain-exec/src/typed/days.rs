//! Meta, the applied TDH days and the binding step's cursor (CHAIN-SPEC
//! §4.3, §5.2, §5.3, §5.7).

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::record;

record! {
    /// `Meta`, the singleton (0x0001).
    Meta = fam::META;
    /// The TDH day execution reads; 0 until the first is applied.
    tdh_cycle_current: u32 = "tdhCycleCurrent",
}

record! {
    /// `TdhDay[cycleDay]` (0x0D03): an applied day's header, whose roots
    /// commit the day's lists.
    TdhDay = fam::TDH_DAY;
    boundary: u64 = "boundary",
    tdh_rule_id: B32 = "tdhRuleId",
    cutoff_number: u64 = "cutoffNumber",
    cutoff_hash: B32 = "cutoffHash",
    cutoff_timestamp: u64 = "cutoffTimestamp",
    /// The wallet list's root (P28 §4.4) and length.
    wallet_root: B32 = "walletRoot",
    wallet_count: u32 = "walletCount",
    identity_count: u32 = "identityCount",
    total_tdh: u64 = "totalTDH",
    token_root: B32 = "tokenRoot",
    token_count: u32 = "tokenCount",
    /// The change list's root (§5.3) and length.
    changes_root: B32 = "changesRoot",
    changes_count: u32 = "changesCount",
    /// The day's confirmed consolidation pairs (§5.3, §5.7).
    pairs_root: B32 = "pairsRoot",
    pairs_count: u32 = "pairsCount",
    /// The wallets that acted on the day, with what they registered toward
    /// and revoked from (§5.3, §5.7).
    actors_root: B32 = "actorsRoot",
    actors_count: u32 = "actorsCount",
}

record! {
    /// `BindingScan`, the singleton (0x010D): the binding step's cursor
    /// (§5.7).
    BindingScan = fam::BINDING_SCAN;
    /// The day the pass under way follows; 0 when none is.
    scan_day: u32 = "scanDay",
    /// 1 marking, 2 running, 3 the weekly check; 0 when none is.
    phase: u8 = "phase",
    /// Phases 1 and 2: the change list's next index. Phase 3: the next
    /// PRINCIPAL number.
    next: u64 = "next",
    /// The last day whose pass ended.
    finished_day: u32 = "finishedDay",
    /// The pass's copies of its day's four list roots and counts, read
    /// whatever day the rest of execution reads.
    wallet_root: B32 = "walletRoot",
    wallet_count: u32 = "walletCount",
    changes_root: B32 = "changesRoot",
    changes_count: u32 = "changesCount",
    pairs_root: B32 = "pairsRoot",
    pairs_count: u32 = "pairsCount",
    actors_root: B32 = "actorsRoot",
    actors_count: u32 = "actorsCount",
}

record! {
    /// `TdhTally[day, round, dayRoot]` (rule version 5): the active roster
    /// weight of the keys first recorded with `dayRoot` for (day, round),
    /// all of it and by the source class each attested with (1 own node, 2
    /// verified; 3 reserved).
    TdhTally = fam::TDH_TALLY;
    weight: u64 = "weight",
    weight_class1: u64 = "weightClass1",
    weight_class2: u64 = "weightClass2",
    weight_class3: u64 = "weightClass3",
}

record! {
    /// `TdhHistTally[day, round, agreeRoot]` (rule version 5): the same
    /// weight by the whole agreed pair, so only the attesters of the day
    /// root `agreeRoot` binds.
    TdhHistTally = fam::TDH_HIST_TALLY;
    weight: u64 = "weight",
}

record! {
    /// `TdhKeyRoot[day, round, keyId]` (rule version 5): what the key is
    /// recorded as attesting for (day, round). A day root of 0 is ABSTAIN.
    /// `sourceClass` is 1 or 2 on every record, so none is all zero.
    TdhKeyRoot = fam::TDH_KEY_ROOT;
    day_root: B32 = "dayRoot",
    agree_root: B32 = "agreeRoot",
    source_class: u8 = "sourceClass",
}

record! {
    /// `TdhPassed[day, round]` (rule version 5): the day root whose tally
    /// passed the bar in that round, and the history pair whose own tally
    /// passed it among that root's attesters (both 0 until one does).
    TdhPassed = fam::TDH_PASSED;
    day_root: B32 = "dayRoot",
    history_root: B32 = "historyRoot",
    history_count: u64 = "historyCount",
}

record! {
    /// `TdhHistory[day]` (rule version 5): an applied day's agreed Ethereum
    /// history root and count, written and deleted with `TdhDay[day]`.
    TdhHistory = fam::TDH_HISTORY;
    history_root: B32 = "historyRoot",
    history_count: u64 = "historyCount",
}

record! {
    /// `TdhRound[day, round]` (rule version 5): the number of keys recorded
    /// for (day, round), its `TdhKeyAt` list's length.
    TdhRound = fam::TDH_ROUND;
    keys: u32 = "keys",
}

record! {
    /// `TdhKeyAt[day, round, i]` (rule version 5): the i-th key recorded for
    /// (day, round).
    TdhKeyAt = fam::TDH_KEY_AT;
    key_id: B32 = "keyId",
}

record! {
    /// `TdhClean`, the singleton (rule version 5): every (day, round) pair
    /// that holds records, `day << 32 | round`, in the order they opened.
    TdhClean = fam::TDH_CLEAN;
    pairs: Vec<u64> = "pairs",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn every_struct_matches_its_family() {
        check(Meta { tdh_cycle_current: 20_769 });
        check(TdhDay {
            boundary: 1,
            tdh_rule_id: [2; 32],
            cutoff_number: 3,
            cutoff_hash: [4; 32],
            cutoff_timestamp: 5,
            wallet_root: [6; 32],
            wallet_count: 7,
            identity_count: 8,
            total_tdh: 9,
            token_root: [10; 32],
            token_count: 11,
            changes_root: [12; 32],
            changes_count: 13,
            pairs_root: [14; 32],
            pairs_count: 15,
            actors_root: [16; 32],
            actors_count: 17,
        });
        check(TdhTally { weight: 1, weight_class1: 2, weight_class2: 3, weight_class3: 4 });
        check(TdhHistTally { weight: 5 });
        check(TdhKeyRoot { day_root: [1; 32], agree_root: [2; 32], source_class: 2 });
        check(TdhPassed { day_root: [3; 32], history_root: [4; 32], history_count: 9 });
        check(TdhHistory { history_root: [5; 32], history_count: 10 });
        check(TdhRound { keys: 11 });
        check(TdhKeyAt { key_id: [6; 32] });
        check(TdhClean { pairs: vec![1 << 32 | 2, 3 << 32 | 4] });
        check(BindingScan {
            scan_day: 1,
            phase: 2,
            next: 3,
            finished_day: 4,
            wallet_root: [5; 32],
            wallet_count: 6,
            changes_root: [7; 32],
            changes_count: 8,
            pairs_root: [9; 32],
            pairs_count: 10,
            actors_root: [11; 32],
            actors_count: 12,
        });
    }
}
