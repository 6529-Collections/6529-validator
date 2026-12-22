//! Proxy TDH records (P65, section 3) describe grants, scopes and each
//! grantor's index lists. They include each holder's summary, the totals
//! in and out for WAVE and DECISION, the LAPSE and SETTLE day lists,
//! the grant scan's cursor, the current cut and the lent-cut queue
//! (P69, section 5.8). `PtdhByGrantee` records presence with no fields.
//!
//! GrantScope is chain-tx's body struct (`chain_tx::ptdh_ops`), so a scope
//! record holds what PTDH_GRANT carried.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;
use chain_tx::ptdh_ops::GrantScope;
use chain_tx::schema::Value;

use super::{record, FieldValue};

// Not imported: `BodyField` beside `FieldValue` would make every field's
// `to_value` in `record!` ambiguous.
impl FieldValue for GrantScope {
    fn from_value(v: &Value) -> Option<GrantScope> {
        <GrantScope as chain_tx::wave_ops::BodyField>::from_value(v)
    }
    fn to_value(&self) -> Value {
        chain_tx::wave_ops::BodyField::to_value(self)
    }
}

record! {
    /// `PtdhScope[scopeId]` (0x0810): one distinct scope, shared by every
    /// grant naming it, deleted when `refs` reaches 0.
    PtdhScope = fam::PTDH_SCOPE;
    /// The grants that name it, ENDED ones until deleted included.
    refs: u32 = "refs",
    scope: GrantScope = "scope",
}

record! {
    /// `PtdhGrant[grantId]` (0x0811).
    PtdhGrant = fam::PTDH_GRANT;
    grantor: B32 = "grantor",
    /// 1 PRINCIPAL, 2 ADDRESS.
    grantee_kind: u8 = "granteeKind",
    grantee: B32 = "grantee",
    scope_id: B32 = "scopeId",
    /// Live, in TDH units: in the grantor's `out`, and in the grantee's
    /// `in` once ACTIVE.
    amount: u64 = "amount",
    /// Out of the grantee's `in` by a cut or a revoke, still in the
    /// grantor's decision `out` until its settle.
    held: u64 = "held",
    /// The grantor's REP, NIC and wave REP the grantee holds now as
    /// ratings it set under the grant.
    used_rep: u64 = "usedRep",
    used_nic: u64 = "usedNic",
    used_wave_rep: u64 = "usedWaveRep",
    /// A TDH day, or 0 for an indefinite grant.
    end_day: u32 = "endDay",
    /// 1 PENDING, 2 ACTIVE, 3 ENDED.
    status: u8 = "status",
    /// 1 once a majority change's lent-vote cut ended its decision side.
    votes_ended: u8 = "votesEnded",
    /// The vote scan day whose finish lets its pending change settle.
    settle_day: u32 = "settleDay",
    /// The day of the last reduction that cut it.
    cut_day: u32 = "cutDay",
    /// Its place in the grantor's PtdhGrantAt.
    list_index: u32 = "listIndex",
}

record! {
    /// `PtdhGrantAt[(grantor, i)]` (0x0812): a grantor's grants, `i` from 0
    /// to `grantsOut - 1`.
    PtdhGrantAt = fam::PTDH_GRANT_AT;
    grant_id: B32 = "grantId",
}

record! {
    /// `PtdhOut[(grantor, kind, id)]` (0x0814): a grantor's amounts under a
    /// WAVE or DECISION key.
    PtdhOut = fam::PTDH_OUT;
    /// Live.
    amount: u64 = "amount",
    /// Held until the grant settle.
    held: u64 = "held",
    /// PENDING and ACTIVE grants whose decision side is live.
    grants: u32 = "grants",
    /// Its place in the grantor's PtdhNarrowAt.
    narrow_index: u32 = "narrowIndex",
    /// A DECISION key's decision's wave, copied when the key is created;
    /// zero for a WAVE key.
    wave_id: B32 = "waveId",
    /// The reduction day `reduce_den` belongs to; read only while it is
    /// PtdhReduce's `day`.
    reduce_day: u32 = "reduceDay",
    /// The contest's total for that day's reduction.
    reduce_den: u64 = "reduceDen",
}

record! {
    /// `PtdhIn[(holderKind, holder, kind, id)]` (0x0815): what a holder
    /// receives under a WAVE or DECISION key from its ACTIVE grants.
    PtdhIn = fam::PTDH_IN;
    amount: u64 = "amount",
    /// The ACTIVE grants it sums.
    grants: u32 = "grants",
}

record! {
    /// `PtdhHolder[(holderKind, holder)]` (0x0816): a holder's summary,
    /// deleted when every field but `checked_day` is 0 (a grantor that
    /// leaves PtdhGrantorAt has its `grantor_at` set to 0).
    PtdhHolder = fam::PTDH_HOLDER;
    /// The UNLIMITED and ALL_DECISIONS keys' live amounts.
    out_u: u64 = "outU",
    out_a: u64 = "outA",
    /// Their held amounts.
    held_u: u64 = "heldU",
    held_a: u64 = "heldA",
    /// The live amounts of the grantor's grants in each budget family, each
    /// grant counted once.
    out_rep: u64 = "outRep",
    out_nic: u64 = "outNic",
    out_wave_rep: u64 = "outWaveRep",
    /// The sums of its PENDING and ACTIVE grants' `used`.
    used_rep: u64 = "usedRep",
    used_nic: u64 = "usedNic",
    used_wave_rep: u64 = "usedWaveRep",
    /// An upper bound on the grantor's largest narrow decision total.
    dec_peak: u64 = "decPeak",
    /// The holder's UNLIMITED and ALL_DECISIONS `in`.
    in_u: u64 = "inU",
    in_a: u64 = "inA",
    /// The grantor's PtdhGrantAt length.
    grants_out: u32 = "grantsOut",
    /// The grantor's PtdhNarrowAt length.
    narrow_keys: u32 = "narrowKeys",
    /// The holder's In records, plus 1 while `in_u > 0` and 1 while
    /// `in_a > 0`.
    in_keys: u32 = "inKeys",
    /// An identity's: bit i set while the wallet at BoundAt index i has
    /// `in_keys > 0`.
    receiving_mask: u16 = "receivingMask",
    /// Its place in PtdhGrantorAt while it is a grantor; 0 otherwise.
    grantor_at: u32 = "grantorAt",
    /// The grant scan day that last checked this grantor.
    checked_day: u32 = "checkedDay",
}

impl PtdhHolder {
    /// Whether the summary is deleted (section 3, "Deletion"): every field
    /// but `checked_day` is 0. The scan's day mark alone keeps no record.
    pub fn is_empty(&self) -> bool {
        PtdhHolder { checked_day: 0, ..self.clone() } == PtdhHolder::default()
    }

    /// Whether the holder holds In records: `in_keys` above the UNLIMITED
    /// and ALL_DECISIONS terms (section 5, read order step 4).
    pub fn holds_in_records(&self) -> bool {
        self.in_keys > u32::from(self.in_u > 0) + u32::from(self.in_a > 0)
    }
}

record! {
    /// `PtdhNarrowAt[(grantor, i)]` (0x0817): a grantor's WAVE and DECISION
    /// keys, at most `maxNarrowScopes`.
    PtdhNarrowAt = fam::PTDH_NARROW_AT;
    /// 6 WAVE or 7 DECISION.
    kind: u8 = "kind",
    id: B32 = "id",
}

record! {
    /// `PtdhList[(list, day, i)]` (0x0818): list 1 LAPSE by `endDay`, 2
    /// SETTLE by `settleDay`; walked from `count - 1` down.
    PtdhList = fam::PTDH_LIST;
    grant_id: B32 = "grantId",
}

record! {
    /// `PtdhListCount[(list, day)]` (0x0819).
    PtdhListCount = fam::PTDH_LIST_COUNT;
    count: u32 = "count",
}

record! {
    /// `PtdhGrantorAt[i]` (0x081A): the grantors, `i` below
    /// `PtdhScan.grantors`.
    PtdhGrantorAt = fam::PTDH_GRANTOR_AT;
    grantor: B32 = "grantor",
}

record! {
    /// `PtdhScan`, the singleton (0x081B): the grant scan's and the grant
    /// settle's cursors.
    PtdhScan = fam::PTDH_SCAN;
    /// PtdhGrantorAt's length.
    grantors: u32 = "grantors",
    scan_day: u32 = "scanDay",
    /// 0 none, 1 lapses, 2 grantors, 3 lent-vote cuts.
    phase: u8 = "phase",
    next: u32 = "next",
    finished_day: u32 = "finishedDay",
    lapse_day: u32 = "lapseDay",
    lapse_next: u32 = "lapseNext",
    settle_cursor: u32 = "settleCursor",
    settle_next: u32 = "settleNext",
    /// The block time the scan of `scan_day` started.
    start_ms: u64 = "startMs",
    /// The cursor into the taken lent-cut entry's PtdhGrantAt; 2^32 - 1
    /// when no entry is taken.
    lent_next: u32 = "lentNext",
    /// Phase 3's wait (section 8): `GroupQueue.tail` as recorded once P69's
    /// day queue was clear; 2^32 - 1 when none is recorded.
    group_tail: u32 = "groupTail",
}

record! {
    /// `PtdhReduce`, the singleton (0x081C): the cut of one grantor's grants
    /// under way.
    PtdhReduce = fam::PTDH_REDUCE;
    grantor: B32 = "grantor",
    /// `PtdhScan.scan_day`.
    day: u32 = "day",
    /// The walk's cursor, from the grantor's `grants_out` down.
    next: u32 = "next",
    /// T.
    num_dec: u64 = "numDec",
    /// C.
    num_budget: u64 = "numBudget",
    /// Each over family's total; 0 for one within its cap.
    den_rep: u64 = "denRep",
    den_nic: u64 = "denNic",
    den_wave_rep: u64 = "denWaveRep",
    den_dec: u64 = "denDec",
}

record! {
    /// `LentCut`, the singleton (0x081D): P69 5.8's lent-cut queue, entries
    /// `head` to `tail - 1`.
    LentCut = fam::LENT_CUT;
    head: u32 = "head",
    tail: u32 = "tail",
}

record! {
    /// `LentCutAt[i]` (0x081E): an identity whose majority change ends the
    /// vote weight it lent, and the TDH day of the change.
    LentCutAt = fam::LENT_CUT_AT;
    p: B32 = "p",
    day: u32 = "day",
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::check::check;
    use chain_tx::ptdh_ops::scope;

    #[test]
    fn each_struct_is_its_familys() {
        let s = GrantScope {
            flags: scope::NIC | scope::REP,
            categories: vec![],
            rep_waves: vec![[1; 32]],
            waves: vec![[2; 32], [3; 32]],
            decisions: vec![[4; 32]],
        };
        check(PtdhScope { refs: 3, scope: s });
        check(PtdhGrant {
            grantor: [1; 32],
            grantee_kind: 2,
            grantee: [2; 32],
            scope_id: [3; 32],
            amount: 4,
            held: 5,
            used_rep: 6,
            used_nic: 7,
            used_wave_rep: 8,
            end_day: 9,
            status: 2,
            votes_ended: 1,
            settle_day: 10,
            cut_day: 11,
            list_index: 12,
        });
        check(PtdhGrantAt { grant_id: [1; 32] });
        check(PtdhOut {
            amount: 1,
            held: 2,
            grants: 3,
            narrow_index: 4,
            wave_id: [5; 32],
            reduce_day: 6,
            reduce_den: 7,
        });
        check(PtdhIn { amount: 1, grants: 2 });
        check(PtdhHolder {
            out_u: 1,
            out_a: 2,
            held_u: 3,
            held_a: 4,
            out_rep: 5,
            out_nic: 6,
            out_wave_rep: 7,
            used_rep: 8,
            used_nic: 9,
            used_wave_rep: 10,
            dec_peak: 11,
            in_u: 12,
            in_a: 13,
            grants_out: 14,
            narrow_keys: 15,
            in_keys: 16,
            receiving_mask: 0x8001,
            grantor_at: 18,
            checked_day: 19,
        });
        check(PtdhNarrowAt { kind: 7, id: [1; 32] });
        check(PtdhList { grant_id: [1; 32] });
        check(PtdhListCount { count: 1 });
        check(PtdhGrantorAt { grantor: [1; 32] });
        check(PtdhScan {
            grantors: 1,
            scan_day: 2,
            phase: 3,
            next: 4,
            finished_day: 5,
            lapse_day: 6,
            lapse_next: 7,
            settle_cursor: 8,
            settle_next: 9,
            start_ms: 10,
            lent_next: u32::MAX,
            group_tail: 11,
        });
        check(PtdhReduce {
            grantor: [1; 32],
            day: 2,
            next: 3,
            num_dec: 4,
            num_budget: 5,
            den_rep: 6,
            den_nic: 7,
            den_wave_rep: 8,
            den_dec: 9,
        });
        check(LentCut { head: 1, tail: 2 });
        check(LentCutAt { p: [1; 32], day: 2 });
    }

    #[test]
    fn a_holder_is_empty_but_for_its_day_mark() {
        let h = PtdhHolder { checked_day: 9, ..PtdhHolder::default() };
        assert!(h.is_empty());
        assert!(!PtdhHolder { grantor_at: 4, ..h.clone() }.is_empty());
        assert!(!PtdhHolder { receiving_mask: 1, ..h.clone() }.is_empty());
        assert!(!PtdhHolder { held_a: 1, ..h }.is_empty());
        // inKeys counts the two summary terms as one each.
        let r = PtdhHolder { in_u: 5, in_a: 1, in_keys: 2, ..PtdhHolder::default() };
        assert!(!r.holds_in_records());
        assert!(PtdhHolder { in_keys: 3, ..r }.holds_in_records());
    }
}
