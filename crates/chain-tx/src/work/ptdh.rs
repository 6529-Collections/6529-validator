//! pTDH's prices (P65 section 12, by P61 5.4's method): each present read
//! at the rule set's read price and each absent one at its absent price,
//! plus compute; `stateRuPerByte` for every new record a grant ever writes,
//! the records its queued system units write included, as POLL_CREATE
//! prepays its close's Result (`Meter::prepay`). The prices lane's
//! calculator and its note to the design lead give the same figures.
//!
//! - **Transactions** charge each read as made, in the order of their
//!   checks (P65 12), and each compute figure at the point its doc names.
//!   A record a handler writes without having read it costs a read too:
//!   the meter looks it up for its size, and at the design state that
//!   lookup is a cold read, as 5.4 prices VOTE_SET's approval's new Result
//!   as an absent read. Admission counts every read present but the
//!   lookups of records that cannot exist before the write, at the absent
//!   price; the state at its worst; and the handler's new state. So an
//!   admitted PTDH_GRANT, PTDH_REVOKE or PTDH_END_SET never fails 0x1009
//!   but by a check. A single record read is charged the read price
//!   alone, as the waves row charges its membership and wallet reads; a
//!   walk's entries and a record written carry compute, as its vote walk
//!   does.
//! - **System units** are priced before they run, from the grant and its
//!   scope: `k`, the scope's narrow keys (WAVE and DECISION items), and
//!   whether the grantee is a wallet. PTDH_END_SET reads no scope, so it
//!   pays for the units it queues at `k`'s bound, 8 (P65 10); the grant
//!   scan and the settle still price them from the scope when they run.
//!   A step's first unit in a block reads its cursor (PtdhScan), Meta and
//!   VoteScan, and its later units reuse them, their own writes included
//!   (P65 12, as P61's settle does); a
//!   record a unit changes (PtdhReduce, LentCut, the head LentCutAt) is in
//!   each unit's price, as the waves row prices VoteReduce in each
//!   reduction step. System work has no meter, so a record a unit writes
//!   without reading costs it nothing. Every unit at its most writes its
//!   step's cursor (PtdhScan, or a walk's PtdhReduce), except a gone
//!   lent-cut entry's deletion, which writes LentCut, deletes the head
//!   LentCutAt and leaves PtdhScan alone. A queue check that waits writes
//!   nothing, unless it is the one that records `groupTail`; its price
//!   takes that write. A unit's compute counts the cursor's encoding as
//!   it counts its other writes', the prices lane's reading of P65 12's
//!   "the writes' encoding included".
//! - **Compute** is cost_bench's `ptdh` cases on the pTDH records
//!   (validator draft A), one pinned core of a lanes box, the lowest
//!   median of three runs of nine, scaled to 5.4's server by the secp256k1
//!   recovery's lowest median (173.44 us there, 186.4 us on 5.4's server)
//!   at 2.1 ns a RU, each rounded up to 10; the times below are the box's.
//!   A figure marked derived or estimated is not measured.

use super::{Prices, MAX_WALLETS_CEILING};
use crate::ptdh_ops::{scope, GrantScope, PtdhGrant};

/// Each record operation's share of the block overlay's path: a deletion
/// unit timed whole at k = 8 (48.30 us) against its operations timed alone
/// (30.56 us), 0.24 us an operation, read or write. Derived; it errs high,
/// since the difference also holds the unit's reads through the overlay.
pub const OVERLAY_OP_COMPUTE: u64 = 130;
/// A decode of a PtdhGrant (0.50 us; 159 bytes of value, standing for
/// every summary-sized record) and of a PtdhList entry (0.09 us; 36 bytes,
/// for every entry, In and count).
pub const DECODE_LARGE_COMPUTE: u64 = 260 + OVERLAY_OP_COMPUTE;
pub const DECODE_SMALL_COMPUTE: u64 = 50 + OVERLAY_OP_COMPUTE;
/// A system write of each (0.98 and 0.50 us), and a deletion (0.11 us).
pub const WRITE_LARGE_COMPUTE: u64 = 510 + OVERLAY_OP_COMPUTE;
pub const WRITE_SMALL_COMPUTE: u64 = 260 + OVERLAY_OP_COMPUTE;
pub const DELETE_COMPUTE: u64 = 60 + OVERLAY_OP_COMPUTE;
/// A transaction's write of a new record through the meter, its lookup
/// aside (1.41 and 0.80 us), and its deletion of one (0.37 us).
pub const TX_WRITE_LARGE_COMPUTE: u64 = 730 + OVERLAY_OP_COMPUTE;
pub const TX_WRITE_SMALL_COMPUTE: u64 = 410 + OVERLAY_OP_COMPUTE;
pub const TX_DELETE_COMPUTE: u64 = 190 + OVERLAY_OP_COMPUTE;
/// A unit's own logic beside its records, an estimate (1 us).
pub const UNIT_COMPUTE: u64 = 510;

/// PTDH_GRANT's compute when it starts (an estimate: the body's decode and
/// step 6, scopeId's two hashes, measured at 1,200, and g's records); a
/// scope item's, before its read at check 3 (an estimate: its checks, and
/// its key's Out and PtdhNarrowAt writes, 1,400 derived); a grantee's,
/// before its read at check 5 (its grant id, the duplicate test, the grant,
/// its PtdhGrantAt and PtdhByGrantee: 5.77 us for those and two entries,
/// 2,953, less the entries at 410, 2,133, rounded up to 100); each SETTLE
/// or LAPSE entry it writes, at a transaction's write with the overlay's
/// share, 540, which errs high by 130 since the case was timed in an
/// overlay; and each
/// PtdhNarrowAt entry the cap walk reads (the entry, its Out, its Decision
/// or Wave, decoded, the last two at a PtdhGrant's measured decode, an
/// estimate for a Decision or Wave), as the waves row's vote walk charges
/// compute for each vote it reads.
pub const GRANT_COMPUTE: u64 = 20_000;
pub const GRANT_ITEM_COMPUTE: u64 = 2_000;
pub const GRANT_GRANTEE_COMPUTE: u64 = 2_200;
pub const GRANT_ENTRY_COMPUTE: u64 = TX_WRITE_SMALL_COMPUTE;
pub const WALK_ENTRY_COMPUTE: u64 = DECODE_SMALL_COMPUTE + 2 * DECODE_LARGE_COMPUTE;
/// PTDH_REVOKE's and PTDH_END_SET's compute when they start, estimates.
pub const REVOKE_COMPUTE: u64 = 10_000;
pub const END_SET_COMPUTE: u64 = 10_000;
/// PTDH_RATE's beside RATING_SET's own, and RATING_SET's for a proxied
/// change: the grant's and the summary's writes, 1,720 derived, rounded up
/// to 100. Their reads carry none, as a transaction's single reads don't.
pub const RATE_COMPUTE: u64 = 1_800;
pub const PROXIED_CHANGE_COMPUTE: u64 = 1_800;

/// The records' sizes, `len(stateKey) + len(value) + 64` (P61 5.4), from
/// P65 3's layouts: a scope's 123 and 32 an item, PtdhGrant, PtdhGrantAt,
/// PtdhByGrantee, PtdhOut, PtdhIn, PtdhHolder, PtdhNarrowAt, a PtdhList
/// entry, a PtdhListCount and PtdhGrantorAt.
pub const SCOPE_BYTES: u64 = 123;
pub const SCOPE_ITEM_BYTES: u64 = 32;
pub const GRANT_BYTES: u64 = 257;
pub const GRANT_AT_BYTES: u64 = 138;
pub const BY_GRANTEE_BYTES: u64 = 135;
pub const OUT_BYTES: u64 = 203;
pub const IN_BYTES: u64 = 148;
pub const HOLDER_BYTES: u64 = 229;
pub const NARROW_AT_BYTES: u64 = 139;
pub const LIST_BYTES: u64 = 111;
pub const LIST_COUNT_BYTES: u64 = 79;
pub const GRANTOR_AT_BYTES: u64 = 106;

/// The most narrow keys a grant's scope holds, `maxScopeItems`' 3.2 bound
/// (8: PTDH_REVOKE's admission can't see a grant's keys, and at 16 a revoke
/// of 16 grants would pass `maxTxWork`), and the most PtdhNarrowAt entries
/// a grantor holds, `maxNarrowScopes`' (64). Admission counts them where
/// the body does not show them.
pub const SCOPE_ITEMS_CEILING: u64 = 8;
pub const NARROW_SCOPES_CEILING: u64 = 64;

/// The most grantees of the owner's case (one WAVE key, identity grantees,
/// one amount, an end day, as owner rule R2 makes every grant carry,
/// `ptdh::MAX_END_DAYS`) whose admission bound fits `maxTxWork`'s floor
/// with the waves row (`rules::PTDH_MIN_MAX_TX_WORK`), with a policy and
/// one signature. The pTDH row's entry is that fit, 20, which leaves 0.98%
/// of the floor (57,406 RU) for the compute this table estimates. Without
/// an end day the case fit 52 (85,176 RU left); with one each grantee also
/// prepays its lapse and the release after it.
pub const OWNER_CASE_FIT: u64 = 20;

/// The envelope's worst reads under the waves row (P61 5.4, rule version
/// 7's prices), one figure in every rule set as row 7's opWork rows are: a
/// wallet of p reads IdentityImport, WavesImport, Principal, the signer's
/// AddressBinding and p's Balance present and AccountPolicy, the Nonce and
/// the Receivable absent, 25,700; a session key its SessionKey and
/// Capability in place of the binding, and no Receivable, 27,000.
pub const WALLET_ENVELOPE: u64 = 25_700;
pub const SESSION_ENVELOPE: u64 = 27_000;

const fn up_100(x: u64) -> u64 {
    x.div_ceil(100) * 100
}

/// A system unit's compute from its record operations: decodes of large
/// and small values, writes of large and small ones, and deletions; and
/// its own logic.
const fn unit_ops(dl: u64, ds: u64, wl: u64, ws: u64, de: u64) -> u64 {
    up_100(
        dl * DECODE_LARGE_COMPUTE
            + ds * DECODE_SMALL_COMPUTE
            + wl * WRITE_LARGE_COMPUTE
            + ws * WRITE_SMALL_COMPUTE
            + de * DELETE_COMPUTE
            + UNIT_COMPUTE,
    )
}

/// The same with the write of the step's cursor (PtdhScan, or a walk's
/// PtdhReduce, priced as a large write), which a unit makes at its most.
const fn ops(dl: u64, ds: u64, wl: u64, ws: u64, de: u64) -> u64 {
    unit_ops(dl, ds, wl + 1, ws, de)
}

const fn max(a: u64, b: u64) -> u64 {
    if a > b {
        a
    } else {
        b
    }
}

/// A system unit: the records it reads, the most it writes (3.2's commit
/// rule) and its compute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unit {
    pub reads: u64,
    pub writes: u64,
    pub compute: u64,
}

impl Unit {
    /// Its price from the system budget, every read present.
    pub const fn price(&self, p: &Prices) -> u64 {
        self.reads * p.read() + self.compute
    }

    const fn worse(a: Unit, b: Unit) -> Unit {
        Unit { reads: max(a.reads, b.reads), writes: max(a.writes, b.writes), compute: max(a.compute, b.compute) }
    }
}

/// A grant leaving state, in a unit. It reads PtdhGrantAt's last entry and
/// the grant it moves, for each emptied key PtdhNarrowAt's last entry and
/// the Out it moves, PtdhGrantorAt's last entry and the holder it moves,
/// and the cursors a removal clamps (PtdhReduce, LentCut, the head
/// LentCutAt). It writes the grant and its PtdhByGrantee deleted,
/// PtdhGrantAt's gap and last, the moved grant, the scope, the grantor's
/// holder, for each key its Out deleted, PtdhNarrowAt's gap and last and
/// the moved Out, PtdhGrantorAt's gap and last and the moved holder, and
/// PtdhReduce. Its operations: decodes large and small, writes large and
/// small, deletions.
struct Deletion {
    reads: u64,
    writes: u64,
    ops: [u64; 5],
}

const fn deletion(k: u64) -> Deletion {
    Deletion { reads: 2 * k + 7, writes: 4 * k + 11, ops: [k + 3, k + 4, k + 5, k + 2, 2 * k + 4] }
}

/// The settle's activation of a PENDING grant: the SETTLE entry, the grant,
/// its scope, the grantee's PtdhHolder and k PtdhIn; a wallet grantee's
/// AddressBinding and its identity's PtdhHolder, for the mask. It writes
/// the grant, the holder, k In and the identity's holder, and deletes the
/// entry and, at entry 0, the day's count.
pub const fn activation(k: u64, wallet: bool) -> Unit {
    let w = wallet as u64;
    Unit { reads: 4 + k + 2 * w, writes: 4 + k + w, compute: ops(3 + 2 * w, 1 + k, 2 + w, k, 2) }
}

/// The settle's release of a grant's `held`: the SETTLE entry, the grant,
/// its scope, the grantor's PtdhHolder and k PtdhOut, and an ENDED grant's
/// deletion; the entry and, at entry 0, the count deleted.
pub const fn release(k: u64) -> Unit {
    let d = deletion(k);
    Unit {
        reads: 4 + k + d.reads,
        writes: 2 + d.writes,
        compute: ops(3 + k + d.ops[0], 1 + d.ops[1], d.ops[2], d.ops[3], 2 + d.ops[4]),
    }
}

/// One path of ending a grant's side: a lapse from its LAPSE entry, which
/// it deletes with the day's count at entry 0, or a cut from PtdhGrantAt's
/// entry and PtdhReduce (a lent-vote cut starts from PtdhGrantAt's entry,
/// LentCut and the head LentCutAt, one read more on its ACTIVE path, which
/// the deletion path still passes). An ACTIVE grant's decision side
/// moves to held: the grant, its scope, the grantee's holder and k In, the
/// grantor's holder and k Out, the SETTLE count; a wallet's AddressBinding
/// and its identity's holder; it writes the grant, both holders, k In, k
/// Out, the count, a SETTLE entry and the identity's holder. A PENDING or
/// budget-only grant is deleted.
const fn end_path(k: u64, wallet: bool, walk: bool) -> Unit {
    let w = wallet as u64;
    let (first, dels) = if walk { (2, 0) } else { (1, 2) };
    let active = Unit {
        reads: first + 2 * k + 5 + 2 * w,
        writes: 2 * k + 6 + w + dels,
        compute: ops(4 + k + 2 * w, first + k + 1, 3 + k + w, 2 + k, dels),
    };
    // The cut's PtdhReduce is the deletion's too.
    let d = deletion(k);
    let pending = Unit {
        reads: 1 + 3 + k + d.reads,
        writes: d.writes + dels,
        compute: ops(3 + k + d.ops[0], 1 + d.ops[1], d.ops[2], d.ops[3], d.ops[4] + dels),
    };
    Unit::worse(active, pending)
}

/// A lapse (phase 1), a cut (phase 2's walk) and a lent-vote cut (phase
/// 3): one price, the worst of their paths, 3k + 11 reads.
pub const fn end(k: u64, wallet: bool) -> Unit {
    Unit::worse(end_path(k, wallet, false), end_path(k, wallet, true))
}

/// What a step's first unit in a block reads beside its own records, and
/// its later units reuse (P65 12, "System work's reads"): PtdhScan, Meta
/// and VoteScan, decoded. The grant scan's and the settle's first unit
/// each add it.
pub const fn block_start() -> Unit {
    Unit { reads: 3, writes: 0, compute: up_100(2 * DECODE_LARGE_COMPUTE + DECODE_SMALL_COMPUTE) }
}

/// An entry of either day list that does not act (its grant gone, naming
/// another day, or a LAPSE entry's grant ENDED): the entry and the grant
/// read, since the grant alone decides a skip; the entry and, at entry 0,
/// the count deleted.
pub const fn skip() -> Unit {
    Unit { reads: 2, writes: 2, compute: ops(1, 1, 0, 0, 2) }
}

/// A grant phase 2's walk passes and keeps: PtdhReduce, its PtdhGrantAt
/// entry, the grant, its scope and k Out.
pub const fn walked(k: u64) -> Unit {
    Unit { reads: 4 + k, writes: 0, compute: ops(3 + k, 1, 0, 0, 0) }
}

/// A grant the walk skips, cut that day or ENDED: PtdhReduce, its entry and
/// the grant, which alone decides the skip.
pub const fn walk_skipped() -> Unit {
    Unit { reads: 3, writes: 0, compute: ops(2, 1, 0, 0, 0) }
}

/// Phase 2 passing a grantor it has already checked this scan: PtdhReduce,
/// its PtdhGrantorAt entry and its PtdhHolder.
pub const fn grantor_skipped() -> Unit {
    Unit { reads: 3, writes: 0, compute: ops(2, 1, 0, 0, 0) }
}

/// The recompute part of a grantor's check over `narrow` keys, `over` of
/// them over T: 3 reads a key (its PtdhNarrowAt entry, Out and Decision or
/// Wave, decoded) and the Out's `reduceDen` written for each over.
pub const fn recompute(narrow: u64, over: u64) -> Unit {
    Unit {
        reads: 3 * narrow,
        writes: over,
        compute: up_100(narrow * (2 * DECODE_LARGE_COMPUTE + DECODE_SMALL_COMPUTE) + over * WRITE_LARGE_COMPUTE),
    }
}

/// A grantor's check with its recompute, one unit (P65 3): PtdhReduce,
/// whose absence lets it start, PtdhGrantorAt's entry, which names g, then
/// g's holder; C's reads, the Principal, a BoundAt entry a wallet and the
/// day's TdhDay record (Meta is the block's first reads'); and
/// SignerChange[g], counted in every rule set. The recompute reads 3 and
/// writes 1 a narrow key (its entry, Out and Decision or Wave; the Out's
/// `reduceDen`); the holder and PtdhReduce written. `narrow` 0 is the check
/// alone, which a grantor not over on the decision side is charged; the
/// room test takes `narrowKeys`.
pub const fn check(wallets: u64, narrow: u64) -> Unit {
    let rec = recompute(narrow, narrow);
    Unit { reads: 6 + wallets + rec.reads, writes: 2 + rec.writes, compute: ops(5, 1 + wallets, 2, 0, 0) + rec.compute }
}

/// Phase 3's check of P69's queues, at most one a block, at its most:
/// PtdhReduce, whose absence lets it run, as it lets a grantor's check run;
/// then the check that finds the day queue clear reads DayQueue, its head
/// entry and GroupQueue (P65 8, phase 3, the handover; stage 1 reads the
/// first two, stage 2 GroupQueue alone, and no check reads GroupQueue's
/// head entry). `groupTail` and the phase are PtdhScan's: the check that
/// records the tail writes it, whether it passes or waits, and so does a
/// check that passes; any other check that waits writes nothing.
pub const fn queue_check() -> Unit {
    Unit { reads: 4, writes: 0, compute: ops(2, 2, 0, 0, 0) }
}

/// A grant phase 3's walk passes over (ENDED, `votesEnded` 1, or with no
/// decision family): LentCut, the head LentCutAt, the grant's PtdhGrantAt
/// entry, the grant and its scope.
pub const fn lent_passed() -> Unit {
    Unit { reads: 5, writes: 0, compute: ops(2, 3, 0, 0, 0) }
}

/// Taking a lent-cut entry: LentCut, LentCutAt[head], p's Principal and
/// PtdhHolder. The scan plans a taking apart from a gone entry's deletion
/// (`gone_entry`), from the same four reads.
pub const fn take_entry() -> Unit {
    Unit { reads: 4, writes: 0, compute: ops(3, 1, 0, 0, 0) }
}

/// Ending one: LentCut read and written, LentCutAt[head] deleted.
pub const fn end_entry() -> Unit {
    Unit { reads: 1, writes: 2, compute: ops(0, 1, 0, 1, 1) }
}

/// Deleting at once an entry whose identity or PtdhHolder is gone: the
/// same four reads as a taking; LentCut written and LentCutAt[head]
/// deleted, and PtdhScan left alone.
pub const fn gone_entry() -> Unit {
    Unit { reads: 4, writes: 2, compute: unit_ops(2, 2, 0, 1, 1) }
}

/// What a PTDH_GRANT's body gives its price: the grantees by kind, the
/// scope's items, its narrow keys and how many are DECISION keys, its
/// budget families, whether it has a decision family and walks
/// PtdhNarrowAt (an UNLIMITED, DECISIONS or WAVE key), and whether it has
/// an end day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantShape {
    pub principals: u64,
    pub wallets: u64,
    pub items: u64,
    pub narrow: u64,
    pub decision_keys: u64,
    pub budget_families: u64,
    pub decision: bool,
    pub walks: bool,
    pub end_day: bool,
}

impl GrantShape {
    /// A body's shape.
    pub fn of(o: &PtdhGrant) -> GrantShape {
        let s: &GrantScope = &o.scope;
        let f = s.families();
        let wallets = o.grantees.iter().filter(|g| g.kind == crate::ptdh_ops::grantee::ADDRESS).count() as u64;
        GrantShape {
            principals: o.grantees.len() as u64 - wallets,
            wallets,
            items: s.item_count() as u64,
            narrow: (s.waves.len() + s.decisions.len()) as u64,
            decision_keys: s.decisions.len() as u64,
            budget_families: u64::from(f.rep) + u64::from(f.nic) + u64::from(f.wave_rep),
            decision: f.decisions,
            walks: s.flags & (scope::UNLIMITED | scope::DECISIONS) != 0 || !s.waves.is_empty(),
            end_day: o.end_day != 0,
        }
    }

    pub const fn grantees(&self) -> u64 {
        self.principals + self.wallets
    }

    /// The system work one grant of a kind queues, prepaid: its activation
    /// with a decision family; with an end day its lapse, and with a
    /// decision family the release after it.
    pub const fn prepaid(&self, p: &Prices, wallet: bool) -> u64 {
        let k = self.narrow;
        let mut ru = 0;
        if self.decision {
            ru += activation(k, wallet).price(p);
        }
        if self.end_day {
            ru += end(k, wallet).price(p);
            if self.decision {
                ru += release(k).price(p);
            }
        }
        ru
    }

    /// The PtdhNarrowAt entries the cap walk reads: none for a scope that
    /// doesn't walk or a new grantor, which holds no key yet; else every
    /// entry a grantor can hold beside the scope's own keys, all new, since
    /// a new key (an absent Out and PtdhNarrowAt, 342 new bytes) costs more
    /// than a walked one.
    const fn walk(&self, new_grantor: bool) -> u64 {
        if !(self.decision && self.walks) || new_grantor {
            0
        } else {
            NARROW_SCOPES_CEILING - self.narrow
        }
    }

    /// PTDH_GRANT's opWork at its most, `new_grantor` whether g holds no
    /// grant yet. A wallet's envelope and GRANT_COMPUTE; PtdhReduce, then
    /// PtdhScan, LentCut and the head LentCutAt, which check 1 reads under
    /// P69's lent-cut queue (counted in every rule set, as `SignerChange[g]`
    /// is, since admission can't see whether P69's records are defined; a
    /// new grantor's write reuses PtdhScan); Meta (check 2), each item's
    /// read and compute (check 3), each grantee's read and compute (check
    /// 5), g's PtdhHolder and each narrow key's Out (check 6), a RaterBudget
    /// a budget family, the 16 wallets cap(g) reads, each DECISION key's
    /// Out[WAVE(w_d)], and with a decision family SignerChange[g] and the
    /// walk (check 7); PtdhScope; VoteScan and the SETTLE count with a
    /// decision family, the LAPSE count with an end day. The meter's lookup
    /// of each record it writes new (each grant, PtdhGrantAt and
    /// PtdhByGrantee, SETTLE and LAPSE entry, each new PtdhNarrowAt entry, a
    /// new grantor's PtdhGrantorAt entry) is an absent read. Each grant's
    /// queued units, prepaid.
    pub const fn op_work(&self, p: &Prices, new_grantor: bool) -> u64 {
        let n = self.grantees();
        let walk = self.walk(new_grantor);
        let entries = self.decision as u64 + self.end_day as u64;
        let mut reads = 4 + self.items + self.narrow + self.decision_keys + self.budget_families + MAX_WALLETS_CEILING;
        reads += 3 * self.decision as u64 + 3 * walk + self.end_day as u64 + 3 + n;
        let absent = self.narrow + new_grantor as u64 + n * (3 + entries);
        WALLET_ENVELOPE
            + GRANT_COMPUTE
            + self.items * GRANT_ITEM_COMPUTE
            + walk * WALK_ENTRY_COMPUTE
            + reads * p.read()
            + absent * p.absent()
            + n * (GRANT_GRANTEE_COMPUTE + entries * GRANT_ENTRY_COMPUTE)
            + self.principals * self.prepaid(p, false)
            + self.wallets * self.prepaid(p, true)
    }

    /// The new state a PTDH_GRANT writes and prepays at its most: the scope,
    /// each narrow key's Out and PtdhNarrowAt, a new grantor's PtdhHolder
    /// and PtdhGrantorAt entry, and each grant with its PtdhGrantAt and
    /// PtdhByGrantee; with a decision family its SETTLE entry and, prepaid,
    /// its activation's k In, the grantee's PtdhHolder and a wallet's
    /// identity's PtdhHolder; with an end day its LAPSE entry and, with a
    /// decision family, the SETTLE entry and count its lapse can write.
    /// Each list's count in the transaction once.
    pub const fn state_bytes(&self, new_grantor: bool) -> u64 {
        let (k, n) = (self.narrow, self.grantees());
        let mut b = SCOPE_BYTES + SCOPE_ITEM_BYTES * self.items + k * (OUT_BYTES + NARROW_AT_BYTES);
        b += n * (GRANT_BYTES + GRANT_AT_BYTES + BY_GRANTEE_BYTES);
        if new_grantor {
            b += HOLDER_BYTES + GRANTOR_AT_BYTES;
        }
        if self.decision {
            b += LIST_COUNT_BYTES + n * (LIST_BYTES + k * IN_BYTES + HOLDER_BYTES) + self.wallets * HOLDER_BYTES;
        }
        if self.end_day {
            b += LIST_COUNT_BYTES + n * LIST_BYTES;
            if self.decision {
                b += n * (LIST_BYTES + LIST_COUNT_BYTES);
            }
        }
        b
    }

    /// Admission's opWork and handler state: of a new grantor and an
    /// existing one, the state whose `opWork + ru_per_byte x bytes` is
    /// more.
    pub const fn admission(&self, p: &Prices, ru_per_byte: u64) -> (u64, u64) {
        let a = (self.op_work(p, true), self.state_bytes(true));
        let b = (self.op_work(p, false), self.state_bytes(false));
        if a.0 + ru_per_byte * a.1 >= b.0 + ru_per_byte * b.1 {
            a
        } else {
            b
        }
    }
}

/// A revoked grant's work at its most, at `k` narrow keys: the worse of an
/// ACTIVE grant with a decision family and a wallet grantee and a PENDING
/// grant's deletion. As in every transaction, its reads carry the read
/// price alone and its writes their compute.
/// - ACTIVE: reads the grant, the AddressBinding check 2 reads and the
///   mask reuses, the scope, the grantee's holder and k In, its identity's
///   holder, the grantor's holder and k Out, and the new SETTLE entry's
///   lookup; writes the grant, both holders and the identity's, k In, k Out
///   and the SETTLE entry; and prepays the release it queues.
/// - PENDING: reads the grant, the AddressBinding, the scope, the grantor's
///   holder, k Out, the deletion's list reads (PtdhGrantAt's last and the
///   moved grant, k PtdhNarrowAt last and moved Out, PtdhGrantorAt's last
///   and the moved holder) and the meter's lookups of the PtdhByGrantee,
///   the two list gaps and the k PtdhNarrowAt gaps it writes unread;
///   writes the deletion's records.
pub const fn revoke_grant_work(p: &Prices, k: u64) -> u64 {
    let active_writes =
        4 * TX_WRITE_LARGE_COMPUTE + k * (TX_WRITE_SMALL_COMPUTE + TX_WRITE_LARGE_COMPUTE) + TX_WRITE_SMALL_COMPUTE;
    let active = (2 * k + 6) * p.read() + p.absent() + up_100(active_writes) + release(k).price(p);
    let pending_writes =
        (k + 4) * TX_WRITE_LARGE_COMPUTE + (k + 2) * TX_WRITE_SMALL_COMPUTE + (2 * k + 5) * TX_DELETE_COMPUTE;
    let pending = (4 * k + 11) * p.read() + up_100(pending_writes);
    max(active, pending)
}

/// PTDH_REVOKE's reads once a transaction: VoteScan, Meta and the SETTLE
/// count for D; PtdhScan, PtdhReduce, LentCut and the head LentCutAt, whose
/// cursors a deletion clamps.
pub const REVOKE_ONCE_READS: u64 = 7;

/// PTDH_REVOKE's opWork when it starts: a session key's envelope and
/// REVOKE_COMPUTE.
pub const REVOKE_START: u64 = SESSION_ENVELOPE + REVOKE_COMPUTE;

/// PTDH_REVOKE's admission opWork for `ids` grants at `SCOPE_ITEMS_CEILING`
/// narrow keys.
pub const fn revoke_op_work(p: &Prices, ids: u64) -> u64 {
    REVOKE_START + REVOKE_ONCE_READS * p.read() + ids * revoke_grant_work(p, SCOPE_ITEMS_CEILING)
}

/// PTDH_REVOKE's new state: each ACTIVE grant's SETTLE entry and the count.
pub const fn revoke_state_bytes(ids: u64) -> u64 {
    LIST_COUNT_BYTES + ids * LIST_BYTES
}

/// PTDH_END_SET's opWork when it starts: a wallet's envelope and
/// END_SET_COMPUTE.
pub const END_SET_START: u64 = WALLET_ENVELOPE + END_SET_COMPUTE;

/// PTDH_END_SET's opWork with its queued units at `k` narrow keys: the
/// grant, AddressBinding (check 2), Meta, the new day's LAPSE count and the
/// new entry's lookup; prepaid, the lapse it queues, the release after it
/// and the old entry's skip. PTDH_END_SET reads no scope (P65 10): it
/// prices the lapse and the release at `SCOPE_ITEMS_CEILING`,
/// `maxScopeItems`' bound, whatever the grant's scope, and tells a decision
/// grant by its non-zero `settleDay`. Admission takes the same `k`.
pub const fn end_set_op_work(p: &Prices, k: u64) -> u64 {
    END_SET_START + 4 * p.read() + p.absent() + end(k, true).price(p) + release(k).price(p) + skip().price(p)
}

/// PTDH_END_SET's new state: its LAPSE entry and the SETTLE entry its lapse
/// can write, each with a count.
pub const END_SET_STATE_BYTES: u64 = 2 * (LIST_BYTES + LIST_COUNT_BYTES);

/// PTDH_RATE beside RATING_SET's opWork for its target (P65 6): the grant,
/// its scope, Meta (check 4), g's Principal (for cap(g)), g's PtdhHolder,
/// a wallet grantee's AddressBinding (check 6), and RATE_COMPUTE.
pub const RATE_READS: u64 = 6;
pub const fn rate_extra(p: &Prices) -> u64 {
    RATE_READS * p.read() + RATE_COMPUTE
}

/// What the pTDH row adds to operations before it, each read as made and
/// counted in their admission: VOTE_SET's credit reads, at most 54 (P65 5:
/// p's PtdhHolder, two Out, two In, 16 wallets' PtdhHolder and two In
/// each, SignerChange[p]); RATING_SET's check 5, g's PtdhHolder and the
/// PtdhGrant an old `viaGrant` names, and a proxied change's two writes; a
/// binding, the wallet's PtdhHolder and the identity's; an unbinding, the
/// identity's.
pub const VOTE_SET_READS: u64 = 1 + 2 + 2 + 3 * MAX_WALLETS_CEILING + 1;
pub const RATING_SET_READS: u64 = 2;
pub const BINDING_READS: u64 = 2;
pub const UNBINDING_READS: u64 = 1;
/// A binding's or unbinding's write of the identity's PtdhHolder, a
/// transaction's write (860, rounded up to 100).
pub const MASK_WRITE_COMPUTE: u64 = 900;

/// The vote scan's check's room test (P65 5): p's PtdhHolder, read first,
/// two Out when it holds narrow keys, two In when it holds In records,
/// three a mask bit, and SignerChange[p] where the record is defined.
pub const fn vote_check_reads(narrow: bool, holds_in: bool, mask_bits: u32, signer_change: bool) -> u64 {
    1 + 2 * narrow as u64 + 2 * holds_in as u64 + 3 * mask_bits as u64 + signer_change as u64
}

/// The rating scan's reduced rating (5.6) under the pTDH row, by case as
/// P65 12 words it: rule version 6's 40,500 and 8 records; with a
/// `viaGrant`, its PtdhGrant read and decoded (400); when that is a live
/// pTDH grant, the grantor's PtdhHolder read too, and both decoded and
/// written (2,100), and 2 records more. A unit's writes cost their compute,
/// never 5.4's write price (P65 12, "Writes in system work").
pub const fn rating_reduced(p: &Prices, via_grant: bool, live_ptdh: bool) -> Unit {
    let via = via_grant as u64;
    let live = (via_grant && live_ptdh) as u64;
    let extra = if live == 1 {
        up_100(2 * DECODE_LARGE_COMPUTE + 2 * WRITE_LARGE_COMPUTE)
    } else {
        via * up_100(DECODE_LARGE_COMPUTE)
    };
    Unit { reads: via + live, writes: 8 + 2 * live, compute: p.v6_rating_reduced() + extra }
}

/// The rating scan's part of 3.2's commit rule under the pTDH row at its
/// densest case, 5.1's count of a step's units: the count 3.2 took before
/// each step's own rule (`exact_parts`), kept for the tests that hold the
/// own rule against it, as `commit_part` and `commit_parts` are. Built only
/// under `cfg(test)` or test-clock.
#[cfg(any(test, feature = "test-clock"))]
pub const fn rating_scan_part(p: &Prices, budget: u64) -> u64 {
    let a = commit_part(p, rating_reduced(p, false, false), budget);
    let b = commit_part(p, rating_reduced(p, true, false), budget);
    let c = commit_part(p, rating_reduced(p, true, true), budget);
    max(a, max(b, c))
}

/// 3.2's commit rule's part for a unit: the first and as many more as
/// `budget` holds at its price, at its most records (5.1's count; the
/// tests' alone, as `rating_scan_part`).
#[cfg(any(test, feature = "test-clock"))]
pub const fn commit_part(p: &Prices, u: Unit, budget: u64) -> u64 {
    (1 + budget / u.price(p)) * u.writes
}

/// The grant scan's and the settle's parts of 3.2's commit rule (P65 8,
/// 12): each its densest unit over every k to `SCOPE_ITEMS_CEILING`,
/// either kind of grantee, every wallet count and every recompute, plus
/// the records a block shares, the grant scan's PtdhScan and PtdhReduce
/// and the settle's PtdhScan. Phase 3 ends each entry it takes, so its
/// entries count as a taking and an ending together. The tests' alone, as
/// `rating_scan_part`: 3.2 counts each step by its own rule
/// (`exact_parts`).
#[cfg(any(test, feature = "test-clock"))]
pub fn commit_parts(p: &Prices, budget: u64) -> (u64, u64) {
    let pair = Unit {
        reads: take_entry().reads + end_entry().reads,
        writes: end_entry().writes,
        compute: take_entry().compute + end_entry().compute,
    };
    let mut scan = [skip(), walk_skipped(), grantor_skipped(), queue_check(), pair, gone_entry(), lent_passed()]
        .iter()
        .map(|u| commit_part(p, *u, budget))
        .max()
        .unwrap_or(0);
    let mut settle = commit_part(p, skip(), budget);
    for k in 0..=SCOPE_ITEMS_CEILING {
        for wallet in [false, true] {
            scan = scan.max(commit_part(p, end(k, wallet), budget));
            settle = settle.max(commit_part(p, activation(k, wallet), budget));
        }
        scan = scan.max(commit_part(p, walked(k), budget));
        settle = settle.max(commit_part(p, release(k), budget));
    }
    for wallets in 0..=MAX_WALLETS_CEILING {
        for narrow in 0..=NARROW_SCOPES_CEILING {
            scan = scan.max(commit_part(p, check(wallets, narrow), budget));
        }
    }
    (scan + 2, settle + 1)
}

/// A unit kind as a step's own rule counts it: its price from the system
/// budget and the most records it writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Item {
    pub price: u64,
    pub records: u64,
}

impl Unit {
    /// This unit as an `Item`, at its most records.
    pub const fn item(&self, p: &Prices) -> Item {
        Item { price: self.price(p), records: self.writes }
    }
}

/// The grant scan's unit kinds that write more than its shared records
/// (the reference's `ptdh.grant_scan_items`): for each k to
/// `SCOPE_ITEMS_CEILING` and either kind of grantee a lapse, which deletes
/// its LAPSE entry and, at entry 0, the day's count, 4k + 13 records, and a
/// cut or a lent-vote cut at a lapse's price, 4k + 11; a grantor's check
/// with its recompute over every narrow key, at every wallet count; a
/// skipped entry; a gone lent-cut entry; and a lent-cut entry taken and
/// ended together. The units that write nothing (a walked grant, a walk's
/// skip, a grantor already checked, a queue check, a grant phase 3 passes)
/// add nothing.
pub fn grant_scan_items(p: &Prices) -> Vec<Item> {
    let mut out = Vec::new();
    for k in 0..=SCOPE_ITEMS_CEILING {
        for wallet in [false, true] {
            let price = end(k, wallet).price(p);
            out.push(Item { price, records: 4 * k + 13 });
            out.push(Item { price, records: 4 * k + 11 });
        }
    }
    for wallets in 0..=MAX_WALLETS_CEILING {
        for narrow in 0..=NARROW_SCOPES_CEILING {
            out.push(check(wallets, narrow).item(p));
        }
    }
    out.push(skip().item(p));
    out.push(gone_entry().item(p));
    out.push(Item { price: take_entry().price(p) + end_entry().price(p), records: end_entry().writes });
    out
}

/// The settle's unit kinds (the reference's `ptdh.settle_items`): a
/// skipped entry, and for each k an activation of either kind of grantee
/// and a release.
pub fn settle_items(p: &Prices) -> Vec<Item> {
    let mut out = vec![skip().item(p)];
    for k in 0..=SCOPE_ITEMS_CEILING {
        for wallet in [false, true] {
            out.push(activation(k, wallet).item(p));
        }
        out.push(release(k).item(p));
    }
    out
}

/// The rating scan's reductions under the pTDH row (5.6, P65 12; the
/// reference's `ptdh.rating_items`), each case of `rating_reduced`. The
/// scan's own rule counts its reductions alone. A rater check's writes are
/// inside that count: RatingScan, which a block writes once, and under the
/// merges the scan's hook placing a merge (MergeDueAt and MergeWork, P61
/// "Merges the chain finishes"), since each reduction's 8 or 10 records
/// count the RatingReduce and RaterBudget that a rater's reductions in a
/// block share, and a check that writes costs more RU a record (14,100
/// and its hook's reads for 2) than a reduction (50,000 for 10).
pub fn rating_items(p: &Prices) -> [Item; 3] {
    [(false, false), (true, false), (true, true)].map(|(via, live)| rating_reduced(p, via, live).item(p))
}

/// The knapsack's unit: prices in whole hundreds of RU. Past this many
/// hundreds of a step's budget (100,000,000 RU, 50 times rule version
/// 10's) `exact_part` counts the rest at its densest kind's rate, so a
/// rule set's check stays bounded in time and memory.
pub const EXACT_HUNDREDS_MAX: u64 = 1_000_000;

/// An item's price in whole hundreds of RU, at least 1. Every unit's price
/// is a whole hundred (its reads at the read price, 3,700, and its compute
/// rounded up to 100); one that weren't would count by its whole hundreds
/// below it, so more records, never fewer.
pub(crate) const fn hundreds(price: u64) -> u64 {
    max(price / 100, 1)
}

/// The kinds a knapsack over `items` needs, as (hundreds, records),
/// cheapest first: of the kinds with no more hundreds, each the one with
/// the most records, and only one with more records than every cheaper
/// kind. A kind another beats on both counts never raises the most.
pub(crate) fn kinds(items: &[Item]) -> Vec<(u64, u64)> {
    let mut all: Vec<(u64, u64)> =
        items.iter().filter(|i| i.records > 0).map(|i| (hundreds(i.price), i.records)).collect();
    all.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (h, r) in all {
        if out.last().is_none_or(|&(_, most)| r > most) {
            out.push((h, r));
        }
    }
    out
}

/// The most records any multiset of `kinds` writes within each r hundred
/// RU, r from 0 to `cap`: an exact unbounded knapsack.
pub(crate) fn knapsack(kinds: &[(u64, u64)], cap: u64) -> Vec<u64> {
    let cap = usize::try_from(cap).unwrap_or(usize::MAX);
    let mut best = vec![0u64; cap + 1];
    for r in 1..=cap {
        let mut b = best[r - 1];
        for &(h, rec) in kinds {
            let Ok(h) = usize::try_from(h) else { break };
            if h > r {
                break;
            }
            b = b.max(best[r - h] + rec);
        }
        best[r] = b;
    }
    best
}

/// At least the knapsack's most within r hundred RU: r at the densest
/// kind's records a hundred, rounded down (no multiset beats its rate).
pub(crate) fn at_densest(kinds: &[(u64, u64)], r: u64) -> u64 {
    let most = kinds.iter().map(|&(h, rec)| u128::from(r) * u128::from(rec) / u128::from(h)).max().unwrap_or(0);
    u64::try_from(most).unwrap_or(u64::MAX)
}

/// The most records a step writes in one block under its own rule (P65 3
/// and 12, P61 1.38; the reference's `ptdh.exact_part`): its first unit,
/// any of `items`, always runs and pays `cursor` beside its price; after it
/// a unit runs only while the RU used and its price stay within `budget`,
/// so any multiset of `items` whose prices fit what the first leaves can
/// follow it, in any order, with `once` (a lent-cut end carried over from
/// the block before) at most once in the block; and the step's `shared`
/// records. The rest is an exact unbounded knapsack, prices in hundreds of
/// RU, up to `EXACT_HUNDREDS_MAX` hundreds of budget; past that, its
/// densest kind's rate (`at_densest`), more records, never fewer.
pub fn exact_part(items: &[Item], budget: u64, cursor: u64, shared: u64, once: Option<Item>) -> u64 {
    let ks = kinds(items);
    let exact = budget / 100 <= EXACT_HUNDREDS_MAX;
    let best = if exact { knapsack(&ks, budget / 100) } else { Vec::new() };
    let most = |r: u64| match usize::try_from(r).ok().and_then(|r| best.get(r)) {
        Some(x) if exact => *x,
        _ => at_densest(&ks, r),
    };
    // The rest within r hundred RU, with `once` among it when it may be.
    let rest = |r: u64, may_once: bool| match once.filter(|o| may_once && o.records > 0) {
        Some(o) if r >= hundreds(o.price) => most(r).max(most(r - hundreds(o.price)) + o.records),
        _ => most(r),
    };
    let firsts = items.iter().map(|f| (*f, true)).chain(once.map(|o| (o, false)));
    let first = firsts
        .map(|(f, may_once)| {
            let left = budget.saturating_sub(f.price).saturating_sub(cursor);
            f.records + rest(left / 100, may_once)
        })
        .max()
        .unwrap_or(0);
    first + shared
}

/// The pTDH row's parts of 3.2's commit rule, each the most records its
/// step writes in one block under its own rule (P61 1.38 and 3.2, P65 8
/// and 12; the reference's `ptdh.commit_parts`):
/// the grant scan's and the settle's first unit always runs and pays the
/// step's first reads (`block_start`, 12,100 RU), and after it a unit runs
/// only while the RU used and its price stay within the budget; the rating
/// scan's first unit always runs, with no cursor of its own, then the same
/// rule (5.6). At rule version 10's budget, 2,000,000 RU: 567 for the grant
/// scan (a lapse at 3 narrow keys, 25 records at 90,700 RU, 12 at 8 keys,
/// 45 at 158,000 each, and its PtdhScan and PtdhReduce), 566 for the settle
/// (a release at 3 keys, 12 at 8, and its PtdhScan) and 400 for the rating
/// scan (40 live pTDH grants' reductions, 10 records at 50,000 RU each),
/// where the densest-unit count (`commit_parts`, `rating_scan_part`) gives
/// 596, 595 and 410.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExactParts {
    pub grant_scan: u64,
    pub settle: u64,
    pub rating_scan: u64,
}

/// `ExactParts` at the system budget `budget` and the prices `p`. A block
/// shares the grant scan's PtdhScan and PtdhReduce, 2, and the settle's
/// PtdhScan, 1; a lent-cut entry is taken, its grants walked, then ended,
/// so a block's ends are at most its takes and one end carried over from
/// the block before (a take and its end are one item, that end apart).
pub fn exact_parts(p: &Prices, budget: u64) -> ExactParts {
    let cursor = block_start().price(p);
    ExactParts {
        grant_scan: exact_part(&grant_scan_items(p), budget, cursor, 2, Some(end_entry().item(p))),
        settle: exact_part(&settle_items(p), budget, cursor, 1, None),
        rating_scan: exact_part(&rating_items(p), budget, 0, 0, None),
    }
}

#[cfg(test)]
mod tests;
