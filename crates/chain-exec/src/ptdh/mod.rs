//! Proxy TDH, the pTDH row (P65 at the reference draft A):
//! an identity grants part of its TDH to another identity or a wallet, to
//! vote in wave decisions and to give REP, NIC or wave REP in its name.
//!
//! Every rule here sits behind the row's flag (`Rules::ptdh`), so a rule
//! set without the row reads and writes nothing of pTDH.
//!
//! - This module: the constants every pTDH file shares, the one holder
//!   writer (`put_holder`), and step 9's gate (0x2811).
//! - PTDH_GRANT, PTDH_REVOKE and PTDH_END_SET are `handlers::ptdh`, over the
//!   narrow-key walk (`narrow`), each charging a record once (`once`).
//! - The daily work (P65 section 8): the grant scan (`scan`), the grant
//!   settle (`settle`), and the one bookkeeping path every grant change
//!   takes (`book`).
//! - What the rest of the chain reads of pTDH (P65 sections 3, 5, 6 and 9):
//!   a voter's credit (`credit`), P69's signer-change record as pTDH reads
//!   it (`signer`), PTDH_RATE (`rate`), the grantor's own ratings and the
//!   rating scan's `used` (`own`), and the receiving mask (`mask`).
//! - The records are `typed::Ptdh*` (P65 section 3), their keys
//!   `chain_state::keys::ptdh_*`.
//! - The bodies and their step-6 rules are chain-tx's (`chain_tx::ptdh_ops`),
//!   the row's definition and entry `chain_tx::ptdh`.

use chain_state::keys;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::B32;
use chain_tx::ops::{Op, TARGET_WAVE};
use chain_tx::rules::Rules;

use crate::error::{ExecError, Fail};
use crate::typed::{self, PtdhHolder};

pub use chain_tx::ptdh_ops::{grantee as holder, key, scope, Families, GrantScope};

pub mod book;
pub mod credit;
pub mod end;
pub mod mask;
pub mod narrow;
pub mod once;
pub mod own;
pub mod r2;
pub mod rate;
pub mod scan;
pub mod settle;
pub mod signer;

#[cfg(test)]
pub(crate) mod fixture;
#[cfg(test)]
mod flows;
#[cfg(test)]
pub(crate) mod testkit;
#[cfg(test)]
mod vectors;

/// A grant's `status` (section 3).
pub mod status {
    /// Live in its grantor's `out`, not yet in anyone's `in`.
    pub const PENDING: u8 = 1;
    /// Live in both; for a ratings-only grant, live in the budget totals.
    pub const ACTIVE: u8 = 2;
    /// `amount` 0, waiting for `held` to settle before it leaves state.
    pub const ENDED: u8 = 3;
}

/// The day lists (`PtdhList`, section 3).
pub mod list {
    /// By `endDay`: the grant scan's phase 1 lapses them.
    pub const LAPSE: u8 = 1;
    /// By `settleDay`: the grant settle walks them.
    pub const SETTLE: u8 = 2;
}

/// `PtdhScan.phase` (section 3, "Fixed values").
pub mod phase {
    pub const NONE: u8 = 0;
    pub const LAPSES: u8 = 1;
    pub const GRANTORS: u8 = 2;
    pub const LENT_CUTS: u8 = 3;
}

/// `PtdhScan.lent_next` when no lent-cut entry is taken (section 8, phase
/// 3). Never clamped, so a removal from a grantor's list can't make it look
/// like a cursor.
pub const LENT_NEXT_NONE: u32 = u32::MAX;

/// `PtdhScan.group_tail` when no group queue tail is recorded (section 8,
/// phase 3's wait): at activation, and again once phase 3 starts.
pub const GROUP_TAIL_NONE: u32 = u32::MAX;

/// The factor P69 5.7 reads as full weight, in basis points.
pub const FULL_FACTOR: u32 = 10_000;

/// Writes a holder's summary, or deletes it once every field but
/// `checkedDay` is 0 (section 3, "Deletion"): the one way every pTDH path
/// stores a PtdhHolder.
pub fn put_holder(s: &mut dyn StateWrite, kind: u8, id: &B32, h: &PtdhHolder) -> Result<(), ExecError> {
    let k = keys::ptdh_holder(kind, id);
    match h.is_empty() {
        true => typed::put(s, &k, &PtdhHolder::default()),
        false => typed::put(s, &k, h),
    }
}

/// Whether `op` carries votes or wave REP, so needs the waves row in force
/// and its import completed (section 1): a PTDH_GRANT whose scope counts in
/// the decision family or the wave REP family, or a PTDH_RATE of a wave.
pub fn needs_waves(op: &Op) -> bool {
    match op {
        Op::PtdhGrant(o) => {
            let f = o.scope.families();
            f.decisions || f.wave_rep
        }
        Op::PtdhRate(o) => o.rating.target_kind == TARGET_WAVE,
        _ => false,
    }
}

/// Step 9's 0x2811 PTDH_VOTES_NOT_OPEN (sections 1 and 10): an operation
/// that `needs_waves` while the waves row is not in force or its import
/// has not completed, detail 0, inadmissible and free, as 0x2507 is for the
/// waves row's own. It sits right after 0x2507 under the waves row, and
/// right after 0x210D without it; no pTDH operation fails 0x2507, so one
/// place serves both. One read of WavesImport, made only for an operation
/// that needs waves under a rule set with them.
pub fn gate<V: StateView + ?Sized>(view: &V, rules: &Rules, op: &Op) -> Result<(), Fail> {
    // A rule set without maxGranteesPerTx (every rule version before the
    // pTDH row, 1 to 8 now) gates nothing and reads nothing: admission
    // there is as it was.
    if !rules.ptdh() || !needs_waves(op) {
        return Ok(());
    }
    if rules.waves() && crate::waves::import_completed(view)? {
        return Ok(());
    }
    Err(Fail::Rule(Reject::new(codes::PTDH_VOTES_NOT_OPEN)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::keys;
    use chain_state::State;
    use chain_tx::ops::{RatingSet, TARGET_PRINCIPAL};
    use chain_tx::ptdh_ops as po;

    use crate::typed::{self, WavesImport};

    fn grant(flags: u8, waves: Vec<[u8; 32]>) -> Op {
        Op::PtdhGrant(Box::new(po::PtdhGrant {
            scope: GrantScope { flags, waves, ..GrantScope::default() },
            end_day: 0,
            grantees: vec![po::PtdhGrantee { kind: 1, id: [9; 32] }],
            amounts: vec![1],
        }))
    }

    fn rate(target_kind: u8) -> Op {
        Op::PtdhRate(po::PtdhRate {
            rating: RatingSet {
                matter: 1,
                target_kind,
                target: [3; 32],
                category: [0; 32],
                category_name: String::new(),
                value: 1,
                prior_version: 0,
            },
            grant_id: [4; 32],
        })
    }

    /// Section 3's deletion rule: a summary goes once every field but
    /// `checkedDay` is 0.
    #[test]
    fn a_holder_with_only_its_day_mark_is_deleted() {
        let mut s = State::new();
        let k = keys::ptdh_holder(holder::PRINCIPAL, &[1; 32]);
        let h = PtdhHolder { out_u: 1, checked_day: 3, ..PtdhHolder::default() };
        put_holder(&mut s, holder::PRINCIPAL, &[1; 32], &h).unwrap();
        assert_eq!(typed::get::<PtdhHolder, _>(&s, &k).unwrap(), h);
        put_holder(&mut s, holder::PRINCIPAL, &[1; 32], &PtdhHolder { out_u: 0, ..h }).unwrap();
        assert!(!chain_state::records::exists(&s, &k).unwrap());
    }

    /// P65's `ptdhTiming` item: a decision grant refused (0x2811) before the
    /// waves import completes, and a REP grant allowed; a wave REP grant and
    /// a wave rating wait too, and an identity rating does not.
    #[test]
    fn the_gate_holds_votes_and_wave_rep_until_the_waves_import_completes() {
        let rules = Rules::ptdh_preview([1; 32]);
        let closed = Err(Fail::Rule(Reject::new(codes::PTDH_VOTES_NOT_OPEN)));
        let wait = [grant(scope::DECISIONS, vec![]), grant(0, vec![[5; 32]]), grant(scope::WAVE_REP, vec![])];
        let wait = [&wait[..], &[grant(scope::UNLIMITED, vec![]), rate(TARGET_WAVE)][..]].concat();
        let open = [
            grant(scope::REP, vec![]),
            grant(scope::NIC | scope::REP, vec![]),
            rate(TARGET_PRINCIPAL),
            Op::PtdhRevoke(po::PtdhRevoke { grant_ids: vec![[1; 32]] }),
            Op::PtdhEndSet(po::PtdhEndSet { grant_id: [1; 32], end_day: 0 }),
        ];
        let mut s = State::new();
        let wi = WavesImport { file_hash: [2; 32], count: 2, next: 0, start_ms: 1, done_height: 0 };
        for stage in ["no file", "running", "completed"] {
            match stage {
                "running" => typed::put(&mut s, &keys::waves_import(), &WavesImport { next: 1, ..wi.clone() }).unwrap(),
                "completed" => {
                    typed::put(&mut s, &keys::waves_import(), &WavesImport { next: 2, ..wi.clone() }).unwrap()
                }
                _ => {}
            }
            for op in &wait {
                let want = if stage == "completed" { Ok(()) } else { closed.clone() };
                assert_eq!(gate(&s, &rules, op), want, "{stage}: {op:?}");
            }
            for op in &open {
                assert_eq!(gate(&s, &rules, op), Ok(()), "{stage}: {op:?}");
            }
        }
        // Without the pTDH row nothing is gated. (This crate's table puts
        // the pTDH row after the waves row, so a rule set with the first
        // and not the second does not arise here.)
        assert_eq!(gate(&s, &Rules::row7_preview([1; 32]), &wait[0]), Ok(()));
    }
}
