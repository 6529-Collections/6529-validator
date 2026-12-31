//! The model list's prices (6529 AI's part A, docs/chain-transactions-a.md
//! at draft A, the entries' Cost lines, and 5.4): each operation priced as
//! rule version 6 prices its operations, each read at 3,700 present, plus
//! PROFILE_REPLACE's compute, one figure in every rule set, as the AI
//! row's are (`work::ai`). The compute is [E], an estimate, until
//! `cost_bench` measures each handler before the release that carries the
//! list is cut.
//!
//! - **The envelope** of principal zero is the AI row's, 8,500: the
//!   address's Balance present, the Nonce and the Receivable absent.
//! - **MODEL_REGISTER**'s opWork, 33,600, is added whole when the handler
//!   starts: the envelope's, ModelEntry, IdToNumber, the base entry and
//!   NumberCounter each priced present, whatever the state holds, and
//!   10,300 of compute. Rule version 12 takes no AuditRef (step 6's check
//!   15), so no ProofKind read is priced: those come with 6529 AI's
//!   proved-class row.
//! - **MODEL_WITHDRAW**'s, 22,500: the envelope's, ModelEntry present and
//!   the compute.
//! - **Step 9's bound** is the plain one, 5.4's: admission opWork, sigWork
//!   and the envelope's 236 bytes, 135,400 and 124,300 RU. Neither queues
//!   an item, so neither adds its handler's state there. A MODEL_REGISTER
//!   signed at the plain bound can run out in its handler and pay all of
//!   its `maxWork`; the least `maxWork` that can't run out
//!   (`least_max_work`) adds the handler's worst new state, 768 bytes,
//!   173,800 RU. Clients sign at least that.
//!
//! An enabled panel charges one additional present read for the
//! pinned panel kind, 3,700 RU. Like the four reads above, this estimate
//! applies once even on paid refusal. The largest successful reference
//! adds 141 bytes, raising the signing allowance for records to 909 bytes.

use super::COLD_PRESENT_READ as PRESENT;
use crate::header::SigEntry;
use crate::ops::{code, Op};
use crate::rules::Rules;

/// The envelope's reads for principal zero, the AI row's (`work::ai`).
pub const ENVELOPE: u64 = super::ai::ENVELOPE;
/// PROVIDER_UPDATE's compute [E], PROFILE_REPLACE's, for one record
/// written: each of the list's two operations writes one record and, on a
/// first registration, its number.
pub const COMPUTE: u64 = 10_300;
/// MODEL_REGISTER's reads, each priced present: ModelEntry, IdToNumber,
/// the base entry and NumberCounter (MODEL), 14,800.
pub const REGISTER_READS: u64 = 4 * PRESENT;
/// MODEL_REGISTER's opWork when its handler starts: 33,600.
pub const REGISTER_START: u64 = ENVELOPE + REGISTER_READS + COMPUTE;
/// MODEL_WITHDRAW's opWork when its handler starts: the envelope's,
/// ModelEntry present, and the compute, 22,500.
pub const WITHDRAW_START: u64 = ENVELOPE + PRESENT + COMPUTE;

/// A ModelEntry at its largest valid size without an AuditRef: its key (34
/// bytes), a 257-byte value with a 37-byte `filesCid` and the 36-byte raw
/// `manifestCid`, and 64. 355 bytes, whatever the body's Cids.
pub const ENTRY_MOST_BYTES: u64 = 355;
/// The MODEL number's three records on a first registration: NumberToId
/// (151), IdToNumber (151) and NumberCounter (111).
pub const NUMBER_BYTES: u64 = 151 + 151 + 111;
/// MODEL_REGISTER's worst new state: an entry at its largest valid size
/// and the number's three records, 768 bytes.
pub const REGISTER_WORST_STATE: u64 = ENTRY_MOST_BYTES + NUMBER_BYTES;

/// Four digests, scheme, context, modes, list length and one active kind.
/// The list of references already has a length in the ordinary entry.
pub const PANEL_REFERENCE_BYTES: u64 = 4 * 32 + 2 + 4 + 1 + 4 + 2;

/// The list's opWork when its handler starts, or `None` for an operation
/// it does not add. It is all either adds.
pub fn op_work(op_type: u16) -> Option<u64> {
    Some(match op_type {
        code::MODEL_REGISTER => REGISTER_START,
        code::MODEL_WITHDRAW => WITHDRAW_START,
        _ => return None,
    })
}

/// The least `maxWork` that can't run out for a wallet with no policy
/// (part A's Cost lines): step 9's bound (`work::admission_bound`, the
/// plain one) and the handler's worst new state at `stateRuPerByte`. A
/// wallet with a policy needs step 9's policy read on top (1.29,
/// `wallet_rules::WALLET_POLICY_READ_MAX` at most). MODEL_WITHDRAW writes
/// no new state, so its least is its bound. `None` for another operation,
/// or one the rule set doesn't price.
pub fn least_max_work(op: &Op, sigs: &[SigEntry], rules: &Rules) -> Option<u64> {
    let bound = super::admission_bound(op, sigs, rules, false)?;
    let worst = match op {
        Op::ModelRegister(o) if crate::actions::model_panel::enabled(o, rules) => {
            REGISTER_WORST_STATE + PANEL_REFERENCE_BYTES
        }
        Op::ModelRegister(_) => REGISTER_WORST_STATE,
        Op::ModelWithdraw(_) => 0,
        _ => return None,
    };
    Some(bound.saturating_add(worst.saturating_mul(u64::from(rules.state_ru_per_byte))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai_models::ModelWithdraw;

    fn sig() -> SigEntry {
        SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }
    }

    /// Part A's figures at rule version 6's read prices, which the list
    /// keeps: the starts 33,600 and 22,500, step 9's bounds 135,400 and
    /// 124,300, the worst state 768 bytes and the least `maxWork` 173,800
    /// and 124,300 RU at stateRuPerByte 50, in every table.
    #[test]
    fn the_lists_prices() {
        let r = Rules::ai_models_preview([0; 32]);
        assert_eq!((r.prices().read(), r.state_ru_per_byte), (3_700, 50));
        assert_eq!((ENVELOPE, REGISTER_READS, REGISTER_START, WITHDRAW_START), (8_500, 14_800, 33_600, 22_500));
        let (reg, wd) = (code::MODEL_REGISTER, code::MODEL_WITHDRAW);
        for rules in [r.clone(), Rules::with_later_ops([0; 32]), Rules::row7_preview([0; 32])] {
            assert_eq!(super::super::base_op_work_in(reg, &rules), Some(33_600));
            assert_eq!(super::super::base_op_work_in(wd, &rules), Some(22_500));
        }
        let register = Op::ModelRegister(Box::default());
        let withdraw = Op::ModelWithdraw(ModelWithdraw::default());
        let bound = |op: &Op| super::super::admission_bound(op, &[sig()], &r, false);
        assert_eq!((bound(&register), bound(&withdraw)), (Some(135_400), Some(124_300)));
        assert_eq!(REGISTER_WORST_STATE, 768);
        assert_eq!(least_max_work(&register, &[sig()], &r), Some(173_800));
        assert_eq!(least_max_work(&withdraw, &[sig()], &r), Some(124_300));
        assert_eq!(least_max_work(&Op::IdentityKeep, &[sig()], &r), None);
    }
}
