//! The AI row's prices (P61 1.17's prices, as 6529 AI's
//! docs/chain-transactions.md gives them, and 5.4): each
//! operation priced as rule version 6 prices its operations, each present
//! read at 3,700 and each absent one at 2,400, plus its compute, one figure
//! in every rule set, as row 7's and the pTDH row's opWork rows are. The
//! compute terms are [E], estimates: CAPABILITY_GRANT's figure for a record
//! and its numbers, and PROFILE_REPLACE's for one record rewritten, until
//! `cost_bench` measures each in a handler before the release that carries
//! the AI row is cut. The read prices, `sigWork` and `stateRuPerByte`
//! stand, and so do the two signature prices a SERVING_GRANT handler pays,
//! the envelope's: 90,000 for a secp256k1 recovery and 20,000 for an
//! Ed25519 signature.
//!
//! - **The envelope** of principal zero on an operation no import gate
//!   reads for: the address's Balance present, the Nonce and the
//!   Receivable absent, 8,500. A wallet that has signed before has both
//!   present; opWork prices them absent all the same, as 5.4's rows for
//!   principal zero do.
//! - **opWork** is added whole when the handler starts, and neither
//!   PROVIDER_REGISTER nor PROVIDER_UPDATE adds anything after: the
//!   handler's reads are in it.
//!   PROVIDER_REGISTER's: the envelope's; Provider absent, NumberCounter
//!   (PROVIDER) present, IdToNumber absent; its compute, 35,200 RU [E].
//!   PROVIDER_UPDATE's: the envelope's; Provider present; its compute,
//!   22,500 RU [E]. A handler that fails is charged that, `sigWork` and the
//!   envelope's new state (5.4).
//! - **Admission** takes the same opWork and adds each operation's handler
//!   state, as BALANCE_TRANSFER's does, so an admitted transaction fails in
//!   its handler only at a check 1.17 names: least `maxWork` = admission
//!   opWork + sigWork + (236 + handler state) x stateRuPerByte, 174,500 RU
//!   and 132,000 RU at 50.
//! - **SERVING_GRANT** adds its opWork as it goes (`GRANT_START` when the
//!   handler starts, the rest by the handler at the points 1.17's cost
//!   lines name): 6,000 for each listed key at the start; 90,000 at check
//!   4, the signed form's recovery; 3,700 for each listed key at check 5,
//!   its ServingKeyOwner read, priced present for a new key too; 20,000
//!   for each proof at check 7; and 3,700 for each key it retires, its
//!   ServingKey read. Admission counts each term at its most
//!   (`grant_admission`): a grant of k keys and p proofs keeps k - p keys
//!   once check 6 passes, and a record holds at most 60, so it retires at
//!   most 60 - k + p. Its handler state is at most 290 bytes a proof: a new
//!   key's ServingKey (152) and ServingKeyOwner (136) and 2 bytes of the
//!   Provider record; a key seated again writes less.

use super::{COLD_ABSENT_READ as ABSENT, COLD_PRESENT_READ as PRESENT};

/// The envelope's reads for principal zero (1.17): Balance present, the
/// Nonce and the Receivable absent, 8,500.
pub const ENVELOPE: u64 = PRESENT + 2 * ABSENT;

/// PROVIDER_REGISTER's reads, the envelope's and its own (Provider absent,
/// NumberCounter (PROVIDER) present, IdToNumber absent), 17,000; and its
/// compute [E], CAPABILITY_GRANT's, for a record and its numbers.
pub const REGISTER_READS: u64 = ENVELOPE + ABSENT + PRESENT + ABSENT;
pub const REGISTER_COMPUTE: u64 = 18_200;
/// PROVIDER_UPDATE's reads, the envelope's and its Provider present,
/// 12,200; and its compute [E], PROFILE_REPLACE's, for one record
/// rewritten.
pub const UPDATE_READS: u64 = ENVELOPE + PRESENT;
pub const UPDATE_COMPUTE: u64 = 10_300;

/// The handler state PROVIDER_REGISTER's admission adds (1.17): a Provider
/// record at its most, 337 bytes (its key, 34, a 239-byte value with a
/// 37-byte Cid, three 39-byte contacts and `keys` empty, and 64), and the
/// number's NumberToId (151), IdToNumber (151) and NumberCounter (111).
/// 750 bytes.
pub const REGISTER_STATE_BYTES: u64 = 337 + 151 + 151 + 111;
/// The handler state PROVIDER_UPDATE's admission adds (1.17): the most a
/// Provider record grows, from an 85-byte value (no document, one 8-byte
/// contact) to a 239-byte one. 154 bytes.
pub const UPDATE_STATE_BYTES: u64 = 239 - 85;

/// SERVING_GRANT's opWork when its handler starts (1.17): the envelope's
/// reads, Provider present, and 10,300 of compute, which covers hashing the
/// typed data; 22,500.
pub const GRANT_READS: u64 = ENVELOPE + PRESENT;
pub const GRANT_COMPUTE: u64 = 10_300;
pub const GRANT_START: u64 = GRANT_READS + GRANT_COMPUTE;
/// SERVING_GRANT's compute for each listed key, added at the start [E]:
/// decoding it, re-encoding it, `[8]A` and its ServingKey struct's hash.
pub const GRANT_PER_KEY: u64 = 6_000;
/// The signed form's recovery of the wallet's signature at check 4, at the
/// envelope's secp256k1 price (`work::SECP256K1_SIG_WORK`).
pub const GRANT_RECOVERY: u64 = super::SECP256K1_SIG_WORK;
/// A listed key's ServingKeyOwner read at check 5, priced present.
pub const GRANT_OWNER_READ: u64 = PRESENT;
/// The signed form's read of `RandaoMix[anchorEpoch]` at check 1, after the
/// anchor's first two tests, priced present: a read of the registration
/// tree by exact key, the named exception 6529 AI's page asks of the
/// chain (its item 12).
pub const GRANT_ANCHOR_READ: u64 = PRESENT;
/// The read of `AccountPolicy[ADDRESS account]` at check 4's first test,
/// in the signed form (`ai::signed_grant_reads_policy`), priced present
/// before the read where the row is opened to 1.29's wallet signers
/// (`ai::signed_grant_prices_policy_read`, rule version 12): free when the
/// poster is `account`, whose record step 8 has read, and counted by
/// admission for every signed grant. Unpriced at rule versions 10 and 11.
pub const GRANT_POLICY_READ: u64 = PRESENT;
/// A proof's check at check 7, at the envelope's Ed25519 price
/// (`work::ED25519_SIG_WORK`).
pub const GRANT_PROOF: u64 = super::ED25519_SIG_WORK;
/// A retired key's ServingKey read, at its write, priced present.
pub const GRANT_RETIRE_READ: u64 = PRESENT;
/// The handler state admission counts for each proof: a new key's
/// ServingKey (152 bytes) and ServingKeyOwner (136) records and its 2 bytes
/// in the Provider record. 290 bytes.
pub const GRANT_STATE_PER_PROOF: u64 = 152 + 136 + 2;

/// The AI row's opWork when its handler starts (1.17), or `None` for an
/// operation it does not add. SERVING_GRANT's handler adds the rest of
/// its own as it goes.
pub fn op_work(op_type: u16) -> Option<u64> {
    use crate::ops::code;
    Some(match op_type {
        code::PROVIDER_REGISTER => REGISTER_READS + REGISTER_COMPUTE,
        code::PROVIDER_UPDATE => UPDATE_READS + UPDATE_COMPUTE,
        code::SERVING_GRANT => GRANT_START,
        _ => return None,
    })
}

/// What SERVING_GRANT's admission adds to `GRANT_START` (1.17): every cost
/// line at its most for a body of `k` keys and `p` proofs. 6,000 and 3,700
/// a key, 23,700 a proof, the signed form's anchor read, 3,700, and
/// recovery, 90,000, and 3,700 for each of the at most 60 - k + p keys it
/// retires. With the start, the signed form's admission opWork is
/// 338,200 + 6,000k + 23,700p, and the own form's 244,500 + 6,000k +
/// 23,700p. Where the signed form's policy read is priced
/// (`prices_policy_read`, rule version 12's row), 3,700 more: 341,900 +
/// 6,000k + 23,700p.
pub fn grant_admission_extra(k: u64, p: u64, signed: bool, prices_policy_read: bool) -> u64 {
    let retired = (crate::ai_ops::MAX_GRANT_KEYS as u64 + p).saturating_sub(k);
    (GRANT_PER_KEY + GRANT_OWNER_READ) * k
        + GRANT_PROOF * p
        + if signed { GRANT_ANCHOR_READ + GRANT_RECOVERY } else { 0 }
        + if signed && prices_policy_read { GRANT_POLICY_READ } else { 0 }
        + GRANT_RETIRE_READ * retired
}

/// SERVING_GRANT's handler state at its most (1.17): 290 bytes a proof.
pub fn grant_state_bytes(p: u64) -> u64 {
    GRANT_STATE_PER_PROOF * p
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai_ops::{ProviderRegister, ProviderUpdate};
    use crate::header::SigEntry;
    use crate::ops::{code, Op};
    use crate::rules::Rules;

    /// 1.17's figures at rule version 6's read prices, which the row keeps:
    /// the envelope 8,500, the starts 35,200 and 22,500, the handler state
    /// 750 and 154 bytes, and the least `maxWork` 174,500 and 132,000 at
    /// stateRuPerByte 50, with row 9's rules (`Rules::ai_preview`) and
    /// without them (row 7's).
    #[test]
    fn the_rows_prices() {
        let r = Rules::ai_preview([0; 32]);
        let p = r.prices();
        let (read, absent) = (p.read(), p.absent());
        assert_eq!((read, absent), (3_700, 2_400));
        assert_eq!(ENVELOPE, read + 2 * absent);
        assert_eq!(REGISTER_READS, ENVELOPE + absent + read + absent);
        assert_eq!(UPDATE_READS, ENVELOPE + read);
        let (reg, upd, grant) = (code::PROVIDER_REGISTER, code::PROVIDER_UPDATE, code::SERVING_GRANT);
        assert_eq!((op_work(reg), op_work(upd), op_work(grant)), (Some(35_200), Some(22_500), Some(22_500)));
        assert_eq!((REGISTER_STATE_BYTES, UPDATE_STATE_BYTES), (750, 154));
        assert_eq!(GRANT_READS, ENVELOPE + read);
        assert_eq!((super::super::COLD_PRESENT_READ, super::super::COLD_ABSENT_READ), (read, absent));
        assert_eq!((GRANT_OWNER_READ, GRANT_RETIRE_READ, GRANT_ANCHOR_READ), (read, read, read));
        assert_eq!((ENVELOPE, REGISTER_READS, UPDATE_READS, GRANT_READS), (8_500, 17_000, 12_200, 12_200));
        // The same in every table, rule set L's included (5.4).
        for c in [reg, upd, grant] {
            assert_eq!(super::super::base_op_work_in(c, &r), op_work(c), "0x{c:04X}");
            assert_eq!(super::super::base_op_work_in(c, &Rules::with_later_ops([0; 32])), op_work(c), "0x{c:04X}");
        }
        assert_eq!(r.state_ru_per_byte, 50);
        let sig = SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] };
        let register = Op::ProviderRegister(ProviderRegister::default());
        let update = Op::ProviderUpdate(ProviderUpdate::default());
        for rules in [r.clone(), Rules::row7_preview([0; 32])] {
            let bound = |op: &Op| super::super::admission_bound(op, std::slice::from_ref(&sig), &rules, false);
            assert_eq!(super::super::admission_op_work(&register, &rules), Some(35_200));
            assert_eq!(super::super::admission_op_work(&update, &rules), Some(22_500));
            assert_eq!((bound(&register), bound(&update)), (Some(174_500), Some(132_000)));
        }
    }

    /// 6529 AI's 8,500 envelope sits inside each operation's fixed opWork,
    /// from this module's own constants, as the page gives them:
    /// PROVIDER_REGISTER 35,200, PROVIDER_UPDATE 22,500 and SERVING_GRANT's
    /// start 22,500, with no entry-0 term and no IdentityImport read. Rule
    /// version 6's shared envelope for principal zero (`V6Signer::Zero`,
    /// 12,200) counts IdentityImport: priced through it, each would be
    /// 3,700 higher, and every vector off. Every rule set that runs the
    /// row, one that opens the three to 1.29's wallet signers included,
    /// prices them so, when the handler starts and at admission.
    #[test]
    fn the_rows_envelope_is_the_pages_not_the_shared_model() {
        let r = Rules::ai_preview([0; 32]);
        let (read, absent) = (r.prices().read(), r.prices().absent());
        let shared = super::super::V6Signer::Zero.envelope(read, absent);
        assert_eq!((ENVELOPE, shared, shared - ENVELOPE), (8_500, 12_200, read));
        let mut lifted = r.clone();
        let mut d = crate::versions::Definition::of(&lifted);
        d.wallet_signer_ops.extend(crate::ai::OPS);
        lifted.define(&d);
        let own = [
            (code::PROVIDER_REGISTER, 35_200, absent + read + absent + REGISTER_COMPUTE),
            (code::PROVIDER_UPDATE, 22_500, read + UPDATE_COMPUTE),
            (code::SERVING_GRANT, 22_500, read + GRANT_COMPUTE),
        ];
        for (c, fixed, rest) in own {
            assert_eq!(op_work(c), Some(fixed), "0x{c:04X}");
            assert_eq!(fixed, ENVELOPE + rest, "0x{c:04X}: the page's envelope and the operation's own");
            assert_ne!(fixed, shared + rest, "0x{c:04X}: not the shared model's");
            for rules in [&r, &lifted, &Rules::with_later_ops([0; 32])] {
                assert_eq!(super::super::base_op_work_in(c, rules), Some(fixed), "0x{c:04X}");
            }
        }
        let start = |op: &Op| super::super::admission_op_work(op, &r);
        assert_eq!(start(&Op::ProviderRegister(ProviderRegister::default())), Some(35_200));
        assert_eq!(start(&Op::ProviderUpdate(ProviderUpdate::default())), Some(22_500));
        let own_form = Op::ServingGrant(crate::ai_ops::ServingGrant::Own(Default::default()));
        assert_eq!(start(&own_form), Some(22_500 + grant_admission_extra(0, 0, false, false)));
    }

    /// SERVING_GRANT's admission (1.17): 338,200 + 6,000 a key + 23,700 a
    /// proof in the signed form, the anchor's read and the recovery,
    /// 93,700, less in the own form, and 290 bytes of state a proof; the
    /// least `maxWork` of the page's worked grants: two new keys
    /// signed, 528,400; the largest signed grant, 60 keys and 24 proofs,
    /// with an admission opWork of 1,267,000, 1,716,800; the largest own
    /// form, 1,623,100. The row's rule set reads the signed form's policy
    /// without charge at rule versions 10-11, so none of these move; opened
    /// to 1.29's wallet signers, as rule version 12 opens it, the read is
    /// priced and the signed form's constant is 341,900.
    #[test]
    fn a_grants_admission() {
        use crate::ai_ops::{ServingGrant, ServingGrantOwn, ServingGrantPost};
        let r = Rules::ai_preview([0; 32]);
        let sig = SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] };
        let post = |k: usize, p: usize| {
            let b = ServingGrantPost { keys: vec![[0; 32]; k], key_proofs: vec![vec![0; 64]; p], ..Default::default() };
            Op::ServingGrant(ServingGrant::Post(b))
        };
        let own = |k: usize, p: usize| {
            let b = ServingGrantOwn { keys: vec![[0; 32]; k], key_proofs: vec![vec![0; 64]; p], ..Default::default() };
            Op::ServingGrant(ServingGrant::Own(b))
        };
        let work = |op: &Op| super::super::admission_op_work(op, &r).unwrap();
        let bound = |op: &Op| super::super::admission_bound(op, std::slice::from_ref(&sig), &r, false).unwrap();
        for (k, p) in [(0, 0), (2, 2), (60, 24), (36, 0)] {
            let extra = 6_000 * k as u64 + 23_700 * p as u64;
            assert_eq!(work(&post(k, p)), 338_200 + extra, "{k} keys, {p} proofs");
            assert_eq!(work(&own(k, p)), 244_500 + extra, "{k} keys, {p} proofs");
        }
        assert_eq!(work(&post(60, 24)), 1_267_000);
        assert_eq!((bound(&post(2, 2)), bound(&post(60, 24)), bound(&own(60, 24))), (528_400, 1_716_800, 1_623_100));
        // The row reads the signed form's policy unpriced; opened to 1.29's
        // wallet signers, as rule version 12 opens it, the read is priced.
        let mut opened = r.clone();
        let mut d = crate::versions::Definition::of(&opened);
        d.wallet_signer_ops.extend(crate::ai::OPS);
        opened.define(&d);
        assert!(crate::ai::signed_grant_reads_policy(&r) && !crate::ai::signed_grant_prices_policy_read(&r));
        assert!(crate::ai::signed_grant_reads_policy(&opened) && crate::ai::signed_grant_prices_policy_read(&opened));
        assert_eq!(super::super::admission_op_work(&post(0, 0), &opened), Some(341_900));
        assert_eq!(super::super::admission_op_work(&own(0, 0), &opened), Some(244_500));
        let opened_bound = super::super::admission_bound(&post(2, 2), std::slice::from_ref(&sig), &opened, false);
        assert_eq!(opened_bound, Some(532_100), "two new keys signed, opened: 528,400 and the read");
        assert_eq!(grant_state_bytes(24), 6_960);
    }
}
