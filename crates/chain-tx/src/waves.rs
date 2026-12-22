//! Rule version 7's waves, groups and decisions (P61 1.15 and 1.16 on
//! the reference and the reference): what
//! the waves family puts in a rule version's definition (`open`), and the
//! params rule version 7's entry carries (`ENTRY`, `entry_params`). The
//! first chain's table (`versions::FIRST_CHAIN`) calls `open` from row 7's
//! `define` and takes `params::KEYS_ROW7` as the row's `keys_added`;
//! `preview_definition` and `Rules::row7_preview` give the tests row 7.
//!
//! - **Operations** (1.15's table), each at opVersion 1: GROUP_CREATE,
//!   GROUP_REPLACE, ROLE_GRANT, ROLE_REVOKE, WAVE_CREATE,
//!   WAVE_POLICY_REPLACE, WAVE_CLOSE, MODERATION_DECIDE (1.15), and
//!   WAVE_PAUSE_SET, WAVE_PAUSE_REMOVE, DECISION_OPEN, SUBMISSION_CREATE,
//!   SUBMISSION_WITHDRAW, VOTE_SET, POLL_CREATE, POLL_BALLOT_SET,
//!   SETTLEMENT_REQUEST, VOTE_RELEASE, DECISION_CREATE, DECISION_ARCHIVE
//!   (1.16). RATING_SET stays at opVersion 1; `Rules::waves` opens its
//!   wave target.
//! - **Signers**: every operation but VOTE_SET and POLL_BALLOT_SET is
//!   wallet-only (0x020D at step 5 for a session key); a grant may list
//!   VOTE_SET and POLL_BALLOT_SET beside PROFILE_REPLACE and RATING_SET,
//!   with its FEE budget alone.
//! - **Header row 2**: principal zero also for SETTLEMENT_REQUEST and
//!   VOTE_RELEASE, which read nothing of their sender.
//! - **Prices**: the definition keeps the price table it inherits until
//!   the prices lane's rule version 6 table (W1) lands; W2 is W1 and 1.16's
//!   rows (P61 5.4, "Rule version 7's prices").
//! - **Transfers**: row 7 also narrows BALANCE_TRANSFER's recipient kinds
//!   to ADDRESS alone (P61 1.15, 6.3; `versions::rule_version_7`), so no
//!   transfer goes into an identity from rule version 7.
//! - `minTxRuleVersion` stays 1: row 7 widens its lists and narrows the
//!   recipient kinds, and neither changes what an admitted operation does
//!   (tests/rule_versions.rs's table rules). It does change who pays an
//!   identity's fee: a wallet when the identity's own balance is short
//!   (chain-exec's `fees::wallet_payer`).

use crate::ops::code;
use crate::params::{key_type, Param, KEYS_ROW7, WAVES_IMPORT_FILE_HASH};
use crate::versions::Definition;

/// 1.15's operations (lane A's half), in the order `open` adds them.
pub const OPS_WAVES: [u16; 8] = [
    code::GROUP_CREATE,
    code::GROUP_REPLACE,
    code::ROLE_GRANT,
    code::ROLE_REVOKE,
    code::WAVE_CREATE,
    code::WAVE_POLICY_REPLACE,
    code::WAVE_CLOSE,
    code::MODERATION_DECIDE,
];

/// 1.16's operations (lane B's half), in the order `open` adds them.
pub const OPS_DECISIONS: [u16; 12] = [
    code::WAVE_PAUSE_SET,
    code::WAVE_PAUSE_REMOVE,
    code::DECISION_OPEN,
    code::SUBMISSION_CREATE,
    code::SUBMISSION_WITHDRAW,
    code::VOTE_SET,
    code::POLL_CREATE,
    code::POLL_BALLOT_SET,
    code::SETTLEMENT_REQUEST,
    code::VOTE_RELEASE,
    code::DECISION_CREATE,
    code::DECISION_ARCHIVE,
];

/// The operations a session key may sign under rule version 7 beyond rule
/// version 6's grant codes (1.15): its grant lists them, with a FEE budget.
pub const GRANT_OPS: [u16; 2] = [code::VOTE_SET, code::POLL_BALLOT_SET];

/// The operations an address account may send with principal zero (1.16).
pub const PRINCIPAL_ZERO_OPS: [u16; 2] = [code::SETTLEMENT_REQUEST, code::VOTE_RELEASE];

/// Every operation rule version 7 adds, 1.15's then 1.16's.
pub fn ops() -> impl Iterator<Item = u16> {
    OPS_WAVES.into_iter().chain(OPS_DECISIONS)
}

/// Puts rule version 7's waves and decisions into `d` (1.15, 1.16), over
/// the definition before it (rule version 6's). Adding them twice changes
/// nothing.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    for c in ops() {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        if !GRANT_OPS.contains(&c) {
            add(&mut d.wallet_only_ops, c);
        }
    }
    for c in GRANT_OPS {
        add(&mut d.grant_ops, c);
    }
    for c in PRINCIPAL_ZERO_OPS {
        add(&mut d.principal_zero_ops, c);
    }
}

/// Rule version 7's entry values (P61 3.2's [7] column, the reference's
/// `ROW7_KEYS`), keys ascending: importRecordsPerBlock, rule version 6's
/// key, at 7,600 for both imports (3.2's commit rule), and `KEYS_ROW7`.
pub const ENTRY: [(u16, u128); 10] = [
    (0x061D, 7_600),             // importRecordsPerBlock
    (0x0660, 0),                 // wavesImportFileHash: zero but in the data cut's entry
    (0x0661, 64),                // maxDecisionsPerWave
    (0x0662, 255),               // maxEntriesPerAuthor: 6529.io's unset limit (P61 3.2)
    (0x0663, 3_600_000),         // minGapMs
    (0x0664, 6_307_200_000_000), // maxGapMs: 200 years (P61 3.2)
    (0x0665, 2_592_000_000),     // maxTimeLockMs
    (0x0666, 16),                // maxLivePauses
    (0x0667, 1_024),             // maxActiveEntries
    (0x0668, 256),               // maxVotesPerVoter
];

/// Rule version 7's entry params (3.3), each at its key's CE width.
/// `waves_file_hash` is the data cut's Waves v1 file hash, zero in the code
/// cut and in every test entry (1.15).
pub fn entry_params(waves_file_hash: [u8; 32]) -> Vec<Param> {
    debug_assert!(ENTRY.iter().skip(1).map(|(k, _)| *k).eq(KEYS_ROW7));
    ENTRY
        .iter()
        .map(|&(k, v)| {
            if k == WAVES_IMPORT_FILE_HASH {
                return (k, waves_file_hash.to_vec());
            }
            let w = key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect()
}

/// Rule version 7's definition, the table's row 7 (`Rules::row7_preview`).
/// Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn preview_definition() -> &'static Definition {
    crate::versions::definition(7).expect("the table's row 7")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{hex, keccak256};
    use crate::rules::Rules;

    #[test]
    fn open_gives_row_7s_definition() {
        let row6 = crate::versions::definition(6).expect("the table's row 6");
        let d = preview_definition();
        for c in ops() {
            assert!(d.runs(c, 1) && !row6.runs(c, 1), "0x{c:04X}");
            assert_eq!(d.wallet_only_ops.contains(&c), !GRANT_OPS.contains(&c), "0x{c:04X}");
        }
        assert_eq!(d.ops.len(), row6.ops.len() + 20);
        // Row 6's stay open, and RATING_SET at opVersion 1.
        assert!(row6.ops.iter().all(|o| d.ops.contains(o)) && d.runs(code::RATING_SET, 1));
        assert_eq!(
            d.grant_ops,
            [code::PROFILE_REPLACE, code::RATING_SET, code::VOTE_SET, code::POLL_BALLOT_SET],
            "1.15's grant codes"
        );
        for c in PRINCIPAL_ZERO_OPS {
            assert!(d.principal_zero_ops.contains(&c) && !d.principal_zero_only_ops.contains(&c), "0x{c:04X}");
        }
        assert_eq!(d.principal_zero_only_ops, row6.principal_zero_only_ops);
        // A transfer's recipient is an ADDRESS alone (P61 1.15, 6.3).
        assert_eq!(d.transfer_recipient_kinds, [crate::ops::RECIPIENT_ADDRESS]);
        // Nothing else moves: no co-signer, the same keys, fees and grant
        // rules, the same prices until W2.
        let back = Definition {
            ops: row6.ops.clone(),
            wallet_only_ops: row6.wallet_only_ops.clone(),
            grant_ops: row6.grant_ops.clone(),
            principal_zero_ops: row6.principal_zero_ops.clone(),
            transfer_recipient_kinds: row6.transfer_recipient_kinds.clone(),
            ..d.clone()
        };
        assert_eq!(&back, row6);
        // Not in rule version 7: the private-group block and DISCUSS.
        assert!(!d.ops.iter().any(|(t, _)| (0x0510..=0x051F).contains(t) || *t == code::DISCUSS));
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(&again, d, "a second open changes nothing");
    }

    /// Row 7's definition as the preview gives it. It moves with row 6's
    /// until both rows are in the table and shipped; then the table's
    /// digest test (tests/rule_versions.rs) pins row 7's.
    #[test]
    fn the_row_7_preview_is_pinned() {
        const ROW7: &str = "0x288b1761f6d03a6c2bd42670cc5caa06c58364f7bb6dd324335c46f4675de96b";
        assert_eq!(hex(&preview_definition().digest()), ROW7);
    }

    #[test]
    fn the_entry_sets_every_key_row_7_registers() {
        let p = entry_params([0; 32]);
        assert_eq!(p.iter().skip(1).map(|(k, _)| *k).collect::<Vec<_>>(), KEYS_ROW7);
        let r = Rules::row7_preview([1; 32]);
        for (k, v) in &p {
            assert_eq!(r.param(*k).as_ref(), Some(v), "0x{k:04X}");
        }
        assert_eq!(entry_params([9; 32])[1], (0x0660, vec![9; 32]));
        assert_eq!(
            (r.import_records_per_block, r.max_decisions_per_wave, r.max_votes_per_voter, r.max_live_pauses),
            (7_600, 64, 256, 16)
        );
        assert_eq!((r.max_entries_per_author, r.max_gap_ms), (255, 6_307_200_000_000), "P61 3.2's [7] column");
        assert!(r.waves() && r.native_membership() && r.identities() && r.import_gate());
        assert_eq!(r.version, 7);
        assert_eq!(r.faults_test_only(), Vec::<String>::new());
        for k in crate::params::KEYS_ROW7 {
            assert!(r.registered().contains(&k), "0x{k:04X}");
        }
    }

    /// The reference's `rv7Entry` (vectors-waves.json in
    /// the reference draft A): row 7's entry params for a test file
    /// hash, their RuleParams bytes and paramsHash.
    #[test]
    fn the_reference_entry() {
        let file = keccak256(b"waves file");
        let p = entry_params(file);
        let keys: Vec<u16> = p.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, [1565, 1632, 1633, 1634, 1635, 1636, 1637, 1638, 1639, 1640]);
        let want: [&str; 10] = [
            "0x00001db0",
            "0x25638f6d8b87615baa1f482f73cde9572ea128620e82d08ef03c7af3fa73dda6",
            "0x0040",
            "0xff",
            "0x000000000036ee80",
            "0x000005bc826a6000",
            "0x000000009a7ec800",
            "0x0010",
            "0x0400",
            "0x0100",
        ];
        for ((k, v), w) in p.iter().zip(want) {
            assert_eq!(hex(v), w, "0x{k:04X}");
        }
        assert_eq!(
            hex(&crate::params::encode_params(&p)),
            "0x411000010000000a061d0000000400001db006600000002025638f6d8b87615baa1f482f73cde9572ea128620e82d08ef03c7af3fa73dda60661000000020040066200000001ff066300000008000000000036ee80066400000008000005bc826a6000066500000008000000009a7ec800066600000002001006670000000204000668000000020100"
        );
        assert_eq!(
            hex(&crate::params::params_hash(&p)),
            "0xe0dca5b51f311ad40a1eb498ccbbc85b5bd2aeced295635760eb01346882679a"
        );
    }

    /// P61 5.4's "Rule version 7's prices" (the reference
    /// draft B; INTERFACES-decisions 10.2 and 10.5): every row's opWork,
    /// and 1.15's admission column with the membership tests at 1.15's
    /// worst, 68, 69 and 70 reads (vector `membershipWorst`; 5.4's block
    /// counts the same from the reference).
    #[test]
    fn the_w2_figures() {
        use crate::ops::Op;
        use crate::wave_ops as wo;
        use crate::work::{admission_op_work, base_op_work_in};
        let r = Rules::row7_preview([1; 32]);
        let rows: [(u16, u64); 20] = [
            (code::GROUP_CREATE, 45_700),
            (code::GROUP_REPLACE, 53_100),
            (code::ROLE_GRANT, 50_800),
            (code::ROLE_REVOKE, 48_800),
            (code::WAVE_CREATE, 53_800),
            (code::WAVE_POLICY_REPLACE, 57_100),
            (code::WAVE_CLOSE, 40_400),
            (code::MODERATION_DECIDE, 41_400),
            (code::WAVE_PAUSE_SET, 49_800),
            (code::WAVE_PAUSE_REMOVE, 47_800),
            (code::DECISION_OPEN, 48_100),
            (code::SUBMISSION_CREATE, 62_900),
            (code::SUBMISSION_WITHDRAW, 58_200),
            (code::VOTE_SET, 103_800),
            (code::POLL_CREATE, 63_900),
            (code::POLL_BALLOT_SET, 55_800),
            (code::SETTLEMENT_REQUEST, 48_100),
            (code::VOTE_RELEASE, 59_900),
            (code::DECISION_CREATE, 74_300),
            (code::DECISION_ARCHIVE, 47_100),
        ];
        for (c, want) in rows {
            assert_eq!(base_op_work_in(c, &r), Some(want), "0x{c:04X}");
        }
        assert!(ops().all(|c| rows.iter().any(|(x, _)| *x == c)));
        let admit = |op: Op| admission_op_work(&op, &r).unwrap();
        assert_eq!(admit(Op::GroupCreate(Default::default())), 108_600);
        assert_eq!(admit(Op::GroupReplace(Default::default())), 116_000);
        assert_eq!(admit(Op::RoleGrant(Default::default())), 306_100);
        assert_eq!(admit(Op::RoleRevoke(Default::default())), 300_400);
        assert_eq!(admit(Op::WaveCreate(Default::default())), 72_300, "a version-0 admin group's GroupDef");
        assert_eq!(admit(Op::WavePolicyReplace(Box::default())), 330_900);
        let scoped = wo::WavePolicyReplace { decision_id: [2; 32], ..Default::default() };
        assert_eq!(admit(Op::WavePolicyReplace(Box::new(scoped))), 330_900);
        assert_eq!(admit(Op::WaveClose(Default::default())), 295_700);
        let sixteen = wo::ModerationDecide { subjects: vec![wo::SubjectRef::default(); 16], ..Default::default() };
        assert_eq!(admit(Op::ModerationDecide(sixteen)), 847_600);
        // The decisions half's, each with its membership tests at 68 and
        // The reference counts 69 reads.
        assert_eq!(admit(Op::DecisionCreate(Box::default())), 329_600);
        assert_eq!(admit(Op::SubmissionCreate(Default::default())), 314_500);
        assert_eq!(admit(Op::PollBallotSet(Default::default())), 507_200, "isManager at 53 reads");
        // A wave's REP: rule version 6's RATING_SET (71,600 in P61 5.4) and
        // 3 reads, and the read group's isMember at 68: 334,300.
        let wave = crate::ops::RatingSet {
            matter: 1,
            target_kind: crate::ops::TARGET_WAVE,
            target: [3; 32],
            category: [0; 32],
            category_name: String::new(),
            value: 1,
            prior_version: 0,
        };
        let base = base_op_work_in(code::RATING_SET, &r).unwrap();
        assert_eq!(admit(Op::RatingSet(wave)), base + 71 * 3_700, "71,600 + 262,700 is 334,300");
    }

    #[test]
    fn no_earlier_rule_set_has_waves() {
        let switch = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        for v in 1..=switch + 2 {
            let mut r = Rules::v1([2; 32]);
            r.version = v;
            // Row 7, row 8, the pTDH row and the switch after them
            // register wavesImportFileHash.
            assert_eq!(r.waves(), (7..=switch).contains(&v), "rule version {v}");
        }
        assert!(!Rules::with_later_ops([2; 32]).waves(), "rule set L");
        assert!(!Rules::row6_preview([2; 32]).waves(), "rule version 6");
        assert!(Rules::row7_preview([2; 32]).waves(), "rule version 7");
        for k in crate::params::KEYS_V7 {
            assert!(!crate::params::registered_keys_l(1).contains(&k), "0x{k:04X}");
            assert!((0..=6).all(|v| !crate::params::is_registered(v, k)), "0x{k:04X}");
            assert!((7..=switch).all(|v| crate::params::is_registered(v, k)), "0x{k:04X}");
        }
    }
}
