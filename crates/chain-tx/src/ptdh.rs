//! The pTDH row (P65, proxy TDH, section 1 at the reference
//! draft A): what proxy TDH puts in a rule version's definition (`open`),
//! and the params the row's entry carries (`ENTRY`, `entry_params`). The
//! first chain's table (`versions::FIRST_CHAIN`) holds it after the waves
//! row and calls `open` from its `define`, with `params::KEYS_PTDH` as its
//! `keys_added`. No release schedule carries its entry yet: the owner sets
//! the date.
//!
//! - **Operations** (section 1's table), each at opVersion 1: PTDH_GRANT,
//!   PTDH_REVOKE, PTDH_END_SET and PTDH_RATE, in block 0x08.
//! - **Signers**: PTDH_GRANT and PTDH_END_SET are wallet-only (0x020D at
//!   step 5 for a session key); a session key's grant may list PTDH_REVOKE
//!   and PTDH_RATE beside the codes the row before allows, and one listing
//!   PTDH_RATE carries a REP or NIC budget, as RATING_SET's does
//!   (`ops::check_capability_grant`).
//! - **Header row 2**: principal zero for PTDH_REVOKE, PTDH_END_SET and
//!   PTDH_RATE, a wallet grantee signing as itself, bound or not. Step 9's
//!   0x2101 for a bound address is not theirs: they are not among
//!   `ops::ADDRESS_ACCOUNT_OPS`.
//! - **Prices**: the row keeps the price table before it; its operations'
//!   opWork is `work::ptdh_op_work`, the same in every table.
//! - `minTxRuleVersion` stays: no signed operation changes meaning.

use crate::ops::code;
use crate::params::{key_type, Param, KEYS_PTDH};
use crate::versions::Definition;

/// The rule version that opens proxy TDH: row 10 of the first chain's
/// table, after row 9's shared accounts, passkeys and wallet rules, which
/// opens it with rule version 10's other rows (`versions::row10`, Fri 4
/// Dec). Rule versions are numbered by activation day (P61 3.3).
pub const RULE_VERSION: u32 = 10;

/// The four operations, in the order `open` adds them.
pub const OPS: [u16; 4] = [code::PTDH_GRANT, code::PTDH_REVOKE, code::PTDH_END_SET, code::PTDH_RATE];

/// The operations a session key may sign under the pTDH row beyond the
/// row before's grant codes: its grant lists them (section 1).
pub const GRANT_OPS: [u16; 2] = [code::PTDH_REVOKE, code::PTDH_RATE];

/// The operations a wallet grantee may sign with principal zero (section 1,
/// header row 2).
pub const PRINCIPAL_ZERO_OPS: [u16; 3] = [code::PTDH_REVOKE, code::PTDH_END_SET, code::PTDH_RATE];

/// Puts the pTDH row's operations into `d` (section 1), over the
/// definition before it. Adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    for c in OPS {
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

/// Owner rule R2 (29 Nov 2026), from the owner's rule that every permission
/// is limited and expires: from the pTDH row every grant has an end day at
/// most this many days after the TDH day in force, N. PTDH_GRANT takes one from N + 2 to N + 366 and PTDH_END_SET
/// one from N + 1 to N + 366, never 0 (0x280C); a grant is renewed by
/// moving its end day on with PTDH_END_SET.
pub const MAX_END_DAYS: u32 = 366;

/// The pTDH row's entry values (P65 section 11 and section 1's table, with
/// the waves row first), keys ascending: importRecordsPerBlock, row 6's
/// key, lowered by pTDH's parts of 3.2's commit rule (the most the rule
/// then allows is 6,904, and 6,400 keeps about the room the waves row's
/// 7,600 left); maxVotesPerVoter, row 7's, at 248; and `KEYS_PTDH`, with
/// maxGranteesPerTx the most of the owner's case that fits `maxTxWork`'s
/// floor (`work::ptdh::OWNER_CASE_FIT`). Under R2 (`MAX_END_DAYS`) each
/// grant has an end day and prepays its lapse and the release after it, so
/// the owner's case fits 20 grantees, 0.98% under the floor, where it fit
/// 52 without an end day.
pub const ENTRY: [(u16, u128); 9] = [
    (0x061D, 6_400),     // importRecordsPerBlock
    (0x0668, 248),       // maxVotesPerVoter, with VOTE_SET's 54 pTDH reads
    (0x0680, 20),        // maxGranteesPerTx: the owner's case with an end day (R2), under the floor
    (0x0681, 4_096),     // maxGrantsPerGrantor
    (0x0682, 8),         // maxScopeItems
    (0x0683, 64),        // maxNarrowScopes
    (0x0684, 16),        // maxRevokesPerTx
    (0x0685, 1),         // minGrantAmount
    (0x0686, 7_200_000), // grantScanWaitMs: 2 hours
];

/// The pTDH row's entry params (3.3), each at its key's CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().skip(2).map(|(k, _)| *k).eq(KEYS_PTDH));
    ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hex;
    use crate::rules::Rules;
    use crate::schema::registry;

    /// `open` over the row before rule version 10's, alone: what proxy TDH
    /// adds, apart from rule version 10's other rows.
    fn row() -> Definition {
        let mut d = crate::versions::definition(RULE_VERSION - 1).expect("the row before").clone();
        open(&mut d);
        d
    }

    #[test]
    fn the_row_follows_the_waves_row() {
        let rows = &crate::versions::FIRST_CHAIN;
        assert!(rows[RULE_VERSION as usize - 1].what.starts_with("proxy TDH"));
        assert!(!rows[RULE_VERSION as usize - 1].dormant, "rule version 10's row is a row of its day");
        let ten = crate::versions::definition(RULE_VERSION).unwrap();
        assert!(OPS.iter().all(|c| ten.runs(*c, 1)), "row 10 runs proxy TDH");
        assert_eq!(rows[RULE_VERSION as usize - 2].what, "shared accounts, passkeys and rules on any wallet");
        assert_eq!(rows[RULE_VERSION as usize - 3].what, "handle claims limited by TDH");
        assert_eq!(rows[RULE_VERSION as usize - 4].what, "waves, groups and decisions");
        assert!(rows[RULE_VERSION as usize].what.starts_with("escrow"), "row 11 follows it");
        assert!(rows[RULE_VERSION as usize + 1].what.starts_with("created assets"), "row 12 follows row 11");
        assert!(rows[RULE_VERSION as usize + 2].what.starts_with("the Ethereum input"), "row 13 follows row 12");
        assert!(rows[RULE_VERSION as usize + 3].what.starts_with("the 6529 NFT market"), "row 14 follows row 13");
        assert!(rows[RULE_VERSION as usize + 4].what.starts_with("shared account rule changes"), "row 15 follows 14");
        assert_eq!(rows[RULE_VERSION as usize + 5].what, "no change of rules", "row 16 follows 15");
        assert!(rows[RULE_VERSION as usize + 6].what.starts_with("submission edits"), "row 17 follows 16");
        assert!(rows[RULE_VERSION as usize + 7].what.starts_with("the 6529 NFT content"), "row 18 follows 17");
        assert_eq!(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, RULE_VERSION + 10);
    }

    #[test]
    fn open_gives_the_rows_definition() {
        // The row before the pTDH row in the table (row 9 now), whatever it is.
        let waves = crate::versions::definition(RULE_VERSION - 1).expect("the row before the pTDH row");
        let d = &row();
        for c in OPS {
            assert!(d.runs(c, 1) && !waves.runs(c, 1), "0x{c:04X}");
            assert_eq!(d.wallet_only_ops.contains(&c), !GRANT_OPS.contains(&c), "0x{c:04X}");
            assert_eq!(d.principal_zero_ops.contains(&c), c != code::PTDH_GRANT, "0x{c:04X}");
            assert!(!d.principal_zero_only_ops.contains(&c), "0x{c:04X}: a principal signs it too");
            assert!(!crate::ops::ADDRESS_ACCOUNT_OPS.contains(&c), "0x{c:04X}: no 0x2101 at step 9");
        }
        assert_eq!(d.ops.len(), waves.ops.len() + 4);
        assert!(waves.ops.iter().all(|o| d.ops.contains(o)));
        assert_eq!(
            d.grant_ops,
            [
                code::PROFILE_REPLACE,
                code::RATING_SET,
                code::VOTE_SET,
                code::POLL_BALLOT_SET,
                code::PTDH_REVOKE,
                code::PTDH_RATE
            ],
            "the session-key list keeps 0x0802 and 0x0804"
        );
        // Nothing else moves: the keys, fees, grant rules and prices.
        let back = Definition {
            ops: waves.ops.clone(),
            wallet_only_ops: waves.wallet_only_ops.clone(),
            grant_ops: waves.grant_ops.clone(),
            principal_zero_ops: waves.principal_zero_ops.clone(),
            ..d.clone()
        };
        assert_eq!(&back, waves);
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(&again, d, "a second open changes nothing");
    }

    #[test]
    fn the_entry_sets_every_key_the_row_registers() {
        let p = entry_params();
        assert_eq!(p.iter().skip(2).map(|(k, _)| *k).collect::<Vec<_>>(), KEYS_PTDH);
        let r = Rules::ptdh_preview([1; 32]);
        for (k, v) in &p {
            assert_eq!(r.param(*k).as_ref(), Some(v), "0x{k:04X}");
        }
        assert_eq!(
            (
                r.max_grantees_per_tx,
                r.max_grants_per_grantor,
                r.max_scope_items,
                r.max_narrow_scopes,
                r.max_revokes_per_tx,
                r.min_grant_amount,
                r.grant_scan_wait_ms,
                r.max_votes_per_voter
            ),
            (20, 4_096, 8, 64, 16, 1, 7_200_000, 248)
        );
        assert!(r.ptdh() && r.waves() && r.identities());
        assert!(!Rules::row7_preview([1; 32]).ptdh() && !Rules::v1([1; 32]).ptdh());
        assert_eq!(r.version, RULE_VERSION);
        assert_eq!(r.faults_test_only(), Vec::<String>::new());
        // 7,600, the waves row's, less the grant scan's and the settle's parts.
        assert_eq!(r.import_records_per_block, 6_400);
        assert!(r.commit_rule_holds());
    }

    /// P65 10's EIP-712 types, each body's field list with its referenced
    /// types after it in alphabetical order, and the type hashes they give.
    #[test]
    fn the_eip712_types() {
        let r = registry();
        let want = [
            (
                code::PTDH_GRANT,
                "PtdhGrantBody(GrantScope scope,uint32 endDay,PtdhGrantee[] grantees,uint64[] amounts)\
                 GrantScope(uint8 flags,bytes32[] categories,bytes32[] repWaves,bytes32[] waves,bytes32[] decisions)\
                 PtdhGrantee(uint8 kind,bytes32 id)",
            ),
            (code::PTDH_REVOKE, "PtdhRevokeBody(bytes32[] grantIds)"),
            (code::PTDH_END_SET, "PtdhEndSetBody(bytes32 grantId,uint32 endDay)"),
            (
                code::PTDH_RATE,
                "PtdhRateBody(uint8 matter,uint8 targetKind,bytes32 target,bytes32 category,string categoryName,\
                 int64 value,uint64 priorVersion,bytes32 grantId)",
            ),
        ];
        for (c, body) in want {
            let primary = r.primary_type(c, 1).expect("a primary type");
            let name = format!("{primary}Body");
            assert_eq!(r.encode_type(&name), body, "0x{c:04X}");
            assert_eq!(r.type_hash(&name), crate::hash::keccak256(body.as_bytes()), "0x{c:04X}");
        }
        assert_eq!(
            (r.op(code::PTDH_GRANT).unwrap().name, r.op(code::PTDH_RATE).unwrap().name),
            ("PTDH_GRANT", "PTDH_RATE")
        );
        // Each primary type is the header and its body, as every
        // operation's is (P28 7.6).
        for c in OPS {
            let primary = r.primary_type(c, 1).unwrap();
            assert!(r.encode_type(primary).starts_with(&format!("{primary}(TxHeader header,{primary}Body body)")));
        }
    }

    /// P65 13's `ptdhSigners`: the four body type hashes and the grant ids,
    /// as the reference gives them (the reference,
    /// vectors-ptdh.json).
    #[test]
    fn the_type_hashes_and_grant_ids() {
        let r = registry();
        let want = [
            ("PtdhGrantBody", "0xea89168682e9fe491ff7a89b4a3a1fbc95dda51c6ecd553c0a40d5cdf6190981"),
            ("PtdhRevokeBody", "0xbb475cb77fe95517a8bf194463001976313821e3511ea986c1348088c3ae9912"),
            ("PtdhEndSetBody", "0x4e6493c8c1738dea631c0ffaa67377c16f06dfdf222ab82a7d01bbcf242497cd"),
            ("PtdhRateBody", "0xac756ebaa9fe8fb18b9930fbad338e1cf37137a8da6202e03a6d97100a366027"),
        ];
        for (name, hash) in want {
            assert_eq!(hex(&r.type_hash(name)), hash, "{name}");
        }
        let tx = crate::hash::unhex32("0xa0fd4a313ee5fe3b63b2667d382f26d79f154d0bb7494154fb34adb43f481f8b").unwrap();
        let ids = [
            "0x0faccb9d5e0fe0ff27e9fdfe895f58d192387892dad60620b7e4a2d86807e1ad",
            "0x012dc7603039f48df3656a0fa5ad7e665465287ed774625c7988887ef3672601",
            "0x0deb6257857c705e242e8ffd64d36db3fc919aae3ca896b5d4d172ae5ccc4a97",
        ];
        for (i, id) in ids.iter().enumerate() {
            assert_eq!(hex(&crate::ids::object_id(&tx, i as u32, crate::ids::kind::PTDH_GRANT)), *id, "grant {i}");
        }
    }
}
