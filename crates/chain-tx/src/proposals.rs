//! Proposal mode (P61 1.12) on the first chain: what the proposals row puts
//! in a rule version's definition (`open`), and the params its entry
//! carries (`ENTRY`, `entry_params`). The row comes after the shared
//! accounts row (`multisig::open`), whose accounts it serves. Row 10 of the
//! first chain's table (`versions::FIRST_CHAIN`, rule version 10) opens it:
//! its `define` calls `open`, and its `keys_added` holds
//! `params::KEYS_PROPOSALS`.
//!
//! - **Operations**, each at opVersion 1: PROPOSAL_CREATE (0x0108),
//!   PROPOSAL_APPROVE (0x0109) and PROPOSAL_EXECUTE (0x010C). All three are
//!   wallet-only already (rule set L's list, which rule version 1 kept),
//!   and step 9 refuses a shared account as their principal (0x0205): an
//!   identity's wallet signs and pays, by rule version 7's payer.
//! - **Queue items**: PROPOSAL_END and PROPOSAL_PURGE, which only a
//!   PROPOSAL_CREATE queues, so they exist only under the row.
//! - **Rules that read the definition**: `Rules::proposals`, native
//!   membership with PROPOSAL_CREATE in the definition: the approvals one
//!   PROPOSAL_APPROVE carries (`max_approvals`) and the row's prices under
//!   `W1`; and under the wallet rules
//!   (`Rules::shared_signers_by_wallet_rules`) each entry's read of its
//!   wallet's own record (`entry_record_read`).
//! - **Money**: a proposal's action is a BALANCE_TRANSFER from the shared
//!   account's own balance (1.12), to an address or to a shared account
//!   (the shared accounts row's transfer rule); the fee is the submitter's.

use crate::header::SigEntry;
use crate::ops::{code, Op, ProposalApprove};
use crate::params::{key_type, Param, KEYS_PROPOSALS};
use crate::rules::Rules;
use crate::schema::APPROVAL_BYTES;
use crate::versions::Definition;
use crate::work;

/// The three operations, in the order `open` adds them.
pub const OPS: [u16; 3] = [code::PROPOSAL_CREATE, code::PROPOSAL_APPROVE, code::PROPOSAL_EXECUTE];

/// The approvals one PROPOSAL_APPROVE carries at most under the row
/// without the wallet rules (P61 1.12, the section "Proposals: rule
/// version 10"): 44, the most whose worst case fits `maxTxWork` at `W1`'s
/// prices (5,896,228 RU; the CE maximum's 48 would use 6,411,428). The row
/// keeps `maxTxWork`, which every other operation's worst fits, and lowers
/// the count; an account gathers more approvals over more than one
/// transaction. Step 6 refuses more, 0x010D naming field 2; rule set L
/// keeps the CE maximum.
pub const MAX_APPROVALS_PER_TX: usize = 44;

/// The approvals one PROPOSAL_APPROVE carries at most under the row with
/// the wallet rules, as rule version 10's definition has them: each entry
/// also reads its wallet's own record (`entry_record_read`), 110,500 an
/// entry at `W1`, so 43 fit (5,926,528 RU; a 44th would use 6,059,028).
pub const MAX_APPROVALS_PER_TX_WALLET_RULES: usize = 43;

/// The approvals one PROPOSAL_APPROVE carries at most under `rules`'s row:
/// `MAX_APPROVALS_PER_TX_WALLET_RULES` under the wallet rules
/// (`Rules::shared_signers_by_wallet_rules`), else `MAX_APPROVALS_PER_TX`.
/// Step 6 reads it where the rule set has the row (`Rules::proposals`).
pub fn max_approvals(rules: &Rules) -> usize {
    if rules.shared_signers_by_wallet_rules() {
        MAX_APPROVALS_PER_TX_WALLET_RULES
    } else {
        MAX_APPROVALS_PER_TX
    }
}

/// What one PROPOSAL_APPROVE entry costs beyond `Prices::approval` under
/// `rules` (the section "Proposals: rule version 10", "An approval by a
/// wallet with rules of its own"): under the wallet rules, the read of its
/// wallet's own AccountPolicy record, a presence test at the read price
/// whether the record is there or not (3,700 at `W1`); none without them.
/// The handler and step 9's bound both add it.
pub fn entry_record_read(rules: &Rules) -> u64 {
    if rules.shared_signers_by_wallet_rules() {
        rules.prices().read()
    } else {
        0
    }
}

/// The new state a counted approval writes (P61 1.12, 5.4): its two
/// Approval records and its ApprovalAt, 440 bytes, which step 9's bound
/// leaves out.
pub const COUNTED_APPROVAL_BYTES: u64 = 440;

/// The version 1 Receivable an approval writes for its approver where it
/// has none, from rule version 18 (the one way to sign: the approval is a
/// key's signature, so its wallet is a key signer): 90 bytes, a 22-byte
/// key, a 4-byte value and 64. Step 9's bound leaves it out, as it does a
/// counted approval's records.
pub const APPROVER_MARK_BYTES: u64 = 90;

/// The most new state one PROPOSAL_APPROVE entry writes under `rules`: a
/// counted approval's 440 bytes, and from rule version 18 its approver's
/// mark, 90 more.
pub fn entry_state_bytes(rules: &Rules) -> u64 {
    let mark = if rules.eth_approvals() { APPROVER_MARK_BYTES } else { 0 };
    COUNTED_APPROVAL_BYTES + mark
}

/// The row's worst PROPOSAL_APPROVE under `rules` (P61 1.12, 3.2): its
/// `max_approvals` entries each counted, signed by one secp256k1 key for a
/// submitter whose identity holds a policy. That is step 9's bound at the
/// rule set's own prices (`work::admission_bound`: the operation's opWork,
/// each entry's price with its record read under the wallet rules, the
/// account's and the submitter's policy reads at their CE maximum, the
/// signature and the envelope's bytes), plus each entry's new state
/// (`entry_state_bytes`). Under `W1` it is 4,968,728 + 19,156 x
/// stateRuPerByte with the wallet rules (43 entries) and 4,916,428 +
/// 19,596 x stateRuPerByte without them (44). From rule version 18 each
/// entry's approver mark adds 90 bytes: 3,870 x stateRuPerByte more with
/// the wallet rules (4,968,728 + 23,026 x stateRuPerByte, 193,500 RU more
/// at 50) and 3,960 x stateRuPerByte without them. `u64::MAX` when the
/// rule set prices no such transaction, so no floor is met.
pub fn worst_approve(rules: &Rules) -> u64 {
    let n = max_approvals(rules);
    let entry = vec![0; APPROVAL_BYTES as usize];
    let sig = [SigEntry { role: 0, key_type: 1, sig: entry.clone(), proof: vec![] }];
    let o = ProposalApprove { proposal_id: [1; 32], approvals: vec![entry; n] };
    let state = entry_state_bytes(rules) * n as u64 * u64::from(rules.state_ru_per_byte);
    work::admission_bound(&Op::ProposalApprove(o), &sig, rules, true).map_or(u64::MAX, |b| b.saturating_add(state))
}

/// Puts the row's operations into `d` (1.12), over the definition before
/// it. Adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        if !d.wallet_only_ops.contains(&c) {
            d.wallet_only_ops.push(c);
        }
    }
}

/// The row's entry values (P61 3.2's [S] values, rule set L's), keys
/// ascending, as `params::KEYS_PROPOSALS` lists them.
pub const ENTRY: [(u16, u128); 3] = [
    (0x0616, 2_592_000_000), // maxProposalMs: 30 days
    (0x0617, 20),            // maxOpenProposals
    (0x0640, 256),           // maxRepReads
];

/// The row's entry params (3.3), each at its key's CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_PROPOSALS));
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
    use crate::rules::Rules;

    #[test]
    fn open_adds_the_three_operations_and_nothing_else() {
        let r = Rules::multisig_preview([1; 32]);
        let b = Definition::of(&r);
        let mut d = b.clone();
        open(&mut d);
        for c in OPS {
            assert!(d.runs(c, 1) && !b.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}");
            assert!(!crate::envelope::SHARED_ACCOUNT_OPS.contains(&c), "0x{c:04X}: an identity's alone");
        }
        assert_eq!(Definition { ops: b.ops.clone(), ..d.clone() }, b, "nothing else moves");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
    }

    /// PROPOSAL_CREATE checks that its account is a shared account before
    /// reading the account's AccountPolicy only under the row
    /// (`Rules::proposals`: native membership with the operation). No rule
    /// set may run PROPOSAL_CREATE with the wallet rules but without native
    /// membership: there an address account's record, a wallet's at
    /// schemaVersion 2, would reach the shared accounts' reader. Every row
    /// of the table and the switch, the previews, rule version 10's
    /// composition (row 9's preview with the row) and rule set L under each
    /// logs registry.
    #[test]
    fn no_rule_set_runs_proposal_create_with_wallet_rules_and_no_native_membership() {
        let n = [1; 32];
        let mut sets: Vec<(String, Rules)> = Vec::new();
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let mut r = Rules { version: v, ..Rules::v1(n) };
            r.define(crate::versions::definition(v).unwrap());
            sets.push((format!("rule version {v}"), r));
        }
        let mut rv10 = Rules::row9_preview(n);
        let mut d = Definition::of(&rv10);
        open(&mut d);
        rv10.define(&d);
        sets.push(("rule version 10's composition".into(), rv10));
        let previews = [
            ("row 6", Rules::row6_preview(n)),
            ("row 7", Rules::row7_preview(n)),
            ("pTDH", Rules::ptdh_preview(n)),
            ("multisig", Rules::multisig_preview(n)),
            ("proposals", Rules::proposals_preview(n)),
            ("row 9", Rules::row9_preview(n)),
            ("wallet", Rules::wallet_preview(n)),
            ("handles", Rules::handles_preview(n)),
        ];
        sets.extend(previews.into_iter().map(|(name, r)| (format!("the {name} preview"), r)));
        sets.push(("rule set L".into(), Rules::with_later_ops(n)));
        sets.extend((1..=0b111).map(|bits| (format!("rule set L, logs {bits}"), Rules::with_later_ops_logs(n, bits))));
        let mut both = 0;
        for (name, r) in &sets {
            if r.runs(code::PROPOSAL_CREATE, 1) && r.wallet_policies() {
                both += 1;
                assert!(r.native_membership() && r.proposals(), "{name}");
            }
        }
        assert!(both > 0, "rule version 10's composition runs both");
    }

    #[test]
    fn the_preview_has_proposals_and_the_rows_before_do_not() {
        let r = Rules::proposals_preview([1; 32]);
        assert!(r.proposals() && r.identity_policies());
        assert_eq!(r.faults_test_only(), Vec::<String>::new());
        assert!(!Rules::multisig_preview([1; 32]).proposals());
        assert!(!Rules::ptdh_preview([1; 32]).proposals());
        assert!(!Rules::with_later_ops([1; 32]).proposals(), "rule set L has no native membership");
        // PROPOSAL_CREATE: rows 1 to 9 don't run it; rows 10 to 14 run
        // opVersion 1. Row 15 retires that opVersion 1 for opVersion 2
        // (N3.9), and the switch keeps row 15's. N3.9 retires no other
        // form: PROPOSAL_APPROVE and PROPOSAL_EXECUTE keep opVersion 1 from
        // row 15 and at the switch.
        let (pa, create) = (crate::proposal_actions::RULE_VERSION, crate::proposal_actions::CREATE_VERSION);
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let d = crate::versions::definition(v).unwrap();
            assert_eq!(d.runs(code::PROPOSAL_CREATE, 1), (10..pa).contains(&v), "rule version {v}");
            assert_eq!(d.runs(code::PROPOSAL_CREATE, create), v >= pa, "rule version {v}: opVersion {create}");
            if v >= pa {
                assert!(d.runs(code::PROPOSAL_APPROVE, 1) && d.runs(code::PROPOSAL_EXECUTE, 1), "rule version {v}");
            }
        }
        assert_eq!((r.max_proposal_ms, r.max_open_proposals, r.max_rep_reads), (2_592_000_000, 20, 256));
    }

    /// The row's prices (5.4): under `W1` each operation re-derived from its
    /// reads, rule set L's 9 November figures kept.
    #[test]
    fn the_rows_prices() {
        use crate::work::base_op_work_in;
        let (w1, l) = (Rules::proposals_preview([1; 32]), Rules::with_later_ops([1; 32]));
        let envelope = 4 * 3_700 + 3 * 2_400;
        for (c, w, old) in [
            (code::PROPOSAL_CREATE, envelope + 18 * 3_700 + 20_000, 20_000),
            (code::PROPOSAL_APPROVE, envelope + 3_700 + 5_000, 5_000),
            (code::PROPOSAL_EXECUTE, envelope + 7 * 3_700 + 15_000, 15_000),
        ] {
            assert_eq!(base_op_work_in(c, &w1), Some(w), "0x{c:04X} under W1");
            assert_eq!(base_op_work_in(c, &l), Some(old), "0x{c:04X} under rule set L");
        }
        let (p, q) = (w1.prices(), l.prices());
        assert_eq!((p.approval(), p.rep_read(), p.alias()), (106_800, 12_600, 3_700));
        assert_eq!((q.approval(), q.rep_read(), q.alias()), (93_000, 3_000, 3_000));
        assert_eq!((p.proposal_end(), p.purge_base(), p.purge_per_approver()), (27_200, 16_100, 14_100));
        assert_eq!((q.proposal_end(), q.purge_base(), q.purge_per_approver()), (5_000, 5_000, 3_000));
        assert_eq!(base_op_work_in(code::PROPOSAL_CREATE, &w1), Some(108_600));
        assert_eq!(base_op_work_in(code::PROPOSAL_EXECUTE, &w1), Some(62_900));
        // Rule version 6's own operations keep their figures.
        assert_eq!(p.opened(), Rules::row6_preview([1; 32]).prices().opened());
    }

    /// The row's worst transactions against `maxTxWork` (P61 1.12, 5.4),
    /// at `stateRuPerByte` 50 with the submitter's policy read at its CE
    /// maximum. A PROPOSAL_APPROVE of 48 counted approvals would use
    /// 6,411,428 RU under `W1`, past the 6,000,000 in force; the row's cap,
    /// 44, uses 5,896,228. Rule set L's 48 is 1.12's 5,723,328.
    #[test]
    fn the_worst_cases_against_max_tx_work() {
        use crate::ops::{ProposalExecute, RepRead};
        use crate::rules::PriceTable;
        use crate::work::admission_bound;
        let sig = [SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
        let approve =
            |n: usize| Op::ProposalApprove(ProposalApprove { proposal_id: [1; 32], approvals: vec![vec![0; 65]; n] });
        // Step 9's bound (the policyHash read and the submitter's at their
        // CE maximum among it), and 440 bytes of new state for each counted
        // approver, which the bound leaves out.
        let worst = |r: &Rules, n: usize| {
            admission_bound(&approve(n), &sig, r, true).unwrap() + 440 * n as u64 * u64::from(r.state_ru_per_byte)
        };
        let (w1, l) = (Rules::proposals_preview([1; 32]), Rules::with_later_ops([1; 32]));
        assert_eq!(worst(&l, 48), 5_723_328, "1.12's figure");
        assert_eq!(worst(&w1, 48), 6_411_428);
        assert_eq!(w1.max_tx_work, 6_000_000);
        assert_eq!(MAX_APPROVALS_PER_TX, 44);
        assert_eq!(worst(&w1, MAX_APPROVALS_PER_TX), 5_896_228, "the row's worst PROPOSAL_APPROVE");
        assert!(worst(&w1, MAX_APPROVALS_PER_TX) <= w1.max_tx_work);
        assert!(worst(&w1, MAX_APPROVALS_PER_TX + 1) > w1.max_tx_work, "the cap is the most that fit");
        // 3.2's floor under the row is that worst, at any stateRuPerByte:
        // 4,916,428 + 19,596 x stateRuPerByte under W1, the section's figures.
        for s in [0u32, 50, 54] {
            let mut r = w1.clone();
            r.state_ru_per_byte = s;
            assert_eq!(r.proposals_min_max_tx_work(), worst(&r, MAX_APPROVALS_PER_TX), "stateRuPerByte {s}");
            assert_eq!(r.proposals_min_max_tx_work(), 4_916_428 + 19_596 * u64::from(s), "stateRuPerByte {s}");
            assert_eq!(worst_approve(&r), r.proposals_min_max_tx_work());
        }
        // It is read at the rule set's own prices: under each price table
        // a definition could pick, the floor is that table's worst, so a
        // table with other prices moves it.
        let mut floors = Vec::new();
        for t in [PriceTable::V1, PriceTable::L, PriceTable::W1] {
            let mut r = w1.clone();
            r.price_table = t;
            assert_eq!(r.proposals_min_max_tx_work(), worst(&r, MAX_APPROVALS_PER_TX), "{t:?}");
            floors.push(r.proposals_min_max_tx_work());
        }
        assert!(floors[0] != floors[2] && floors[1] != floors[2], "{floors:?}");
        let fault = |m: u64| {
            let mut r = w1.clone();
            r.max_tx_work = m;
            r.faults_test_only().iter().any(|f| f.contains("the worst PROPOSAL_APPROVE"))
        };
        assert!(!fault(5_896_228) && fault(5_896_227), "the row's floor at stateRuPerByte 50");
        // The worst EXECUTE: 256 reads of approvers with no alias, and its
        // action's transfer with a credit that pends; it fits.
        let execute = Op::ProposalExecute(ProposalExecute {
            proposal_id: [1; 32],
            rep_reads: (0..256).map(|i| RepRead { node: 0, approver: i }).collect(),
        });
        let bound = admission_bound(&execute, &sig, &w1, true).unwrap();
        assert!(bound < w1.max_tx_work, "{bound}");
        // Aliases are read at execution, past the bound: with 8 aliases on
        // every read's approver, each read costs 12,600 + 8 x 3,700, and
        // fewer reads than step 6's 256 fit `maxTxWork`.
        let p = w1.prices();
        let with_aliases = |n: u32| {
            let rep_reads = (0..n).map(|i| RepRead { node: 0, approver: i }).collect();
            let o = ProposalExecute { proposal_id: [1; 32], rep_reads };
            admission_bound(&Op::ProposalExecute(o), &sig, &w1, true).unwrap() + u64::from(n) * 8 * p.alias()
        };
        let fit = (0..=256u32).rev().find(|&n| with_aliases(n) <= w1.max_tx_work).unwrap();
        let at = with_aliases(fit);
        println!("rv10 EXECUTE: 256 reads with no alias {bound}; with 8 aliases a read, {fit} reads fit, {at} RU");
        assert_eq!((bound, fit), (3_547_128, 134), "the section's figures");
        // Step 6's 256 is not what binds: 134 such reads leave 23,672 RU.
        assert_eq!((at, w1.max_tx_work - at), (5_976_328, 23_672), "the section's figures");
    }

    /// From rule version 10 a shared account's step 9 also reads its
    /// members' wallet records (`envelope::check_shared_signers`): the worst
    /// shared POLICY_SET, 16 members each with a record at its most, is
    /// the shared accounts row's worst (4,720,676) and 16 x 48,240 =
    /// 771,840, 5,492,516 RU, within `maxTxWork`.
    #[test]
    fn the_worst_shared_policy_set_with_member_records_fits() {
        use crate::shared::{class, Policy, PolicyMember, PolicyNode};
        let w1 = Rules::proposals_preview([1; 32]);
        let members: Vec<PolicyMember> = (1..=16u8).map(|i| PolicyMember { kind: 1, id: [i; 32] }).collect();
        let rule = || {
            let mut n: Vec<PolicyNode> = (0..16).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
            n.push(PolicyNode::new(4, (0..16).collect(), vec![8]));
            n
        };
        let rules = vec![(class::MONEY, rule()), (class::POLICY, rule()), (class::RECOVERY, rule())];
        let pol = Policy::from_rules(members, rules);
        let sig = |role| crate::header::SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
        let sigs: Vec<_> = std::iter::once(sig(0)).chain((0..15).map(|_| sig(crate::header::ROLE_COSIGNER))).collect();
        let worst = crate::work::admission_bound(&Op::PolicySet(pol), &sigs, &w1, true).unwrap();
        let records = 16 * crate::wallet_rules::WALLET_POLICY_READ_MAX;
        assert_eq!((worst, records, worst + records), (4_720_676, 771_840, 5_492_516));
        assert!(worst + records < w1.max_tx_work, "{} of {}", worst + records, w1.max_tx_work);
    }

    #[test]
    fn the_entry_sets_every_key_the_row_registers() {
        let p = entry_params();
        assert_eq!(p.iter().map(|(k, _)| *k).collect::<Vec<_>>(), KEYS_PROPOSALS);
        assert_eq!(p.iter().map(|(_, v)| v.len()).collect::<Vec<_>>(), [8, 1, 2]);
        let l = Rules::with_later_ops([1; 32]);
        for (k, v) in &p {
            assert_eq!(l.param(*k).as_ref(), Some(v), "0x{k:04X}: rule set L's value");
            assert!(crate::params::is_proposals_key(*k) && crate::params::is_later_key(*k), "0x{k:04X}");
        }
        assert_eq!((0..=u16::MAX).filter(|k| crate::params::is_proposals_key(*k)).collect::<Vec<_>>(), KEYS_PROPOSALS);
        // Row 10 registers them (`params::KEYS_ROW10`); no row before it does.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let held = KEYS_PROPOSALS.iter().filter(|k| crate::params::is_registered(v, **k)).count();
            assert_eq!(held, if v >= 10 { KEYS_PROPOSALS.len() } else { 0 }, "rule version {v}");
        }
    }

    /// Under the wallet rules (rule version 10's definition: row 9's
    /// preview with the row) each entry also reads its wallet's own
    /// AccountPolicy record, a flat 3,700 at `W1`: 110,500 an entry, so 43
    /// fit (5,926,528 at stateRuPerByte 50; a 44th would use 6,059,028),
    /// step 6 refuses a 44th, and 3.2's floor is 4,968,728 + 19,156 x
    /// stateRuPerByte. Without them nothing moves: 106,800, 44, 5,896,228.
    #[test]
    fn under_the_wallet_rules_an_entry_reads_its_wallets_record() {
        use crate::header::TxHeader;
        use crate::work::admission_bound;
        let mut rv10 = Rules::row9_preview([1; 32]);
        let mut d = Definition::of(&rv10);
        open(&mut d);
        rv10.define(&d);
        let plain = Rules::proposals_preview([1; 32]);
        assert!(rv10.shared_signers_by_wallet_rules() && !plain.shared_signers_by_wallet_rules());
        assert_eq!((entry_record_read(&rv10), entry_record_read(&plain)), (3_700, 0));
        assert_eq!(rv10.prices().approval() + entry_record_read(&rv10), 110_500, "the section's entry");
        assert_eq!((max_approvals(&rv10), max_approvals(&plain)), (43, 44));
        assert_eq!((MAX_APPROVALS_PER_TX_WALLET_RULES, MAX_APPROVALS_PER_TX), (43, 44));
        let sig = [SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
        let approve =
            |n: usize| Op::ProposalApprove(ProposalApprove { proposal_id: [1; 32], approvals: vec![vec![0; 65]; n] });
        let worst = |r: &Rules, n: usize| {
            admission_bound(&approve(n), &sig, r, true).unwrap() + 440 * n as u64 * u64::from(r.state_ru_per_byte)
        };
        // each entry 3,700 more in step 9's bound
        assert_eq!(worst(&rv10, 1) - worst(&plain, 1), 3_700);
        assert_eq!(worst(&rv10, 43), 5_926_528, "the section's worst under the wallet rules");
        assert_eq!(worst(&rv10, 44), 6_059_028, "a 44th passes maxTxWork");
        assert_eq!(worst(&rv10, 48), 6_589_028, "1.12's 48");
        assert!(worst(&rv10, 43) <= rv10.max_tx_work && worst(&rv10, 44) > rv10.max_tx_work);
        assert_eq!(worst(&plain, 44), 5_896_228, "without the wallet rules, as before");
        assert_eq!(worst_approve(&rv10), 5_926_528);
        for s in [0u32, 50, 54] {
            let mut r = rv10.clone();
            r.state_ru_per_byte = s;
            assert_eq!(r.proposals_min_max_tx_work(), 4_968_728 + 19_156 * u64::from(s), "stateRuPerByte {s}");
        }
        // step 6: a 44th entry refused under the wallet rules, not without
        let key_id = crate::hash::address_word(&[4; 20]);
        let h = TxHeader { principal: [3; 32], key_type: 1, key_id, ..TxHeader::default() };
        assert_eq!(approve(43).check(&h, &rv10), Ok(()));
        assert_eq!(approve(44).check(&h, &rv10), Err(crate::codes::Reject::field(crate::codes::FIELD_RULE, 2, 0)));
        assert_eq!(approve(44).check(&h, &plain), Ok(()));
    }

    /// Where the rule set runs the approvals (`Rules::eth_approvals`: the
    /// definition's flag, from rule version 18) each entry writes its
    /// approver's mark where it has none (the one way to sign), a version 1
    /// Receivable of 90 bytes, which step 9's bound leaves out as it does a
    /// counted approval's records: the worst PROPOSAL_APPROVE, and with it
    /// the floor under maxTxWork, rises by 3,870 x stateRuPerByte under the
    /// wallet rules (43 entries), 193,500 RU at 50, and by 3,960 x
    /// stateRuPerByte without them (44). Below rule version 18, or without
    /// the flag, nothing moves, and the floor's fault keeps its words; with
    /// the approvals it has its own. The rule set is the table's last row
    /// with the champions (`champions_preview`), whose registry is the last
    /// row's at any rule version, so the same rule set at rule version 18
    /// still runs the row with the wallet rules. At the chain's maxTxWork,
    /// 6,000,000, the worst with the marks no longer fits at
    /// stateRuPerByte 50, and 3.2's floor refuses such a rule set; the row
    /// that opens the approvals raises maxTxWork to 6,150,000
    /// (`approvals::MAX_TX_WORK_ENTRY`), which fits it at 50 and 51.
    #[test]
    fn where_the_approvals_run_each_entry_counts_its_approvers_mark() {
        let below = Rules::champions_preview([1; 32]);
        assert!(below.version < crate::approvals::RULE_VERSION);
        let on = |r: &Rules| Rules { version: crate::approvals::RULE_VERSION, eth_approvals: true, ..r.clone() };
        let marked = on(&below);
        // The version alone, or the flag alone, counts no mark.
        let version_alone = Rules { eth_approvals: false, ..marked.clone() };
        let flag_alone = Rules { version: crate::approvals::RULE_VERSION - 1, ..marked.clone() };
        for r in [&version_alone, &flag_alone] {
            assert_eq!(entry_state_bytes(r), 440, "rule version {} flag {}", r.version, r.eth_approvals);
        }
        assert!(below.shared_signers_by_wallet_rules() && marked.shared_signers_by_wallet_rules());
        assert_eq!(APPROVER_MARK_BYTES, crate::work::sponsor::RECEIVABLE);
        assert_eq!((entry_state_bytes(&below), entry_state_bytes(&marked)), (440, 530));
        assert_eq!((max_approvals(&below), max_approvals(&marked)), (43, 43));
        for s in [0u32, 50, 54] {
            let (mut a, mut b) = (below.clone(), marked.clone());
            (a.state_ru_per_byte, b.state_ru_per_byte) = (s, s);
            assert_eq!(worst_approve(&b) - worst_approve(&a), 3_870 * u64::from(s), "stateRuPerByte {s}");
            assert_eq!(b.proposals_min_max_tx_work(), worst_approve(&b), "stateRuPerByte {s}");
        }
        let fifty = |r: &Rules| Rules { state_ru_per_byte: 50, ..r.clone() };
        assert_eq!(
            worst_approve(&fifty(&marked)) - worst_approve(&fifty(&below)),
            193_500,
            "43 marks, 90 bytes, 50 RU"
        );
        // Without the wallet rules each of 44 entries adds its mark too; the
        // rule set's registry doesn't hold at rule version 18, so this is
        // the price alone, not a rule set a node runs.
        let plain = Rules::proposals_preview([1; 32]);
        let s = u64::from(plain.state_ru_per_byte);
        assert_eq!(max_approvals(&plain), 44);
        let marks = |r: &Rules| entry_state_bytes(r) * max_approvals(&plain) as u64 * s;
        assert_eq!(marks(&on(&plain)) - marks(&plain), 3_960 * s, "44 marks without the wallet rules");
        // The floor's fault: the same words without the marks, its own with
        // them, each where maxTxWork is short of the worst.
        let old = "maxTxWork at least 4,968,728 + 19,156 x stateRuPerByte";
        let new = "maxTxWork at least 4,968,728 + 23,026 x stateRuPerByte";
        let floor = |r: &Rules| -> Vec<String> {
            r.faults_test_only().into_iter().filter(|f| f.starts_with("maxTxWork at least 4,968,728")).collect()
        };
        let short = |r: &Rules| Rules { max_tx_work: r.proposals_min_max_tx_work() - 1, ..r.clone() };
        let fits = |r: &Rules| Rules { max_tx_work: r.proposals_min_max_tx_work(), ..r.clone() };
        let (short_below, short_on) = (floor(&short(&below)), floor(&short(&marked)));
        assert!(short_below.len() == 1 && short_below[0].starts_with(old), "{short_below:?}");
        assert!(short_on.len() == 1 && short_on[0].starts_with(new), "{short_on:?}");
        assert!(floor(&fits(&below)).is_empty() && floor(&fits(&marked)).is_empty());
        let chain = Rules { max_tx_work: 6_000_000, ..fifty(&marked) };
        assert!(chain.proposals_min_max_tx_work() > 6_000_000 && floor(&chain).len() == 1, "the marks need more");
        let raised = Rules { max_tx_work: crate::approvals::MAX_TX_WORK_ENTRY, ..marked.clone() };
        for s in [50, 51] {
            assert!(floor(&Rules { state_ru_per_byte: s, ..raised.clone() }).is_empty(), "stateRuPerByte {s}");
        }
    }
}
