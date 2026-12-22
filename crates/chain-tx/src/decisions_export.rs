//! The decision export (P61 1.28 "Decision export", the draft rules
//! :13066-13249), which rule version 18 opens
//! (openings.py's `BRIDGE_FROM`): a wave's controller names, for each
//! decision, the Ethereum contract its results go to (its export line)
//! and the notice and window an exported outbox entry asks for.
//! chain-exec's `decisions::export` holds the records' lookup and a
//! result's `winnersHash`; the export itself, DECISION_EXPORT, writes an
//! outbox entry of kind 8 DECISION (1.31) and is the only reader of these
//! records.
//!
//! - **Gate**: `Rules::decision_export`, "runs DECISION_EXPORT_SET"
//!   (0x060B at opVersion 1), which `open` adds. It needs rule version 7's
//!   decisions (`Rules::waves`): a rule set with it and without them is
//!   invalid (`faults`). Rule versions 1 to 17 and rule set L run none of
//!   it, so step 1 refuses the operation there as a version it doesn't run
//!   (0x0107).
//! - **Signers** (:13083-13089): a bound wallet of the wave's controller,
//!   with principal p. It is wallet-only (a session key fails 0x020D at
//!   step 5, and no grant lists it), and takes no principal zero (0x020C,
//!   header field 2). Step 9 as for 1.16's operations: 0x210D, then 0x2507
//!   (chain-exec's `waves::gated`), then 5.7's order.
//! - **Class** (:13091-13111): POLICY, for a wallet with its own rules
//!   (`wallet_rules::CLASSES`) and for an identity with a policy
//!   (`envelope`'s `policy_class_in`).
//! - **Step 6** is `decision_ops::check_decision_export_set`, the handler
//!   chain-exec's `handlers::export_set`, the price `work`'s, 52,500 RU
//!   (5.4, :13215), the same admitted.
//! - **The lookup's reads** (:13131-13143): the head, then a binary search
//!   over versions 1 to head, then the found version read again, each at
//!   the read price whether the version read is present or absent
//!   (`search_reads`).
//! - **Keys**: none. The notice and window bounds are step 6's own
//!   (`NOTICE_MIN_SEC`, `NOTICE_MAX_SEC`, `WINDOW_MIN_SEC`,
//!   `WINDOW_MAX_SEC`), so the opening row's entry sets nothing for it.

use crate::ops::code;
use crate::params::Param;
use crate::rules::Rules;
use crate::versions::Definition;

/// The rule version that opens the section (1.3; openings.py's
/// `BRIDGE_FROM`).
pub const RULE_VERSION: u32 = 18;

/// The operation `open` adds.
pub const OPS: [u16; 1] = [code::DECISION_EXPORT_SET];

/// Step 6's bounds on a line's settings (:13160-13175): a notice from a
/// day to 90 days, and a window from a day to 90 days. The window's bounds
/// and the notice's upper bound are the outbox's (the catalogue's
/// `outboxNoticeMaxSec`, `outboxWindowMinSec` and `outboxWindowMaxSec` as
/// proposed); the notice's day is the step's own, so the wave's members
/// see what a result will do before it can act on Ethereum, and it equals
/// the export's least notice (`exportNoticeMinSec`, 1.31).
pub const NOTICE_MIN_SEC: u32 = 86_400;
pub const NOTICE_MAX_SEC: u32 = 7_776_000;
pub const WINDOW_MIN_SEC: u32 = 86_400;
pub const WINDOW_MAX_SEC: u32 = 7_776_000;

/// Puts DECISION_EXPORT_SET into `d`: at opVersion 1, wallet-only, with
/// principal p alone (not in `principal_zero_ops`) and in no grant's list.
/// Opening it twice changes nothing. The rule set it makes needs rule
/// version 7's decisions (`faults`).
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

/// The keys the row that opens the section registers: none.
pub const KEYS: [u16; 0] = [];

/// The opening row's entry params (3.3): none, since it registers no key.
pub fn entry_params() -> Vec<Param> {
    Vec::new()
}

/// `r` with `open` put in force over its definition, whose price table it
/// keeps; its rule version and values stay as they were. A test composes
/// rule version 18 with it over rule version 17's rule set
/// (`Rules::export_preview`). Test-only, as `champion_keys::opened` is.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(mut r: Rules) -> Rules {
    let mut d = Definition::of(&r);
    open(&mut d);
    r.define(&d);
    r
}

/// The rule-set rule the decision export adds: DECISION_EXPORT_SET only
/// with rule version 7's decisions, whose Wave and Decision it reads.
/// Empty for a rule set without it.
pub fn faults(r: &Rules) -> Vec<String> {
    match r.decision_export() && !r.waves() {
        true => vec!["DECISION_EXPORT_SET only with rule version 7's waves and decisions (1.28)".into()],
        false => Vec::new(),
    }
}

/// The most records the lookup reads (:13141): the head, 32 probes and the
/// found version read again.
pub const SEARCH_READS_MAX: u32 = 34;

/// The most records the lookup reads for a decision whose
/// DecisionExportHead holds `head`, 0 with no head (:13131-13143): the head
/// alone with no head; else the head, the binary search's probes over
/// versions 1 to `head`, at most the bit length of `head`, and the found
/// version read again. A search over n versions halves what is left with
/// each probe, the larger half `floor(n / 2)`, so it probes at most
/// `bit_length(n)` times. 34 from a head of 2^31 up. DECISION_EXPORT is
/// admitted at this bound for the head stored when it is admitted.
pub const fn search_reads(head: u32) -> u32 {
    if head == 0 {
        1
    } else {
        2 + (u32::BITS - head.leading_zeros())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: [u8; 32] = [7; 32];

    /// The section opens at rule version 18, the rule version after the
    /// first chain's row 17, which runs none of it.
    #[test]
    fn rule_version_18_opens_it() {
        assert_eq!(RULE_VERSION, 18);
        let r = Rules::export_preview(N);
        assert_eq!(r.version, RULE_VERSION);
        assert!(r.decision_export() && r.waves());
        let row17 = crate::versions::definition(RULE_VERSION - 1).unwrap();
        assert!(!row17.runs(code::DECISION_EXPORT_SET, 1));
        assert_eq!(r.faults(), Vec::<String>::new());
    }

    /// Over rule version 17's rule set, `open` adds DECISION_EXPORT_SET at
    /// opVersion 1, wallet-only, at principal p alone and in no grant's
    /// list, and moves nothing else; twice changes nothing. No key.
    #[test]
    fn open_adds_the_export_alone() {
        let row17 = crate::versions::definition(RULE_VERSION - 1).unwrap();
        let mut want = row17.clone();
        open(&mut want);
        let r = Rules::export_preview(N);
        let d = Definition::of(&r);
        let c = code::DECISION_EXPORT_SET;
        assert!(d.runs(c, 1) && !row17.runs(c, 1) && !d.runs(c, 2));
        assert!(d.wallet_only_ops.contains(&c));
        assert!(!d.principal_zero_ops.contains(&c) && !d.principal_zero_only_ops.contains(&c));
        assert!(!d.grant_ops.contains(&c));
        let back = Definition { ops: row17.ops.clone(), wallet_only_ops: row17.wallet_only_ops.clone(), ..d.clone() };
        assert_eq!(&back, row17);
        assert_eq!(d.ops.len(), row17.ops.len() + 1);
        assert_eq!(want, d, "the preview is `open` over row 17's definition");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert!(KEYS.is_empty() && entry_params().is_empty());
        assert_eq!(opened(r.clone()), r, "opening it again changes nothing");
    }

    /// Its price (5.4, the draft rules): opWork 52,500 RU, a
    /// wallet of p's envelope, 25,700, four present reads, 14,800, and
    /// compute 12,000; the same in every price table, and the same
    /// admitted, whatever the body.
    #[test]
    fn its_price() {
        use crate::wave_ops::DecisionExportSet;
        use crate::work::{admission_op_work, base_op_work_in};
        assert_eq!(25_700 + 4 * 3_700 + 12_000, 52_500);
        let body = DecisionExportSet { export_line: [0x5a; 20], expected_export_version: 9, ..Default::default() };
        let op = crate::ops::Op::DecisionExportSet(body);
        for r in [Rules::export_preview(N), Rules::v1(N), Rules::with_later_ops(N)] {
            assert_eq!(base_op_work_in(code::DECISION_EXPORT_SET, &r), Some(52_500));
            assert_eq!(admission_op_work(&op, &r), Some(52_500));
        }
    }

    /// Steps 1, 5 and 6 at rule version 18, and its classes (:13083-13111):
    /// a bound wallet of the controller is admitted at 18, and rule version
    /// 17's definition refuses it 0x0107 at step 1; principal zero fails
    /// 0x020C naming header field 2, and a session key 0x020D naming header
    /// field 3. It is POLICY for a wallet with rules and for an identity
    /// with a policy. For a wallet with an EVERYDAY rule it is no payment
    /// and counts nothing (the draft rules;
    /// holds.py's NOT_PAYMENTS).
    #[test]
    fn admission_at_18_and_its_classes() {
        use crate::codes::{self, Reject};
        use crate::envelope::{admit, SignedTx};
        use crate::hash::ZERO32;
        use crate::header::TxHeader;
        use crate::ops::Op;
        use crate::testing::Wallet;
        use crate::wallet_rules::{wallet_op, WalletOp};
        use crate::wave_ops::DecisionExportSet;
        let r = Rules::export_preview(N);
        let wallet = Wallet::from_seed(b"decision export controller wallet");
        let header = |r: &Rules| TxHeader {
            rule_version: r.version,
            principal: [0x46; 32],
            key_type: 1,
            key_id: wallet.key_id(),
            not_before: 0,
            expires_at: 3_600_000,
            fee_mode: 3,
            max_fee: 10u128.pow(18),
            max_work: 1_000_000,
            ..TxHeader::default()
        };
        let op = Op::DecisionExportSet(DecisionExportSet {
            wave_id: [1; 32],
            decision_id: [2; 32],
            expected_export_version: 0,
            export_line: [0x5a; 20],
            export_notice_sec: 86_400,
            export_window_sec: 604_800,
        });
        let signed = |r: &Rules, h: TxHeader| {
            let mut t = SignedTx {
                network_id: r.network_id,
                header: h,
                op_type: op.code(),
                op_version: 1,
                body: op.to_value(),
                signatures: vec![],
            };
            let id = t.tx_id().unwrap();
            t.signatures = vec![wallet.entry(&id)];
            t.encode().unwrap()
        };
        let a = admit(&signed(&r, header(&r)), &r).expect("admitted at 18");
        assert_eq!(a.op, op);
        assert_eq!(a.policy_class(), Some(crate::shared::class::POLICY));
        // Rule version 17's definition: step 1, 0x0107.
        let mut r17 = Rules { version: RULE_VERSION - 1, ..r.clone() };
        r17.define(crate::versions::definition(RULE_VERSION - 1).unwrap());
        assert!(!r17.decision_export());
        assert_eq!(admit(&signed(&r17, header(&r17)), &r17).map(|_| ()), Err(Reject::new(codes::UNKNOWN_VERSION)));
        // Principal zero: header row 2.
        let zero = TxHeader { principal: ZERO32, ..header(&r) };
        assert_eq!(admit(&signed(&r, zero), &r).map(|_| ()), Err(Reject::header(codes::PRE_IDENTITY_OP, 2)));
        // A session key: wallet-only, step 5.
        assert!(r.key_types.contains(&2), "session keys are enabled");
        let key_id = Wallet::from_seed(b"decision export session key").key_id();
        let session = TxHeader { key_type: 2, key_id, auth_ref: [7; 32], ..header(&r) };
        assert_eq!(admit(&signed(&r, session), &r).map(|_| ()), Err(Reject::header(codes::WALLET_ONLY_OP, 3)));
        // The classes; no payment, so the window counts nothing.
        assert_eq!(wallet_op(&a.op, 0, &r.currency_asset), Some(WalletOp::Policy));
        assert_eq!(crate::holds::count(&a.op, &r), Ok(None));
        assert!(!crate::holds::debits_currency(&a.op, &r));
    }

    /// A rule set that runs DECISION_EXPORT_SET without rule version 7's
    /// decisions is invalid; the same rule set without it is not.
    #[test]
    fn the_export_needs_rule_version_7s_decisions() {
        let row6 = Rules::row6_preview(N);
        assert!(!row6.waves() && row6.faults().is_empty());
        let r = opened(row6.clone());
        assert!(r.decision_export());
        assert_eq!(r.faults(), ["DECISION_EXPORT_SET only with rule version 7's waves and decisions (1.28)"]);
        assert_eq!(faults(&row6), Vec::<String>::new());
    }

    /// Step 6 in field order (:13160-13175), each rule refused and at its
    /// accepted bounds, as the vector `exportSettings.step6` has them, each
    /// a change to a body that passes.
    #[test]
    fn step_6() {
        use crate::codes::{FIELD_BOUND, FIELD_RULE};
        use crate::decision_ops::check_decision_export_set as check;
        use crate::wave_ops::DecisionExportSet;
        assert_eq!(
            (NOTICE_MIN_SEC, NOTICE_MAX_SEC, WINDOW_MIN_SEC, WINDOW_MAX_SEC),
            (86_400, 90 * 86_400, 86_400, 90 * 86_400)
        );
        let base = DecisionExportSet {
            wave_id: [1; 32],
            decision_id: [2; 32],
            expected_export_version: 0,
            export_line: [0x5a; 20],
            export_notice_sec: 172_800,
            export_window_sec: 604_800,
        };
        assert_eq!(check(&base), Ok(()));
        // A change to the body, and the code and field it fails with.
        type Case = (fn(&mut DecisionExportSet), Option<(u16, u32)>);
        let cases: [Case; 15] = [
            (|b| b.wave_id = [0; 32], Some((FIELD_RULE, 1))),
            (|b| b.decision_id = [0; 32], Some((FIELD_RULE, 2))),
            (|b| b.expected_export_version = u32::MAX, Some((FIELD_BOUND, 3))),
            (|b| b.export_line = [0; 20], Some((FIELD_RULE, 5))),
            (
                |b| {
                    b.export_line = [0; 20];
                    b.export_notice_sec = 0;
                },
                Some((FIELD_RULE, 6)),
            ),
            (|b| b.export_notice_sec = 7_776_001, Some((FIELD_BOUND, 5))),
            // With a line, a notice under a day: 0x0109, field 5, before
            // the window is read.
            (|b| b.export_notice_sec = 86_399, Some((FIELD_BOUND, 5))),
            (
                |b| {
                    b.export_notice_sec = 0;
                    b.export_window_sec = 0;
                },
                Some((FIELD_BOUND, 5)),
            ),
            (|b| b.export_notice_sec = 86_400, None),
            (|b| b.export_window_sec = 86_399, Some((FIELD_BOUND, 6))),
            (|b| b.export_window_sec = 7_776_001, Some((FIELD_BOUND, 6))),
            (|b| b.export_notice_sec = 7_776_000, None),
            (
                |b| {
                    b.export_notice_sec = 86_400;
                    b.export_window_sec = 86_400;
                },
                None,
            ),
            (|b| b.export_window_sec = 7_776_000, None),
            (
                |b| {
                    b.export_line = [0; 20];
                    b.export_notice_sec = 0;
                    b.export_window_sec = 0;
                },
                None,
            ),
        ];
        for (i, (change, want)) in cases.iter().enumerate() {
            let mut b = base.clone();
            change(&mut b);
            let want = match want {
                Some((code, field)) => Err(crate::codes::Reject::field(*code, *field, 0)),
                None => Ok(()),
            };
            assert_eq!(check(&b), want, "case {i}");
        }
        // The largest expectedExportVersion that leaves room for the next.
        assert_eq!(check(&DecisionExportSet { expected_export_version: u32::MAX - 1, ..base }), Ok(()));
    }

    /// The search's probes over `n` versions at their worst, by its own
    /// steps: a probe leaves `ceil(n / 2) - 1` versions (`lo = mid + 1`)
    /// or `floor(n / 2)` (`hi = mid`), and the worse of the two after it.
    /// For every n to 4,096 by both branches, then by the larger half,
    /// which the small table shows is never the better one to drop.
    #[test]
    fn the_bound_by_head() {
        const N: usize = 4_096;
        let mut worst = vec![0u32; N + 1];
        for n in 1..=N {
            worst[n] = 1 + worst[n / 2].max(worst[n.div_ceil(2) - 1]);
            assert!(worst[n / 2] >= worst[n.div_ceil(2) - 1], "{n}");
            assert_eq!(search_reads(n as u32), 2 + worst[n], "head {n}");
        }
        let by_halves = |mut n: u64| {
            let mut probes = 0;
            while n > 0 {
                n /= 2;
                probes += 1;
            }
            probes
        };
        for head in [65_535, 65_536, 1 << 20, (1 << 31) - 1, 1 << 31, u32::MAX - 1, u32::MAX] {
            assert_eq!(search_reads(head), 2 + by_halves(u64::from(head)), "head {head}");
        }
        assert_eq!(search_reads(0), 1);
        assert_eq!((search_reads(1), search_reads(2), search_reads(3), search_reads(4)), (3, 4, 4, 5));
        assert_eq!(search_reads(40), 8, "the search vector's 40 versions: 6 probes at most");
        assert_eq!(search_reads((1 << 31) - 1), 33);
        assert_eq!((search_reads(1 << 31), search_reads(u32::MAX)), (SEARCH_READS_MAX, SEARCH_READS_MAX));
    }
}
