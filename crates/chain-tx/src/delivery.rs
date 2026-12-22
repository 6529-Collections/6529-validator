//! The decision export and the delivery jobs (P61 1.31, "Decision export
//! and delivery jobs", the draft rules),
//! which rule version 18 opens (openings.py's `BRIDGE_FROM`): DECISION_EXPORT
//! (0x0D09) puts a decision's final result into the outbox as an entry of
//! kind 8 DECISION; DELIVERY_JOB_FUND (0x0D0A) puts a rising bounty on a
//! pending entry; DELIVERY_FEE_CLAIM (0x0D0B) collects an earned one;
//! DELIVERY_JOB_SETTLE (0x0D0C) ends an expired entry the outbox's checks
//! left pending and returns its jobs; the queue item DELIVERY_JOB_END
//! (0x0F79) returns what nobody earned or claimed. The bodies and step 6
//! are `delivery_ops`'; the prices `work::delivery`'s.
//!
//! - **The switch** (:15294-15324): `Rules::delivery`, "runs
//!   DELIVERY_FEE_CLAIM", which `open` adds with the other three. A
//!   decision's export settings, the lookup and `winnersHash` are 1.28's
//!   (`decisions_export`), which the row that opens this section opens
//!   too.
//! - **Step 1** (:15326-15334): deliveryOpen gates the two that start
//!   something (`STARTS`): while it is 0, DECISION_EXPORT and
//!   DELIVERY_JOB_FUND are refused 0x0107, inadmissible, and pay no fee
//!   (`Rules::accepts_op`); the exits are accepted whatever its value. The
//!   opening entry sets it 1.
//! - **Signers** (:15347-15366): in row 18 all four are wallet-only (a session key
//!   fails 0x020D at step 5, no grant lists them). DECISION_EXPORT takes
//!   principal zero or a bound wallet's p; the other three principal zero
//!   alone (0x020C, header field 2): money lives at addresses.
//! - **The keys** (:15458-15501,`params::KEYS_DELIVERY`):
//!   outboxWindowMinSec, outboxWindowMaxSec, outboxNoticeMaxSec,
//!   outboxOpenRegister, exportClaimWindowMs, deliveryOpen and
//!   exportNoticeMinSec, set by the row's entry; rules (4) to (10) are
//!   `Rules::faults`' (`delivery_key_faults`).
//! - `minTxRuleVersion` stays: the rule version only admits what earlier
//!   ones refused at step 1 (0x0107).

use crate::ops::code;
use crate::params::{self, Param, KEYS_DELIVERY};
use crate::rules::Rules;
use crate::versions::Definition;

/// The rule version that opens the section (1.3; openings.py's
/// `BRIDGE_FROM`), as 1.28's
/// (`decisions_export::RULE_VERSION`).
pub const RULE_VERSION: u32 = crate::decisions_export::RULE_VERSION;

/// The four operations, in the order `open` adds them.
pub const OPS: [u16; 4] =
    [code::DECISION_EXPORT, code::DELIVERY_JOB_FUND, code::DELIVERY_FEE_CLAIM, code::DELIVERY_JOB_SETTLE];

/// The two that start something, which deliveryOpen 0 refuses at step 1.
pub const STARTS: [u16; 2] = [code::DECISION_EXPORT, code::DELIVERY_JOB_FUND];

/// The three that take principal zero alone.
pub const PRINCIPAL_ZERO_ONLY_OPS: [u16; 3] =
    [code::DELIVERY_JOB_FUND, code::DELIVERY_FEE_CLAIM, code::DELIVERY_JOB_SETTLE];

/// The classes of the queue item that returns a job's money,
/// DELIVERY_JOB_END (0x0F79, chain-state's `queue::DELIVERY_JOB_END`;
/// :15778-15792), on queue 1, its `data` the class byte: class 1 JOBS,
/// `objectRef` the entry's index, queued by an entry's first job; class 2
/// CLAIM_END, `objectRef` the jobId, queued when a job becomes EARNED.
/// Nobody signs it and it pays no fee.
pub const CLASS_JOBS: u8 = 1;
pub const CLASS_CLAIM_END: u8 = 2;

/// A JOBS item is due a day after the entry's OUTBOX_END is
/// (:15652-15655): the entry's `expiresAt x 1,000 + 3,600,000 +
/// 86,400,000`, so it runs the night after that item does.
pub const JOBS_LAG_MS: u64 = 3_600_000 + 86_400_000;

/// Puts the four operations into `d`: each at opVersion 1, wallet-only,
/// at principal zero; DECISION_EXPORT at a bound wallet's p too. Adding
/// them twice changes nothing.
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
        add(&mut d.wallet_only_ops, c);
        add(&mut d.principal_zero_ops, c);
    }
    for c in PRINCIPAL_ZERO_ONLY_OPS {
        add(&mut d.principal_zero_only_ops, c);
    }
}

/// The keys the row that opens the section registers (3.2, marked [18]).
pub const KEYS: [u16; 7] = KEYS_DELIVERY;

/// The entry's values for the seven keys, ascending (:15460-15468): the
/// opening rule version's entry opens the export and the jobs
/// (deliveryOpen 1) with no open register (outboxOpenRegister 0, until a
/// release lists one).
pub const ENTRY: [(u16, u128); 7] = [
    (params::OUTBOX_WINDOW_MIN_SEC, 86_400),
    (params::OUTBOX_WINDOW_MAX_SEC, 7_776_000),
    (params::OUTBOX_NOTICE_MAX_SEC, 7_776_000),
    (params::OUTBOX_OPEN_REGISTER, 0),
    (params::EXPORT_CLAIM_WINDOW_MS, 2_592_000_000),
    (params::DELIVERY_OPEN, 1),
    (params::EXPORT_NOTICE_MIN_SEC, 86_400),
];

/// The row's entry params for the seven keys (3.3), ascending.
pub fn entry_params() -> Vec<Param> {
    let out: Vec<Param> = ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = params::key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect();
    debug_assert!(out.iter().map(|(k, _)| *k).eq(KEYS_DELIVERY));
    out
}

/// Puts the entry's values in force on `r` in place.
pub fn set_entry_values(r: &mut Rules) {
    r.outbox_window_min_sec = 86_400;
    r.outbox_window_max_sec = 7_776_000;
    r.outbox_notice_max_sec = 7_776_000;
    r.outbox_open_register = 0;
    r.export_claim_window_ms = 2_592_000_000;
    r.delivery_open = 1;
    r.export_notice_min_sec = 86_400;
}

/// `r` with 1.28's `decisions_export::open` and this section's `open` put
/// in force over its definition, whose price table it keeps, and the
/// entry's values set; its rule version and other values stay as they
/// were. Test-only, as `decisions_export::opened` is.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(mut r: Rules) -> Rules {
    let mut d = Definition::of(&r);
    crate::decisions_export::open(&mut d);
    open(&mut d);
    r.define(&d);
    set_entry_values(&mut r);
    r
}

/// The notice and the window an exported entry carries (:15566-15574,
/// DECISION_EXPORT's check 3): the settings fitted to the keys in force,
/// never refused for a setting over them, `min(max(exportNoticeSec,
/// exportNoticeMinSec), outboxNoticeMaxSec)` and `exportWindowSec` held
/// between outboxWindowMinSec and outboxWindowMaxSec. Rules (9) and (5)
/// keep each minimum at or below its maximum, so each is well defined.
pub fn effective(notice_sec: u32, window_sec: u32, r: &Rules) -> (u32, u32) {
    let notice = notice_sec.max(r.export_notice_min_sec).min(r.outbox_notice_max_sec);
    let window = window_sec.max(r.outbox_window_min_sec).min(r.outbox_window_max_sec);
    (notice, window)
}

/// A job's pay when its entry executes (:15675-15680), at T, the timestamp
/// of the head whose events are being delivered: `startAmount` at or before
/// `from = notBefore + noticeSec`; `maxAmount` when `riseSec` is 0 or T is
/// at or past `from + riseSec`; else `startAmount + floor((maxAmount -
/// startAmount) x (T - from) / riseSec)`. Step 6 keeps `startAmount <=
/// maxAmount <= 2.1e28`, so the product stays inside u128 (2.1e28 x 2^32 <
/// 2^128).
pub fn pay(start_amount: u128, max_amount: u128, rise_sec: u32, from: u64, t: u64) -> u128 {
    if t <= from {
        start_amount
    } else if rise_sec == 0 || t >= from.saturating_add(u64::from(rise_sec)) {
        max_amount
    } else {
        start_amount + (max_amount - start_amount) * u128::from(t - from) / u128::from(rise_sec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keys_and_their_entry() {
        assert_eq!(KEYS, [0x0F40, 0x0F41, 0x0F42, 0x0F46, 0x0F49, 0x0F4A, 0x0F4B]);
        let p = entry_params();
        assert_eq!(
            p.iter().map(|(k, v)| (*k, v.len())).collect::<Vec<_>>(),
            [(0x0F40, 4), (0x0F41, 4), (0x0F42, 4), (0x0F46, 2), (0x0F49, 8), (0x0F4A, 1), (0x0F4B, 4)]
        );
        assert_eq!(p[5], (params::DELIVERY_OPEN, vec![1]));
        for (k, name) in [
            (0x0F40, "outboxWindowMinSec"),
            (0x0F41, "outboxWindowMaxSec"),
            (0x0F42, "outboxNoticeMaxSec"),
            (0x0F46, "outboxOpenRegister"),
            (0x0F49, "exportClaimWindowMs"),
            (0x0F4A, "deliveryOpen"),
            (0x0F4B, "exportNoticeMinSec"),
        ] {
            assert_eq!(params::key_name_type(k).map(|n| n.0), Some(name.into()), "0x{k:04X}");
        }
        // Rule version 1's values are the entry's, so the entry changes
        // nothing a test of the rule set reads before the row.
        let mut r = Rules::v1([0; 32]);
        let v1 = r.clone();
        r.delivery_open = 0;
        r.export_notice_min_sec = 0;
        set_entry_values(&mut r);
        assert_eq!(r, v1);
        assert_eq!((r.delivery_open, r.outbox_open_register, r.export_notice_min_sec), (1, 0, 86_400));
        // Row 18 registers them, and the switch keeps them; no row before
        // does.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let held = v >= RULE_VERSION;
            assert!(KEYS.iter().all(|k| params::registered_keys(v).contains(k) == held), "rule version {v}");
        }
        assert!(KEYS.iter().all(|k| !params::registered_keys_l(1).contains(k)));
    }

    #[test]
    fn open_adds_the_four_once() {
        let mut d = Definition::of(&Rules::v1([0; 32]));
        open(&mut d);
        open(&mut d);
        for c in OPS {
            assert_eq!(d.ops.iter().filter(|o| o.0 == c).count(), 1, "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c) && d.principal_zero_ops.contains(&c));
        }
        assert!(!d.principal_zero_only_ops.contains(&code::DECISION_EXPORT));
        for c in PRINCIPAL_ZERO_ONLY_OPS {
            assert!(d.principal_zero_only_ops.contains(&c));
        }
        assert!(!Rules::v1([0; 32]).delivery() && opened(Rules::v1([0; 32])).delivery());
    }

    /// Step 1 at both values of deliveryOpen (:15326-15334, vector
    /// `jobsClosed`): at 1 all four are accepted; at 0 the export and the
    /// fund are refused 0x0107 and the claim and the settle still accepted.
    /// A rule set that does not run them accepts none at either value.
    #[test]
    fn step_1_gates_the_two_that_start_something() {
        let mut r = opened(Rules::v1([0; 32]));
        assert_eq!(r.delivery_open, 1);
        for c in OPS {
            assert!(r.accepts_op(c, 1), "0x{c:04X}");
            assert!(!r.accepts_op(c, 2), "0x{c:04X} at opVersion 2");
        }
        r.delivery_open = 0;
        for c in OPS {
            assert_eq!(r.accepts_op(c, 1), !STARTS.contains(&c), "0x{c:04X}");
            assert!(r.runs(c, 1), "0x{c:04X} still runs");
        }
        assert!(r.accepts_op(code::BALANCE_TRANSFER, 1) && r.delivery());
        let mut v1 = Rules::v1([0; 32]);
        for open in [1, 0] {
            v1.delivery_open = open;
            assert!(OPS.iter().all(|c| !v1.accepts_op(*c, 1)), "deliveryOpen {open}");
        }
    }

    #[test]
    fn the_notice_and_the_window_are_fitted_to_the_keys() {
        let mut r = Rules::v1([0; 32]);
        set_entry_values(&mut r);
        assert_eq!(effective(3_600, 3_600, &r), (86_400, 86_400));
        assert_eq!(effective(432_000, 604_800, &r), (432_000, 604_800));
        assert_eq!(effective(u32::MAX, u32::MAX, &r), (7_776_000, 7_776_000));
        r.outbox_notice_max_sec = 259_200;
        r.outbox_window_max_sec = 172_800;
        assert_eq!(effective(432_000, 604_800, &r), (259_200, 172_800));
        // A raised minimum lengthens the notice; a lowered maximum shortens
        // it, never below the minimum.
        r.export_notice_min_sec = 259_200;
        assert_eq!(effective(86_400, 86_400, &r), (259_200, 86_400));
        r.outbox_window_min_sec = 172_800;
        assert_eq!(effective(86_400, 86_400, &r), (259_200, 172_800));
    }

    /// The pay formula at its edges (:15675-15680).
    #[test]
    fn the_pay_rises_from_start_to_max() {
        let (s, m) = (2 * 10u128.pow(17), 2 * 10u128.pow(18));
        assert_eq!(pay(s, m, 21_600, 1_000, 999), s);
        assert_eq!(pay(s, m, 21_600, 1_000, 1_000), s);
        assert_eq!(pay(s, m, 21_600, 1_000, 1_001), s + (m - s) / 21_600);
        assert_eq!(pay(s, m, 21_600, 1_000, 1_000 + 10_800), s + (m - s) / 2);
        assert_eq!(pay(s, m, 21_600, 1_000, 1_000 + 21_599), s + (m - s) * 21_599 / 21_600);
        assert_eq!(pay(s, m, 21_600, 1_000, 1_000 + 21_600), m);
        assert_eq!(pay(s, m, 0, 1_000, 1_001), m);
        assert_eq!(pay(s, m, 0, 1_000, 1_000), s);
        // Floor, not rounding: 1 + floor(2 x 1 / 3) is 1.
        assert_eq!(pay(1, 3, 3, 0, 1), 1);
        let most = crate::bridge::AMOUNT_MAX;
        assert_eq!(
            pay(1, most, u32::MAX, 0, u64::from(u32::MAX) - 1),
            1 + (most - 1) * (u128::from(u32::MAX) - 1) / u128::from(u32::MAX)
        );
    }
}
