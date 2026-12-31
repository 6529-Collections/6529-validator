//! Rule 11 added escrow. This module defines what escrow adds
//! to a rule (`open`, `open_prize`), the parameters for its entry
//! (`ENTRY`, `entry_params`), the five operations' bodies and their step-6
//! rules. The row that opens escrow calls `open` (or `open_prize`) from its
//! `define`, with `params::KEYS_ESCROW` as its `keys_added`.
//!
//! - **Operations**, each at opVersion 1: ESCROW_CREATE, ESCROW_FUND,
//!   ESCROW_RELEASE, ESCROW_REFUND and ESCROW_CANCEL (0x0B01-0x0B05).
//! - **Signers**: all five wallet-only (0x020D at step 5 for a session
//!   key), with principal zero or the signing wallet's identity: the funder
//!   is the address that signs ESCROW_CREATE, and the money comes from its
//!   `Balance[ADDRESS a]`. None is among `ops::ADDRESS_ACCOUNT_OPS`, so step
//!   9's 0x2101 for a bound address is not theirs.
//! - **Templates**: CONTROLLED, fixed payees released by a controller; and
//!   DECISION_PRIZE, amounts by rank paid to a decision result's winners.
//!   `open` takes template 1 alone: template 2 is defined, not enabled,
//!   0x010A at step 6, until `open_prize`.
//! - **Holder kind 5** opens with it (`held_money::open`): an escrow's money
//!   is held at its id.
//! - `minTxRuleVersion` stays: no signed operation changes meaning.

use crate::codes::{self, Reject};
use crate::hash::{address_word, word_address, B32, ZERO32};
use crate::header::TxHeader;
use crate::ops::code;
use crate::params::{key_type, Param, KEYS_ESCROW};
use crate::rules::Rules;
use crate::schema::Value;
use crate::versions::Definition;
use crate::wave_ops::{body, list_field, BodyField};

/// The five operations, in the order `open` adds them.
pub const OPS: [u16; 5] =
    [code::ESCROW_CREATE, code::ESCROW_FUND, code::ESCROW_RELEASE, code::ESCROW_REFUND, code::ESCROW_CANCEL];

/// An escrow's template, fixed at its create.
pub mod template {
    /// Fixed payees and amounts, released by a controller.
    pub const CONTROLLED: u16 = 1;
    /// Amounts by rank, paid to a decision result's winners.
    pub const DECISION_PRIZE: u16 = 2;
}

/// `Escrow.status` (P31).
pub mod status {
    pub const FUNDING: u8 = 1;
    pub const ACTIVE: u8 = 2;
    pub const RELEASED: u8 = 3;
    pub const REFUNDED: u8 = 4;
    pub const CANCELLED: u8 = 5;

    /// RELEASED, REFUNDED and CANCELLED, which exclude each other.
    pub const fn terminal(s: u8) -> bool {
        matches!(s, RELEASED | REFUNDED | CANCELLED)
    }
}

/// A controller's kind, as BALANCE_TRANSFER's recipient kind.
pub mod controller {
    /// Template 2's: no controller.
    pub const NONE: u8 = 0;
    /// An identity: its bound wallet signs with it as the principal.
    pub const PRINCIPAL: u8 = 1;
    /// An address word: that wallet signs.
    pub const ADDRESS: u8 = 2;
}

/// ESCROW_CREATE's `payouts`, CE maximum and the rule's: at most 16, the
/// most winners a Result holds (P61 1.16).
pub const MAX_PAYOUTS: u32 = 16;
/// The highest rank a DECISION_PRIZE payout names.
pub const MAX_RANK: u8 = 16;

body! {
    /// A payout (`EscrowPayout`): CONTROLLED's payee with rank 0, or
    /// DECISION_PRIZE's rank with payee zero, and its amount.
    #[derive(Copy)]
    EscrowPayout {
        rank: u8 = "rank",
        payee: [u8; 20] = "payee",
        amount: u128 = "amount",
    }
}

list_field!(EscrowPayout);

body! {
    /// ESCROW_CREATE (0x0B01).
    EscrowCreate {
        template: u16 = "template",
        asset_id: B32 = "assetId",
        target: u128 = "target",
        initial_amount: u128 = "initialAmount",
        controller_kind: u8 = "controllerKind",
        controller: B32 = "controller",
        decision_id: B32 = "decisionId",
        result_time: u64 = "resultTime",
        deadline: u64 = "deadline",
        /// Zero for the funder.
        refund_to: [u8; 20] = "refundTo",
        payouts: Vec<EscrowPayout> = "payouts",
    }
}

body! {
    /// ESCROW_FUND (0x0B02).
    EscrowFund {
        escrow_id: B32 = "escrowId",
        amount: u128 = "amount",
    }
}

body! {
    /// ESCROW_RELEASE (0x0B03).
    EscrowRelease {
        escrow_id: B32 = "escrowId",
    }
}

body! {
    /// ESCROW_REFUND (0x0B04).
    EscrowRefund {
        escrow_id: B32 = "escrowId",
    }
}

body! {
    /// ESCROW_CANCEL (0x0B05).
    EscrowCancel {
        escrow_id: B32 = "escrowId",
    }
}

/// Puts escrow's five operations into `d`, CONTROLLED only, with holder
/// kind 5, over the definition before it. Adding them twice changes
/// nothing.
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
    crate::held_money::open(d);
}

/// `open`, and template 2, DECISION_PRIZE, enabled.
pub fn open_prize(d: &mut Definition) {
    open(d);
    d.escrow_prize = true;
}

/// The values escrow's row's entry sets (P61 "Escrow: rule version 11",
/// its constants), keys ascending: maxEscrowMs 350 days,
/// escrowSettleMarginMs 7 days and escrowEndRetries 7.
pub const ENTRY: [(u16, u128); 3] = [
    (0x0653, 30_240_000_000), // maxEscrowMs: 350 days
    (0x0655, 604_800_000),    // escrowSettleMarginMs: 7 days
    (0x0656, 7),              // escrowEndRetries
];

/// Escrow's entry params (3.3), each at its key's CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_ESCROW));
    ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect()
}

/// `r` with escrow open as its row would put it in force, for tests that
/// drive escrow without a rule version: `open` (or `open_prize` with
/// `prize`) over its definition, and `ENTRY`'s values set directly, since
/// no rule version registers the keys yet. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(mut r: Rules, prize: bool) -> Rules {
    let mut d = Definition::of(&r);
    if prize {
        open_prize(&mut d);
    } else {
        open(&mut d);
    }
    r.define(&d);
    let [(_, max_ms), (_, margin), (_, retries)] = ENTRY;
    r.max_escrow_ms = max_ms as u64;
    r.escrow_settle_margin_ms = margin as u64;
    r.escrow_end_retries = retries as u8;
    r
}

/// 3.2's bounds on escrow's keys, the messages of those `r` breaks, each
/// where `has` says the rule set registers the keys it reads:
/// `maxEscrowMs` plus `escrowEndRetries` + 1 days at most 364 days, so
/// every escrow ends within a year of its create; `escrowSettleMarginMs`
/// at least one queue bucket; `escrowEndRetries` at most 9, so a prize's
/// ESCROW_CREATE, which adds 1 + `escrowEndRetries` runs of the system
/// budget (`work::escrow::prize_items`), fits the maxTxWork floor even
/// signed by 16 passkeys: step 9's least maxWork for it is at most
/// 5,762,704 RU at 9, under 5,870,000, and at 10 at least 6,015,064 when
/// step 9 admits it (its co-signers need a policy), 5,966,800 with none
/// (`work::escrow`'s
/// `the_cap_keeps_a_16_passkey_prize_create_within_the_floor`).
/// `Rules::faults` runs them (`later_key_faults`), so they hold from the
/// row that registers `KEYS_ESCROW` and calls `open`, and never before it.
pub fn key_faults(r: &Rules, has: &dyn Fn(u16) -> bool) -> Vec<&'static str> {
    const DAY_MS: u64 = crate::rules::DAY_MS;
    let mut bad = Vec::new();
    // The first ESCROW_END runs at most a day after the deadline, when its
    // day bucket ends, and each postponement one bucket later.
    let retries = if has(0x0656) { u64::from(r.escrow_end_retries) } else { 0 };
    let last_end = (retries + 1).checked_mul(DAY_MS).and_then(|x| x.checked_add(r.max_escrow_ms));
    if has(0x0653) && last_end.is_none_or(|t| t > 364 * DAY_MS) {
        bad.push("maxEscrowMs plus escrowEndRetries + 1 days at most 364 days (escrow)");
    }
    if has(0x0655) && r.escrow_settle_margin_ms < DAY_MS {
        bad.push("escrowSettleMarginMs at least 86,400,000, one queue bucket (escrow)");
    }
    if has(0x0656) && r.escrow_end_retries > 9 {
        bad.push("escrowEndRetries from 0 to 9 (escrow)");
    }
    bad
}

// ------------------------------------------------------------- step 6

fn rule(field: u32, item: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, field, item)
}

fn bound(field: u32, item: u32) -> Reject {
    Reject::field(codes::FIELD_BOUND, field, item)
}

/// ESCROW_CREATE's step 6, in field order; the first rule that fails gives
/// the code, naming its field (and a payout's position from 1, or 0 for
/// the payouts' sum).
pub fn check_create(o: &EscrowCreate, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    // 1: CONTROLLED, or DECISION_PRIZE where the rule set enables it.
    let prize = match o.template {
        template::CONTROLLED => false,
        template::DECISION_PRIZE if rules.escrow_prize => true,
        _ => return Err(Reject::field(codes::BAD_ENUM, 1, 0)),
    };
    // 2: the currency in force.
    if o.asset_id != rules.currency_asset {
        return Err(rule(2, 0));
    }
    // 3, 4.
    if o.target == 0 || o.target > rules.max_amount {
        return Err(bound(3, 0));
    }
    if o.initial_amount > o.target {
        return Err(bound(4, 0));
    }
    // 5: a controller kind for template 1, none for template 2.
    match (prize, o.controller_kind) {
        (false, controller::PRINCIPAL | controller::ADDRESS) | (true, controller::NONE) => {}
        (false, _) => return Err(Reject::field(codes::BAD_ENUM, 5, 0)),
        (true, _) => return Err(rule(5, 0)),
    }
    // 6: template 1's controller non-zero, an address word for ADDRESS;
    // template 2's zero.
    let controller_ok = match prize {
        true => o.controller == ZERO32,
        false => {
            o.controller != ZERO32
                && (o.controller_kind != controller::ADDRESS || word_address(&o.controller).is_some())
        }
    };
    if !controller_ok {
        return Err(rule(6, 0));
    }
    // 7, 8: a decision and a result time for template 2 alone.
    if (o.decision_id != ZERO32) != prize {
        return Err(rule(7, 0));
    }
    if (o.result_time != 0) != prize {
        return Err(rule(8, 0));
    }
    // 9: after notBefore, within maxEscrowMs of it, and for a prize at
    // least escrowSettleMarginMs after its result time, each compared
    // before any subtraction.
    let deadline_ok = o.deadline > h.not_before
        && o.deadline - h.not_before <= rules.max_escrow_ms
        && (!prize || (o.deadline >= o.result_time && o.deadline - o.result_time >= rules.escrow_settle_margin_ms));
    if !deadline_ok {
        return Err(rule(9, 0));
    }
    // 10: zero for the funder, or another address than the signer's.
    if o.refund_to != [0; 20] && address_word(&o.refund_to) == h.key_id {
        return Err(rule(10, 0));
    }
    // 11: one payout at least, then each in list order, then the sum.
    if o.payouts.is_empty() {
        return Err(bound(11, 0));
    }
    let mut before: Option<&EscrowPayout> = None;
    for (i, x) in o.payouts.iter().enumerate() {
        let item = i as u32 + 1;
        let ok = x.amount >= 1
            && match prize {
                false => x.rank == 0 && x.payee != [0; 20] && before.is_none_or(|b| b.payee < x.payee),
                true => {
                    x.payee == [0; 20] && (1..=MAX_RANK).contains(&x.rank) && before.is_none_or(|b| b.rank < x.rank)
                }
            };
        if !ok {
            return Err(rule(11, item));
        }
        before = Some(x);
    }
    let sum = o.payouts.iter().try_fold(0u128, |acc, x| acc.checked_add(x.amount));
    if sum != Some(o.target) {
        return Err(rule(11, 0));
    }
    Ok(())
}

/// ESCROW_FUND's step 6: `escrowId` non-zero (0x010D, field 1), `amount`
/// from 1 to `maxAmount` (0x0109, field 2).
pub fn check_fund(o: &EscrowFund, rules: &Rules) -> Result<(), Reject> {
    check_id(&o.escrow_id)?;
    if o.amount == 0 || o.amount > rules.max_amount {
        return Err(bound(2, 0));
    }
    Ok(())
}

/// ESCROW_RELEASE's, ESCROW_REFUND's and ESCROW_CANCEL's step 6:
/// `escrowId` non-zero, 0x010D, field 1.
pub fn check_id(escrow_id: &B32) -> Result<(), Reject> {
    if *escrow_id == ZERO32 {
        return Err(rule(1, 0));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hex;
    use crate::ids;
    use crate::schema::registry;
    use crate::versions;

    const SIGNER: [u8; 20] = [0xa1; 20];
    const DAY: u64 = 86_400_000;
    const NOW: u64 = 1_800_000_000_000;

    fn header() -> TxHeader {
        TxHeader { key_type: 1, key_id: address_word(&SIGNER), not_before: NOW, ..TxHeader::default() }
    }

    fn rules(prize: bool) -> Rules {
        opened(Rules::with_later_ops([0; 32]), prize)
    }

    fn controlled() -> EscrowCreate {
        EscrowCreate {
            template: template::CONTROLLED,
            asset_id: ids::asset_fake6529(),
            target: 30,
            initial_amount: 10,
            controller_kind: controller::ADDRESS,
            controller: address_word(&[0xc0; 20]),
            deadline: NOW + 30 * DAY,
            payouts: vec![
                EscrowPayout { rank: 0, payee: [0x01; 20], amount: 10 },
                EscrowPayout { rank: 0, payee: [0x02; 20], amount: 20 },
            ],
            ..EscrowCreate::default()
        }
    }

    fn prize() -> EscrowCreate {
        EscrowCreate {
            template: template::DECISION_PRIZE,
            asset_id: ids::asset_fake6529(),
            target: 30,
            initial_amount: 30,
            decision_id: [0xde; 32],
            result_time: NOW + 10 * DAY,
            deadline: NOW + 17 * DAY,
            payouts: vec![
                EscrowPayout { rank: 1, payee: [0; 20], amount: 20 },
                EscrowPayout { rank: 2, payee: [0; 20], amount: 10 },
            ],
            ..EscrowCreate::default()
        }
    }

    /// The first row that may open escrow: rule version 11, escrow's and
    /// the fee sponsors' row. A row the table composes before it never
    /// does; the tests start from rule version 7's row, shipped, which
    /// never opens it, so a composed row 11 moves none of them.
    const FIRST_OPENING_ROW: u32 = 11;

    #[test]
    fn open_adds_five_wallet_only_operations_and_holder_kind_5() {
        for v in 1..=versions::FIRST_CHAIN.len() as u32 {
            let d = versions::definition(v).expect("a row");
            assert!(v >= FIRST_OPENING_ROW || OPS.iter().all(|c| !d.runs(*c, 1)), "rule version {v} opens escrow");
        }
        let base = versions::definition(7).expect("rule version 7's row").clone();
        let mut d = base.clone();
        open(&mut d);
        for c in OPS {
            assert!(d.runs(c, 1) && !base.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c) && d.principal_zero_ops.contains(&c), "0x{c:04X}");
            assert!(!d.principal_zero_only_ops.contains(&c), "0x{c:04X}: an identity signs it too");
            assert!(!crate::ops::ADDRESS_ACCOUNT_OPS.contains(&c), "0x{c:04X}: no 0x2101 at step 9");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}: no session key");
        }
        assert!(d.held_money && !d.escrow_prize);
        assert_eq!(d.ops.len(), base.ops.len() + 5);
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        let mut p = d.clone();
        open_prize(&mut p);
        assert!(p.escrow_prize);
        assert_eq!(Definition { escrow_prize: false, ..p.clone() }, d, "the prize flag alone");
        let mut p2 = p.clone();
        open_prize(&mut p2);
        assert_eq!(p2, p);
        // Nothing else moves.
        let back = Definition {
            ops: base.ops.clone(),
            wallet_only_ops: base.wallet_only_ops.clone(),
            principal_zero_ops: base.principal_zero_ops.clone(),
            held_money: false,
            ..d.clone()
        };
        assert_eq!(back, base);
    }

    #[test]
    fn the_entry_sets_the_three_keys() {
        let p = entry_params();
        assert_eq!(p.iter().map(|(k, _)| *k).collect::<Vec<_>>(), KEYS_ESCROW);
        let r = rules(true);
        for (k, v) in &p {
            assert_eq!(r.param(*k).as_ref(), Some(v), "0x{k:04X}");
        }
        assert_eq!(
            (r.max_escrow_ms, r.escrow_settle_margin_ms, r.escrow_end_retries),
            (350 * DAY, 7 * DAY, 7),
            "350 days, 7 days, 7"
        );
    }

    /// The rule version 11 row as a row of `versions::FIRST_CHAIN` would
    /// carry it, kept inside this test: its keys added, its entry and its
    /// definition over rule version 7's row, shipped. The schedule puts a
    /// row in force this way (`Tail::push`: `define`, then `apply_params`
    /// of its entry, the keys registered with it). No row before 11
    /// registers the keys, so rule version 7's rule set refuses the entry;
    /// the test sets the entry's values as `opened` does, and the bounds'
    /// gate is `key_faults` with row 7's keys and the row's.
    #[test]
    fn a_test_row_registers_the_keys_its_entry_sets_and_the_bounds_hold() {
        let row = versions::Version {
            what: "escrow (a test row)",
            keys_added: &KEYS_ESCROW,
            entry: entry_params,
            define: open_prize,
            outbound: false,
            dormant: false,
        };
        for v in 1..=versions::FIRST_CHAIN.len() as u32 {
            let keys = crate::params::registered_keys(v);
            let has = keys.iter().any(|k| row.keys_added.contains(k));
            assert!(v >= FIRST_OPENING_ROW || !has, "rule version {v} registers escrow's keys");
        }
        let mut d = versions::definition(7).expect("rule version 7's row").clone();
        (row.define)(&mut d);
        let mut r = Rules::row7_preview([0; 32]);
        r.define(&d);
        let entry = (row.entry)();
        // Its entry sets exactly the keys it adds.
        assert_eq!(entry.iter().map(|(k, _)| *k).collect::<Vec<_>>(), row.keys_added);
        let mut keys: Vec<u16> = crate::params::registered_keys(7).to_vec();
        assert!(!keys.iter().any(|k| row.keys_added.contains(k)), "rule version 7 registers none of them");
        assert_eq!(r.clone().apply_params(&entry), Err(crate::params::ParamError::NotRegistered(0x0653)));
        let r = opened(r, true);
        // Each value at its key's CE width, as the row's entry carries it.
        for (k, v) in &entry {
            assert_eq!(r.param(*k).as_ref(), Some(v), "0x{k:04X}");
        }
        assert_eq!((r.max_escrow_ms, r.escrow_settle_margin_ms, r.escrow_end_retries), (350 * DAY, 7 * DAY, 7));
        keys.extend(row.keys_added);
        let has = |k: u16| keys.contains(&k);
        assert!(key_faults(&r, &has).is_empty(), "the entry's values hold every bound");
        assert!(OPS.iter().all(|c| r.runs(*c, 1)) && r.escrow_prize && r.held_money);
        // A value past a bound, set by an entry of this row: refused.
        let mut rb = r.clone();
        rb.max_escrow_ms = 360 * DAY;
        assert_eq!(key_faults(&rb, &has), ["maxEscrowMs plus escrowEndRetries + 1 days at most 364 days (escrow)"]);
    }

    /// An entry value of 10 for escrowEndRetries, one past 3.2's cap of 9,
    /// is past the bound; the row's own entry, 7, and 9 are not. This
    /// checks `key_faults` on the values alone: each entry's bytes are
    /// decoded by hand onto the row's rule set (row 7 with escrow open),
    /// checked against `param`, and `key_faults` runs with escrow's keys.
    /// Nothing here runs `apply_params` or `Rules::faults`, since no row of
    /// the table registers escrow's keys yet; the schedule's refusal of
    /// such an entry is tested once row 11 is in the table.
    #[test]
    fn an_entry_value_of_10_end_retries_is_past_the_bound() {
        let entry = entry_params();
        assert_eq!(entry.last(), Some(&(0x0656, vec![7])), "the entry keeps 7, a uint8");
        let with_retries = |n: u8| {
            let mut e = entry.clone();
            e[2].1 = vec![n];
            e
        };
        let has = |k: u16| KEYS_ESCROW.contains(&k);
        let faults_of = |e: &[Param]| {
            let mut r = opened(Rules::row7_preview([0; 32]), true);
            for (k, v) in e {
                let n = v.iter().fold(0u128, |a, b| (a << 8) | u128::from(*b));
                match *k {
                    0x0653 => r.max_escrow_ms = n as u64,
                    0x0655 => r.escrow_settle_margin_ms = n as u64,
                    0x0656 => r.escrow_end_retries = n as u8,
                    k => panic!("0x{k:04X} is not escrow's"),
                }
                assert_eq!(r.param(*k).as_ref(), Some(v), "0x{k:04X} as the entry carries it");
            }
            key_faults(&r, &has)
        };
        assert!(faults_of(&entry).is_empty(), "the row's entry");
        assert!(faults_of(&with_retries(9)).is_empty(), "9, the cap");
        assert_eq!(faults_of(&with_retries(10)), ["escrowEndRetries from 0 to 9 (escrow)"]);
    }

    /// 17 payouts, one past the list's CE maximum, hand-built since the
    /// encoder writes no list past its bound: step 1 refuses the bytes,
    /// 0x0109 with detail 0 (step 1 names no field).
    #[test]
    fn seventeen_payouts_fail_step_1() {
        use crate::envelope::SignedTx;
        let mut b = prize();
        b.payouts = (1..=16u8).map(|rank| EscrowPayout { rank, payee: [0; 20], amount: 1 }).collect();
        (b.target, b.initial_amount) = (16, 16);
        let tx = SignedTx {
            network_id: [0; 32],
            header: header(),
            op_type: code::ESCROW_CREATE,
            op_version: 1,
            body: crate::ops::Op::EscrowCreate(Box::new(b)).to_value(),
            signatures: vec![crate::header::SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }],
        };
        let bytes = tx.encode().unwrap();
        assert!(SignedTx::decode(&bytes).is_ok(), "16 decode");
        // The payouts are the body's last field, before the signature list:
        // a uint32 count, then each (uint8 rank, address payee, uint128
        // amount).
        const PAYOUT: usize = 1 + 20 + 16;
        let sigs = tx.signatures_ce();
        let end = bytes.len() - sigs.len();
        let start = end - 16 * PAYOUT - 4;
        assert_eq!(bytes[start..start + 4], [0, 0, 0, 16], "the payouts' count");
        let mut over = bytes[..start].to_vec();
        over.extend(17u32.to_be_bytes());
        over.extend(&bytes[start + 4..end]);
        over.extend(&bytes[end - PAYOUT..end]);
        over.extend(&sigs);
        assert_eq!(SignedTx::decode(&over).err(), Some(Reject::new(codes::FIELD_BOUND)));
    }

    #[test]
    fn the_keys_bounds() {
        let r = rules(true);
        let all = |_: u16| true;
        assert!(key_faults(&r, &all).is_empty());
        let faults = |f: &dyn Fn(&mut Rules)| {
            let mut x = r.clone();
            f(&mut x);
            key_faults(&x, &all)
        };
        // At most 9 retries: 10 is refused for that alone.
        let cap = "escrowEndRetries from 0 to 9 (escrow)";
        assert!(faults(&|x| x.escrow_end_retries = 9).is_empty());
        assert_eq!(faults(&|x| x.escrow_end_retries = 10), [cap]);
        // The last run at most retries + 1 days after the deadline: 356
        // days with the entry's 7, 364; 357 days, one day past.
        assert!(faults(&|x| x.max_escrow_ms = 356 * DAY).is_empty());
        let past = "maxEscrowMs plus escrowEndRetries + 1 days at most 364 days (escrow)";
        assert_eq!(faults(&|x| x.max_escrow_ms = 357 * DAY), [past]);
        // 350 days and 14 retries: past 364 days, and past the cap.
        assert_eq!(faults(&|x| x.escrow_end_retries = 14), [past, cap]);
        assert_eq!(faults(&|x| x.max_escrow_ms = u64::MAX).len(), 1, "no overflow");
        assert_eq!(
            faults(&|x| x.escrow_settle_margin_ms = DAY - 1),
            ["escrowSettleMarginMs at least 86,400,000, one queue bucket (escrow)"]
        );
        assert!(faults(&|x| x.escrow_settle_margin_ms = DAY).is_empty());
        // Each bound where its keys are registered alone.
        let mut bad = r.clone();
        (bad.max_escrow_ms, bad.escrow_settle_margin_ms, bad.escrow_end_retries) = (u64::MAX, 0, 15);
        let only = |k: u16| move |x: u16| x == k;
        assert_eq!(
            key_faults(&bad, &only(0x0655)),
            ["escrowSettleMarginMs at least 86,400,000, one queue bucket (escrow)"]
        );
        assert_eq!(key_faults(&bad, &only(0x0656)), ["escrowEndRetries from 0 to 9 (escrow)"]);
        assert_eq!(
            key_faults(&bad, &only(0x0653)),
            ["maxEscrowMs plus escrowEndRetries + 1 days at most 364 days (escrow)"]
        );
        assert!(key_faults(&bad, &|_| false).is_empty());
        // `Rules::faults` runs them where the keys are in force: no rule
        // version registers them before escrow's row, so a rule set without
        // that row is not refused for escrow's values.
        assert!(!bad.keys_in_force().iter().any(|k| KEYS_ESCROW.contains(k)));
        assert_eq!(bad.faults_test_only(), r.faults_test_only());
    }

    #[test]
    fn step_6_of_a_controlled_create() {
        let (h, r) = (header(), rules(false));
        assert_eq!(check_create(&controlled(), &h, &r), Ok(()));
        let with = |f: &dyn Fn(&mut EscrowCreate)| {
            let mut o = controlled();
            f(&mut o);
            check_create(&o, &h, &r)
        };
        let field = |c: u16, f: u32, i: u32| Err(Reject::field(c, f, i));
        use codes::{BAD_ENUM, FIELD_BOUND, FIELD_RULE};
        assert_eq!(with(&|o| o.template = 3), field(BAD_ENUM, 1, 0));
        assert_eq!(with(&|o| o.asset_id = ids::asset_6529()), field(FIELD_RULE, 2, 0));
        assert_eq!(with(&|o| o.target = 0), field(FIELD_BOUND, 3, 0));
        assert_eq!(with(&|o| o.target = r.max_amount + 1), field(FIELD_BOUND, 3, 0));
        assert_eq!(with(&|o| o.initial_amount = 31), field(FIELD_BOUND, 4, 0));
        assert_eq!(with(&|o| o.initial_amount = 30), Ok(()));
        assert_eq!(with(&|o| o.initial_amount = 0), Ok(()));
        assert_eq!(with(&|o| o.controller_kind = 0), field(BAD_ENUM, 5, 0));
        assert_eq!(with(&|o| o.controller_kind = 3), field(BAD_ENUM, 5, 0));
        assert_eq!(with(&|o| o.controller = ZERO32), field(FIELD_RULE, 6, 0));
        assert_eq!(with(&|o| o.controller = [0xff; 32]), field(FIELD_RULE, 6, 0), "not an address word");
        assert_eq!(with(&|o| (o.controller_kind, o.controller) = (controller::PRINCIPAL, [0xff; 32])), Ok(()));
        assert_eq!(with(&|o| o.decision_id = [1; 32]), field(FIELD_RULE, 7, 0));
        assert_eq!(with(&|o| o.result_time = 1), field(FIELD_RULE, 8, 0));
        assert_eq!(with(&|o| o.deadline = NOW), field(FIELD_RULE, 9, 0));
        assert_eq!(with(&|o| o.deadline = 0), field(FIELD_RULE, 9, 0));
        assert_eq!(with(&|o| o.deadline = NOW + 350 * DAY), Ok(()));
        assert_eq!(with(&|o| o.deadline = NOW + 350 * DAY + 1), field(FIELD_RULE, 9, 0));
        assert_eq!(with(&|o| o.refund_to = SIGNER), field(FIELD_RULE, 10, 0));
        assert_eq!(with(&|o| o.refund_to = [0x99; 20]), Ok(()));
        assert_eq!(with(&|o| o.payouts.clear()), field(FIELD_BOUND, 11, 0));
        assert_eq!(with(&|o| o.payouts[1].amount = 0), field(FIELD_RULE, 11, 2));
        assert_eq!(with(&|o| o.payouts[0].rank = 1), field(FIELD_RULE, 11, 1));
        assert_eq!(with(&|o| o.payouts[0].payee = [0; 20]), field(FIELD_RULE, 11, 1));
        assert_eq!(with(&|o| o.payouts[1].payee = [0x01; 20]), field(FIELD_RULE, 11, 2), "ascending, no repeat");
        assert_eq!(with(&|o| o.payouts.reverse()), field(FIELD_RULE, 11, 2));
        assert_eq!(with(&|o| o.payouts[1].amount = 21), field(FIELD_RULE, 11, 0), "the sum");
        // The first rule that fails gives the code.
        assert_eq!(with(&|o| (o.target, o.deadline) = (0, 0)), field(FIELD_BOUND, 3, 0));
    }

    #[test]
    fn step_6_of_a_prize() {
        let h = header();
        // Defined, not enabled, until open_prize.
        assert_eq!(check_create(&prize(), &h, &rules(false)), Err(Reject::field(codes::BAD_ENUM, 1, 0)));
        let r = rules(true);
        assert_eq!(check_create(&prize(), &h, &r), Ok(()));
        let with = |f: &dyn Fn(&mut EscrowCreate)| {
            let mut o = prize();
            f(&mut o);
            check_create(&o, &h, &r)
        };
        let rule_at = |f: u32, i: u32| Err(Reject::field(codes::FIELD_RULE, f, i));
        assert_eq!(with(&|o| o.controller_kind = controller::ADDRESS), rule_at(5, 0));
        assert_eq!(with(&|o| o.controller = [1; 32]), rule_at(6, 0));
        assert_eq!(with(&|o| o.decision_id = ZERO32), rule_at(7, 0));
        assert_eq!(with(&|o| o.result_time = 0), rule_at(8, 0));
        // The margin: 7 days after the result time, before any subtraction.
        assert_eq!(with(&|o| o.deadline = NOW + 17 * DAY - 1), rule_at(9, 0));
        assert_eq!(with(&|o| o.result_time = NOW + 20 * DAY), rule_at(9, 0), "a deadline before the time");
        assert_eq!(with(&|o| o.payouts[0].payee = [1; 20]), rule_at(11, 1));
        assert_eq!(with(&|o| o.payouts[0].rank = 0), rule_at(11, 1));
        assert_eq!(with(&|o| o.payouts[1].rank = 17), rule_at(11, 2));
        assert_eq!(with(&|o| o.payouts[1].rank = 1), rule_at(11, 2), "ranks ascending");
        assert_eq!(with(&|o| o.payouts[1].rank = 16), Ok(()));
    }

    #[test]
    fn step_6_of_the_others() {
        let r = rules(false);
        assert_eq!(check_fund(&EscrowFund { escrow_id: [1; 32], amount: 1 }, &r), Ok(()));
        assert_eq!(
            check_fund(&EscrowFund { escrow_id: ZERO32, amount: 1 }, &r),
            Err(Reject::field(codes::FIELD_RULE, 1, 0))
        );
        assert_eq!(
            check_fund(&EscrowFund { escrow_id: [1; 32], amount: 0 }, &r),
            Err(Reject::field(codes::FIELD_BOUND, 2, 0))
        );
        assert_eq!(
            check_fund(&EscrowFund { escrow_id: [1; 32], amount: r.max_amount + 1 }, &r),
            Err(Reject::field(codes::FIELD_BOUND, 2, 0))
        );
        assert_eq!(check_id(&ZERO32), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
        assert_eq!(check_id(&[1; 32]), Ok(()));
    }

    /// The EIP-712 types: each body's fields with its referenced type
    /// after it.
    #[test]
    fn the_eip712_types() {
        let r = registry();
        let want = [
            (
                code::ESCROW_CREATE,
                "EscrowCreateBody(uint16 template,bytes32 assetId,uint128 target,uint128 initialAmount,\
                 uint8 controllerKind,bytes32 controller,bytes32 decisionId,uint64 resultTime,uint64 deadline,\
                 address refundTo,EscrowPayout[] payouts)EscrowPayout(uint8 rank,address payee,uint128 amount)",
            ),
            (code::ESCROW_FUND, "EscrowFundBody(bytes32 escrowId,uint128 amount)"),
            (code::ESCROW_RELEASE, "EscrowReleaseBody(bytes32 escrowId)"),
            (code::ESCROW_REFUND, "EscrowRefundBody(bytes32 escrowId)"),
            (code::ESCROW_CANCEL, "EscrowCancelBody(bytes32 escrowId)"),
        ];
        for (c, t) in want {
            let op = r.op(c).expect("a row");
            let primary = op.primary.expect("an envelope operation");
            assert_eq!(r.encode_type(&format!("{primary}Body")), t, "0x{c:04X}");
            assert!(!hex(&r.type_hash(primary)).is_empty());
        }
    }

    #[test]
    fn bodies_round_trip_through_their_schema() {
        for o in [
            crate::ops::Op::EscrowCreate(Box::new(controlled())),
            crate::ops::Op::EscrowCreate(Box::new(prize())),
            crate::ops::Op::EscrowFund(EscrowFund { escrow_id: [3; 32], amount: 5 }),
            crate::ops::Op::EscrowRelease(EscrowRelease { escrow_id: [3; 32] }),
            crate::ops::Op::EscrowRefund(EscrowRefund { escrow_id: [3; 32] }),
            crate::ops::Op::EscrowCancel(EscrowCancel { escrow_id: [3; 32] }),
        ] {
            let v = o.to_value();
            assert_eq!(crate::ops::Op::from_value(o.code(), &v).as_ref(), Some(&o));
            let primary = registry().op(o.code()).and_then(|x| x.primary).expect("a primary type");
            let ty = crate::schema::Ty::Struct(format!("{primary}Body").leak());
            let mut ce = Vec::new();
            assert!(registry().encode(&ty, &v, &mut ce).is_ok(), "0x{:04X}", o.code());
            assert!(!ce.is_empty());
        }
    }
}
