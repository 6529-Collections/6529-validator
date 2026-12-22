//! Batch payments (P61 "Batch payments", the draft rules
//! lines 23922-24104): BATCH_TRANSFER (0x0909), its body and step-6 rules,
//! what the row that opens it puts in a rule version's definition
//! (`open`), and its state bound. Rule version 18 opens the section; its
//! row calls `open` from its `define`, and no row of the table does yet.
//! Before it, and in rule set L, step 1 refuses BATCH_TRANSFER, 0x0107.
//! Batch payments add no key and nothing to the row's entry.
//!
//! - **The operation.** One wallet, principal zero, pays 1 to 32 addresses
//!   in one transaction, all or nothing. Each output is credited as a
//!   BALANCE_TRANSFER from an address account is under the rule set in
//!   force (held transfers: at once, or held until its claim). An output
//!   over a pending bound fails the whole transaction with its position.
//!   chain-exec's `handlers::batch` runs it.
//! - **Signers.** Wallet-only and always principal zero: step 5 refuses a
//!   principal 0x020C, so a session key, whose header names its identity,
//!   never reaches the wallet-only rule (0x020D); a wallet's header with an
//!   authRef at principal zero fails 0x010E.
//! - **Prices** (5.4, rule version 7's method): BALANCE_TRANSFER's opWork
//!   at the start, `work::batch_output` per output and `work::held_extra`
//!   where an output is held; the bound counts `handler_bound_bytes`.
//! - **A wallet with a policy** (1.29): a batch of the currency is one
//!   payment of its outputs' sum (`wallet_rules::wallet_op`), and
//!   delayed large payments count that sum (`holds::count`).

use crate::codes::{self, Reject};
use crate::hash::{word_address, B32};
use crate::header::TxHeader;
use crate::ops::code;
use crate::rules::Rules;
use crate::schema::Value;
use crate::versions::Definition;

/// The rule version whose row opens batch payments (1.3, line 370 at
/// draft A; the reference's openings.py BATCH_FROM).
pub const OPENING_RULE_VERSION: u32 = 18;

/// The most outputs one batch carries: CE's maximum of the list. A 33rd
/// fails decoding, 0x0109.
pub const MAX_OUTPUTS: u32 = 32;

/// An output's compute when it credits, an estimate until the calibrated
/// run measures it; its reads are `work::batch_output`'s: the recipient's
/// Receivable, Balance and IdToNumber present.
pub const OUTPUT_COMPUTE: u64 = 2_000;

/// A held output's own records, which the bound counts beside a first
/// credit's 564: its Pending record (162), its balance (151), the
/// recipient's first PendingCount (115) and a QueueItem (133), 561 bytes.
pub const OUTPUT_HELD_BYTES: u64 = 162 + 151 + 115 + 133;

/// What the bound counts once for a batch: the sender's first
/// PendingCount (115), a first QueueBucket (87) and the Queue (95), 297
/// bytes.
pub const ONCE_BYTES: u64 = 115 + 87 + 95;

/// One payment of a batch: `BatchOutput(address to, uint128 amount)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchOutput {
    pub to: [u8; 20],
    pub amount: u128,
}

/// BATCH_TRANSFER's body: `BatchTransferBody(bytes32 assetId, BatchOutput[]
/// outputs)`, body fields 1 and 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchTransfer {
    pub asset_id: B32,
    pub outputs: Vec<BatchOutput>,
}

impl BatchTransfer {
    /// The typed body of a decoded body's fields.
    pub fn from_fields(f: &[Value]) -> Option<BatchTransfer> {
        let outputs = f
            .get(1)?
            .as_list()?
            .iter()
            .map(|x| {
                let o = x.as_struct()?;
                Some(BatchOutput { to: o.first()?.as_bytes()?.try_into().ok()?, amount: o.get(1)?.as_uint()? })
            })
            .collect::<Option<_>>()?;
        Some(BatchTransfer { asset_id: f.first()?.as_b32()?, outputs })
    }

    /// The body as a schema value's fields.
    pub fn to_fields(&self) -> Vec<Value> {
        vec![
            Value::b32(&self.asset_id),
            Value::List(
                self.outputs
                    .iter()
                    .map(|o| Value::Struct(vec![Value::Bytes(o.to.to_vec()), Value::Uint(o.amount)]))
                    .collect(),
            ),
        ]
    }

    /// The sum of the amounts, `None` past u128.
    pub fn sum(&self) -> Option<u128> {
        self.outputs.iter().try_fold(0u128, |t, o| t.checked_add(o.amount))
    }
}

/// Step 6, in order (lines 23985-23996): `assetId` the
/// currency (0x010D, field 1); at least one output (0x010D, field 2); for
/// each output in list order, `to` not the zero address, strictly above
/// the previous output's, not the signer's own address (0x010D, field 2
/// and the output's 1-based position), `amount` at least 1 (0x0109, field
/// 2 and the output); the sum at most `maxAmount`, 2.1e28,
/// BALANCE_TRANSFER's bound (0x0109, field 2).
pub fn check(o: &BatchTransfer, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if o.asset_id != rules.currency_asset {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if o.outputs.is_empty() {
        return Err(Reject::field(codes::FIELD_RULE, 2, 0));
    }
    let signer = word_address(&h.key_id);
    let mut prev: Option<[u8; 20]> = None;
    for (j, out) in o.outputs.iter().enumerate() {
        let item = j as u32 + 1;
        if out.to == [0; 20] || prev.is_some_and(|p| out.to <= p) || signer == Some(out.to) {
            return Err(Reject::field(codes::FIELD_RULE, 2, item));
        }
        if out.amount == 0 {
            return Err(Reject::field(codes::FIELD_BOUND, 2, item));
        }
        prev = Some(out.to);
    }
    if o.sum().is_none_or(|s| s > rules.max_amount) {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    Ok(())
}

/// Puts batch payments into `d`, over the definition before it, which
/// holds transfers (lines 23944-23949): BATCH_TRANSFER at
/// opVersion 1, wallet-only and always principal zero. Rule version 18's
/// row calls it; no earlier row does. It only adds, and opening it twice
/// changes nothing.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    if !d.ops.contains(&(code::BATCH_TRANSFER, 1)) {
        d.ops.push((code::BATCH_TRANSFER, 1));
    }
    add(&mut d.wallet_only_ops, code::BATCH_TRANSFER);
    add(&mut d.principal_zero_ops, code::BATCH_TRANSFER);
    add(&mut d.principal_zero_only_ops, code::BATCH_TRANSFER);
}

/// The keys the row that opens it registers: none.
pub const KEYS: [u16; 0] = [];

/// The state a batch's handler adds at its worst, which step 9's bound
/// counts (lines 24043-24050): for each output the larger of a
/// first credit's Balance record and ADDRESS number (564) and a held
/// output's own records (561), and once the records every held credit of
/// the batch shares (297). 18,345 bytes at 32 outputs.
pub fn handler_bound_bytes(o: &BatchTransfer) -> u64 {
    let per = crate::work::TRANSFER_HANDLER_STATE_BYTES.max(OUTPUT_HELD_BYTES);
    per * o.outputs.len() as u64 + ONCE_BYTES
}

/// `r` with batch payments put in force over its definition, whose price
/// table and values it keeps; its rule version stays as it was. A test
/// composes rule version 18 with it over a rule set that holds transfers
/// (`held_transfers::opened`), as the spec's vectors do over rule version
/// 11's. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(mut r: Rules) -> Rules {
    let mut d = Definition::of(&r);
    open(&mut d);
    r.define(&d);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{address_word, hex, ZERO32};
    use crate::ops::Op;
    use crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    use crate::versions;

    const A: [u8; 20] = [0xa1; 20];

    fn rules() -> Rules {
        let r11 = crate::held_transfers::opened(Rules::row7_preview([0; 32]), 11);
        opened(Rules { version: OPENING_RULE_VERSION, ..r11 })
    }

    fn body(outs: &[([u8; 20], u128)]) -> BatchTransfer {
        BatchTransfer {
            asset_id: rules().currency_asset,
            outputs: outs.iter().map(|&(to, amount)| BatchOutput { to, amount }).collect(),
        }
    }

    fn header() -> TxHeader {
        TxHeader { principal: ZERO32, key_type: 1, key_id: address_word(&A), ..TxHeader::default() }
    }

    #[test]
    fn open_opens_one_wallet_operation_at_principal_zero() {
        let r = Rules::row7_preview([0; 32]);
        let mut d = Definition::of(&r);
        assert!(!d.runs(code::BATCH_TRANSFER, 1));
        open(&mut d);
        assert!(d.runs(code::BATCH_TRANSFER, 1));
        for list in [&d.wallet_only_ops, &d.principal_zero_ops, &d.principal_zero_only_ops] {
            assert!(list.contains(&code::BATCH_TRANSFER));
        }
        let once = d.clone();
        open(&mut d);
        assert_eq!(d, once, "opening twice changes nothing");
        assert_ne!(d.digest(), Definition::of(&r).digest());
        assert!(KEYS.is_empty(), "no key, nothing in the entry");
    }

    /// Rule version 18 opens it (1.3's row, line 370): no row
    /// before it, nor rule set L, runs BATCH_TRANSFER, so step 1 refuses it
    /// there, 0x0107. The switch is the last row's until rule version 18's
    /// row is composed.
    #[test]
    fn no_row_before_rule_version_18_opens_it() {
        assert_eq!(OPENING_RULE_VERSION, 18);
        for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION.min(OPENING_RULE_VERSION - 1) {
            let d = versions::definition(v).expect("a row");
            assert!(!d.runs(code::BATCH_TRANSFER, 1), "rule version {v}");
            assert!(!d.wallet_only_ops.contains(&code::BATCH_TRANSFER), "rule version {v}");
        }
        assert!(!Definition::later().runs(code::BATCH_TRANSFER, 1), "rule set L");
        assert!(!Rules::with_later_ops([3; 32]).runs(code::BATCH_TRANSFER, 1));
        assert!(!crate::held_transfers::opened(Rules::row7_preview([0; 32]), 11).runs(code::BATCH_TRANSFER, 1));
        assert!(rules().runs(code::BATCH_TRANSFER, 1));
    }

    #[test]
    fn its_body_round_trips_and_its_type_hash_is_the_references() {
        let o = body(&[([1; 20], 5), ([2; 20], 7)]);
        assert_eq!(BatchTransfer::from_fields(&o.to_fields()), Some(o.clone()));
        let op = Op::BatchTransfer(o);
        assert_eq!(op.code(), code::BATCH_TRANSFER);
        assert_eq!(op.version(), 1);
        // vectors-batch.json's batchLog typeHash.
        assert_eq!(
            hex(&crate::schema::registry().type_hash("BatchTransfer")),
            "0x0726120107d7ddad2ce6f93087214d29e23757c8e374d666d82529ef632ea036"
        );
    }

    #[test]
    fn step_6_in_order() {
        let (r, h) = (rules(), header());
        let ok = body(&[([1; 20], 5), ([2; 20], 7)]);
        assert_eq!(check(&ok, &h, &r), Ok(()));
        let rule = |f, i| Err(Reject::field(codes::FIELD_RULE, f, i));
        let bound = |i| Err(Reject::field(codes::FIELD_BOUND, 2, i));
        assert_eq!(check(&BatchTransfer { asset_id: [9; 32], ..ok.clone() }, &h, &r), rule(1, 0));
        assert_eq!(check(&body(&[]), &h, &r), rule(2, 0));
        assert_eq!(check(&body(&[([0; 20], 5), ([2; 20], 7)]), &h, &r), rule(2, 1));
        assert_eq!(check(&body(&[([2; 20], 5), ([1; 20], 7)]), &h, &r), rule(2, 2));
        assert_eq!(check(&body(&[([2; 20], 5), ([2; 20], 7)]), &h, &r), rule(2, 2), "twice");
        assert_eq!(check(&body(&[([1; 20], 5), (A, 7)]), &h, &r), rule(2, 2), "to the sender");
        assert_eq!(check(&body(&[([1; 20], 5), ([2; 20], 0)]), &h, &r), bound(2));
        // The order: a wrong asset before an empty list, an output's
        // address before its amount, each output before the sum.
        let empty_other = BatchTransfer { asset_id: [9; 32], outputs: vec![] };
        assert_eq!(check(&empty_other, &h, &r), rule(1, 0));
        assert_eq!(check(&body(&[([0; 20], 0)]), &h, &r), rule(2, 1));
        assert_eq!(check(&body(&[([1; 20], u128::MAX), ([2; 20], 0)]), &h, &r), bound(2));
        let cap = r.max_amount;
        assert_eq!(check(&body(&[([1; 20], cap), ([2; 20], 1)]), &h, &r), bound(0));
        assert_eq!(check(&body(&[([1; 20], cap - 1), ([2; 20], 1)]), &h, &r), Ok(()));
        assert_eq!(check(&body(&[([1; 20], u128::MAX), ([2; 20], 1)]), &h, &r), bound(0), "past u128");
    }

    /// The section's prices (lines 24034-24054): the start is
    /// BALANCE_TRANSFER's 55,300, and each output adds 13,100 and held
    /// transfers' 24,600, 37,700 in all, 1,261,700 at 32 outputs. At
    /// stateRuPerByte 50 with one keyType 1 signature, step 9's bound is
    /// that, 90,000 of sigWork and (236 + 18,345) x 50: 2,280,750.
    #[test]
    fn the_sections_prices() {
        use crate::header::SigEntry;
        use crate::work::{admission_bound, base_op_work_in, batch_admission};
        let r = Rules { state_ru_per_byte: 50, ..rules() };
        assert_eq!(base_op_work_in(code::BATCH_TRANSFER, &r), Some(55_300));
        assert_eq!(base_op_work_in(code::BALANCE_TRANSFER, &r), Some(55_300));
        let outs: Vec<_> = (1..=32u8).map(|i| ([i; 20], 1)).collect();
        assert_eq!(batch_admission(&body(&outs[..1]), &r), Some(93_000));
        assert_eq!(batch_admission(&body(&outs), &r), Some(1_261_700));
        let sig = [SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
        assert_eq!(admission_bound(&Op::BatchTransfer(body(&outs)), &sig, &r, false), Some(2_280_750));
    }

    /// 3.2 [11]'s worst BATCH_TRANSFER, 32 outputs (line 38378):
    /// 1,448,640 + 18,581 x stateRuPerByte, over the floor from 260. The
    /// list measures each case on the floor's basis (lines 38443-38453): a
    /// passkey wallet with its own policy signs it, so step 9's bound above
    /// adds 93,240, the passkey's sigWork over secp256k1's (45,000) and the
    /// wallet's record at its largest (48,240), and a payment in the
    /// currency adds the class's EverydaySpend read, 3,700. That is 96,940
    /// over the section's figure for one keyType 1 signature.
    #[test]
    fn the_worst_batch_of_3_2() {
        use crate::header::SigEntry;
        use crate::rules::PASSKEY_POLICY_WALLET_WORK;
        use crate::work::admission_bound;
        let outs: Vec<_> = (1..=32u8).map(|i| ([i; 20], 1)).collect();
        let op = Op::BatchTransfer(body(&outs));
        let sig = [SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
        let worst = |s: u32| {
            let r = Rules { state_ru_per_byte: s, ..rules() };
            (admission_bound(&op, &sig, &r, false).unwrap() + PASSKEY_POLICY_WALLET_WORK + r.prices().read(), r)
        };
        assert_eq!(PASSKEY_POLICY_WALLET_WORK + rules().prices().read(), 96_940);
        assert_eq!(worst(0).0, 1_448_640);
        assert_eq!(worst(1).0 - worst(0).0, 18_581);
        let (at259, r259) = worst(259);
        let (at260, r260) = worst(260);
        assert!(at259 <= r259.row11_min_max_tx_work(), "{at259} fits at 259");
        assert!(at260 > r260.row11_min_max_tx_work(), "{at260} passes the floor at 260");
    }

    #[test]
    fn the_bound_counts_the_worst_output_and_the_shared_records() {
        let outs: Vec<_> = (1..=32u8).map(|i| ([i; 20], 1)).collect();
        assert_eq!((OUTPUT_HELD_BYTES, ONCE_BYTES), (561, 297));
        assert_eq!(handler_bound_bytes(&body(&outs)), 18_345);
        assert_eq!(handler_bound_bytes(&body(&outs[..1])), 564 + 297);
    }
}
