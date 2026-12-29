//! Rule 11 added fee sponsors. This module defines the changes
//! to the rules (`open`, `open_mode2`), the entry parameters
//! (`ENTRY`, `entry_params`), the two operations' bodies and their
//! step-6 rules, and step 5's rules for fee modes 1 and 2. The row that
//! opens sponsorship calls `open` (or `open_mode2`) from its `define`, with
//! `params::KEYS_SPONSOR` as its `keys_added`.
//!
//! - **The owner's rule:** a sponsor pays fees only and can never move the
//!   sponsored person's money. An allowance or an approval says who pays a
//!   transaction's fee, never what the transaction does.
//! - **Operations**, each at opVersion 1 in P61's form, which replaces P40
//!   §10.2's and §10.3's bodies: FEE_SPONSOR_SET (0x0A01) and
//!   FEE_SPONSOR_REVOKE (0x0A02). Both wallet-only (0x020D at step 5 for a
//!   session key), with principal zero or the signing wallet's identity,
//!   and fee mode 3 only. The sponsor is the address that signs the set.
//! - **Fee mode 1** (`open`): an allowance's balance, held under holder kind
//!   5 at its id, pays the fees of the wallets and identities it lists, for
//!   the operations it lists, within its caps, until it expires. A wallet
//!   with principal zero may use it.
//! - **Fee mode 2** (`open_mode2`): a sponsor's wallet signs one exact
//!   transaction's fee, `SponsorApproval(txId, maxFee)`, and pays from its
//!   `Balance[ADDRESS s]`. From rule version 12 (P61 1.34, the network
//!   draft A; `open_mode2_no_rules`) a wallet with rules is no mode-2
//!   sponsor: it sponsors through an allowance alone.
//! - `minTxRuleVersion` stays: no signed operation changes meaning.

use crate::codes::{self, Reject};
use crate::envelope::domain_separator;
use crate::hash::{keccak256_parts, word_address, B32, ZERO32};
use crate::header::TxHeader;
use crate::ops::code;
use crate::params::{key_type, Param, KEYS_SPONSOR};
use crate::rules::Rules;
use crate::schema::{registry, Value};
use crate::versions::Definition;
use crate::wave_ops::{body, BodyField, Member};

/// The two operations, in the order `open` adds them.
pub const OPS: [u16; 2] = [code::FEE_SPONSOR_SET, code::FEE_SPONSOR_REVOKE];

/// FEE_SPONSOR_SET's `beneficiaries`, CE maximum and the rule's.
pub const MAX_BENEFICIARIES: u32 = 8;
/// FEE_SPONSOR_SET's `ops`, CE maximum and the rule's.
pub const MAX_OPS: u32 = 32;

/// A beneficiary's kind, 1.15's `Member`.
pub mod member {
    /// An identity: it matches when the transaction's principal is it.
    pub const PRINCIPAL: u8 = 1;
    /// An address word: it matches when entry 0 is that wallet, whatever
    /// the principal.
    pub const ADDRESS: u8 = 2;
}

/// `flags`: bit 0 the sponsor's choice to pay failures, bit 2 its choice
/// to pay tips, which comes only with bit 0.
pub mod flags {
    pub const COVERS_FAILURES: u8 = 1;
    pub const ALLOWS_TIPS: u8 = 4;

    /// 0, 1 or 5.
    pub const fn valid(f: u8) -> bool {
        matches!(f, 0 | COVERS_FAILURES | 5)
    }
}

/// The operations neither fee mode takes (0x0309, header field 11), which
/// an allowance never lists (0x010D at step 6): the claims, which pay from
/// what they claim; IDENTITY_KEEP and IDENTITY_LEAVE, whose fee can be
/// waived; the two sponsor operations, so no allowance pays for its own
/// setting or ending; and 6529 AI's paid channels' three, which take fee
/// mode 3 alone (P61 "6529 AI's paid channels: rule version 15"). Step 1
/// refuses the channels' three under a rule set that doesn't run them, and
/// an allowance there refuses them as an operation the rule set doesn't
/// accept, the same 0x010D, so listing them here changes no earlier rule
/// version.
pub const NO_SPONSOR: [u16; 9] = [
    code::PENDING_CLAIM,
    code::AWARD_CLAIM,
    code::IDENTITY_KEEP,
    code::IDENTITY_LEAVE,
    code::FEE_SPONSOR_SET,
    code::FEE_SPONSOR_REVOKE,
    code::CHANNEL_OPEN,
    code::CHANNEL_CLAIM,
    code::CHANNEL_CLOSE_COOP,
];

/// The operations fee mode 2 also refuses: IDENTITY_JOIN, whose list
/// already carries the JOINER entry (1.14). Mode 1 pays for it.
pub const NO_MODE2: [u16; 1] = [code::IDENTITY_JOIN];

body! {
    /// FEE_SPONSOR_SET (0x0A01), P61's form.
    FeeSponsorSet {
        beneficiaries: Vec<Member> = "beneficiaries",
        ops: Vec<u16> = "ops",
        per_action_cap: u128 = "perActionCap",
        /// 0 for none.
        per_beneficiary_cap: u128 = "perBeneficiaryCap",
        total_cap: u128 = "totalCap",
        /// 0 for none.
        per_beneficiary_day_cap: u128 = "perBeneficiaryDayCap",
        per_beneficiary_day_fail_cap: u128 = "perBeneficiaryDayFailCap",
        flags: u8 = "flags",
        expires_at: u64 = "expiresAt",
    }
}

body! {
    /// FEE_SPONSOR_REVOKE (0x0A02), P61's form: no `expectedVersion`, since
    /// an allowance's terms never change.
    FeeSponsorRevoke {
        allowance_id: B32 = "allowanceId",
    }
}

fn add(list: &mut Vec<u16>, c: u16) {
    if !list.contains(&c) {
        list.push(c);
    }
}

fn add_mode(list: &mut Vec<u8>, m: u8) {
    if !list.contains(&m) {
        list.push(m);
        list.sort_unstable();
    }
}

/// Puts the two operations and fee mode 1 into `d`, with holder kind 5,
/// over the definition before it. Adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        add(&mut d.wallet_only_ops, c);
        add(&mut d.principal_zero_ops, c);
    }
    add_mode(&mut d.fee_modes, 1);
    add_mode(&mut d.pre_identity_fee_modes, 1);
    crate::held_money::open(d);
}

/// `open`, and fee mode 2.
pub fn open_mode2(d: &mut Definition) {
    open(d);
    add_mode(&mut d.fee_modes, 2);
    add_mode(&mut d.pre_identity_fee_modes, 2);
}

/// Puts into `d` fee mode 2's refusal of a sponsor whose wallet has rules
/// (P61 1.34; `Rules::mode2_no_rules`), rule version
/// 12's row's alone (its tests hold the table to that): from its row, step
/// 9 refuses a mode-2 transaction whose sponsor's address has an
/// `AccountPolicy`, whatever the record holds, 0x0306 naming header field
/// 12, inadmissible and free.
/// A mode-2 approval is one key's signature, which the sponsor's own rules
/// never check; through an allowance (fee mode 1) they govern the
/// FEE_SPONSOR_SET that funds it. Nothing else in `d` changes, and opening
/// it twice changes nothing.
pub fn open_mode2_no_rules(d: &mut Definition) {
    d.mode2_no_rules = true;
}

/// The values sponsorship's row's entry sets (P61 "Fee sponsors: rule
/// version 11", its constants), keys ascending: maxSponsorMs 365 days and
/// sponsorFailStrikes 3.
pub const ENTRY: [(u16, u128); 2] = [
    (0x0651, 31_536_000_000), // maxSponsorMs: 365 days
    (0x0652, 3),              // sponsorFailStrikes
];

/// Sponsorship's entry params (3.3), each at its key's CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_SPONSOR));
    ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect()
}

/// `r` with sponsorship open as its row would put it in force, for tests
/// that drive it without a rule version: `open` (or `open_mode2` with
/// `mode2`) over its definition, and `ENTRY`'s values set directly, since
/// no rule version registers the keys yet. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(mut r: Rules, mode2: bool) -> Rules {
    let mut d = Definition::of(&r);
    if mode2 {
        open_mode2(&mut d);
    } else {
        open(&mut d);
    }
    r.define(&d);
    let [(_, max_ms), (_, strikes)] = ENTRY;
    r.max_sponsor_ms = max_ms as u64;
    r.sponsor_fail_strikes = strikes as u8;
    r
}

/// 3.2's bounds on sponsorship's keys, the messages of those `r` breaks,
/// each where `has` says the rule set registers its key: `maxSponsorMs` at
/// most 365 days, so every allowance ends within a year of its set;
/// `sponsorFailStrikes` at least 1. `Rules::faults` runs them
/// (`later_key_faults`), so they hold from the row that registers
/// `KEYS_SPONSOR` and calls `open`, and never before it.
pub fn key_faults(r: &Rules, has: &dyn Fn(u16) -> bool) -> Vec<&'static str> {
    const DAY_MS: u64 = crate::rules::DAY_MS;
    let mut bad = Vec::new();
    if has(0x0651) && r.max_sponsor_ms > 365 * DAY_MS {
        bad.push("maxSponsorMs at most 31,536,000,000, 365 days (fee sponsors)");
    }
    if has(0x0652) && r.sponsor_fail_strikes == 0 {
        bad.push("sponsorFailStrikes at least 1 (fee sponsors)");
    }
    bad
}

// ------------------------------------------------------------- step 5

/// Whether fee `mode` is refused for `op_type` (0x0309, header field 11):
/// modes 1 and 2 for `NO_SPONSOR`, and mode 2 for `NO_MODE2`.
pub fn mode_refused(op_type: u16, mode: u8) -> bool {
    match mode {
        1 => NO_SPONSOR.contains(&op_type),
        2 => NO_SPONSOR.contains(&op_type) || NO_MODE2.contains(&op_type),
        _ => false,
    }
}

/// A delivery claim pays its own fee from the bounty. Check the same
/// restriction when you list operations in an allowance and when you sign.
pub fn mode_refused_in(op_type: u16, mode: u8, rules: &Rules) -> bool {
    if op_type == code::DELIVERY_FEE_CLAIM && matches!(mode, 1 | 2) && crate::actions::active(rules) {
        return true;
    }
    mode_refused(op_type, mode)
}

/// `sponsorRef`'s form for fee modes 1 and 2 (header field 12, 0x010E),
/// once step 5 has found it present: mode 1 a non-zero allowanceId (its
/// presence says so); mode 2 the sponsor's address word, its address
/// non-zero and not entry 0's keyId, since a sponsor paying for its own
/// signature is mode 3.
pub fn check_ref(h: &TxHeader) -> Result<(), Reject> {
    let ok = match h.fee_mode {
        2 => word_address(&h.sponsor_ref).is_some_and(|s| s != [0; 20]) && h.sponsor_ref != h.key_id,
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(Reject::header(codes::HEADER_RULE, 12))
    }
}

/// The sponsor's address in fee mode 2, `sponsorRef`'s.
pub fn mode2_sponsor(h: &TxHeader) -> Option<[u8; 20]> {
    (h.fee_mode == 2).then(|| word_address(&h.sponsor_ref)).flatten()
}

/// What a mode-2 sponsor signs (step 8): the EIP-712 digest of
/// `SponsorApproval(bytes32 txId,uint128 maxFee)` in the transaction's
/// domain, with the header's `maxFee` (P40 §2.2).
pub fn approval_digest(network_id: &B32, tx_id: &B32, max_fee: u128) -> B32 {
    let v = Value::Struct(vec![Value::b32(tx_id), Value::Uint(max_fee)]);
    let msg = registry().hash_struct("SponsorApproval", &v).expect("the approval fits its type");
    keccak256_parts(&[b"\x19\x01", &domain_separator(network_id), &msg])
}

// ------------------------------------------------------------- step 6

fn rule(field: u32, item: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, field, item)
}

fn bound(field: u32) -> Reject {
    Reject::field(codes::FIELD_BOUND, field, 0)
}

/// FEE_SPONSOR_SET's step 6, in field order, `a` the signing wallet's
/// address word (entry 0's keyId); the first rule that fails gives the
/// code, naming its field and, for a set's member, its position from 1.
pub fn check_set(o: &FeeSponsorSet, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    // 1: one beneficiary at least (above 8, and out of order, fail
    // decoding at step 1); each a known kind, non-zero, and an ADDRESS one
    // an address word other than the sponsor's.
    if o.beneficiaries.is_empty() {
        return Err(bound(1));
    }
    for (i, m) in o.beneficiaries.iter().enumerate() {
        let item = i as u32 + 1;
        if !matches!(m.kind, member::PRINCIPAL | member::ADDRESS) {
            return Err(Reject::field(codes::BAD_ENUM, 1, item));
        }
        let ok = m.value != ZERO32
            && (m.kind != member::ADDRESS || (word_address(&m.value).is_some() && m.value != h.key_id));
        if !ok {
            return Err(rule(1, item));
        }
    }
    // 2: one operation at least; each one the rule set accepts that takes
    // fee mode 1.
    if o.ops.is_empty() {
        return Err(bound(2));
    }
    for (i, c) in o.ops.iter().enumerate() {
        if mode_refused_in(*c, 1, rules) || !rules.ops.iter().any(|(op, _)| op == c) {
            return Err(rule(2, i as u32 + 1));
        }
    }
    // 3-7: the caps, each at most the amount bound; the fail cap above 0
    // exactly when the allowance pays failures.
    let most = rules.max_amount;
    if o.per_action_cap == 0 || o.per_action_cap > most {
        return Err(bound(3));
    }
    if o.per_beneficiary_cap > most {
        return Err(bound(4));
    }
    if o.total_cap == 0 || o.total_cap > most {
        return Err(bound(5));
    }
    if o.per_beneficiary_day_cap > most {
        return Err(bound(6));
    }
    if o.per_beneficiary_day_fail_cap > most {
        return Err(bound(7));
    }
    if (o.per_beneficiary_day_fail_cap > 0) != (o.flags & flags::COVERS_FAILURES != 0) {
        return Err(rule(7, 0));
    }
    // 8: 0, 1 or 5; ALLOWS_TIPS only with a day cap, so one beneficiary
    // passes at most a day's cap a day to a proposer as tips.
    if !flags::valid(o.flags) || (o.flags & flags::ALLOWS_TIPS != 0 && o.per_beneficiary_day_cap == 0) {
        return Err(rule(8, 0));
    }
    // 9: after notBefore and within maxSponsorMs of it, compared before
    // any subtraction.
    if !(o.expires_at > h.not_before && o.expires_at - h.not_before <= rules.max_sponsor_ms) {
        return Err(rule(9, 0));
    }
    Ok(())
}

/// FEE_SPONSOR_REVOKE's step 6: `allowanceId` non-zero, 0x010D, field 1.
pub fn check_revoke(o: &FeeSponsorRevoke) -> Result<(), Reject> {
    if o.allowance_id == ZERO32 {
        return Err(rule(1, 0));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
