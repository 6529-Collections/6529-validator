//! Escrow's prices (P61 "Escrow: rule version 11", its prices, by rule
//! version 7's method in 5.4): each present read at the read price and each
//! absent one at the absent price, the envelope's included (a wallet of p,
//! rule version 7's 25,700), plus the catalogue's compute estimate on the
//! 9 November basis, which errs high. A credit to an address is 7.5's
//! credit at the rule set's price: the address's Balance, its IdToNumber
//! and the ADDRESS NumberCounter. Each figure below is at the read price of
//! the table escrow's row keeps (`PriceTable::W1`: 3,700 a present read,
//! 2,400 an absent one, 11,100 a credit), as 5.4 writes rule version 7's.
//!
//! - **Transactions** start at their opWork, the same in every table as
//!   rule version 7's rows are (`base`), and add each later read or credit
//!   at the rule set's price as the handler reaches it (`read`, `credit`).
//!   Admission counts the most the body allows (`admission`), and each work
//!   bound adds the handler's worst new state (`state_bytes`), so an
//!   admitted escrow operation fails only by a check.
//! - **ESCROW_END** costs its class's flat price from the system budget,
//!   set by its `data` before it runs (4.4). A prize's create pays what
//!   its items can take of the system budget as it queues the first
//!   (`prize_items`), so fees stay the spam control.

use super::Prices;
use crate::ops::{code, Op};

/// ESCROW_CREATE's opWork: the envelope (IdentityImport, WavesImport,
/// Principal, the signer's AddressBinding and p's Balance present;
/// AccountPolicy, the Nonce and the signer's Receivable absent);
/// `Balance[ADDRESS a]`, the controller's Principal or the Decision, the
/// queue's Queue and QueueBucket present; the held Balance absent; and
/// compute 18,200: 9 present and 4 absent reads and 18,200.
pub const CREATE: u64 = 61_100;
/// ESCROW_FUND's: the envelope; the Escrow, the held Balance and
/// `Balance[ADDRESS a]` present; compute the create's less a queue
/// item's 5,000: 8 present and 3 absent reads and 13,200.
pub const FUND: u64 = 50_000;
/// ESCROW_RELEASE's, ESCROW_REFUND's and ESCROW_CANCEL's start: the
/// envelope; the Escrow and the held Balance present; compute as FUND's: 7
/// present and 3 absent reads and 13,200.
pub const END_START: u64 = 46_300;

/// The most winners a Result holds (1.16), so a release's most credits
/// less one.
pub const MAX_WINNERS: u64 = 16;

/// A read a handler adds as it reaches it: a prize's Result, its
/// Decision, a winner's Entry, a share's author's Principal.
pub const fn read(p: &Prices) -> u64 {
    p.read()
}

/// A credit to an address, added before it is made.
pub const fn credit(p: &Prices) -> u64 {
    p.credit()
}

/// The opWork an escrow operation starts with, or `None` for another.
pub fn base(op_type: u16) -> Option<u64> {
    Some(match op_type {
        code::ESCROW_CREATE => CREATE,
        code::ESCROW_FUND => FUND,
        code::ESCROW_RELEASE | code::ESCROW_REFUND | code::ESCROW_CANCEL => END_START,
        _ => return None,
    })
}

/// An escrow operation's admission opWork at prices `p` and
/// `escrowEndRetries` `retries`, or `None` for another: a prize's
/// ESCROW_CREATE its items' share of the system budget (`prize_items`,
/// 2,646,700 in all at the entry's 7); ESCROW_RELEASE at a prize's most, its Result, 16 winners
/// each with its Entry, its author's Principal and a credit, and
/// `refundTo`'s credit, since the body shows no payouts (357,100 at W1);
/// ESCROW_REFUND a prize's Result and Decision and the credit (64,800);
/// ESCROW_CANCEL the credit (57,400).
pub fn admission(op: &Op, p: &Prices, retries: u8) -> Option<u64> {
    let (r, c) = (read(p), credit(p));
    Some(match op {
        Op::EscrowCreate(o) if o.template == crate::escrow::template::DECISION_PRIZE => CREATE + prize_items(retries),
        Op::EscrowCreate(_) => CREATE,
        Op::EscrowFund(_) => FUND,
        Op::EscrowRelease(_) => END_START + r + MAX_WINNERS * (2 * r + c) + c,
        Op::EscrowRefund(_) => END_START + 2 * r + c,
        Op::EscrowCancel(_) => END_START + c,
        _ => return None,
    })
}

/// A Balance record, a NumberToId and an IdToNumber: 151 bytes each (5.4).
pub const RECORD_151: u64 = 151;
/// The chain's first ADDRESS NumberCounter.
pub const FIRST_COUNTER: u64 = 111;
/// An address's first credit: its Balance record and ADDRESS number.
pub const FIRST_CREDIT_BYTES: u64 = 3 * RECORD_151;
/// The Escrow record at its largest: a 34-byte key, a 789-byte value at 16
/// payouts and the leaf's 64.
pub const ESCROW_RECORD_MAX: u64 = 887;
/// A first queue item's QueueItem (with one byte of `data`), QueueBucket
/// and Queue.
pub const FIRST_ITEM_BYTES: u64 = 134 + 87 + 95;

/// The new state each operation's work bound adds (5.4): ESCROW_CREATE its
/// record, its held Balance and a first queue item; ESCROW_FUND the held
/// Balance of an escrow created empty; ESCROW_RELEASE 17 first credits and
/// the chain's first ADDRESS NumberCounter; ESCROW_REFUND and ESCROW_CANCEL
/// one first credit and that counter, BALANCE_TRANSFER's 564.
pub const CREATE_STATE_BYTES: u64 = ESCROW_RECORD_MAX + RECORD_151 + FIRST_ITEM_BYTES;
pub const FUND_STATE_BYTES: u64 = RECORD_151;
pub const RELEASE_STATE_BYTES: u64 = (MAX_WINNERS + 1) * FIRST_CREDIT_BYTES + FIRST_COUNTER;
pub const REFUND_STATE_BYTES: u64 = FIRST_CREDIT_BYTES + FIRST_COUNTER;

/// ESCROW_END's flat price by class, from the system budget, the same in
/// every table: class 1, a queue item's 5,000, the Escrow, its held
/// Balance and one credit; class 2, a release at its most: 5,000, the
/// Escrow, the held Balance, the Result, 16 winners each with its Entry,
/// Principal and credit, and `refundTo`'s credit. A postponement and a
/// prize's refund cost less.
pub const END_CLASS_1: u64 = 23_500;
pub const END_CLASS_2: u64 = 323_200;
/// What a prize's ESCROW_END runs can take of the system budget, which its
/// ESCROW_CREATE adds as it queues the item: 1 + `retries` runs at class
/// 2's flat price, since a node prices an item without reading it
/// (2,585,600 at the entry's `escrowEndRetries` 7).
pub const fn prize_items(retries: u8) -> u64 {
    (1 + retries as u64) * END_CLASS_2
}

/// The new state an escrow operation's work bound adds, or `None` for
/// another.
pub fn state_bytes(op: &Op) -> Option<u64> {
    Some(match op {
        Op::EscrowCreate(_) => CREATE_STATE_BYTES,
        Op::EscrowFund(_) => FUND_STATE_BYTES,
        Op::EscrowRelease(_) => RELEASE_STATE_BYTES,
        Op::EscrowRefund(_) | Op::EscrowCancel(_) => REFUND_STATE_BYTES,
        _ => return None,
    })
}

/// ESCROW_END's price by its `data`, its class; `None` for data that names
/// no class.
pub fn end_price(data: &[u8]) -> Option<u64> {
    match data {
        [1] => Some(END_CLASS_1),
        [2] => Some(END_CLASS_2),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
