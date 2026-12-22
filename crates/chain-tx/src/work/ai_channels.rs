//! 6529 AI's paid channels' prices (P61 "6529 AI's paid channels: rule
//! version 15", "The paid channels' prices", 5.4): each read at 3,700
//! present and 2,400 absent, the envelope's 8,500, compute 10,300, hashing
//! a voucher or a close 2,000 and a voucher key's checks 6,000, the same in
//! every table. Every figure but the reads is [E], an estimate, until
//! `cost_bench` measures the handlers; a measured figure comes with a later
//! rule version.
//!
//! - **CHANNEL_OPEN**'s opWork when its handler starts, 33,300: the
//!   envelope's, the Provider present, the Channel and its Balance absent,
//!   the key's checks and the compute; 37,000 for an Ed25519 key, which
//!   reads its ServingKeyOwner. Then 7,400 as it queues its settle item,
//!   the push's Queue and QueueBucket.
//! - **CHANNEL_CLAIM**'s, 28,200: the envelope's, the Channel and its
//!   Balance present, hashing and the compute; and the body's signature,
//!   20,000 for 64 bytes and 90,000 for 65.
//! - **CHANNEL_CLOSE_COOP**'s, 35,600: the envelope's, four reads present
//!   (the Channel, its Balance and both sides' Balances), hashing and the
//!   compute; and each signature in the body.
//! - **Step 9's bound** is the plain one, 5.4's: admission opWork (the
//!   start, and CHANNEL_OPEN's push), sigWork and the envelope's 236 bytes.
//!   It adds no handler state, CHANNEL_OPEN's included, though it queues an
//!   item. The least `maxWork` that can't run out (`least_max_work`) adds
//!   the handler's worst new state.
//! - **AI_CHANNEL_SETTLE** is paid from the system budget, 23,500 RU flat,
//!   at most 5 records a run, as ESCROW_END's first class.

use super::{COLD_ABSENT_READ as ABSENT, COLD_PRESENT_READ as PRESENT};
use crate::header::SigEntry;
use crate::ops::{code, Op};
use crate::rules::Rules;

/// The envelope's reads for principal zero: the address's Balance present,
/// its Nonce and Receivable absent, 8,500.
pub const ENVELOPE: u64 = PRESENT + 2 * ABSENT;
/// Compute [E], as PROFILE_REPLACE's.
pub const COMPUTE: u64 = 10_300;
/// Hashing a voucher or a close [E].
pub const HASH: u64 = 2_000;
/// A voucher key's checks at CHANNEL_OPEN [E].
pub const KEY_CHECKS: u64 = 6_000;
/// The push's reads, the queue's Queue and QueueBucket, 7,400.
pub const PUSH: u64 = 2 * PRESENT;
/// A signature in the body: 90,000 for 65 bytes, a secp256k1 signature's,
/// and 20,000 for 64, an Ed25519 one's (5.4's sigWork).
pub const SIG_65: u64 = super::SECP256K1_SIG_WORK;
pub const SIG_64: u64 = super::ED25519_SIG_WORK;

/// CHANNEL_OPEN's opWork when its handler starts with a secp256k1 voucher
/// key: the envelope's, the Provider present, the Channel and its Balance
/// absent, the key's checks and the compute, 33,300.
pub const OPEN_START: u64 = ENVELOPE + PRESENT + 2 * ABSENT + KEY_CHECKS + COMPUTE;
/// CHANNEL_CLAIM's before its signature: the envelope's, the Channel and
/// its Balance present, hashing and the compute, 28,200.
pub const CLAIM_START: u64 = ENVELOPE + 2 * PRESENT + HASH + COMPUTE;
/// CHANNEL_CLOSE_COOP's before its signatures: the envelope's, four reads
/// present, hashing and the compute, 35,600.
pub const CLOSE_START: u64 = ENVELOPE + 4 * PRESENT + HASH + COMPUTE;

/// The Channel record's bytes for state pricing: its 34-byte key, its
/// 189-byte value and 64, 287.
pub const CHANNEL_BYTES: u64 = 287;
/// A Balance record's, 151.
pub const BALANCE_BYTES: u64 = 151;
/// A push at its worst: the QueueItem (133), a new QueueBucket (87) and a
/// new Queue (95), 315.
pub const PUSH_BYTES: u64 = 133 + 87 + 95;
/// Each handler's worst new state: CHANNEL_OPEN's Channel, its Balance and
/// the push, 753; CHANNEL_CLAIM's the provider's Balance, were it absent,
/// 151; CHANNEL_CLOSE_COOP's both sides' Balances, 302.
pub const OPEN_WORST_STATE: u64 = CHANNEL_BYTES + BALANCE_BYTES + PUSH_BYTES;
pub const CLAIM_WORST_STATE: u64 = BALANCE_BYTES;
pub const CLOSE_WORST_STATE: u64 = 2 * BALANCE_BYTES;

/// AI_CHANNEL_SETTLE's price from the system budget: 5,000 of compute, the
/// Channel and its Balance, and one credit (Receivable, Balance and
/// IdToNumber), 23,500, as ESCROW_END's first class.
pub const SETTLE_PRICE: u64 = 5_000 + 2 * PRESENT + 3 * PRESENT;
/// The most records one run writes: the Channel, its Balance, the buyer's
/// Balance, the QueueItem's deletion and its bucket's record.
pub const SETTLE_RECORDS: u64 = 5;

/// Maximum resources per legacy migration item. These are counts.
/// Charge reads and state bytes using the active rule's unit prices.
pub struct MigrationLimits {
    pub reads: u64,
    pub bytes: u64,
    pub writes: usize,
}

pub const MIGRATION_LIMITS: MigrationLimits = MigrationLimits { reads: 22, bytes: 4096, writes: 8 };

/// Ten extra reads cover the payment records and the retirement index,
/// including a first insertion's head and marker for each of three records.
pub const fn payment_settle() -> u64 {
    SETTLE_PRICE + super::TrialQuotes::W1.payment_reads
}
/// A new bond with no commitments, the payer total and a channel with
/// one key, each with its index head and marker. A bond already holding
/// commitments does not grow when its exposure changes.
const PAYMENT_OPEN_BYTES: u64 = 3 * (66 + 64 + 242) + 110 + 20 + 92;

/// A signature in the body: none for an empty one, 20,000 for 64 bytes and
/// 90,000 for 65; `None` for another length. Step 6 refuses those, and a
/// claim's empty signature too, before admission counts any work; a draft
/// can still price a claim with none, at 0.
pub fn sig_ru(sig: &[u8]) -> Option<u64> {
    match sig.len() {
        0 => Some(0),
        64 => Some(SIG_64),
        65 => Some(SIG_65),
        _ => None,
    }
}

/// An operation's opWork when its handler starts, from its body:
/// CHANNEL_OPEN's 33,300, or 37,000 with an Ed25519 key; CHANNEL_CLAIM's
/// 28,200 and its signature; CHANNEL_CLOSE_COOP's 35,600 and each
/// signature in its body. `None` for any other operation, or a signature
/// step 6 refuses.
pub fn op_start(op: &Op) -> Option<u64> {
    Some(match op {
        Op::ChannelOpen(o) => OPEN_START + if o.key_type == crate::ai_channels::KEY_ED25519 { PRESENT } else { 0 },
        Op::ChannelClaim(o) => CLAIM_START.checked_add(sig_ru(&o.signature)?)?,
        Op::ChannelCloseCoop(o) => {
            CLOSE_START.checked_add(sig_ru(&o.payer_sig)?)?.checked_add(sig_ru(&o.provider_sig)?)?
        }
        _ => return None,
    })
}

/// Admission opWork: the start, and CHANNEL_OPEN's push, 7,400. `None` for
/// any other operation.
pub fn admission(op: &Op) -> Option<u64> {
    let push = if matches!(op, Op::ChannelOpen(_)) { PUSH } else { 0 };
    op_start(op)?.checked_add(push)
}

/// The handler's worst new state, which the least `maxWork` that can't run
/// out adds and step 9's bound doesn't. `None` for any other operation.
pub fn worst_state(op: &Op) -> Option<u64> {
    Some(match op {
        Op::ChannelOpen(_) => OPEN_WORST_STATE,
        Op::ChannelClaim(_) => CLAIM_WORST_STATE,
        Op::ChannelCloseCoop(_) => CLOSE_WORST_STATE,
        _ => return None,
    })
}

/// Whether `op_type` is one of the three this module prices.
pub fn prices(op_type: u16) -> bool {
    matches!(op_type, code::CHANNEL_OPEN | code::CHANNEL_CLAIM | code::CHANNEL_CLOSE_COOP)
}

/// The least `maxWork` that can't run out (the section's table): step 9's
/// bound (`work::admission_bound`, the plain one) and the handler's worst
/// new state at `stateRuPerByte`. `None` for another operation, or one the
/// rule set doesn't price.
pub fn least_max_work(op: &Op, sigs: &[SigEntry], rules: &Rules) -> Option<u64> {
    let bound = super::admission_bound(op, sigs, rules, false)?;
    Some(bound.saturating_add(handler_room(op, rules)?))
}

/// Work after the admission bound for a paid channel. Share it with
/// clients whose envelope uses a different admission bound.
pub fn handler_room(op: &Op, rules: &Rules) -> Option<u64> {
    let mut bytes = worst_state(op)?;
    let mut extra = 0u64;
    if crate::ai_payments::channel_cap(rules)
        && !crate::ai_payments::extended(rules)
        && matches!(op, Op::ChannelOpen(_))
    {
        // One channel amount and the wallet total. Charges include each key and leaf.
        bytes += 2 * (66 + 20 + 64);
    }
    if crate::ai_payments::accounting(rules) {
        extra = rules.prices().trial?.payment_reads;
        // The body already paid for one voucher signature. The other
        // seven authorized slots can each require a verification.
        match op {
            Op::ChannelOpen(_) => bytes += PAYMENT_OPEN_BYTES,
            Op::ChannelClaim(o) => extra += 7 * sig_ru(&o.signature)?,
            Op::ChannelCloseCoop(o) => extra += 7 * sig_ru(&o.payer_sig)?,
            _ => return None,
        }
    }
    Some(extra.saturating_add(bytes.saturating_mul(u64::from(rules.state_ru_per_byte))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai_channels::{ChannelClaim, ChannelCloseCoop, ChannelOpen};

    fn sig(n: usize) -> Vec<SigEntry> {
        vec![SigEntry { role: 0, key_type: 1, sig: vec![0; n], proof: vec![] }]
    }

    /// The section's figures: the starts, the bounds and the least
    /// `maxWork`, at stateRuPerByte 50 with one keyType 1 signature.
    #[test]
    fn the_sections_figures() {
        assert_eq!((ENVELOPE, OPEN_START, CLAIM_START, CLOSE_START), (8_500, 33_300, 28_200, 35_600));
        assert_eq!((OPEN_WORST_STATE, CLAIM_WORST_STATE, CLOSE_WORST_STATE, PUSH_BYTES), (753, 151, 302, 315));
        assert_eq!((SETTLE_PRICE, SETTLE_RECORDS), (23_500, 5));
        let r = Rules::ai_channels_preview([3; 32]);
        assert_eq!(r.state_ru_per_byte, 50);
        let s = sig(65);
        let open = |key_type| Op::ChannelOpen(ChannelOpen { key_type, ..ChannelOpen::default() });
        let claim = |n| Op::ChannelClaim(ChannelClaim { signature: vec![0; n], ..ChannelClaim::default() });
        let close = |p: usize, q: usize| {
            Op::ChannelCloseCoop(ChannelCloseCoop {
                payer_sig: vec![0; p],
                provider_sig: vec![0; q],
                ..ChannelCloseCoop::default()
            })
        };
        for (op, start, admission_work, bound, least) in [
            (open(1), 33_300, 40_700, 142_500, 180_150),
            (open(2), 37_000, 44_400, 146_200, 183_850),
            (claim(64), 48_200, 48_200, 150_000, 157_550),
            (claim(65), 118_200, 118_200, 220_000, 227_550),
            (close(64, 0), 55_600, 55_600, 157_400, 172_500),
            (close(0, 65), 125_600, 125_600, 227_400, 242_500),
            (close(65, 65), 215_600, 215_600, 317_400, 332_500),
            (close(64, 65), 145_600, 145_600, 247_400, 262_500),
        ] {
            assert_eq!(op_start(&op), Some(start), "{op:?}");
            assert_eq!(admission(&op), Some(admission_work), "{op:?}");
            assert_eq!(crate::work::admission_bound(&op, &s, &r, false), Some(bound), "{op:?}");
            assert_eq!(least_max_work(&op, &s, &r), Some(least), "{op:?}");
        }
        assert_eq!(op_start(&claim(63)), None);
        assert_eq!(op_start(&Op::ModelWithdraw(Default::default())), None);
    }
}
