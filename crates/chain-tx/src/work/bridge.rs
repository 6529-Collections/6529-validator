//! Rule version 18's prices (P61 "Listed contracts on the Ethereum input",
//! "Outbox" and 1.26, "Bridge", each's "Work"), derived as rule
//! version 13's are (`work::eth`): each present read at 3,700 and each
//! absent one at 2,400 (rule version 18's table; the test `the_figures`), plus a compute
//! figure, the spec's [E] estimate (each row's compute from a calibrated
//! run is the spec's [NEXT]). Each is the same in every table: no rule set
//! L path runs them.
//!
//! - **The listed contracts' system work**: an ETH_EVENTS item 10,400
//!   (EthInput, EthDeliver, 3,000); each event 5,700 (its EthLine, 2,000)
//!   and its handler's price; a completion 2,000 and 3,700 a line in
//!   `ending`; a listing, a change of rank or share or an end by entry
//!   7,400 a line and the opening 3,700, outside the budget. 0x0D02 adds
//!   3,700 for each read a step with a line makes, five at most, so every
//!   0x0D02 is admitted at 136,900 from rule version 18.
//! - **The outbox**: the append 18,500 in its caller's opWork (OutboxState,
//!   the register's EthLine, OutboxRegister, Queue, QueueBucket) and the
//!   prepayment, `20 x (outboxEndTries x 20,500 + 28,900)`; `on_consumed`
//!   22,700 at most; OUTBOX_END CHECK 20,500 and END 28,900; a settle in a
//!   transaction 11,100, and the hook's 14,800 when it ends the entry.
//! - **The bridge's operations**: BRIDGE_LOCK starts at 69,200 (the
//!   envelope of an address account at principal zero, 12,200, ten reads
//!   and 20,000), BRIDGE_BURN at 65,500 (nine reads), BRIDGE_REFUND is
//!   56,600 (a wallet of p's envelope, 25,700, seven reads and 5,000); a
//!   lock and a burn add the prepayment, 988,000 at one try: admission
//!   1,057,200 and 1,053,500, least maxWork 1,215,600 and 1,211,900 with
//!   one signature, and 165,950 for a refund.
//! - **The bridge's handlers**: a `Burned` 22,700 at most, a `Deposited`
//!   30,000 at most, a `DepositRefunded` 12,100, a `LimitSet` 8,400, the
//!   hook 16,800.
//! - **The lock's own record**, `Balance[(21, lineId, asset)]` (1.26), is
//!   one read in each row that reads it: BRIDGE_LOCK's cap check and move,
//!   BRIDGE_BURN's move, a `Burned` (its amount at most the lock), and the
//!   hook's EXPIRED and EXECUTED, so BRIDGE_REFUND's, OUTBOX_END END's,
//!   `on_consumed`'s and 1.31's DELIVERY_JOB_SETTLE's through the hook
//!   (P61 1.25, 1.26).
//! - **The bound** (step 9): a lock or a burn writes at most 1,132 bytes of
//!   new state (the lock's first Balance 151, BridgeTransfer 175 and the
//!   append's 806); a refund 151.

use crate::ops::code;
use crate::rules::Rules;

/// 0x0D02's reads with a line, each priced as it is made at the rule set's
/// read price.
pub const LINE_READS: u64 = 5;
/// An ETH_EVENTS item, an event, and a completion's base; a completion
/// adds a read for each line in `ending`.
pub const ITEM: u64 = 10_400;
pub const EVENT: u64 = 5_700;
pub const COMPLETION: u64 = 2_000;
/// The reads of a listing (or a change or an end by entry) a line, and of
/// the opening, outside the budget.
pub const LISTING_READS: u64 = 2;
pub const OPENING_WRITES: u64 = 1;
/// The handlers' ceilings, by role: 4 the escrow's, 5 the gateway's (a
/// `Burned`, the larger of its two), 6 `on_consumed` with the delivery
/// jobs' step at its most (a read of EntryJobs, a bound relayer's first
/// ADDRESS number and four jobs earned):
/// `22,700 + 3,700 + 6,100 + 4 x 23,200 = 125,300` (P61 1.24's handler
/// row, 1.31). The read is the cold present read, as `CONSUMED`'s.
pub const ESCROW_MOST: u64 = 30_000;
pub const GATEWAY_MOST: u64 = BURNED;
/// NF6.5 bounds delivery by the line's ceiling, including a burn that
/// creates an arrival. The handler itself uses the lower price.
pub const NFT_MIRROR_MOST: u64 = 16_000;
pub const NFT_BURNED: u64 = 15_000;
pub const REGISTER_MOST: u64 = CONSUMED + super::COLD_PRESENT_READ + 6_100 + 4 * 23_200;

/// The outbox's rows: the append's reads, in its caller's opWork; the two
/// classes of OUTBOX_END; `on_consumed`'s most; and the multiple of the
/// prepayment.
pub const APPEND_READS: u64 = 5;
pub const CHECK: u64 = 20_500;
pub const END: u64 = 28_900;
/// `on_consumed`: OutboxEntry, the hook's EXECUTED four reads (the lock's
/// own record among them) and 4,200, for every Consumed event (P61 1.25,
/// draft A). Written as its 19,000 before the errata and the lock's read,
/// since its 22,700 is also a figure of rule version 6's table, which only
/// the tables name (tests/no_bare_prices.rs).
pub const CONSUMED: u64 = 19_000 + super::COLD_PRESENT_READ;
pub const PREPAY_TIMES: u64 = 20;
/// New state the append writes at most: the entry 331, OutboxState's first
/// write 78, OutboxRegister's 80, and the queue item's QueueItem 135,
/// QueueBucket 87 and Queue 95.
pub const APPEND_STATE_BYTES: u64 = 806;

/// The bridge's operations' starts, the same in every table.
pub const LOCK_START: u64 = 69_200;
pub const BURN_START: u64 = 65_500;
pub const REFUND_START: u64 = 56_600;
/// The bridge's handlers. A `Burned` is written from its row's reads, four
/// present at 3,700 (BridgeContract, BridgeLine, the line's lock and the
/// burner's Balance) and two absent at 2,400, and 3,100 (P61 1.24,
/// draft A), since its 22,700 is also a figure of rule version 6's table,
/// which only the tables name (tests/no_bare_prices.rs).
pub const BURNED: u64 = 4 * super::COLD_PRESENT_READ + 2 * super::COLD_ABSENT_READ + 3_100;
pub const DEPOSITED: u64 = 30_000;
pub const DEPOSIT_REFUNDED: u64 = 12_100;
pub const LIMIT_SET: u64 = 8_400;
pub const HOOK: u64 = 16_800;
/// Making a line: at most 22 reads, outside the budget (P61 1.26,
/// draft A): BridgeState; line i's BridgeLine; `c1`'s EthLineOf, EthLine
/// and BridgeContract; each of the at most 7 other lines and, for an
/// ESCROWED line, each one's Asset; the register's EthLine; and for an
/// ESCROWED line NumberCounter and IdToNumber (ASSET).
pub const MAKE_LINE_READS: u64 = 22;
/// The handlers' worst new state.
pub const TRANSFER_STATE_BYTES: u64 = 1_132;
pub const REFUND_STATE_BYTES: u64 = 151;

/// A handled event's handler work by its kind (1.24's Work table): the
/// escrow's and the gateway's rows, and `on_consumed`'s flat 22,700 for a
/// Consumed, to which 1.31's jobs step adds by case. The role
/// ceilings (`event`) bound it.
pub const fn handler(kind: crate::eth_lines::EventKind) -> u64 {
    use crate::eth_lines::EventKind as K;
    match kind {
        K::Deposited => DEPOSITED,
        K::DepositRefunded => DEPOSIT_REFUNDED,
        K::LimitSet => LIMIT_SET,
        K::Burned => BURNED,
        K::Consumed => CONSUMED,
        K::NftBurned => NFT_BURNED,
    }
}

/// An event's ceiling by its line's role: 5,700 and the role's handler
/// ceiling, or 5,700 alone for an event handed to no handler. A bound,
/// never the charge (an item's work is by case).
pub const fn event(role: u8, handled: bool) -> u64 {
    if !handled {
        return EVENT;
    }
    EVENT
        + match role {
            4 => ESCROW_MOST,
            5 => GATEWAY_MOST,
            6 => REGISTER_MOST,
            crate::eth_lines::EthLineRole::NFT_MIRROR => NFT_MIRROR_MOST,
            _ => 0,
        }
}

/// A head's commit from rule version 18 (1.24's Work table): EthDeliver's
/// read for rule 8 and its write, and for each line in `ending` its read
/// and, where it sets `endBlock`, its write, at `read` and `write` each.
pub const fn commit(read: u64, write: u64, ending: u64, set: u64) -> u64 {
    (1 + ending) * read + (1 + set) * write
}

/// A commit's most: every line of the 32 in `ending`, each setting its
/// `endBlock`.
pub const fn commit_most(read: u64, write: u64) -> u64 {
    commit(read, write, crate::params::ETH_LINES as u64, crate::params::ETH_LINES as u64)
}

/// A completion: its compute and EthDeliver's write, each line in
/// `ending` read and each it drains written, at `read` and `write` each
/// (its writes priced as 1.19's commit prices its writes).
pub const fn completion(read: u64, write: u64, ending: u64, drained: u64) -> u64 {
    COMPLETION + write + ending * read + drained * write
}

/// A completion's most: all 32 lines in `ending`, each drained.
pub const fn completion_most(read: u64, write: u64) -> u64 {
    completion(read, write, crate::params::ETH_LINES as u64, crate::params::ETH_LINES as u64)
}

/// `outboxEndPrepayRu = 20 x (tries x 20,500 + 28,900)`, 0 at no tries:
/// 988,000 at one.
pub const fn prepay_at(tries: u8) -> u64 {
    match tries {
        0 => 0,
        t => PREPAY_TIMES * (t as u64 * CHECK + END),
    }
}

/// The prepayment at the rule set's outboxEndTries.
pub fn prepay(rules: &Rules) -> u64 {
    prepay_at(rules.outbox_end_tries)
}

/// The opWork each operation starts with; the prepayment is added as the
/// append runs.
pub fn op_work(op_type: u16) -> Option<u64> {
    Some(match op_type {
        code::BRIDGE_LOCK => LOCK_START,
        code::BRIDGE_BURN => BURN_START,
        code::BRIDGE_REFUND => REFUND_START,
        _ => return None,
    })
}

/// The admission opWork: the start and, for a lock or a burn, the
/// prepayment.
pub fn admission(op_type: u16, rules: &Rules) -> Option<u64> {
    let start = op_work(op_type)?;
    Some(match op_type {
        code::BRIDGE_LOCK | code::BRIDGE_BURN => start + prepay(rules),
        _ => start,
    })
}

/// The handler's worst new state, for step 9's bound.
pub fn state_bytes(op_type: u16) -> u64 {
    match op_type {
        code::BRIDGE_REFUND => REFUND_STATE_BYTES,
        _ => TRANSFER_STATE_BYTES,
    }
}

/// The least maxWork with one secp256k1 signature: admission, the
/// signature, and the envelope's and the handler's state.
pub fn least_max_work(op_type: u16, rules: &Rules) -> Option<u64> {
    let state = (super::ENVELOPE_STATE_BYTES + state_bytes(op_type)) * u64::from(rules.state_ru_per_byte);
    Some(admission(op_type, rules)? + super::SECP256K1_SIG_WORK + state)
}

/// The least maxWork for the worst signer set a wallet with a policy can
/// carry (`work::worst_signer_work`), at principal zero, the only one a
/// lock or a burn takes. Neither reads W's EverydaySpend
/// (`work::SPEND_READ_OPS`).
pub fn worst_least_max_work(op_type: u16, rules: &Rules) -> Option<u64> {
    let state = (super::ENVELOPE_STATE_BYTES + state_bytes(op_type)) * u64::from(rules.state_ru_per_byte);
    let read = rules.prices().read();
    let signers = super::worst_signer_work(read, false) + super::spend_read(op_type, read);
    Some(admission(op_type, rules)? + signers + state)
}

/// The outbox's rule (3): the least maxWork of BRIDGE_LOCK and of
/// BRIDGE_BURN, with the prepayment at outboxEndTries, for the worst signer
/// set a wallet with a policy can carry, is at most maxTxWork.
pub fn fits_max_tx_work(rules: &Rules) -> bool {
    [code::BRIDGE_LOCK, code::BRIDGE_BURN]
        .iter()
        .all(|&c| worst_least_max_work(c, rules).is_some_and(|w| w <= rules.max_tx_work))
}

#[cfg(test)]
mod tests {
    use super::super::Prices;
    use super::*;
    use crate::rules::EthStart;

    /// The spec's figures at the table rule version 18 runs at (`W1`): each
    /// row from its reads at 3,700 and 2,400 and its compute.
    #[test]
    fn the_figures() {
        let p = &Prices::W1;
        let r = p.read();
        assert_eq!((r, p.absent()), (3_700, 2_400));
        assert_eq!(
            [ITEM, EVENT, CHECK, END, CONSUMED],
            [2 * r + 3_000, r + 2_000, 5 * r + 2_000, 7 * r + 3_000, 5 * r + 4_200]
        );
        assert_eq!((LISTING_READS * r, APPEND_READS * r), (7_400, 18_500));
        assert_eq!(OPENING_WRITES * p.commit(), 6_900);
        assert_eq!(
            [LOCK_START, BURN_START, REFUND_START],
            [12_200 + 10 * r + 20_000, 12_200 + 9 * r + 20_000, 25_700 + 7 * r + 5_000]
        );
        assert_eq!(HOOK, 4 * r + 2_000);
        assert_eq!((BURNED, DEPOSITED), (3 * 3_700 + 2 * 2_400 + 3_700 + 3_100, 5 * 3_700 + 2 * 2_400 + 3_700 + 3_000));
        assert_eq!(GATEWAY_MOST, BURNED.max(LIMIT_SET));
        assert_eq!(REGISTER_MOST, CONSUMED + r + 6_100 + 4 * 23_200);
        assert_eq!(REGISTER_MOST, 125_300);
        assert_eq!(MAKE_LINE_READS, 1 + 1 + 3 + 2 * 7 + 1 + 2);
        assert_eq!((DEPOSIT_REFUNDED, LIMIT_SET), (3 * 3_700 + 1_000, 2 * 3_700 + 1_000));
        assert_eq!(APPEND_STATE_BYTES, 331 + 78 + 80 + 135 + 87 + 95);
        assert_eq!(TRANSFER_STATE_BYTES, 151 + 175 + APPEND_STATE_BYTES);
        assert_eq!([0, 1, 7, 16].map(prepay_at), [0, 988_000, 3_448_000, 7_138_000]);
        assert_eq!(ITEM + 7 * event(4, true), 260_300);
        // A completion reading two ending lines and draining one; its most
        // with 32 draining; a NO_EVENTS commit's and its completion's most.
        assert_eq!(completion(r, p.commit(), 2, 1), 2_000 + 6_900 + 2 * r + 6_900);
        assert_eq!(completion_most(r, p.commit()), 348_100);
        assert_eq!(commit_most(r, p.commit()) + completion_most(r, p.commit()), 697_900);
        assert_eq!(super::super::eth::input_admission(3_600) + LINE_READS * r, 136_900);
        let r = Rules::bridge_preview([1; 32], EthStart { number: 7, hash: [9; 32], timestamp: 11 });
        assert_eq!(admission(code::BRIDGE_LOCK, &r), Some(1_057_200));
        assert_eq!(admission(code::BRIDGE_BURN, &r), Some(1_053_500));
        assert_eq!(least_max_work(code::BRIDGE_LOCK, &r), Some(1_215_600));
        assert_eq!(least_max_work(code::BRIDGE_BURN, &r), Some(1_211_900));
        assert_eq!(least_max_work(code::BRIDGE_REFUND, &r), Some(165_950));
        assert!(fits_max_tx_work(&r));
        // Rule (3) at the worst signer set a wallet with a policy can carry:
        // a lock 5,904,840 at 7 tries and 6,314,840 at 8, so it holds to 7;
        // with one secp256k1 signature it would hold to 12.
        let tries = |t: u8| Rules { outbox_end_tries: t, max_tx_work: 6_000_000, ..r.clone() };
        let worst = |t: u8| worst_least_max_work(code::BRIDGE_LOCK, &tries(t)).unwrap();
        assert_eq!((worst(7), worst(8)), (5_904_840, 6_314_840));
        assert!(fits_max_tx_work(&tries(7)) && !fits_max_tx_work(&tries(8)), "rule (3) holds to 7 tries");
        let plain = |t: u8| least_max_work(code::BRIDGE_LOCK, &tries(t)).is_some_and(|w| w <= 6_000_000);
        assert!(plain(12) && !plain(13));
        // No EverydaySpend read for the bridge's three (P61 1.25, 1.29).
        let spend = [code::BRIDGE_LOCK, code::BRIDGE_BURN, code::BRIDGE_REFUND];
        assert_eq!(spend.map(|c| super::super::spend_read(c, 3_700)), [0; 3]);
    }

    /// The errata of draft A (P61 1.25, 1.26): the lock's own record,
    /// `Balance[(21, lineId, asset)]`, is one read at 3,700 in every row
    /// that reads it, which the figures before it left out. Each figure is
    /// exactly that read above its old one, and the prepayment twenty of
    /// them, through END; an old figure put back fails here.
    #[test]
    fn the_lock_record_read_is_priced() {
        let r = Prices::W1.read();
        let one_read_more = [
            ("BRIDGE_LOCK", LOCK_START, 65_500),
            ("BRIDGE_BURN", BURN_START, 61_800),
            ("BRIDGE_REFUND", REFUND_START, 52_900),
            ("OUTBOX_END class 2", END, 25_200),
            ("the hook", HOOK, 13_100),
            ("a Burned", BURNED, 19_000),
            ("line role 5's ceiling", GATEWAY_MOST, 19_000),
            ("on_consumed", CONSUMED, 19_000),
        ];
        for (what, now, before) in one_read_more {
            assert_eq!(now.checked_sub(before), Some(r), "{what}: the lock's read");
        }
        assert_eq!(prepay_at(1) - 914_000, PREPAY_TIMES * r, "the prepayment, through END");
    }

    /// Admission reads these rows for the bridge's three, their opWork and
    /// new state, and from rule version 18 counts a 0x0D02 with the five
    /// reads a step with a line may add (P61 1.24, 136,900 at 3,700).
    #[test]
    fn admission_reads_the_bridges_rows() {
        use crate::ops::Op;
        let start = EthStart { number: 7, hash: [9; 32], timestamp: 11 };
        let (r, before) = (Rules::bridge_preview([1; 32], start), Rules::eth_input_preview([1; 32], start));
        for op in [
            Op::BridgeLock(Default::default()),
            Op::BridgeBurn(Default::default()),
            Op::BridgeRefund(Default::default()),
        ] {
            let c = op.code();
            assert_eq!(super::super::admission_op_work(&op, &r), admission(c, &r), "0x{c:04X}");
            assert_eq!(super::super::handler_bound_bytes_under(&op, &r), state_bytes(c), "0x{c:04X}");
        }
        let step = Op::ExternalInputSubmit(Default::default());
        let read = r.prices().read();
        let (with, without) =
            (super::super::admission_op_work(&step, &r), super::super::admission_op_work(&step, &before));
        assert_eq!(with, without.map(|w| w + LINE_READS * read));
        assert_eq!(with, Some(136_900));
    }
}
