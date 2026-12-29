//! Work prices (CHAIN-SPEC 5.4) and the stateless part of step 9's work
//! bound, in resource units (RU):
//!
//! ```text
//! ruUsed(tx)     = opWork(tx) + sigWork(tx) + stateRuPerByte x newStateBytes(tx)
//! sigWork        = 90,000 per secp256k1 signature (role 0 and each co-signer), 20,000 for Ed25519
//! size           = len(stateKey) + len(value) + 64 for a present record, 0 for an absent one
//! ```
//!
//! Each price is its measured time at 2.1 ns per RU (5.4's table).
//! Admission (step 9) requires `admission opWork + sigWork + 236 x
//! stateRuPerByte + policy <= maxWork` (`admission_bound`): the admission
//! opWork is the most opWork the body and the rule values allow
//! (`admission_op_work`), 236 bytes the envelope's worst state, and
//! `policy` the policy read at its CE maximum, 48,264, when the principal
//! holds an AccountPolicy record, which is the one thing it reads of
//! state. PENDING_CLAIM, IDENTITY_KEEP and IDENTITY_LEAVE add their
//! handler's worst state (`handler_bound_bytes`).
//!
//! What a handler adds as it goes (the extras at their points, the policy
//! reads at their actual size, each record's state) is execution's;
//! `base_op_work_in` and `op_work_extra` give 5.4's table for it.
//!
//! A price that differs between the rule sets is read from the rule set
//! in force (`Rules::prices`). The tables themselves are private to this
//! module, and a table's fields too, read through getters of the same
//! names: no code outside this module makes a table or changes a price of
//! a copy of one, and none names rule version 1's or rule set L's table.
//! 3.2's system rules, which price at rule version 1 by design, read it
//! through the one accessor that says so, private to the crate
//! (`Prices::for_3_2_system_rules`), and tests through `Prices::table`
//! (the `test-clock` feature). tests/no_bare_prices.rs scans for the
//! rest.

use crate::codes::{self, Reject};
use crate::header::{SigEntry, ROLE_COSIGNER, ROLE_SIGNER};
use crate::ops::{code, Op, RECIPIENT_PRINCIPAL};
use crate::rules::{PriceTable, Rules};
use crate::shared;

/// 5.4's cold read price: a present read, an absent
/// read and a record's commit, in RU at 2.1 ns. The 10 November cold bench
/// at the design state size of 64M records, scaled to the 9 November
/// server by the bench machine's calibration and rounded up to 100:
/// (1,597 + 1,075.6 + 36 + 333) / 0.84 = 3,621, so 3,700; (1,251 + 908) /
/// 1.12 + 333 / 0.84 = 2,325, so 2,400; the commit, the 11 November
/// calibrated run's write through a block overlay at 64M records, 16,149
/// ns, at the write calibration 1.13, 14,291 ns, 6,805 RU, so 6,900
/// (the reference's `prices.COMMIT_RU`). Rule version
/// 1's, read as `Prices::V1`'s `read`,
/// `absent` and `commit`. Writes are priced only where nothing else bounds
/// them: AUTH's, FAULTS' and VOTES' state work (5.4).
const READ_RU: u64 = 3_700;
const ABSENT_RU: u64 = 2_400;
const COMMIT_RU: u64 = 6_900;

/// The cold read prices above, a present read's 3,700 and an absent
/// read's 2,400, under public names, for a row whose cost lines fix its
/// reads at them in every table rather than at the rule set's
/// (`Prices::read`): the AI row's (P61 1.17, as 6529 AI's
/// docs/chain-transactions.md gives its costs: "reads at the
/// cold read prices, 3,700 present and 2,400 absent"). Each is the base
/// price itself, so the row's figures move with it; tests/no_bare_prices.rs
/// lets these two names alone carry a base price.
pub const COLD_PRESENT_READ: u64 = READ_RU;
pub const COLD_ABSENT_READ: u64 = ABSENT_RU;
/// The 9 November basis: 500 RU a read, present or absent (the
/// reference's `prices.OLD_READ_RU`, which had no absent price), and its
/// commit at 6,400. Rule set L's, read as `Prices::L`'s.
const OLD_READ_RU: u64 = 500;
const OLD_COMMIT_RU: u64 = 6_400;

/// A read-based price of the 9 November basis rebuilt at `read` RU a read
/// (5.4, the reference's `prices.from_reads`): its reads, `(old -
/// compute) / 500` of them, at `read`, plus its compute.
pub const fn from_reads(old: u64, compute: u64, read: u64) -> u64 {
    assert!((old - compute) % OLD_READ_RU == 0, "a price of whole reads");
    compute + (old - compute) / OLD_READ_RU * read
}

const fn up_100(x: u64) -> u64 {
    x.div_ceil(100) * 100
}

/// 5.4's read-based prices of one rule set. Rule version 1's (`V1`) are
/// at the cold read price, each price of the 9 November basis rebuilt as
/// its compute plus its reads at 3,700 (`from_reads`). Rule set L,
/// the vectors' rule set for [L] text (appendix A; 3.3: vector-only),
/// keeps the 9 November prices (`L`), the reference's `prices.L_PRICES`
/// at draft B. `Rules::prices` picks one by the rule set's price table
/// (`Rules::price_table`, its rule version's definition); a price no
/// table names is the same in both. Rule version 6's (`W1`) is rule
/// version 1's with the operations row 6 opens re-derived and its system
/// steps' prices. Its fields are private to this module, read through the
/// getters of the same names, so a value of it is one of the tables,
/// whole: no other module, chain-tx's included, makes one by a struct
/// literal or changes a price of a copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prices {
    trial: Option<TrialQuotes>,
    /// A present read, an absent read, and a record's commit where a write
    /// is priced.
    read: u64,
    absent: u64,
    commit: u64,
    /// BALANCE_TRANSFER's opWork, and PROPOSAL_EXECUTE's for its transfer.
    transfer_op_work: u64,
    /// The operations the table prices for the rule version that opens
    /// them, each with its opWork (5.4: an operation's opWork is re-derived
    /// when its rule version is priced): none in rule version 1's and rule
    /// set L's tables, row 6's eleven in `W1`. `base_op_work_at` reads them
    /// before the operations every table shares.
    opened: &'static [(u16, u64)],
    /// A wallet RATING_SET's cap reads (5.5, 5.6), at execution and, at
    /// the most wallets a principal can hold, at admission:
    /// `RATING_PER_CAP_WALLET`, 1,000, in rule version 1's and rule set
    /// L's tables, and the read price in `W1` (the reference's
    /// `prices.V6_PER_WALLET`).
    cap_wallet: u64,
    /// The settle's and AWARD_CLAIM's payout prices (7.5): a route read,
    /// each recipient its `current` and `next` hold, a credit, and more
    /// when it pends.
    route_read: u64,
    route_per_recipient: u64,
    credit: u64,
    credit_pends: u64,
    /// TDH_DAILY_APPLY's system work (5.3): its compute, 4,500, and its
    /// read of Meta.
    tdh_apply: u64,
    /// 7.4 under vestRule 2 (rule version 3, D181; the draft rules lines
    /// 47068-47073): a VestEntries or ForfeitEntries read
    /// at its largest value, 3,248 bytes. Rule version 1's takes 5.4's size
    /// step, 36 RU over the 87 bytes from 64 to 151, on to 3,248 bytes:
    /// 5,200 (the reference's `prices.VEST_READ_RU`) [BENCH: a 3,248-byte
    /// record's cold read]. Rule set L's is its read, 500; it registers no
    /// vestRule, so nothing prices it there.
    vest_read: u64,
    /// The shared accounts row's operations (P61 1.9, 5.4): SHARED_CREATE,
    /// POLICY_SET, RECOVERY_START and POLICY_CANCEL, each with its opWork as
    /// it starts. `W1` re-derives them from their reads;
    /// rule version 1's and rule set L's tables list none and keep the 9
    /// November figures (`base_op_work_at`). Apart from `opened`, which
    /// holds rule version 6's own operations as the reference prices them.
    policy_ops: &'static [(u16, u64)],
    /// A policy member's reads, each added before that member's checks
    /// (1.9, "Metering"): `new_member` for a member the policy in force does
    /// not name, its Receivable; `bound_member` for each member of an
    /// identity's policy, its AddressBinding. Rule set L's 400 per new
    /// member (`PER_MEMBER`) and none for the binding; `W1`'s a read each.
    new_member: u64,
    bound_member: u64,
    /// POLICY_SET's subset charge per subset of the new members per class
    /// rule (`shared::policy_set_work_at`): rule set L's 10
    /// (`SUBSET_CHARGE`), and `W1`'s 14, measured.
    subset: u64,
    /// Each co-signer's reads at step 9 and in the envelope (1.9, and the
    /// rule version 9 section's prices): its AddressBinding, and its Receivable
    /// as the envelope proves it, counted in opWork as the meter starts.
    /// None in rule version 1's and rule set L's tables; `W1`'s two present
    /// reads. Rule versions 6 to 8 carry no co-signer (`max_cosigners` 0).
    cosigner: u64,
    /// The proposals row's operations (P61 1.12, 5.4): PROPOSAL_CREATE,
    /// PROPOSAL_APPROVE and PROPOSAL_EXECUTE, each with its opWork as it
    /// starts. `W1` re-derives them from their reads; rule version 1's and
    /// rule set L's tables list none and keep the 9 November figures
    /// (`base_op_work_at`).
    proposal_ops: &'static [(u16, u64)],
    /// PROPOSAL_APPROVE's per entry (its recovery and its reads), and
    /// PROPOSAL_EXECUTE's per REP read and per `mergedFrom` entry, which
    /// PROPOSAL_CREATE pays too for a creator that is not a member.
    approval: u64,
    rep_read: u64,
    alias: u64,
    /// The proposal queue items' system work (5.8): PROPOSAL_END, and
    /// PROPOSAL_PURGE's base and per approver it deletes.
    proposal_end: u64,
    purge_base: u64,
    purge_per_approver: u64,
    /// 8.1's AUTH item work.
    auth: auth::Prices,
    /// 8.5's FAULTS item work.
    faults: faults::Prices,
}

impl Prices {
    /// Rule version 1's, at the cold read price.
    const V1: Prices = Prices {
        trial: None,
        read: READ_RU,
        absent: ABSENT_RU,
        commit: COMMIT_RU,
        // BALANCE_TRANSFER's compute, 7,530 (13,200 less the 9 warm present
        // reads at 430 and the 6 warm absent reads at 300 it held), and its
        // worst 9 present and 6 absent reads at the read price, 55,230,
        // rounded up: 55,300.
        transfer_op_work: up_100(13_200 - (9 * 430 + 6 * 300) + 9 * READ_RU + 6 * ABSENT_RU),
        opened: &[],
        cap_wallet: RATING_PER_CAP_WALLET,
        route_read: from_reads(500, 0, READ_RU),
        route_per_recipient: 130,
        credit: from_reads(1_500, 0, READ_RU),
        credit_pends: from_reads(2_500, 0, READ_RU),
        tdh_apply: from_reads(5_000, 4_500, READ_RU),
        vest_read: 5_200,
        policy_ops: &[],
        new_member: PER_MEMBER,
        bound_member: 0,
        subset: SUBSET_CHARGE,
        cosigner: 0,
        proposal_ops: &[],
        approval: APPROVE_PER_APPROVAL,
        rep_read: EXECUTE_PER_READ,
        alias: PER_MERGED_ALIAS,
        proposal_end: PROPOSAL_ITEM_WORK,
        purge_base: PROPOSAL_ITEM_WORK,
        purge_per_approver: PURGE_PER_APPROVER,
        auth: auth::Prices::V1,
        faults: faults::Prices::V1,
    };
    /// Rule set L's, the 9 November prices.
    const L: Prices = Prices {
        trial: None,
        read: OLD_READ_RU,
        absent: OLD_READ_RU,
        commit: OLD_COMMIT_RU,
        transfer_op_work: 13_200,
        opened: &[],
        cap_wallet: RATING_PER_CAP_WALLET,
        route_read: 500,
        route_per_recipient: 130,
        credit: 1_500,
        credit_pends: 2_500,
        tdh_apply: 5_000,
        vest_read: OLD_READ_RU,
        policy_ops: &[],
        new_member: PER_MEMBER,
        bound_member: 0,
        subset: SUBSET_CHARGE,
        cosigner: 0,
        proposal_ops: &[],
        approval: APPROVE_PER_APPROVAL,
        rep_read: EXECUTE_PER_READ,
        alias: PER_MERGED_ALIAS,
        proposal_end: PROPOSAL_ITEM_WORK,
        purge_base: PROPOSAL_ITEM_WORK,
        purge_per_approver: PURGE_PER_APPROVER,
        auth: auth::Prices::L,
        faults: faults::Prices::L,
    };

    /// Rule version 6's (P61 1.14, 5.4; the reference's prices.py at
    /// the reference): rule version 1's, each price
    /// of an operation or step rule version 5 runs kept. Each operation row
    /// 6 opens is re-derived from its reads (`v6_op_work`), each present
    /// read at the read price and each absent one at the absent price, the
    /// envelope's worst for who may sign included, plus its compute, the
    /// [L] figure of the 9 November basis until the calibrated run measures
    /// it [NEXT: each row's compute from the calibrated run]: the
    /// reference's `V6_OP_WORK`. BALANCE_TRANSFER keeps rule version 1's
    /// 55,300 (its 9 present and 6 absent reads cover a principal's
    /// transfer too), and AWARD_DELIVERY_SET and AWARD_CLAIM 1.13's.
    /// RATING_SET's cap reads each wallet at the read price.
    const W1: Prices = Prices {
        trial: Some(TrialQuotes::W1),
        opened: &[
            (code::IDENTITY_CREATE, v6_op_work(READ_RU, ABSENT_RU, &[V6Signer::Zero], (2, 6), 27_300)),
            (code::PROFILE_REPLACE, v6_op_work(READ_RU, ABSENT_RU, &V6Signer::P_OR_SESSION, (1, 0), 10_300)),
            (code::HANDLE_CLAIM, v6_op_work(READ_RU, ABSENT_RU, &[V6Signer::Wallet], (1, 1), 15_700)),
            (code::NONCE_SKIP, v6_op_work(READ_RU, ABSENT_RU, &V6Signer::P_OR_SESSION, (1, 0), 10_300)),
            (code::CAPABILITY_GRANT, v6_op_work(READ_RU, ABSENT_RU, &[V6Signer::Wallet], (0, 7), 18_200)),
            (code::CAPABILITY_REVOKE, v6_op_work(READ_RU, ABSENT_RU, &V6Signer::P_OR_SESSION, (2, 0), 15_700)),
            (code::RATING_SET, v6_op_work(READ_RU, ABSENT_RU, &V6Signer::P_OR_SESSION, (4, 5), 21_500)),
            (code::IDENTITY_JOIN, v6_op_work(READ_RU, ABSENT_RU, &[V6Signer::Wallet], (2, 4), 13_300)),
            (code::IDENTITY_REMOVE, v6_op_work(READ_RU, ABSENT_RU, &[V6Signer::Wallet], (4, 0), 20_000)),
            (code::DELEGATION_SET, v6_op_work(READ_RU, ABSENT_RU, &V6Signer::ZERO_OR_P, (0, 1), 10_300)),
            (code::DELEGATION_REVOKE, v6_op_work(READ_RU, ABSENT_RU, &V6Signer::ZERO_OR_P, (2, 0), 10_300)),
            // The award pair, principal zero's alone: its own reads, no
            // envelope's IdentityImport, which it never reads (the
            // reference's `V6_AWARD`). AWARD_DELIVERY_SET: the address's
            // Balance, AwardDelivery and CLAIMABLE balance present, the
            // Nonce and Receivable absent; AWARD_CLAIM: AwardDelivery and
            // the CLAIMABLE balance present, the Nonce and Receivable absent.
            (code::AWARD_DELIVERY_SET, v6_op_work(READ_RU, ABSENT_RU, &[], (3, 2), 10_300)),
            (code::AWARD_CLAIM, v6_op_work(READ_RU, ABSENT_RU, &[], (2, 2), 10_300)),
        ],
        cap_wallet: READ_RU,
        // The shared accounts row's operations (P61 1.9, 5.4), re-derived as
        // row 6's are: the envelope's worst reads for who may sign, a wallet
        // of an identity (22,000; a shared account's member reads less, no
        // binding, its AccountPolicy being step 9's read at 12 RU a byte),
        // their own reads, and their compute at the [L] figure [NEXT: each
        // row's compute from the calibrated run]. None is gated on
        // WavesImport, so none reads it.
        policy_ops: &[
            // The new account's Principal and its IdToNumber absent,
            // NumberCounter (PRINCIPAL) present; compute 20,300: 50,800.
            (code::SHARED_CREATE, v6_op_work(READ_RU, ABSENT_RU, &[V6Signer::Wallet], (1, 2), 20_300)),
            // No read of their own (the account's AccountPolicy is step 9's
            // read, the members' are `new_member` and `bound_member`);
            // compute 10,700: 32,700.
            (code::POLICY_SET, v6_op_work(READ_RU, ABSENT_RU, &[V6Signer::Wallet], (0, 0), 10_700)),
            (code::RECOVERY_START, v6_op_work(READ_RU, ABSENT_RU, &[V6Signer::Wallet], (0, 0), 10_700)),
            // Kind 3's Proposal and the account's two proposal counts
            // present (1.12); compute 10,700: 43,800.
            (code::POLICY_CANCEL, v6_op_work(READ_RU, ABSENT_RU, &[V6Signer::Wallet], (3, 0), 10_700)),
        ],
        new_member: READ_RU,
        bound_member: READ_RU,
        // Compute alone, per subset per class rule: the cost bench's
        // strengthening check of the largest plain policy of 16 members, 3
        // rules (examples/cost_bench prims.rs, `subsets`), 28.9 ns a subset
        // a rule (29.4 worst of 15) on a build machine (29 Nov) whose secp256k1
        // recovery took 177 us, under sigWork's 189 us at 2.1 ns per RU, so no
        // calibration factor: 13.8 RU, so 14. A rule of ANY took 0.5 ns.
        subset: 14,
        cosigner: 2 * READ_RU,
        // The proposals row's operations (P61 1.12, 5.4), re-derived as row
        // 6's are: a wallet of an identity's envelope (22,000; the principal
        // is a PERSON), their own reads, and their compute at the [L] figure
        // [NEXT: each row's compute from the calibrated run]. The account's
        // AccountPolicy is read at 12 RU a byte, apart.
        proposal_ops: &[
            // The account's Principal (a shared account's, before its
            // AccountPolicy), Meta, TdhDay, the three ProposalCounts, the
            // queue's Queue and QueueBucket for PROPOSAL_END, and for a
            // creator that is not a member its Principal, its leaf and 8 REP
            // totals; compute 20,000: 108,600.
            (code::PROPOSAL_CREATE, v6_op_work(READ_RU, ABSENT_RU, &[V6Signer::Wallet], (18, 0), 20_000)),
            // The Proposal; compute 5,000: 30,700.
            (code::PROPOSAL_APPROVE, v6_op_work(READ_RU, ABSENT_RU, &[V6Signer::Wallet], (1, 0), 5_000)),
            // The Proposal, Meta, BindingScan and RatingScan, and the one to
            // three ProposalCounts its execution lowers (the account's, and
            // for a creator that is not a member the non-members' and the
            // creator's); compute 15,000: 62,900.
            (code::PROPOSAL_EXECUTE, v6_op_work(READ_RU, ABSENT_RU, &[V6Signer::Wallet], (7, 0), 15_000)),
        ],
        // An entry: its recovery (90,000), the wallet's AddressBinding, its
        // leaf and the two Approval checks, and 2,000 of compute for the sums
        // (L's 93,000 less its recovery and its two reads at 500): 106,800.
        approval: SECP256K1_SIG_WORK + 4 * READ_RU + 2_000,
        // A REP read: ApprovalAt, the approver's Principal and its own
        // RatingTotal, and 1,500 of compute (L's 3,000 less three reads at
        // 500): 12,600. An alias: its RatingTotal.
        rep_read: 3 * READ_RU + 1_500,
        alias: READ_RU,
        // PROPOSAL_END: the Proposal, the three ProposalCounts, Queue and
        // QueueBucket, and 5,000 of compute: 27,200. PROPOSAL_PURGE: the
        // Proposal, Queue and QueueBucket and 5,000 (16,100); an approver
        // its ApprovalAt and two Approval records and 3,000 (14,100).
        proposal_end: 6 * READ_RU + PROPOSAL_ITEM_WORK,
        purge_base: 3 * READ_RU + PROPOSAL_ITEM_WORK,
        purge_per_approver: 3 * READ_RU + PURGE_PER_APPROVER,
        ..Self::V1
    };

    /// A price table's prices, matched with no wildcard: a table added to
    /// `PriceTable` fails to compile here until it has its prices.
    const fn of(table: PriceTable) -> &'static Prices {
        match table {
            PriceTable::V1 => &Self::V1,
            PriceTable::L => &Self::L,
            PriceTable::W1 => &Self::W1,
        }
    }

    /// Rule version 1's table, for 3.2's system rules alone:
    /// `Rules::worst_system_day`, `seat_walk`, `roster_walk`,
    /// `sweep_day_work` and `system_commit_records`. The reference prices
    /// these rules at rule version 1 by design, whatever the rule set
    /// (the reference, `schedule.worst_system_day` and
    /// `check_rule_set`; 3.3: rule set L is 398.0% of its day there). Every other price is the rule set's
    /// (`Rules::prices`). Private to the crate: no other crate prices at
    /// rule version 1 through it.
    pub(crate) fn for_3_2_system_rules() -> &'static Prices {
        Self::of(PriceTable::V1)
    }

    /// The fields' getters, each documented at its field.
    pub const fn read(&self) -> u64 {
        self.read
    }
    pub const fn vest_read(&self) -> u64 {
        self.vest_read
    }
    pub const fn absent(&self) -> u64 {
        self.absent
    }
    pub const fn commit(&self) -> u64 {
        self.commit
    }
    pub const fn transfer_op_work(&self) -> u64 {
        self.transfer_op_work
    }
    pub const fn opened(&self) -> &'static [(u16, u64)] {
        self.opened
    }
    /// The opWork of an operation the table prices for the rule version
    /// that opens it (`opened`), else `None`.
    pub fn opened_op_work(&self, op_type: u16) -> Option<u64> {
        self.opened.iter().find(|(c, _)| *c == op_type).map(|(_, w)| *w)
    }
    /// The opWork of a proposals row's operation the table re-derives
    /// (`proposal_ops`), else `None`.
    pub fn proposal_op_work(&self, op_type: u16) -> Option<u64> {
        self.proposal_ops.iter().find(|(c, _)| *c == op_type).map(|(_, w)| *w)
    }
    pub const fn policy_ops(&self) -> &'static [(u16, u64)] {
        self.policy_ops
    }
    /// The opWork of a shared accounts row's operation the table re-derives
    /// (`policy_ops`), else `None`.
    pub fn policy_op_work(&self, op_type: u16) -> Option<u64> {
        self.policy_ops.iter().find(|(c, _)| *c == op_type).map(|(_, w)| *w)
    }
    pub const fn new_member(&self) -> u64 {
        self.new_member
    }
    pub const fn bound_member(&self) -> u64 {
        self.bound_member
    }
    pub const fn subset(&self) -> u64 {
        self.subset
    }
    pub const fn cosigner(&self) -> u64 {
        self.cosigner
    }
    pub const fn proposal_ops(&self) -> &'static [(u16, u64)] {
        self.proposal_ops
    }
    pub const fn approval(&self) -> u64 {
        self.approval
    }
    pub const fn rep_read(&self) -> u64 {
        self.rep_read
    }
    pub const fn alias(&self) -> u64 {
        self.alias
    }
    pub const fn proposal_end(&self) -> u64 {
        self.proposal_end
    }
    pub const fn purge_base(&self) -> u64 {
        self.purge_base
    }
    pub const fn purge_per_approver(&self) -> u64 {
        self.purge_per_approver
    }
    pub const fn cap_wallet(&self) -> u64 {
        self.cap_wallet
    }
    pub const fn route_read(&self) -> u64 {
        self.route_read
    }
    pub const fn route_per_recipient(&self) -> u64 {
        self.route_per_recipient
    }
    pub const fn credit(&self) -> u64 {
        self.credit
    }
    pub const fn credit_pends(&self) -> u64 {
        self.credit_pends
    }
    pub const fn tdh_apply(&self) -> u64 {
        self.tdh_apply
    }
    /// Rule version 6's queue items and rating scan (1.14, 5.4; the
    /// reference's prices.py V6_HANDLE_COOLDOWN_END, V6_GRANT_END and
    /// V6_RATING_REDUCED), from the system budget: HANDLE_COOLDOWN_END its
    /// Handle read with `V6_ITEM_COMPUTE`; GRANT_END and NAMESPACE_CLEANUP
    /// their Capability, SessionKey, Principal and 16 lanes' Nonce records,
    /// 19 reads, with the same compute; a rating the scan reduces
    /// `V6_RATING_REDUCED`. 3.2's commit rule reads them at rule version 1's
    /// read price (`Rules::system_commit_records`).
    pub const fn v6_handle_cooldown_end(&self) -> u64 {
        self.read + V6_ITEM_COMPUTE
    }
    pub const fn v6_grant_end(&self) -> u64 {
        19 * self.read + V6_ITEM_COMPUTE
    }
    pub const fn v6_rating_reduced(&self) -> u64 {
        V6_RATING_REDUCED
    }
    pub const fn auth(&self) -> &auth::Prices {
        &self.auth
    }
    pub const fn faults(&self) -> &faults::Prices {
        &self.faults
    }

    /// A count's scoring unit (P61 1.16, 5.4's rule version 7 prices):
    /// DecisionEntryAt, the Entry and two searches of at most 25
    /// EntryHistory reads each (A(D)'s and A(D - L)'s, over a history
    /// below 2^24 records), compute 4,000: 196,400 at 3,700 a read.
    pub const fn settle_scoring_unit(&self) -> u64 {
        (2 + 2 * 25) * self.read + 4_000
    }
    /// A DECIDED count's closing unit (1.16): for each of 16 winners its
    /// Entry, AuthorEntries, DecisionEntryAt's last and the moved Entry,
    /// compute 5,000.
    pub const fn settle_closing_unit(&self) -> u64 {
        64 * self.read + 5_000
    }
    /// A poll's close, the OCCURRENCE item (1.16): Poll and PollCount
    /// present, the Result absent, compute 5,000; from the system budget.
    pub const fn poll_close(&self) -> u64 {
        2 * self.read + self.absent + 5_000
    }

    /// A rule set's table by its kind, for tests. Built only under
    /// `cfg(test)` or the `test-clock` feature, which dev-dependencies and
    /// one tool, chain-fuzz, turn on; no release package reaches chain-fuzz,
    /// and CI's normal build leaves it out (`cargo check --workspace
    /// --exclude chain-fuzz`).
    #[cfg(any(test, feature = "test-clock"))]
    #[doc(hidden)]
    pub fn table(kind: crate::rules::RuleSetKind) -> &'static Prices {
        Self::of(kind.price_table())
    }
}

impl Rules {
    /// The rule set's read-based prices (5.4), its rule version's price
    /// table (`Rules::price_table`): rule set L's 9 November ones for rule
    /// set L, rule version 1's at the cold read price for rule versions 1 to
    /// 4 and the switch. Code a rule set L vector can reach reads its
    /// prices here.
    pub fn prices(&self) -> &'static Prices {
        Prices::of(self.price_table)
    }

    /// Quotes for registered joint forms. Legacy tables have no joint tariff.
    pub(crate) fn joint_quotes(&self) -> Option<TrialQuotes> {
        self.prices().trial
    }
}

/// Rule version 6's queue item compute and a rating the scan reduces (1.14,
/// 5.4; the reference's prices.py), beside the reads `Prices::v6_*` price;
/// a rater the scan checks, before the wallets its cap reads at the table's
/// `cap_wallet`; and an identity import unit, which reads nothing, so its
/// price is its compute [NEXT: measured].
pub const V6_ITEM_COMPUTE: u64 = 5_000;
pub const V6_RATING_REDUCED: u64 = 40_500;
pub const V6_RATER_CHECKED: u64 = 14_100;
pub const V6_IMPORT_UNIT: u64 = 1_000;

/// W-C list compute plus Principal and AccountPolicy, worst present pair.
pub fn attestor_member_work(rules: &crate::rules::Rules) -> u64 {
    TrialQuotes::W1.set_member_compute + 2 * rules.prices().read()
}

/// Who may sign an operation rule version 6 opens, for its envelope's
/// worst reads (P61 1.14, 5.4; the reference's `prices.V6_ENVELOPE`): a
/// wallet of p reads IdentityImport, Principal, the signer's
/// AddressBinding and p's Balance present, and AccountPolicy, the Nonce
/// and the signer's Receivable absent; a session key its SessionKey and
/// Capability present in place of the binding, and no Receivable;
/// principal zero the address's Balance and IdentityImport present, and
/// the Nonce and the Receivable absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V6Signer {
    Wallet,
    Session,
    Zero,
}

impl V6Signer {
    /// A wallet of p or a session key; principal zero or a wallet of p.
    pub const P_OR_SESSION: [V6Signer; 2] = [V6Signer::Wallet, V6Signer::Session];
    pub const ZERO_OR_P: [V6Signer; 2] = [V6Signer::Zero, V6Signer::Wallet];

    /// Its envelope's present and absent reads.
    pub const fn reads(self) -> (u64, u64) {
        match self {
            V6Signer::Wallet => (4, 3),
            V6Signer::Session => (5, 2),
            V6Signer::Zero => (2, 2),
        }
    }

    /// Its envelope's work at read price `read` and absent price `absent`.
    pub const fn envelope(self, read: u64, absent: u64) -> u64 {
        let (p, a) = self.reads();
        p * read + a * absent
    }
}

/// An operation's opWork under rule version 6 at read price `read` and
/// absent price `absent` (the reference's `prices.v6_op_work`): the worst
/// envelope of those who may sign it, its own present and absent reads
/// (`own`), and its compute.
pub const fn v6_op_work(read: u64, absent: u64, signers: &[V6Signer], own: (u64, u64), compute: u64) -> u64 {
    let mut worst = 0;
    let mut i = 0;
    while i < signers.len() {
        let e = signers[i].envelope(read, absent);
        if e > worst {
            worst = e;
        }
        i += 1;
    }
    worst + own.0 * read + own.1 * absent + compute
}

/// sigWork per signature, by key type.
pub const SECP256K1_SIG_WORK: u64 = 90_000;
pub const ED25519_SIG_WORK: u64 = 20_000;
/// keyType 5, raw P-256 (rule version 9, proposed): p256 0.13.2's verify
/// measured on a lane box (30 Nov, release, 10,000 each) at 247.6
/// microseconds against keyType 1's 168.7, which is priced at 90,000:
/// 132,109 at that rate, rounded up.
pub const P256_SIG_WORK: u64 = 135_000;
/// keyType 6, a passkey: keyType 5's verification and the client data
/// rebuild, measured at 246.6 microseconds (the rebuild is noise beside the
/// curve), so the same price.
pub const WEBAUTHN_SIG_WORK: u64 = 135_000;

/// A byte of AccountPolicy value that step 9, or a proposal handler's
/// policy check, reads: 12 RU, a rule-version-1 constant with no schedule
/// key.
pub const POLICY_READ_PER_BYTE: u64 = 12;
/// 4.1's bound on an AccountPolicy value, and the read at that size, which
/// admission counts for a principal with a policy and the proposal
/// operations' admission opWork counts for the account's.
pub const POLICY_VALUE_MAX_BYTES: u64 = 4_022;
pub const POLICY_READ_MAX: u64 = POLICY_READ_PER_BYTE * POLICY_VALUE_MAX_BYTES;

/// Step 9's work for the worst signer set a wallet with a policy can carry
/// (1.29, 5.4), beside an operation's admission and state: 16 entries of
/// keyType 5 or 6 sigWork, each co-signer's AddressBinding and Receivable
/// at `read`, W's own record at its most and, at a principal, p's record at
/// its most. The rule-set rules that bound an operation's least maxWork
/// against maxTxWork price it so (rule (3), rule (8)).
pub fn worst_signer_work(read: u64, at_principal: bool) -> u64 {
    let entries = crate::multisig::MAX_COSIGNERS as u64 + 1;
    let p_read = if at_principal { POLICY_READ_MAX } else { 0 };
    entries * P256_SIG_WORK.max(WEBAUTHN_SIG_WORK)
        + (entries - 1) * 2 * read
        + crate::wallet_rules::WALLET_POLICY_READ_MAX
        + p_read
}

/// The operations of rule version 18 whose worst signer set also reads the
/// signing wallet's EverydaySpend at the read price: none. 1.29's payment
/// in the currency is a payment row of its class table (`WalletOp::Payment`,
/// "Passkeys and native wallets: rule version 9"), whose read chain-exec's
/// step 9 counts already (`wallet::class_reads`); a lock and a burn are none of them and read no EverydaySpend (P61 1.25).
pub const SPEND_READ_OPS: [u16; 0] = [];

/// `read` for an operation of `SPEND_READ_OPS`, else 0.
pub fn spend_read(op_type: u16, read: u64) -> u64 {
    if SPEND_READ_OPS.contains(&op_type) {
        read
    } else {
        0
    }
}

/// The envelope's worst state: a first Nonce record and a Receivable.
pub const ENVELOPE_STATE_BYTES: u64 = 236;
/// Rule version 18 (proposed, `approvals`): the envelope's worst state when
/// entry 0 is keyType 3, a first Nonce record (146) and a Receivable with
/// its flags byte, APPROVAL_SIGNER (91): one byte more.
pub const CONTRACT_ENVELOPE_STATE_BYTES: u64 = ENVELOPE_STATE_BYTES + 1;

/// The envelope's worst state for a list whose entry 0 is `sigs`' first:
/// `CONTRACT_ENVELOPE_STATE_BYTES` when it is keyType 3, else
/// `ENVELOPE_STATE_BYTES` (5.4). No rule set below rule version 18 admits
/// keyType 3 (step 5, 0x0204), so it needs no gate.
pub fn envelope_state_bytes(sigs: &[SigEntry]) -> u64 {
    match sigs.first() {
        Some(s) if s.key_type == crate::approvals::KEY_TYPE_CONTRACT => CONTRACT_ENVELOPE_STATE_BYTES,
        _ => ENVELOPE_STATE_BYTES,
    }
}

/// What a present record costs beyond its key and value: P31 §7.2's leaf
/// overhead.
pub const LEAF_OVERHEAD: u64 = 64;

/// The extras of 5.4's table.
pub const IDENTITY_PER_EXTRA_WALLET: u64 = 3_000;
/// A CLAIMABLE balance read (1.13, 5.4), its AwardDelivery record's
/// deletion being a write: each wallet IDENTITY_CREATE binds, a binding, a
/// merge's step 1 per wallet and MERGE_WORK's step 2 for q's; and the move
/// of a claimable, the receiver's CLAIMABLE balance and the settle's list.
pub const DELIVERY_READ: u64 = 500;
pub const CLAIMABLE_MOVE: u64 = 1_500;
/// A wallet's incident move (5.7, 8.5): the Incident records of the
/// account it leaves and the one it joins, read. Each wallet
/// IDENTITY_CREATE binds, and IDENTITY_LEAVE's wallet.
pub const INCIDENT_MOVE: u64 = 1_000;
/// AWARD_DELIVERY_SET's when it sets AUTO with claimable above 0: the
/// settle's list.
pub const DELIVERY_LISTS: u64 = 1_000;
/// AWARD_CLAIM's payout is at the rule set's 7.5 prices (`Prices`'
/// `route_read`, `route_per_recipient`, `credit` and `credit_pends`:
/// 3,700, 130, 11,100 and 18,500 in rule version 1, 500, 130, 1,500 and
/// 2,500 under rule set L). Its admission reads min(59, 1 + c) routes of
/// 2 x 58 recipients, 58 being 3.2's ceiling for `maxPayoutRecipients`
/// (`award_claim_payout_most`).
pub const MAX_ROUTE_RECIPIENTS_CEILING: u64 = crate::rules::MAX_ROUTE_RECIPIENTS as u64;
pub const TRANSFER_PENDS: u64 = 5_000;
/// PAYOUT_SET's per ACCOUNT recipient: the read of its full route.
pub const PAYOUT_PER_ACCOUNT: u64 = 8_000;
pub const CLAIM_PER_ITEM: u64 = 6_000;
/// PROPOSAL_APPROVE's per entry, duplicates and unbound wallets included:
/// its recovery, binding read and leaf read.
pub const APPROVE_PER_APPROVAL: u64 = 93_000;
pub const EXECUTE_PER_READ: u64 = 3_000;
/// PROPOSAL_CREATE's per `mergedFrom` entry of a creator that is not a
/// member, per REP node, and PROPOSAL_EXECUTE's per entry of a read's
/// approver.
pub const PER_MERGED_ALIAS: u64 = 3_000;
/// RATING_SET's per wallet its cap reads.
pub const RATING_PER_CAP_WALLET: u64 = 1_000;
/// IDENTITY_KEEP's when it starts a round.
pub const KEEP_STARTS_ROUND: u64 = 5_000;
/// SHARED_CREATE's per member, and POLICY_SET's and RECOVERY_START's per
/// new member.
pub const PER_MEMBER: u64 = 400;
/// A proposal queue item's work in rule version 1's and rule set L's tables
/// (5.8): PROPOSAL_END's and PROPOSAL_PURGE's base; and PROPOSAL_PURGE's
/// per approver it deletes. `W1` adds their reads (`Prices::proposal_end`,
/// `purge_base`, `purge_per_approver`).
pub const PROPOSAL_ITEM_WORK: u64 = 5_000;
pub const PURGE_PER_APPROVER: u64 = 3_000;
/// POLICY_SET's subset charge per subset of members per class rule
/// (`shared::policy_set_work`).
pub const SUBSET_CHARGE: u64 = 10;

/// The most wallets a principal can hold in rule version 1, whatever
/// `maxWalletsPerIdentity` is in force (a lower value unbinds none):
/// RATING_SET's admission opWork counts this many, and IDENTITY_REMOVE's
/// under rule version 6 one fewer (the reference's `WALLETS_MAX`).
pub const MAX_WALLETS_CEILING: u64 = 16;

/// The handlers' worst state the admission bound adds (5.4): PENDING_CLAIM's
/// first Balance record and a first ADDRESS number's three records;
/// IDENTITY_KEEP's Keep record and its KEEP_DUE item's QueueItem,
/// QueueBucket and Queue records (122 + 133 + 87 + 95); IDENTITY_LEAVE's
/// Left record and the most an AccountPolicy grows when its policy is
/// rewritten as ALL over the members still bound (126 + 504), at the CE
/// maximum of 16 members whatever `maxSharedMembers` is in force.
pub const CLAIM_HANDLER_STATE_BYTES: u64 = 564;
/// Rule version 1's BALANCE_TRANSFER, which credits at once: the same
/// first Balance record and ADDRESS number (CHAIN-SPEC 1.3, 5.4).
pub const TRANSFER_HANDLER_STATE_BYTES: u64 = CLAIM_HANDLER_STATE_BYTES;
pub const KEEP_HANDLER_STATE_BYTES: u64 = 437;
/// The most an AccountPolicy record grows when 1.9's unbinding rule
/// rewrites its policy as ALL over the members still bound: 504 bytes, a
/// policy of 16 members whose three rules are one MEMBER node each becoming
/// three rules of ALL over 15 (5.4). IDENTITY_LEAVE's bound counts it, and
/// IDENTITY_REMOVE's under identity policies (`handler_bound_bytes_under`).
pub const POLICY_REWRITE_GROWTH_BYTES: u64 = 504;
pub const LEAVE_HANDLER_STATE_BYTES: u64 = 126 + POLICY_REWRITE_GROWTH_BYTES;

/// What IDENTITY_REMOVE's handler reads for 1.9's unbinding rule under
/// identity policies (`Rules::identity_policies`), at its most: p's
/// AccountPolicy at its CE maximum, 12 RU a byte, and, when the policy in
/// force names the removed wallet, the binding of each other member, 15
/// at most, at the rule set's read price. The handler charges each read as
/// it makes it; admission counts this.
pub fn unbinding_policy_most(p: &Prices) -> u64 {
    POLICY_READ_MAX + p.read * (MAX_WALLETS_CEILING - 1)
}

/// CONTROL_DUE's reads at their most (the identity control rule, 5.4),
/// 84: every change's five (`CONTROL_DUE_COMMON_READS`), the wallet rules'
/// re-read (`CONTROL_DUE_WALLET_RULE_READS`), and a first policy's own
/// (`CONTROL_DUE_FIRST_POLICY_READS`), the most of any kind: a removal's
/// (`CONTROL_DUE_REMOVE_READS`) and a join's come to less.
pub const CONTROL_DUE_READS: u64 =
    CONTROL_DUE_COMMON_READS + CONTROL_DUE_WALLET_RULE_READS + CONTROL_DUE_FIRST_POLICY_READS;

/// Every change's reads at the due step: the change, Principal,
/// AccountPolicy and ControlPending, and the proposer's binding.
pub const CONTROL_DUE_COMMON_READS: u64 = 4 + 1;

/// The wallet rules' re-read at the due step (rule version 9's, read
/// again when a change comes due): the proposer's wallet record, and for
/// each of 15 co-signers its binding and its record.
pub const CONTROL_DUE_WALLET_RULE_READS: u64 = 1 + 2 * (MAX_WALLETS_CEILING - 1);

/// A removal's own reads at the due step: its wallet's binding, the four
/// records unbinding reads and rewrites (BoundAt's last entry, the
/// MembershipLog, LeftAt and the policy rule's AccountPolicy), the pTDH
/// row's unbinding reads and the anchor's move over 15 BoundAt entries.
pub const CONTROL_DUE_REMOVE_READS: u64 = 1 + 4 + ptdh::UNBINDING_READS + (MAX_WALLETS_CEILING - 1);

/// A first policy's own reads at the due step: its 16 members' bindings,
/// and under the wallet rules p's 16 BoundAt entries and each wallet's
/// record.
pub const CONTROL_DUE_FIRST_POLICY_READS: u64 = MAX_WALLETS_CEILING + 2 * MAX_WALLETS_CEILING;

const _: () = assert!(CONTROL_DUE_REMOVE_READS <= CONTROL_DUE_FIRST_POLICY_READS);
// Under the validator seat a removal reads ValidatorSeat[p] too
// (`SEAT_UNBIND_READS`), and still comes to less than a first policy, so
// CONTROL_DUE's reads and price stay.
const _: () = assert!(CONTROL_DUE_REMOVE_READS + SEAT_UNBIND_READS <= CONTROL_DUE_FIRST_POLICY_READS);

/// The identity's validator seat (rule version 12,
/// `validator_seat`): each unbinding under native membership reads
/// ValidatorSeat[p] once, and deletes it when its account is the wallet
/// leaving or when 1.9's unbinding rule has just deleted p's AccountPolicy
/// (chain-exec's `validator_seat::unbound`). IDENTITY_REMOVE's handler
/// charges it as made, at the read price; admission counts it.
pub const SEAT_UNBIND_READS: u64 = 1;

/// `ValidatorSeat[p]` new (rule version 12): its key (the family and p, 34
/// bytes), its value (the 4-byte header of family and schemaVersion,
/// `account` 32 and `setHeight` 8, as `ENVELOPE_STATE_BYTES` counts its
/// records') and the leaf overhead, 142 bytes. VALIDATOR_SEAT_SET's handler
/// state at its most.
pub const SEAT_STATE_BYTES: u64 = 34 + (4 + 32 + 8) + LEAF_OVERHEAD;

/// VALIDATOR_SEAT_SET's compute, POLICY_SET's [L] figure [NEXT: from the
/// calibrated run].
pub const SEAT_OP_COMPUTE: u64 = 10_700;

/// VALIDATOR_SEAT_SET's opWork at prices `p` (rule version 12, 5.4), where a
/// table prices the shared accounts row's operations (`W1`), else `None`:
/// the envelope's worst for a wallet of the identity, its own three reads
/// present (p's AccountPolicy, the named account's AddressBinding and
/// ValidatorSeat[p]) and `SEAT_OP_COMPUTE`: 43,800 under `W1`. Step 9's
/// policy read and co-signers are any POLICY operation's.
pub fn seat_op_work(p: &Prices) -> Option<u64> {
    p.policy_op_work(code::POLICY_SET)?;
    Some(v6_op_work(p.read, p.absent, &[V6Signer::Wallet], (3, 0), SEAT_OP_COMPUTE))
}

/// Of CONTROL_DUE's reads, the wallet records at their most, which a
/// system item prices by 5.4's size step (`WALLET_RECORD_DUE_READ`): the
/// proposer's, 15 co-signers', and a first policy's 16 wallets'.
pub const CONTROL_DUE_WALLET_RECORDS: u64 = 1 + (MAX_WALLETS_CEILING - 1) + MAX_WALLETS_CEILING;

/// 5.4's size step at rule version 1's cold read (the reference's
/// `read_ru_of_size`, as `vest_read` takes it): a record of `bytes` value
/// bytes costs (1,597 + 268.9 x 4 + 36 x (bytes - 64) / 87 + 333) / 0.84,
/// rounded up to 100 RU; in integers, the sum times 870 over 870 x 0.84.
/// 3,700 at 151 bytes, the read price; 5,200 at 3,248, `vest_read`'s.
pub const fn read_ru_of_size(bytes: u64) -> u64 {
    let sum_870 = 1_597 * 870 + 935_772 + 360 * bytes.saturating_sub(64) + 333 * 870;
    (sum_870 * 100).div_ceil(870 * 84).div_ceil(100) * 100
}

/// A wallet record's read in a system item (CONTROL_DUE): 5.4's size step
/// at its 4,020-byte maximum (`wallet_rules::WALLET_POLICY_VALUE_MAX_BYTES`),
/// 5,600. System items price a read by the record's size, as the rule set's
/// cold reads do; a transaction's policy read keeps 1.9's 12 RU a byte.
pub const WALLET_RECORD_DUE_READ: u64 = read_ru_of_size(crate::wallet_rules::WALLET_POLICY_VALUE_MAX_BYTES);

/// CONTROL_DUE's work from the system budget at prices `p`: its reads at
/// the read price, the wallet records among them by the size step
/// (`WALLET_RECORD_DUE_READ`), and the queue item compute
/// (`V6_ITEM_COMPUTE`): 376,600 under `W1`. The transaction that makes the
/// change prepays it (`control_change_most`).
pub const fn control_due_work(p: &Prices) -> u64 {
    (CONTROL_DUE_READS - CONTROL_DUE_WALLET_RECORDS) * p.read
        + CONTROL_DUE_WALLET_RECORDS * WALLET_RECORD_DUE_READ
        + V6_ITEM_COMPUTE
}

/// What the identity control rule (`Rules::control_rule`) adds to a
/// control change's handler at its most, each read at the rule set's
/// prices (chain-exec's `control`): the standing, Meta and each of the 16
/// wallets an identity can hold its BoundAt entry and binding; under the
/// wallet rules each of 15 co-signers' wallet records at its most
/// (`wallet_rules::WALLET_POLICY_READ_MAX`); and a pending change,
/// ControlPending, the new ControlChange (absent), the queue's head and
/// bucket, and its CONTROL_DUE item's work, prepaid (`control_due_work`),
/// so a change made and cancelled pays for the item it leaves in the queue.
/// The handler charges each as made.
pub fn control_change_most(p: &Prices) -> u64 {
    p.read * (1 + 2 * MAX_WALLETS_CEILING)
        + (MAX_WALLETS_CEILING - 1) * crate::wallet_rules::WALLET_POLICY_READ_MAX
        + p.read * 3
        + p.absent
        + control_due_work(p)
}

/// What POLICY_CANCEL of kind 4 charges beyond its opWork, which counts
/// kind 3's reads whatever the kind: the change, Meta, the signer's binding
/// and ControlPending, four reads, and p's AccountPolicy at its CE maximum.
pub fn control_cancel_extra(p: &Prices) -> u64 {
    4 * p.read + POLICY_READ_MAX
}

/// The state a pending control change writes at its most (5.4), in bytes,
/// each record its key, its value and the leaf's 64: its ControlChange with
/// no policy and 15 co-signers (a 34-byte key; the value's 4-byte header,
/// 32 + 1 + 20 + 20 + 8, the absent policy's byte, the co-signers' list,
/// 4 + 15 x 20, status, reason and lapsedMs, 1 + 1 + 8, and signerKey and
/// path, 20 + 1: 421), a new
/// ControlPending holding it (a 34-byte key; the header, two lists of one
/// and an empty lapsed list: 68) and its CONTROL_DUE item's QueueItem,
/// QueueBucket and Queue records (133 + 87 + 95), as IDENTITY_KEEP's
/// KEEP_DUE counts them. A first policy's adds its policy's CE bytes
/// (`control_policy_bytes`). A change that lapses keeps its record, at the
/// same size.
pub const CONTROL_CHANGE_STATE_BYTES: u64 = (34 + 421 + 64) + (34 + 68 + 64) + (133 + 87 + 95);

/// What step 9 adds to a pending control change's state from rule version
/// 19: 133 bytes (`wallet_delegates::CONTROL_FLAGGED_EXTRA_BYTES`), so
/// 1,133 in all. It is for an IDENTITY_JOIN or IDENTITY_REMOVE under the
/// identity control rule whose list holds a keyType-3 or keyType-24 entry,
/// and 0 for any other. A first policy's change stays within POLICY_SET's
/// 4,120.
pub fn control_flagged_bytes(op: &Op, sigs: &[SigEntry], rules: &Rules) -> u64 {
    let flagged = rules.control_rule()
        && rules.wallet_delegates()
        && sigs.iter().any(|s| crate::wallet_delegates::contract_key_type(s.key_type));
    match op {
        Op::IdentityJoin(_) | Op::IdentityRemove(_) if flagged => crate::wallet_delegates::CONTROL_FLAGGED_EXTRA_BYTES,
        _ => 0,
    }
}

/// What step 9's bound counts from rule version 19 for the Receivables of
/// the later entries' signers, which the envelope writes where a signer
/// has none (the draft rules). A
/// wallet's first Receivable is 90 bytes (`sponsor::RECEIVABLE`). A
/// keyType-3 entry's own is 91 with its flags byte
/// (`approvals::RECEIVABLE_BYTES`). The counts:
/// - A later keyType-24 entry counts 90 in every role. Its wallet is
///   proven, and its delegate need not be.
/// - IDENTITY_JOIN's joiner counts 90 for a key's entry and 91 for a
///   keyType-3 entry, and so does each co-signer of a control change.
/// - A control change is an IDENTITY_JOIN, IDENTITY_REMOVE or POLICY_SET
///   under the identity control rule. Its principal has no AccountPolicy
///   record (`has_policy`), as in `admission_op_work_held`'s reads.
/// - Any other co-signer counts none. A policy names it, and it is
///   proven, by key or by approval.
///
/// A sponsor's entry, a NEW_SIGNER and a role-8 entry keep their own
/// rules, and IDENTITY_MERGE counts none: its start's state holds each
/// later entry's Receivable. 0 under a rule set that runs no delegates.
/// The rule set decides, whatever `ruleVersion` the header names.
pub fn later_receivable_bytes(op: &Op, sigs: &[SigEntry], rules: &Rules, has_policy: bool) -> u64 {
    use crate::wallet_delegates::{KEY_TYPE_DELEGATE, LATER_ROLES};
    if !rules.wallet_delegates() || matches!(op, Op::IdentityMerge(_)) {
        return 0;
    }
    let control = rules.control_rule()
        && !has_policy
        && matches!(op, Op::IdentityJoin(_) | Op::IdentityRemove(_) | Op::PolicySet(_));
    let own = |s: &SigEntry| match s.key_type {
        crate::approvals::KEY_TYPE_CONTRACT => crate::approvals::RECEIVABLE_BYTES,
        _ => sponsor::RECEIVABLE,
    };
    sigs.iter()
        .skip(1)
        .filter(|s| LATER_ROLES.contains(&s.role))
        .map(|s| match s.role {
            _ if s.key_type == KEY_TYPE_DELEGATE => sponsor::RECEIVABLE,
            crate::header::ROLE_JOINER => own(s),
            ROLE_COSIGNER if control => own(s),
            _ => 0,
        })
        .sum()
}

/// An AccountPolicy record at its most, all of it new: its key (34
/// bytes), 4.1's bound on its value and the leaf overhead, 4,120 bytes.
pub const POLICY_RECORD_MOST_BYTES: u64 = 34 + POLICY_VALUE_MAX_BYTES + LEAF_OVERHEAD;

/// The worst control change's step-9 bound (the identity control rule,
/// 5.4) at prices `p` and `state_ru_per_byte`: an identity's first
/// POLICY_SET of 16 members, three plain class rules and 2,000 bytes
/// (`shared::MAX_POLICY_BYTES`), signed by entry 0 and 15 co-signers, that
/// waits. Its admission opWork (POLICY_SET's, every member's reads, the
/// subset charge of 2^16 subsets for each rule, and the rule's
/// `control_change_most`), the co-signers' reads, 16 signatures, and the
/// envelope's state and the handler's at its most (the AccountPolicy
/// record's 4,120 bytes, above a pending change's 661 and 2,000).
/// `Rules::control_min_max_tx_work` holds maxTxWork at least to it.
pub fn control_worst_bound(p: &Prices, state_ru_per_byte: u64) -> u64 {
    let members = MAX_WALLETS_CEILING;
    let policy_set = p.policy_op_work(code::POLICY_SET).unwrap_or(0).max(10_700);
    let op_work = policy_set
        + members * (p.new_member + p.bound_member)
        + CONTROL_MAX_CLASS_RULES * (1u64 << members) * p.subset
        + control_change_most(p);
    let handler = (CONTROL_CHANGE_STATE_BYTES + shared::MAX_POLICY_BYTES as u64).max(POLICY_RECORD_MOST_BYTES);
    let state = ENVELOPE_STATE_BYTES + handler;
    op_work + (members - 1) * p.cosigner + members * SECP256K1_SIG_WORK + state.saturating_mul(state_ru_per_byte)
}

/// What rule version 19 adds to the worst control change's bound
/// (`control_worst_bound`, the draft rules in
/// draft C). Step 9's bound counts its 15 co-signers' Receivables from
/// it, 90 bytes each (`later_receivable_bytes`). It counts a keyType-24
/// entry for each of its 16 signers, 7,400 RU above a key's `sigWork`.
/// That adds 118,400 + 1,350 x stateRuPerByte, 5,808,812 + 5,706 x
/// stateRuPerByte in all at rule version 19's prices. A co-signer by
/// approval counts one byte more and 86,700 RU less of `sigWork`, so it is
/// not the worst. 0 under a rule set that runs no delegates.
pub fn control_worst_delegates(rules: &Rules) -> u64 {
    if !rules.wallet_delegates() {
        return 0;
    }
    let signers = MAX_WALLETS_CEILING;
    let state = (signers - 1) * sponsor::RECEIVABLE;
    signers * (crate::wallet_delegates::SIG_WORK - SECP256K1_SIG_WORK)
        + state.saturating_mul(u64::from(rules.state_ru_per_byte))
}

/// The class rules an identity's policy holds at most: MONEY, POLICY and
/// RECOVERY.
pub const CONTROL_MAX_CLASS_RULES: u64 = 3;

/// The state bytes a first policy's pending change adds for policy `x`:
/// its CE length, or the most an AccountPolicy holds when it does not
/// encode.
pub fn control_policy_bytes(x: &shared::Policy) -> u64 {
    x.encode().map_or(POLICY_VALUE_MAX_BYTES, |b| b.len() as u64)
}

/// PendingTerms with no term (rule version 19, proposed, P61 "A policy's
/// waiting change"): its 34-byte key, a value of 27 (the 4-byte header,
/// appliesAtMs, flags, the list's 4, status, reason and lapsedMs) and the
/// leaf's 64, 125 bytes.
pub const PENDING_TERMS_BYTES: u64 = 34 + 27 + LEAF_OVERHEAD;

/// Each term's bytes in PendingTerms: a wallet and its seq, 28.
pub const PENDING_TERM_BYTES: u64 = 20 + 8;

/// POLICY_DUE's QueueItem, QueueBucket and Queue records, an item with one
/// byte of `data`, the count of terms: 316 bytes.
pub const POLICY_DUE_QUEUE_BYTES: u64 = 134 + 87 + 95;

/// POLICY_DUE's work from the system budget at prices `p` for a change
/// with `terms` terms: the item compute (`V6_ITEM_COMPUTE`); PendingTerms
/// at the read price; AccountPolicy by 5.4's size step at the record's
/// most (`WALLET_RECORD_DUE_READ`), as CONTROL_DUE prices a wallet's
/// record; a wallet's ValidatorAuth and its CandidateAt entry at the read
/// price, counted for every account; and one WalletDelegate record a term
/// at the read price. 21,700 + 3,700 x n under `W1`: 25,400 with one
/// delegate, 80,900 with sixteen. The item's kind and `data` set its cost
/// (4.4), so `data` is the count of terms.
pub const fn policy_due_work(p: &Prices, terms: u64) -> u64 {
    V6_ITEM_COMPUTE + 3 * p.read + WALLET_RECORD_DUE_READ + terms * p.read
}

/// What a handler adds where it writes a flagged change (rule version 19):
/// its POLICY_DUE item's work, prepaid (`policy_due_work`), as a control
/// change prepays CONTROL_DUE, so a change made and cancelled has paid for
/// the item it leaves in the queue; and the reads of PendingTerms, present
/// or absent, and the queue's Queue and QueueBucket records at the read
/// price. 32,800 + 3,700 x n under `W1`: 36,500 with one delegate. A
/// change that keys alone signed, or one that applies at once, adds none.
pub const fn flagged_change_work(p: &Prices, terms: u64) -> u64 {
    policy_due_work(p, terms) + 3 * p.read
}

/// The state a flagged change writes (rule version 19): PendingTerms with
/// its `terms` terms and its POLICY_DUE item's three queue records. 441 +
/// 28 x n bytes: 469 with one delegate, 889 with sixteen. AccountPolicy
/// does not grow: the flag is a bit of its `kind`.
pub const fn flagged_change_state(terms: u64) -> u64 {
    PENDING_TERMS_BYTES + PENDING_TERM_BYTES * terms + POLICY_DUE_QUEUE_BYTES
}

/// What step 9's bound counts (5.4) for a POLICY_SET or RECOVERY_START of
/// an account that holds an AccountPolicy record, signed by `sigs` under
/// `rules`: where entry 0 or a co-signer is keyType 3 or 24, a mode-2
/// sponsor's entry aside (`wallet_delegates::change_flags`), the flagged
/// change's work, 32,800 + 3,700 x n RU (`flagged_change_work`), and its
/// state, 441 + 28 x n bytes (`flagged_change_state`) at `rules`'
/// stateRuPerByte, n its keyType-24 entries
/// (`wallet_delegates::change_terms`), whether the change waits or not;
/// else 0 (P61 "A policy's waiting change", "What the writer pays",
/// the draft rules; 5.4's worst
/// cases, lines 35285-35287). At opVersion 1 the principal's record
/// decides (`admission_bound_by`); at opVersion 2 W's, which chain-exec's
/// step 9 reads (`wallet_flagged_change_bound`).
pub fn flagged_change_bound(sigs: &[SigEntry], rules: &Rules) -> u64 {
    if crate::wallet_delegates::change_flags(rules, sigs) == 0 {
        return 0;
    }
    let n = crate::wallet_delegates::change_terms(sigs);
    let state = flagged_change_state(n).saturating_mul(u64::from(rules.state_ru_per_byte));
    flagged_change_work(rules.prices(), n).saturating_add(state)
}

/// `flagged_change_bound` for a wallet's own rules: POLICY_SET or
/// RECOVERY_START at opVersion 2, which step 9 counts where W holds a
/// record (chain-exec's `tx`, beside W's policy read); 0 for any other
/// operation.
pub fn wallet_flagged_change_bound(op: &Op, sigs: &[SigEntry], rules: &Rules) -> u64 {
    match op {
        Op::PolicySet2(_) | Op::RecoveryStart2(_) => flagged_change_bound(sigs, rules),
        _ => 0,
    }
}

fn member_work(rules: &Rules, version: u16) -> Option<u64> {
    use crate::champion_governance::{op_work, VOTE};
    if !rules.joint_19() || !rules.accepts_op(VOTE, version) {
        return None;
    }
    let prices = rules.prices();
    // Both forms confirm the origin and book. Casting also reads the
    // checked book and cursor, counter and binding, both balances, actor
    // and wallet, number and both indexes, and checks marker absence.
    // Index recovery, group evaluation and counting are metered separately.
    let own = match version {
        1 => (13, 1),
        2 => (2, 0),
        _ => return None,
    };
    Some(v6_op_work(prices.read(), prices.absent(), &[V6Signer::Wallet], own, op_work(VOTE)?))
}

/// An operation's opWork when it starts under `rules`, from 5.4's table,
/// or `None` for an operation rule version 1 doesn't run:
/// `base_op_work_at` at the rule set's prices.
pub fn base_op_work_in(op_type: u16, rules: &Rules) -> Option<u64> {
    if op_type == crate::binding_release::OPEN {
        if !crate::binding_release::enabled(rules) {
            return None;
        }
        let prices = rules.prices();
        return Some(asset::WALLET_ENVELOPE + prices.trial?.binding_release + 8 * prices.read());
    }
    if op_type == crate::champion_lifecycle::RUNNER && crate::champion_lifecycle::registration(rules) {
        return Some(350_000);
    }
    if !rules.joint_19() && rules.private_pool() && matches!(op_type, 0x1440 | 0x1441) {
        if !rules.accepts_op(op_type, 2) {
            return None;
        }
        return Some(if op_type == 0x1440 { wallet_pool::grant(rules) } else { wallet_pool::end(rules) });
    }
    if matches!(op_type, 0x0b10..=0x0b18) && crate::standing::enabled(rules) {
        return crate::standing::op_work(op_type);
    }
    if rules.joint_19() && matches!(op_type, 0x0b06..=0x0b08) {
        return if rules.accepts_op(op_type, 1) { crate::r19_bridge::op_work(op_type) } else { None };
    }
    if op_type == crate::champion_governance::finding::CODE && !rules.accepts_op(op_type, 1) {
        return None;
    }
    if op_type == crate::champion_governance::VOTE && rules.joint_19() {
        return member_work(rules, 1);
    }
    if op_type == crate::champion_lifecycle::CONSTITUTION && rules.joint_19() {
        if !crate::champion_lifecycle::text_enabled(rules) {
            return None;
        }
        // Header wallet plus at most fifteen policy wallets. The longest
        // path reads the current text and both adjacent history slots.
        let wallets = 1 + crate::multisig::MAX_COSIGNERS as u64;
        let fixed = crate::devnet::row(op_type)?.work_at(rules.prices().trial?);
        return fixed.checked_add((15 + 3 * wallets).checked_mul(rules.prices().read())?);
    }
    if let Some(row) = crate::devnet::row(op_type) {
        if !(rules.private_full_19()
            || rules.private_display()
            || rules.private_book()
            || rules.private_set()
            || rules.direct_orders()
            || rules.direct_allowances())
            || !rules.accepts_op(op_type, 1)
        {
            return None;
        }
        let quote = rules.prices().trial?;
        if rules.joint_19() && matches!(op_type, 0x144b..=0x144e) {
            if !crate::nft_rights::composition_profile(rules) {
                return None;
            }
            let p = rules.prices();
            // Wallet, the actor lookup, then the entry's own fixed reads.
            // Collection/Compose priced present at their expensive path.
            let (own, compute) = match op_type {
                0x144b => ((5, 0), 14_200),           // Recipe, Work, Covenant, Collection
                0x144c => ((3, 0), quote.draft_work), // draft Work, Compose
                0x144d => ((5, 1), 14_200),           // Work, Covenant, Collection, Compose, fresh Recipe
                _ => ((2, 0), quote.draft_work),      // draft Work
            };
            return Some(v6_op_work(p.read(), p.absent(), &[V6Signer::Wallet], own, compute));
        }
        if let Some(start) = mirror::start(op_type, rules) {
            return Some(start);
        }
        if rules.direct_orders() && matches!(op_type, 0x1420 | 0x1421) {
            return Some(crate::market_orders::base_cost(op_type));
        }
        // B.6 preserves an allowance across changes to its owner's policy. No
        // plain_owner read here. The envelope still checks the actor's policy.
        if rules.direct_allowances2() && matches!(op_type, 0x0906..=0x0908) {
            return match op_type {
                crate::r19_assets::SET => Some(quote.allowance_set),
                crate::r19_assets::TRANSFER => Some(quote.allowance_transfer),
                crate::r19_assets::REVOKE => Some(row.work_at(quote)),
                _ => None,
            };
        }
        // P61 5.4. Use a wallet envelope once. These costs are separate
        // from the signature checks, policy reads and state growth.
        let cap = row.work_at(quote);
        if market::catalogue::priced(op_type, rules) {
            return Some(market::catalogue::fixed(op_type, cap, None));
        }
        if op_type == crate::champion_lifecycle::DISSOLVE && rules.joint_19() {
            if !champions::closure(rules) {
                return None;
            }
            // Notifier and binding, subject and prior receipt, Champion, Life,
            // next history, origin, head and two authenticated disclosures.
            return cap.checked_add(11 * rules.prices().read());
        }
        if op_type == crate::champion_lifecycle::CHARTER && champions::amendments(rules) {
            // The number of founder-policy signatures is unknown at body pricing.
            // The longest edit path takes 17 lookups plus three per possible signer.
            let wallets = 1 + crate::multisig::MAX_COSIGNERS as u64;
            return cap.checked_add((17 + 3 * wallets).checked_mul(rules.prices().read())?);
        }
        if rules.joint_19() && matches!(op_type, 0x1465 | 0x1466) {
            let p = rules.prices();
            let (gets, compute) = if op_type == 0x1465 { (9, quote.custody_attest) } else { (4, quote.seal_open) };
            return Some(v6_op_work(p.read(), p.absent(), &[V6Signer::Wallet], (gets, 0), compute));
        }
        if rules.joint_19() {
            if op_type == crate::nft_works::BLOB_PUT {
                // NF1 N-C: successful continuation reads a present head and an absent chunk.
                let p = rules.prices();
                return Some(
                    asset::WALLET_ENVELOPE + cap.checked_sub(quote.blob_index_compute)? + p.read() + p.absent(),
                );
            }
            if op_type == 0x1427 {
                // Reserve the signer Principal lookup in addition to Work,
                // Covenant, Class and the optional Collection.
                let p = rules.prices();
                return Some(v6_op_work(p.read(), p.absent(), &[V6Signer::Wallet], (5, 0), cap));
            }
            if let Some(cost) = lifecycle::base(op_type, rules.prices()) {
                return Some(cost);
            }
            if matches!(op_type, 0x1442 | 0x1443) {
                let p = rules.prices();
                let (own, compute) = if op_type == 0x1442 { ((6, 1), quote.lock) } else { ((3, 0), quote.unlock) };
                return Some(v6_op_work(p.read(), p.absent(), &[V6Signer::Wallet], own, compute));
            }
        }
        if op_type == crate::r19_assets::CONFIGURE && rules.joint_19() {
            // Signer principal, asset and metadata, two stable numbers, proposed controller.
            let p = rules.prices();
            return Some(v6_op_work(p.read(), p.absent(), &[V6Signer::Wallet], (6, 0), cap));
        }
        if (rules.private_set() && op_type == 0x1464) || (rules.private_book() && matches!(op_type, 0x1440 | 0x1441)) {
            use crate::nft_rights::{END, GRANT, SET};
            let p = rules.prices();
            let (own, compute) = match op_type {
                // A fresh AttestorSet. Member pairs are charged as reached.
                SET if rules.private_set() => ((0, 1), quote.set_create_compute),
                // Actor, work, class, grantee or binding, unit, existing book.
                GRANT if rules.private_book() => (
                    (6, 0),
                    cap.checked_sub(quote.display_replacement)?.checked_add(if rules.private_identity_class() {
                        identity::grant_extra(rules)
                    } else {
                        0
                    })?,
                ),
                // Actor, unit, existing book. No class lookup for END.
                END if rules.private_book() => ((3, 0), cap),
                _ => return None,
            };
            return Some(v6_op_work(p.read(), p.absent(), &[V6Signer::Wallet], own, compute));
        }
        if op_type == crate::nft_rights::GRANT && rules.private_display() {
            return cap.checked_sub(quote.display_replacement);
        }
        return Some(cap);
    }
    let p = rules.prices();
    let handles = if rules.handle_limits() { crate::handles::op_work_extra(op_type, p.read) } else { 0 };
    // The identity extras: HANDLE_CLAIM reads HandleTakeBack and the
    // Handle it names (E15).
    let extras = if rules.identity_extras && op_type == code::HANDLE_CLAIM { 2 * p.read } else { 0 };
    // Held transfers re-price the claim (P61 "Held transfers", 5.4).
    if rules.held_transfers && op_type == code::PENDING_CLAIM {
        return Some(held_claim_start(p) + handles);
    }
    // Batch payments start at BALANCE_TRANSFER's whole opWork, its credit
    // included, under a rule set that runs them (P61 "Batch payments", 5.4;
    // the draft rules).
    if op_type == code::BATCH_TRANSFER && rules.runs(code::BATCH_TRANSFER, 1) {
        return base_op_work_in(code::BALANCE_TRANSFER, rules);
    }
    let base = base_op_work_at(op_type, p)? + handles + extras + devices_extra(op_type, rules);
    match op_type {
        code::CHAMPION_CREATE if champions::amendments(rules) => base.checked_add(4 * p.absent()),
        // In addition to the registration read in operation_base.
        code::CHAMPION_UPDATE if champions::amendments(rules) => base.checked_add(p.read()),
        _ => Some(base),
    }
}

/// What a rule set with devices (P61 "Messaging devices and records",
/// rule version 18, `Rules::devices`) adds to an operation's opWork when
/// it starts: CAPABILITY_REVOKE reads the key's MlsDevice too, one present
/// read, 46,400 to 50,100 (the draft rules lines 26319-26321 and 26383 at
/// the reference); 0 for every other operation and without devices.
pub fn devices_extra(op_type: u16, rules: &Rules) -> u64 {
    match op_type == code::CAPABILITY_REVOKE && rules.devices() {
        true => rules.prices().read,
        false => 0,
    }
}

/// An operation's opWork when it starts at a rule set's prices `p`, from
/// 5.4's table: an operation `p` prices for the rule version that opens it
/// at that price (`Prices::opened`, rule version 6's under `W1`);
/// BALANCE_TRANSFER's is `p`'s (`Prices::transfer_op_work`, 55,300 in
/// rule version 1, 13,200 under rule set L); and every other operation's
/// the same in every table. IDENTITY_JOIN, IDENTITY_REMOVE,
/// DELEGATION_SET and DELEGATION_REVOKE, which rule version 6 opens and
/// rule set L doesn't run, have a price only in `W1`.
pub fn base_op_work_at(op_type: u16, p: &Prices) -> Option<u64> {
    if let Some(w) = p.opened_op_work(op_type) {
        return Some(w);
    }
    if let Some(w) = p.policy_op_work(op_type) {
        return Some(w);
    }
    if let Some(w) = p.proposal_op_work(op_type) {
        return Some(w);
    }
    Some(match op_type {
        code::IDENTITY_CREATE => 27_300,
        code::PROFILE_REPLACE => 10_300,
        code::HANDLE_CLAIM => 15_700,
        code::NONCE_SKIP => 10_300,
        code::CAPABILITY_GRANT => 18_200,
        code::CAPABILITY_REVOKE => 15_700,
        code::RATING_SET => 21_500,
        code::BALANCE_TRANSFER => p.transfer_op_work,
        code::PAYOUT_SET => 12_800,
        code::PENDING_CLAIM => 10_300,
        code::AWARD_DELIVERY_SET | code::AWARD_CLAIM => 10_300,
        code::PROPOSAL_CREATE => 20_000,
        code::PROPOSAL_APPROVE => 5_000,
        code::PROPOSAL_EXECUTE => 15_000,
        code::SHARED_CREATE => 20_300,
        code::POLICY_SET | code::RECOVERY_START | code::POLICY_CANCEL => 10_700,
        // P61 "Fee sponsors: rule version 11".
        code::FEE_SPONSOR_SET | code::FEE_SPONSOR_REVOKE => return sponsor::base(op_type),
        code::IDENTITY_KEEP => 10_300,
        code::IDENTITY_LEAVE => 20_000,
        // Rule version 9's WALLET_LOCK (proposed): no read of its own and
        // 10,700 RU of compute, priced as POLICY_SET is where a table
        // re-derives the shared accounts row (`W1`); rule set L and rule
        // version 1's table have none.
        crate::wallet_rules::WALLET_LOCK => return p.policy_op_work(code::POLICY_SET),
        // Rule version 12's VALIDATOR_SEAT_SET: priced where a
        // table prices the shared accounts row's operations (`W1`).
        code::VALIDATOR_SEAT_SET => return seat_op_work(p),
        // Delayed large payments (P61, rule version 17): PAYMENT_HOLD starts
        // with a wallet's envelope at principal zero, 12,200; its own reads,
        // compute and holdIdWork come from its body (`holds::hold_op_work`,
        // chain-exec's start), a wallet of p's 9,800 more, and its stamp
        // from W's policy in its handler.
        code::PAYMENT_HOLD => crate::holds::ENVELOPE_ZERO_RU,
        // Contract wallets' approvals (rule version 18): APPROVAL_PROVE's
        // 66,600, its envelope, seven reads (the wallet's Receivable among them)
        // and 0x0D02's compute, all added as its handler starts (`approvals::PROVE_OP_WORK`).
        code::APPROVAL_PROVE => crate::approvals::PROVE_OP_WORK,
        // A contract wallet's delegate (rule version 19): 22,500 each, the
        // envelope's 8,500, the record priced present and one record's
        // compute, all added as the handler starts (`wallet_delegates::OP_WORK`).
        crate::wallet_delegates::WALLET_DELEGATE_SET | crate::wallet_delegates::WALLET_DELEGATE_RENOUNCE => {
            crate::wallet_delegates::OP_WORK
        }
        _ => {
            return row7_op_work(op_type)
                .or_else(|| ptdh_op_work(op_type, p))
                .or_else(|| identity_extras_op_work(op_type))
                .or_else(|| statements_op_work(op_type, p))
                .or_else(|| merges_op_work(op_type, p))
                .or_else(|| ai::op_work(op_type))
                .or_else(|| ai_models::op_work(op_type))
                .or_else(|| champions::op_work(op_type))
                .or_else(|| escrow::base(op_type))
                .or_else(|| asset::op_work(op_type))
                .or_else(|| nft::op_work(op_type))
                .or_else(|| content_op_work(op_type))
                .or_else(|| eth_op_work(op_type))
                .or_else(|| market::op_work(op_type))
                .or_else(|| edit_op_work(op_type))
                .or_else(|| devices_op_work(op_type))
                .or_else(|| private_groups_op_work(op_type))
                .or_else(|| export_op_work(op_type))
                .or_else(|| bridge::op_work(op_type))
                .or_else(|| delivery::op_work(op_type))
                .or_else(|| crate::curation::op_work(op_type))
                .or_else(|| pool::op_work(op_type))
        }
    })
}

/// Private groups' opWork when a handler starts (P61 "Private groups",
/// 5.4's rows by rule version 7's method), or `None` for an operation it
/// does not add: its envelope and own reads as 5.4's one figure (rule
/// version 7's wallet envelope with the WavesImport read, 25,700, or the
/// epoch key's seven reads) and its compute (`private_groups::compute`).
/// The same in both rule sets, as row 7's (`row7_op_work`), and what
/// `private_groups::base` gives at rule version 1's prices. A handler runs
/// KEY_EPOCH_COMMIT only in its joiner form; the epoch key's commit,
/// 48,300, and its proposal run in the key-epoch envelope, which prices
/// them itself (`private_groups::Row::Commit`, `Row::Proposal`).
fn private_groups_op_work(op_type: u16) -> Option<u64> {
    use crate::private_groups::{compute, Row};
    Some(match op_type {
        // The wallet's envelope, the Wave present and WaveGroup absent:
        // 51,800.
        code::PRIVATE_GROUP_CREATE => 31_800 + compute(Row::Create),
        // The joiner's: the wallet's envelope, PrivateGroup, the wave,
        // KeyEpoch (g, n) and (g, n + 1) and GroupMark: 59,200.
        code::KEY_EPOCH_COMMIT => 44_200 + compute(Row::Joiner),
        // The epoch key's seven envelope reads, KeyEpoch (g, n) and the
        // compute (`compute(Row::Proposal)`, 10,000): 39,600, one figure,
        // since the reads' alone is a price table's value.
        code::KEY_EPOCH_PROPOSAL => 39_600,
        // The wallet's envelope, PrivateGroup, the wave and GroupMark:
        // 51,800.
        code::KEY_EPOCH_REPAIR => 36_800 + compute(Row::Repair),
        // The wallet's envelope, PrivateGroup, the wave and WaveGroup:
        // 56,800.
        code::PRIVATE_GROUP_RESTART => 36_800 + compute(Row::Restart),
        // The wallet's envelope, PrivateGroup and the wave: 43,100.
        code::PRIVATE_GROUP_PAYER_SET => 33_100 + compute(Row::PayerSet),
        _ => return None,
    })
}

/// Messaging devices' opWork (P61 "Messaging devices and records", rule
/// version 18, its prices by rule version 7's method), or `None` for an
/// operation it does not add: the envelope of rule version 6 at 5.4's
/// prices (`V6Signer`: 22,000 for a wallet of p, 23,300 for a session key;
/// these operations read no WavesImport), the worst of those who may sign,
/// its own present reads at 3,700, and its compute (`mls_devices`). The
/// same in every table, as row 7's (`row7_op_work`). One price whoever
/// signs.
fn devices_op_work(op_type: u16) -> Option<u64> {
    use crate::mls_devices as md;
    Some(match op_type {
        // A session key's envelope, 23,300, and SessionKey, its Capability
        // and MlsDevice, 11,100: 54,400.
        code::MLS_DEVICE_SET => 34_400 + md::SET_COMPUTE,
        // A session key's envelope and MlsDevice: 37,300.
        code::MLS_DEVICE_REMOVE => 27_000 + md::REMOVE_COMPUTE,
        _ => return None,
    })
}

/// The decision export's DECISION_EXPORT_SET (P61 5.4, "Rule version 18's
/// price for DECISION_EXPORT_SET", the draft rules in
/// draft C; 1.28), or `None` for any other operation: a wallet of p's
/// envelope, 25,700; the Wave, the Decision, DecisionExportHead and the
/// head's DecisionExport present, 14,800; compute 12,000. The same in
/// every table, and admitted at the same: it tests no membership, since
/// the controller is a field of the Wave. Its new state, DecisionExport's
/// 138 bytes and DecisionExportHead's 106 at a decision's first set, is
/// the meter's.
fn export_op_work(op_type: u16) -> Option<u64> {
    (op_type == code::DECISION_EXPORT_SET).then_some(52_500)
}

/// Rule version 10's identity extras' opWork (`identity_extras`; P61's
/// rule-version-10 sections, the reference), or
/// `None` for an operation it does not add: rule version 6's method
/// (`v6_op_work`), the worst envelope of who may sign (a wallet of p,
/// 22,000; principal zero, 12,200), the operation's own reads at 3,700 and
/// its compute, as 5.4 states them; one price whoever signs, and the same
/// in every table, as rule version 7's rows.
pub fn identity_extras_op_work(op_type: u16) -> Option<u64> {
    Some(match op_type {
        // The Handle, HandleTakeBack and the Handle it names (E15), and the
        // queue's Queue and QueueBucket; HANDLE_CLAIM's compute, 15,700.
        code::HANDLE_RELEASE => 56_200,
        // The wallet's AddressBinding, the Principal, BoundAt's last entry,
        // the moved wallet's AddressBinding and MembershipLog;
        // IDENTITY_REMOVE's compute, 20,000. The anchor's move reads as it
        // goes, as IDENTITY_REMOVE's does.
        code::IDENTITY_EXIT => 50_700,
        // The Delegation, both 998 records and the holder's Principal (scope
        // 1) or the holder wallet's AddressBinding (scope 2), each counted
        // whether or not it is read, and two existence tests for an
        // AccountPolicy (`identity_extras::MANAGER_PROTECTION_TEST`);
        // DELEGATION_SET's compute, 10,300.
        code::DELEGATION_MANAGER_SET | code::DELEGATION_MANAGER_REVOKE => {
            47_100 + 2 * crate::identity_extras::MANAGER_PROTECTION_TEST
        }
        // The Delegation; 10,300.
        code::DELEGATION_RENOUNCE => 36_000,
        _ => return None,
    })
}

/// Rule version 18's content changes' fixed opWork (`content`; P61 "6529
/// NFT content changes: rule version 18", its prices), or `None` for
/// another operation: the envelope (a wallet of p, 25,700; principal zero,
/// 12,200), the operation's own reads at 3,700, each present, and the
/// catalogue's Cost-line compute; the same in every table, as rule version
/// 7's rows. The reads a handler adds as it reads them, and admission's
/// count of them, are `nft::content_read` and `nft::admission_extra`.
pub fn content_op_work(op_type: u16) -> Option<u64> {
    Some(match op_type {
        // A wallet of p: the Work, its Covenant and its Collection; compute
        // 15,700.
        code::CONTENT_SET | code::POWER_RENOUNCE => 52_500,
        // Principal zero: the Work, the Class and the Care record; compute
        // 13,200.
        code::CONTENT_ACCEPT => 36_500,
        // A wallet of p: the Work and its Covenant; compute 15,700.
        code::POWER_CANCEL => 48_800,
        _ => return None,
    })
}

/// The profile statements' opWork at a rule set's prices `p` (D192), or
/// `None` for another operation; admission's is the same, since they
/// count no handler state (a client adds the first record's bytes at
/// `stateRuPerByte` to `maxWork`). An estimate, for the prices lane to
/// replace, by P61 5.4's method for what rule version 6 opens
/// (`v6_op_work`), as P61's "Profile statements: rule version 10" gives it:
/// the worse envelope of a wallet's and a session
/// key's (a session key's, 5 present and 2 absent reads, 23,300) and one
/// present read more, the wallet whose Balance pays when the identity's
/// leftover falls short (6.3's one payer, D196), 27,000 in all; the
/// Statement read, 3,700; and PROFILE_REPLACE's compute, 10,300, rule set
/// L's figure. The two reads are `own`'s two present reads below. At rule
/// version 1's and rule version 6's read prices, 3,700 and 2,400, that is
/// 27,000 + 3,700 + 10,300 = 41,000.
///
/// cost_bench's three statement cases on a lanes box (29 Nov, lowest of
/// three medians of nine, an Ed25519 session key, the signature's check
/// and the reads at the run's own rates taken out, scaled to 5.4's server
/// by the secp256k1 recovery, 2.1 ns a RU): compute 9,700 RU for a removal
/// and 9,800 for a first statement, 12,800 for a revision, whose
/// admission ran about 6 us slower in every run; PROFILE_REPLACE by a
/// session key, 9,300 on the same runs. So 40,400 to 43,500 by the method:
/// the estimate stands.
pub fn statements_op_work(op_type: u16, p: &Prices) -> Option<u64> {
    Some(match op_type {
        code::PROFILE_STATEMENT_SET | code::PROFILE_STATEMENT_REMOVE => {
            v6_op_work(p.read, p.absent, &V6Signer::P_OR_SESSION, (2, 0), 10_300)
        }
        _ => return None,
    })
}

/// The identity merges' opWork when their handlers start (P61, "Identity
/// merges: rule version 10", `merges`), or `None` for another operation: by
/// rule version 6's method at `p`'s read prices, estimates until cost_bench
/// measures them. IDENTITY_MERGE starts at 95,000 and its handler adds each
/// entry after entry 0 (`merges::per_entry`), each cap wallet and each
/// wallet it moves as it reaches them; IDENTITY_MERGE_STEP starts at
/// principal zero's 33,600 and its handler adds a principal's envelope
/// (`merges::step_principal_extra`). Each unit's price is added as it runs.
///
/// cost_bench on a lanes box (29 Nov, medians of nine on a state of 10^6
/// records, at the box's secp256k1 recovery, 168 us for 90,000 RU, so 1.87
/// ns a RU): the start of 15 wallets with 16 entries ran steps 9 and 10,
/// its 129 writes included, in 611 us, 327,100 RU, against 452,700 of
/// opWork by this method; a stranger's step of 48 statement slots in 297
/// us, 158,800 RU, against 201,600. The estimates stand.
pub fn merges_op_work(op_type: u16, p: &Prices) -> Option<u64> {
    Some(match op_type {
        code::IDENTITY_MERGE => crate::merges::start_op_work(p),
        code::IDENTITY_MERGE_STEP => crate::merges::step_op_work(p, true),
        _ => return None,
    })
}

/// Rule version 13's opWork when its handlers start (P61 "Reading Ethereum
/// by proof", "Work"; `eth`), or `None` for an operation it does not add:
/// 59,200 for EXTERNAL_INPUT_SUBMIT and 50,500 for
/// EXTERNAL_CHECKPOINT_SUBMIT, the same in every table. Each adds its
/// bytes as it goes (`eth::input_nodes`, `eth::checkpoint_bytes`).
pub fn eth_op_work(op_type: u16) -> Option<u64> {
    Some(match op_type {
        code::EXTERNAL_INPUT_SUBMIT => eth::INPUT_START,
        code::EXTERNAL_CHECKPOINT_SUBMIT => eth::CHECKPOINT_START,
        _ => return None,
    })
}

/// The pTDH row's opWork when its handler starts (P65 section 12, the
/// prices in `ptdh`), or `None` for an operation it does not add: the
/// envelope's worst reads under the waves row and the compute the handler
/// starts with. Every read after is charged as made, at the rule set's
/// present or absent price, and each grant's queued units and their new
/// state as the grant is written (`ptdh::GrantShape::prepaid`).
/// PTDH_RATE starts at RATING_SET's opWork, a session key's envelope.
pub fn ptdh_op_work(op_type: u16, p: &Prices) -> Option<u64> {
    Some(match op_type {
        code::PTDH_GRANT => ptdh::WALLET_ENVELOPE + ptdh::GRANT_COMPUTE,
        code::PTDH_REVOKE => ptdh::REVOKE_START,
        code::PTDH_END_SET => ptdh::END_SET_START,
        code::PTDH_RATE => base_op_work_at(code::RATING_SET, p)? + ptdh::RATE_COMPUTE,
        _ => return None,
    })
}

/// Rule version 7's opWork (P61 5.4, "Rule version 7's prices", W2's
/// rows), or `None` for an operation it does not add. Each is the
/// envelope's worst reads (a wallet of p: IdentityImport, WavesImport,
/// Principal, the signer's AddressBinding and p's Balance present,
/// AccountPolicy, the Nonce and the signer's Receivable absent, 25,700;
/// VOTE_SET and POLL_BALLOT_SET at a session key's, its SessionKey and
/// Capability in place of the binding and no Receivable, 27,000), the
/// operation's own present and absent reads at 3,700 and 2,400, and its
/// compute, as 5.4 states them; the same in both rule sets, as every row
/// but BALANCE_TRANSFER's. An address account's SETTLEMENT_REQUEST or
/// VOTE_RELEASE keeps the wallet's price.
pub(crate) fn row7_op_work(op_type: u16) -> Option<u64> {
    Some(match op_type {
        // No own read; compute 20,000.
        code::GROUP_CREATE => 45_700,
        // Group, the current GroupDef; compute 20,000.
        code::GROUP_REPLACE => 53_100,
        // Wave, the RoleGrant, the member's Principal; compute 14,000.
        code::ROLE_GRANT => 50_800,
        // The RoleGrant, Wave, p's ADMIN grant; compute 12,000.
        code::ROLE_REVOKE => 48_800,
        // NumberCounter present, IdToNumber absent; compute 22,000.
        code::WAVE_CREATE => 53_800,
        // Wave, WavePolicy; compute 24,000 (a decision's scope reads one more
        // as it goes).
        code::WAVE_POLICY_REPLACE => 57_100,
        // Wave; compute 11,000.
        code::WAVE_CLOSE => 40_400,
        // Wave; compute 12,000.
        code::MODERATION_DECIDE => 41_400,
        // Decision, Wave, Pause; compute 13,000 and 11,000.
        code::WAVE_PAUSE_SET => 49_800,
        code::WAVE_PAUSE_REMOVE => 47_800,
        // Decision, Wave; compute 15,000.
        code::DECISION_OPEN => 48_100,
        // Decision, Wave, AuthorEntries, NumberCounter present, IdToNumber
        // absent; compute 20,000.
        code::SUBMISSION_CREATE => 62_900,
        // Entry, Decision, AuthorEntries, DecisionEntryAt's last, the moved
        // Entry; compute 14,000.
        code::SUBMISSION_WITHDRAW => 58_200,
        // A session key's envelope; 14 reads (Decision, Entry, Vote,
        // VoterBudget, Meta, a credit record, two EntryHistory, VoteAt's
        // last, the moved Vote, VoteScan, VoterAt's last, the moved
        // VoterBudget, VoteReduce); compute 25,000.
        code::VOTE_SET => 103_800,
        // Wave, Meta, TdhDay, PollCount, Queue, QueueBucket; compute 16,000.
        code::POLL_CREATE => 63_900,
        // A session key's envelope; Poll, AddressBinding, the leaf,
        // PollBallot; compute 14,000.
        code::POLL_BALLOT_SET => 55_800,
        // Decision, Result; compute 15,000.
        code::SETTLEMENT_REQUEST => 48_100,
        // Decision, VoterBudget, VoteScan, VoterAt's last, the moved
        // VoterBudget, VoteReduce; compute 12,000.
        code::VOTE_RELEASE => 59_900,
        // Wave, two GroupRefs, Category, the creditor, NumberCounter
        // present, IdToNumber absent; compute 24,000.
        code::DECISION_CREATE => 74_300,
        // Decision, Wave; compute 14,000.
        code::DECISION_ARCHIVE => 47_100,
        _ => return None,
    })
}

/// Rule version 17's SUBMISSION_EDIT (P61 5.4, "Rule version 17's price
/// for SUBMISSION_EDIT"), or `None` for any other operation, derived as
/// rule version 7's are: a wallet of p's envelope, 25,700; the Entry,
/// the Decision, the Wave and NumberCounter (ENTRY) present, 14,800, and
/// IdToNumber absent, 2,400; compute 34,000, SUBMISSION_CREATE's and
/// SUBMISSION_WITHDRAW's. The same in every table. Its admission adds the
/// submit group's `isMember` (`row7_admission_extra`), 328,500 in all.
fn edit_op_work(op_type: u16) -> Option<u64> {
    (op_type == code::SUBMISSION_EDIT).then_some(76_900)
}

/// What step 9 reads of state for a rule-version-7 operation's admission
/// opWork (P61 5.4, "Step 9's bounds that read state"), as it reads p's
/// AccountPolicy for the policy's: the named VoterBudget's stored
/// `activeVotes` (VOTE_SET's p, VOTE_RELEASE's `voter`; 0 when absent),
/// and the named Decision's stored `livePauses` (WAVE_PAUSE_SET,
/// WAVE_PAUSE_REMOVE, SETTLEMENT_REQUEST), which a lowered `maxLivePauses`
/// does not shrink.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stored {
    pub active_votes: u32,
    pub live_pauses: u8,
}

impl Stored {
    /// Both at their most, for a bound that reads no state, such as a
    /// draft's `maxWork`: a voter's `maxVotesPerVoter` (the walk reads no
    /// more), and 64 live pauses, 3.2's most `maxLivePauses`.
    pub fn most(rules: &Rules) -> Stored {
        Stored { active_votes: u32::from(rules.max_votes_per_voter), live_pauses: 64 }
    }
}

/// The membership tests at their worst (P61 1.15, vector
/// `membershipWorst`), a read each at the rule set's read price:
/// `isMember` 68 reads (Group, GroupDef, 16 wallets, 17 for each stored
/// list, one for each of 16 clauses), `isManager` 69 (its ADMIN grant
/// first) and `isModerator` 70 (its MODERATOR grant last).
pub(crate) fn membership_worst(rules: &Rules) -> (u64, u64, u64) {
    let r = rules.prices().read;
    (68 * r, 69 * r, 70 * r)
}

/// Rule version 7's admission opWork beyond the base (P61 5.4's third
/// column), with `stored` what step 9 read; `None` for any other
/// operation. The membership tests count at their worst
/// (`membership_worst`), and a second test without the 16 wallet reads
/// the first made.
fn row7_admission_extra(op: &Op, rules: &Rules, stored: &Stored) -> Option<u64> {
    let p = rules.prices();
    let r = p.read;
    let (member, manager, moderator) = membership_worst(rules);
    let pauses = u64::from(stored.live_pauses) * r;
    // The walk's price a vote, read (VoteAt, Entry; compute 500) and
    // released (Vote, VoteAt's last, the moved Vote; compute 1,500), at
    // most `maxVotesPerVoter` votes.
    let votes = stored.active_votes.min(u32::from(rules.max_votes_per_voter));
    let walk = u64::from(votes) * (5 * r + 2_000);
    Some(match op {
        // A controller other than p and each of 16 REP clauses' Category.
        Op::GroupCreate(_) | Op::GroupReplace(_) => 17 * r,
        Op::RoleGrant(_) => manager,
        Op::RoleRevoke(_) => member,
        // A controller other than p, each of three GroupRefs and a version-0
        // admin group's GroupDef.
        Op::WaveCreate(_) => 5 * r,
        // A new controller, the hub's three GroupRefs and a new version-0
        // admin group's GroupDef; at a decision's scope its Decision, two
        // GroupRefs, the Category and a creditor.
        Op::WavePolicyReplace(o) if o.decision_scope() => r + manager + 4 * r,
        Op::WavePolicyReplace(_) => manager + 5 * r,
        // The controller's alone, no membership read: isManager's figure
        // stays as the bound (P61 5.4).
        Op::WaveClose(_) => manager,
        // A subject: its Entry, Decision, Moderation, DecisionEntryAt's
        // last, the moved Entry and AuthorEntries; compute 12,000.
        Op::ModerationDecide(o) => moderator + o.subjects.len() as u64 * (6 * r + 12_000),
        Op::DecisionCreate(_) | Op::DecisionOpen(_) | Op::DecisionArchive(_) | Op::PollCreate(_) => manager,
        Op::WavePauseSet(_) | Op::WavePauseRemove(_) => pauses + manager,
        Op::SubmissionCreate(_) => member,
        Op::SubmissionWithdraw(_) => 0,
        // Rule version 17's SUBMISSION_EDIT: the submit group's isMember at
        // its worst, as SUBMISSION_CREATE's.
        Op::SubmissionEdit(_) => member,
        // isMember (its 16 wallets serve the credit's cap), an approval
        // (DecisionEntryAt's last, the moved Entry, AuthorEntries present,
        // the Result absent; compute 5,000) and the walk of the stored
        // votes, whether or not it runs; from the take-back's row
        // (`vote_take_back`, rule version 12) not for an amount of 0,
        // which never walks.
        Op::VoteSet(o) if o.amount == 0 && rules.vote_take_back => member + 3 * r + p.absent + 5_000,
        Op::VoteSet(_) => member + 3 * r + p.absent + 5_000 + walk,
        Op::VoteRelease(_) => walk,
        // The Wave, isMember, and isManager less the wallets isMember read.
        Op::PollBallotSet(_) => r + member + manager - MAX_WALLETS_CEILING * r,
        // The opening's live pauses, the closing unit (16 winners' Entry,
        // AuthorEntries, DecisionEntryAt's last and the moved Entry; compute
        // 5,000) and a scoring unit a counted entry (DecisionEntryAt, the
        // Entry, two searches of 25 EntryHistory reads, A(D)'s and A(D -
        // L)'s; compute 4,000; R1, P61 draft D), the prices the count's
        // meter adds.
        Op::SettlementRequest(o) => {
            pauses + p.settle_closing_unit() + u64::from(o.max_entries) * p.settle_scoring_unit()
        }
        // Curation (P61 "Curation", 5.4, proposed): a manager of the wave
        // makes, changes and closes a curation, isManager at its 69 reads;
        // a curator sets its items, isCurator at its 69: isMember's 68 and
        // the CURATOR grant.
        Op::CurationCreate(_) | Op::CurationReplace(_) | Op::CurationClose(_) => manager,
        Op::CurationEntrySet(_) => member + r,
        Op::CurationPostSet(_) => member + r,
        _ => return None,
    })
}

/// What MODERATION_DECIDE adds a subject as it checks it (P61 5.4): its
/// Entry, Decision, Moderation, DecisionEntryAt's last, the moved Entry
/// and AuthorEntries, and 12,000 of compute, 34,200 at 3,700 a read.
pub fn moderation_subject_work(rules: &Rules) -> u64 {
    6 * rules.prices().read + 12_000
}

/// What RATING_SET with a WAVE target adds to rule version 6's RATING_SET
/// (P61 5.4): its WavesImport, Wave and RaterCount reads.
pub fn wave_rating_work(rules: &Rules) -> u64 {
    3 * rules.prices().read
}

/// What an operation's opWork adds as it goes, in the words of the vector
/// `opWorkExtra` (5.9), or `None` for an operation with no extra.
pub fn op_work_extra(op_type: u16) -> Option<&'static str> {
    Some(match op_type {
        // Each wallet's AwardDelivery read, 500, and 1,500 more when its
        // claimable moves (1.13), and its incident move, 1,000 (5.7), are in
        // its admission, not in this text. So is IDENTITY_LEAVE's incident
        // move.
        code::IDENTITY_CREATE => "3,000 per wallet bound after the first",
        code::POLICY_SET => "400 per new member, 10 per subset per class rule",
        code::RECOVERY_START => "400 per new member",
        code::PROPOSAL_CREATE => {
            "12 per byte of the account's AccountPolicy at check 1; 3,000 per mergedFrom entry of a creator that \
             is not a member, per REP node of the rule, read or not"
        }
        code::PROPOSAL_APPROVE => {
            "93,000 per approval; 12 per byte of the account's AccountPolicy at the policyHash check"
        }
        code::SHARED_CREATE => "400 per member",
        code::PROPOSAL_EXECUTE => {
            "12 per byte of the account's AccountPolicy at the policyHash check; 3,000 per REP read; 3,000 per \
             mergedFrom entry of each read's approver that is neither MERGING nor MERGED; and the action's opWork \
             once its handler runs"
        }
        code::IDENTITY_KEEP => "5,000 when it starts a round",
        code::IDENTITY_REMOVE | code::IDENTITY_EXIT => "a read per remaining wallet when it moves the anchor",
        code::RATING_SET => "1,000 per wallet its cap reads",
        code::BALANCE_TRANSFER => "5,000 when the credit pends",
        code::PAYOUT_SET => "8,000 per ACCOUNT recipient",
        code::PENDING_CLAIM => "6,000 per item",
        code::AWARD_DELIVERY_SET => "1,000 when it sets AUTO with claimable above 0",
        code::AWARD_CLAIM => "the payout's route reads and credits at 7.5's prices",
        _ => return None,
    })
}

/// The admission opWork (5.4's third column): the most opWork the body and
/// the rule values allow, with the state at its worst, except that a
/// principal's `mergedFrom` entries count 0, since the body does not show
/// them. The proposal operations count the account's policy read at its CE
/// maximum; POLICY_SET counts its subset charge as if a policy were in
/// force; RATING_SET counts 16 wallets, the most a principal can hold.
/// An operation the rule set's table prices for the rule version that
/// opens it (`Prices::opened`, rule version 6's, P61 1.14) counts its
/// opWork, RATING_SET's cap at 16 wallets and IDENTITY_REMOVE's anchor
/// move over the 15 others a principal can hold, nothing else (the
/// reference's `identities.admission_work`). `None` for an operation the
/// rule set has no price for.
pub fn admission_op_work(op: &Op, rules: &Rules) -> Option<u64> {
    admission_op_work_stored(op, rules, &Stored::most(rules))
}

/// `admission_op_work` with what step 9 read of state for a rule-version-7
/// operation (`Stored`). The pTDH row's four operations take their
/// admission from `ptdh` (P65 12): PTDH_GRANT's from its body's shape, the
/// worse of a new grantor and one walking 64 keys; PTDH_REVOKE's and
/// PTDH_END_SET's at the most narrow keys a grant holds, which the body
/// does not show; PTDH_RATE's as RATING_SET's for its target, with its own
/// reads. Under the pTDH row, VOTE_SET, RATING_SET and the binding and
/// unbinding operations count the reads it adds (`ptdh_row_extra`).
pub fn admission_op_work_stored(op: &Op, rules: &Rules, stored: &Stored) -> Option<u64> {
    admission_op_work_held(op, rules, stored, false)
}

/// `admission_op_work_stored` for a principal that holds an AccountPolicy
/// record (`has_policy`) or holds none. Under the identity control rule
/// only a principal with no record makes a control change, so for one
/// that holds a record, a shared account always among them, IDENTITY_JOIN,
/// IDENTITY_REMOVE and POLICY_SET count no `control_change_most`; the
/// handlers read the record and take the path that makes none.
/// IDENTITY_JOIN's handler still reads p's AccountPolicy under the rule,
/// whatever p holds. Step 9's bound reads it (`admission_bound_stored`).
fn admission_op_work_held(op: &Op, rules: &Rules, stored: &Stored, has_policy: bool) -> Option<u64> {
    let base = admission_op_work_held_core(op, rules, stored, has_policy)?;
    let extra = trial_bounds::extra(op, rules).0;
    base.checked_add(extra)
}

fn admission_op_work_held_core(op: &Op, rules: &Rules, stored: &Stored, has_policy: bool) -> Option<u64> {
    if let Op::Devnet(b) = op {
        if b.work_version().is_some() || crate::beyond::DIRECT.contains(&op.code()) {
            if !crate::actions::active(rules) || !rules.accepts_op(op.code(), op.version()) {
                return None;
            }
            let base = operation_base(op, rules)?;
            let extra = crate::beyond::admission_extra(op.code(), b.value(), rules)?;
            return base.checked_add(extra);
        }
    }
    if let Op::MixedRequest(o) = op {
        return if rules.accepts_op(op.code(), 1) { Some(o.bounds(rules)?.1) } else { None };
    }
    if let Op::NetworkCreate(o) = op {
        if rules.joint_19() && !crate::network::listed(rules, o.action.pair) {
            return None;
        }
    }
    if matches!(op, Op::NetworkCreate(_) | Op::ProposalApprove2(_) | Op::ProposalExecute2(_))
        && (!matches!(rules.joint_version(), 19 | 20) || !crate::network::OPS.iter().all(|&(k, v)| rules.runs(k, v)))
    {
        return None;
    }
    if let Some(w) = held_admission(op, rules) {
        return w;
    }
    let p = rules.prices();
    let change = || if has_policy { 0 } else { control_change_most(p) };
    // The identity control rule's reads, on the operations it reaches: the
    // control changes and a cancel of one.
    let control = match op {
        _ if !rules.control_rule() => 0,
        // IDENTITY_JOIN's handler reads p's AccountPolicy too, at its most;
        // IDENTITY_REMOVE's read is counted under identity policies.
        Op::IdentityJoin(_) => change() + POLICY_READ_MAX,
        Op::IdentityRemove(_) | Op::PolicySet(_) => change(),
        Op::PolicyCancel(c) if c.kind == crate::ops::CANCEL_CONTROL => control_cancel_extra(p),
        _ => 0,
    };
    Some(
        control
            + match op {
                // Delayed large payments: a wallet's envelope at principal
                // zero, its own reads, compute and holdIdWork, and
                // `stampWork` at its most (`holds::hold_op_work`); a wallet
                // of p's 9,800 more is `by_principal`'s, which step 9 and a
                // draft both add.
                Op::PaymentHold(o) => {
                    crate::holds::ENVELOPE_ZERO_RU + crate::holds::hold_op_work(o, crate::holds::STAMP_WORK_MOST)
                }
                // Batch payments (rule version 18): the start, and for
                // each output its credit and, under held transfers, a held
                // credit's extra, since the body doesn't show which are
                // held; 55,300 + 37,700 an output at row 6's table.
                Op::BatchTransfer(o) => batch_admission(o, rules)?,
                Op::PtdhGrant(o) => ptdh::GrantShape::of(o).admission(p, u64::from(rules.state_ru_per_byte)).0,
                Op::PtdhRevoke(o) => ptdh::revoke_op_work(p, o.grant_ids.len() as u64),
                Op::PtdhEndSet(_) => ptdh::end_set_op_work(p, ptdh::SCOPE_ITEMS_CEILING),
                Op::PtdhRate(o) => {
                    admission_before_ptdh(&Op::RatingSet(o.rating.clone()), rules, stored)?
                        + ptdh::rate_extra(p)
                        + champions::rating_extra(o.rating.target_kind, rules)
                }
                // Rule version 13 (P61 "Reading Ethereum by proof"): eight nodes of
                // maxEthStepBytes, and a header and child of 1,024 bytes each,
                // whatever the body carries.
                // From rule version 18 every 0x0D02 is admitted with the five
                // reads a step with a line may add (P61 1.24, 136,900).
                Op::ExternalInputSubmit(_) => {
                    eth::input_admission(rules.max_eth_step_bytes)
                        + if rules.eth_lines() { bridge::LINE_READS * p.read() } else { 0 }
                }
                Op::ExternalCheckpointSubmit(_) => eth::checkpoint_admission(),
                // 6529 AI's paid channels (rule version 15): from the body,
                // the start and CHANNEL_OPEN's push.
                Op::ChannelOpen(_) | Op::ChannelClaim(_) | Op::ChannelCloseCoop(_) => ai_channels::admission(op)?,
                // Rule version 18 (P61 1.26, "Bridge"): the start and the
                // prepayment of a value entry's automatic end.
                Op::BridgeLock(_) | Op::BridgeBurn(_) | Op::BridgeRefund(_) => bridge::admission(op.code(), rules)?,
                // Rule version 18 (P61 1.31, "Decision export and delivery
                // jobs"): the start and the prepayment, at their most until
                // step 9 reads the stored DecisionExportHead and the entry's
                // EntryJobs: DECISION_EXPORT at the lookup's bound
                // (1,193,900), a fund as an entry's first job (1,445,000).
                Op::DecisionExport(_) | Op::DeliveryJobFund(_) | Op::DeliveryFeeClaim(_) | Op::DeliveryJobSettle(_) => {
                    delivery::admission(op.code(), rules, u32::MAX, true)?
                }
                _ => {
                    admission_before_ptdh(op, rules, stored)?
                        + if rules.ptdh() { ptdh_row_extra(op, p) } else { 0 }
                        + if rules.handle_limits() { handles_admission_extra(op, p) } else { 0 }
                        + if rules.validator_seat() { fence_admission_extra(op, p) } else { 0 }
                        + identity_extras_extra(op, rules)
                        + asset::transfer_extra(op, rules)
                        + nft::admission_extra(op, rules)
                        + if op.code() == code::ORDER_FILL { crate::market_orders::counter_prepay(rules) } else { 0 }
                        + market::admission_extra(op, rules)
                        + champions::admission_extra(op, rules)
                }
            },
    )
}

/// What rule version 12's fence adds to a wallet operation's admission
/// (P61 "Identity validator seat: rule version 12"): a write of
/// the wallet's record that moves its fence reads the wallet's
/// ValidatorAuth and, while listed, its CandidateAt entry, two reads at
/// most (chain-exec's `wallet::put`). POLICY_CANCEL counts them for any
/// account, its body not showing whose.
fn fence_admission_extra(op: &Op, p: &Prices) -> u64 {
    match op {
        Op::PolicySet2(_) | Op::RecoveryStart2(_) | Op::PolicyCancel(_) | Op::WalletLock(_) => 2 * p.read,
        _ => 0,
    }
}

/// The most terms a flagged change holds (rule version 19): one for each
/// keyType-24 entry of a list, or each counted member of a policy, at most
/// 16 either way. POLICY_DUE refuses a `data` above it.
pub const FLAGGED_TERMS_MOST: u64 = 16;

/// Rule version 19: the most flagged change that PROPOSAL_EXECUTE at
/// opVersion 3 of a POLICY_SET or RECOVERY_START pair writes, as
/// `(opWork, handler state bytes)`. That is `flagged_change_work` and
/// `flagged_change_state` at `FLAGGED_TERMS_MOST` terms, 92,000 RU and 889
/// bytes under `W1`. Step 9 cannot tell whose approvals count. So its bound
/// counts these for every such execution, whoever approved. The handler
/// meters them only where it writes a flagged change (the draft rules lines
/// 34788-34792 and 35329-35333). `(0, 0)` for any
/// other pair, and under a rule set that runs no delegates.
pub fn execute3_flagged(pair: crate::proposal_actions::Pair, rules: &Rules) -> (u64, u64) {
    use crate::proposal_actions as pa;
    if !rules.wallet_delegates() || !matches!(pair, pa::PAIR_POLICY_SET | pa::PAIR_RECOVERY_START) {
        return (0, 0);
    }
    (flagged_change_work(rules.prices(), FLAGGED_TERMS_MOST), flagged_change_state(FLAGGED_TERMS_MOST))
}

/// The admission opWork of the action PROPOSAL_EXECUTE opVersion 3 names
/// (rule version 15, proposed, 5.4), at its worst. A POLICY_SET's is its
/// ProposalAction read, its opWork, 16 new members' reads and the subset
/// charge of three plain rules over 16 members. A RECOVERY_START's is the
/// same with no subset charge. A POLICY_CANCEL's is its opWork, and a
/// payment's a transfer with a credit that pends. From rule version 19 a
/// POLICY_SET's and a RECOVERY_START's add their flagged change's work at
/// its most (`execute3_flagged`). `None` for a pair the row doesn't list,
/// which step 6 refuses.
fn execute3_action(pair: crate::proposal_actions::Pair, rules: &Rules) -> Option<u64> {
    use crate::proposal_actions as pa;
    let p = rules.prices();
    let members = 16 * p.new_member;
    let flagged = execute3_flagged(pair, rules).0;
    Some(match pair {
        pa::PAIR_POLICY_SET => {
            pa::ACTION_READ_MAX
                + base_op_work_in(code::POLICY_SET, rules)?
                + members
                + 3 * p.subset * (1u64 << 16)
                + flagged
        }
        pa::PAIR_RECOVERY_START => {
            pa::ACTION_READ_MAX + base_op_work_in(code::RECOVERY_START, rules)? + members + flagged
        }
        pa::PAIR_POLICY_CANCEL => base_op_work_in(code::POLICY_CANCEL, rules)?,
        pa::PAIR_TRANSFER => base_op_work_in(code::BALANCE_TRANSFER, rules)? + TRANSFER_PENDS,
        _ => return None,
    })
}

/// Admission opWork under a rule set that holds transfers (P61 "Held
/// transfers from addresses", 5.4), for the two operations it prices: a
/// BALANCE_TRANSFER whose credit may be held, since the body doesn't show
/// whether it will be; PENDING_CLAIM from its body. `None` for any other
/// operation or rule set. An identity's transfer, never held, keeps rule
/// version 1's bound, which step 9 reads from the header's principal
/// (`admission_bound_by`); a bound with no header counts the address's.
/// A created asset's transfer is left to the plain path, `None` (1.18).
fn held_admission(op: &Op, rules: &Rules) -> Option<Option<u64>> {
    if !rules.held_transfers {
        return None;
    }
    let p = rules.prices();
    match op {
        // 1.18: the body shows a created asset, whose
        // credit is never held, so its transfer takes the plain path.
        Op::BalanceTransfer(_) if asset::created_transfer(op, rules) => None,
        Op::BalanceTransfer(_) => Some(base_op_work_in(code::BALANCE_TRANSFER, rules).map(|w| w + held_extra(p))),
        Op::PendingClaim(o) => Some(Some(held_claim_start(p) + held_claim_item(p) * o.pending_ids.len() as u64)),
        _ => None,
    }
}

/// Held transfers' prices (P61 "Held transfers from addresses", 5.4), by
/// rule version 7's method: each read at the table's present or absent
/// price and rule set L's compute (`held_transfers::*_COMPUTE`). A held
/// credit beyond the transfer's opWork, `held_counts` and `held_write`:
/// 24,600 at row 6's table.
pub fn held_extra(p: &Prices) -> u64 {
    held_counts(p) + held_write(p)
}

/// The part of `held_extra` the meter takes before a credit that would be
/// held reads its bounds: the sender's and the recipient's PendingCount
/// present; 7,400 at row 6's table. A credit 0x2902 refuses has paid it.
pub fn held_counts(p: &Prices) -> u64 {
    2 * p.read
}

/// The rest of `held_extra`, which the meter takes once 0x2902 has passed
/// and before the item is written: the queue's Queue and QueueBucket
/// present, the Pending record and its balance absent, and rule set L's
/// compute; 17,200 at row 6's table.
pub fn held_write(p: &Prices) -> u64 {
    2 * p.read + 2 * p.absent + crate::held_transfers::HELD_COMPUTE
}

/// PENDING_CLAIM's opWork when it starts under held transfers: the
/// RECIPIENT PendingCount and NumberCounter (ADDRESS) present; the Nonce,
/// the Receivable, the address's Balance and its IdToNumber absent; 27,300
/// at row 6's table.
pub fn held_claim_start(p: &Prices) -> u64 {
    2 * p.read + 4 * p.absent + crate::held_transfers::CLAIM_COMPUTE
}

/// Each item a claim closes under held transfers: its Pending record, its
/// balance, its sender's PendingCount and, at its worst, CurrencySwitch
/// present, while the switch's deletion runs, which then reads the item's
/// retired balance, absent, since a claimed item holds the currency;
/// 23,200 at row 6's table.
pub fn held_claim_item(p: &Prices) -> u64 {
    4 * p.read + p.absent + crate::held_transfers::CLAIM_ITEM_COMPUTE
}

/// Each output of a BATCH_TRANSFER as it credits it (P61 "Batch payments",
/// 5.4): the recipient's Receivable, Balance and IdToNumber present, and
/// the output's compute (`batch::OUTPUT_COMPUTE`); 13,100 at row 6's table.
/// A held output adds `held_extra`, as a held transfer does.
pub fn batch_output(p: &Prices) -> u64 {
    3 * p.read + crate::batch::OUTPUT_COMPUTE
}

/// A BATCH_TRANSFER's admission opWork under `rules`: its start
/// (`base_op_work_in`), and `batch_output` and, under held transfers,
/// `held_extra` for each output. `None` under a rule set that doesn't run
/// it.
pub fn batch_admission(o: &crate::batch::BatchTransfer, rules: &Rules) -> Option<u64> {
    let p = rules.prices();
    let held = if rules.held_transfers { held_extra(p) } else { 0 };
    Some(base_op_work_in(code::BATCH_TRANSFER, rules)? + (batch_output(p) + held) * o.outputs.len() as u64)
}

/// PENDING_EXPIRE from the system budget under held transfers, at its
/// worst, an item that holds the currency expiring while the switch's
/// deletion runs: its Pending record, its balance, both PendingCounts,
/// CurrencySwitch, the sender's Balance and NumberCounter present; the
/// item's retired balance and the sender's IdToNumber absent; 35,700 at
/// row 6's table. An item the deletion burns reads less: its balance
/// absent, its retired balance and the retired Asset present, and no
/// credit.
pub fn held_expire(p: &Prices) -> u64 {
    7 * p.read + 2 * p.absent + crate::held_transfers::EXPIRE_COMPUTE
}

/// What the handle limits add to an operation's admission (P61, rule
/// version 8): its opWork's extra reads (`handles::op_work_extra`), and for
/// HANDLE_CLAIM the seasoned cap over 16 wallets, the most a principal can
/// hold, each wallet's cap work and AddressBinding read.
///
/// The start's reads are counted once: `base_op_work_in` holds them for an
/// operation priced through it, and an operation a table prices from its
/// opened row (`Prices::opened_op_work`, rule version 6's under W1, as
/// HANDLE_CLAIM and IDENTITY_CREATE are today) has them added here.
fn handles_admission_extra(op: &Op, p: &Prices) -> u64 {
    let start = match p.opened_op_work(op.code()) {
        Some(_) => crate::handles::op_work_extra(op.code(), p.read),
        None => 0,
    };
    match op {
        Op::HandleClaim(_) => start + MAX_WALLETS_CEILING * crate::handles::claim_wallet_work(p.cap_wallet, p.read),
        _ => start,
    }
}

/// What the identity extras' rules (`Rules::identity_extras`, safety row
/// A2) add to an operation of the rule versions before them: a
/// DELEGATION_SET of use case 997 reads its delegate's AddressBinding, at
/// the read price.
fn identity_extras_extra(op: &Op, rules: &Rules) -> u64 {
    match op {
        Op::DelegationSet(o) if rules.identity_extras && o.use_case == crate::ops::use_case::PRIMARY_ADDRESS => {
            rules.prices().read
        }
        // E15: HANDLE_CLAIM reads HandleTakeBack and the Handle it names,
        // as its opWork counts them.
        Op::HandleClaim(_) if rules.identity_extras => 2 * rules.prices().read,
        _ => 0,
    }
}

/// What the pTDH row adds to an operation of the rule versions before it
/// (P65 12), each read at the rule set's read price: VOTE_SET's credit
/// reads, 54 at most; RATING_SET's two, and a proxied change's two writes;
/// a binding's two (IDENTITY_CREATE binds its signer, IDENTITY_JOIN its
/// joiner) and an unbinding's one, each with its write of the identity's
/// summary.
fn ptdh_row_extra(op: &Op, p: &Prices) -> u64 {
    match op {
        Op::VoteSet(_) => ptdh::VOTE_SET_READS * p.read,
        Op::RatingSet(_) => ptdh::RATING_SET_READS * p.read + ptdh::PROXIED_CHANGE_COMPUTE,
        Op::IdentityCreate(_) | Op::IdentityJoin(_) => ptdh::BINDING_READS * p.read + ptdh::MASK_WRITE_COMPUTE,
        Op::IdentityRemove(_) | Op::IdentityExit(_) => ptdh::UNBINDING_READS * p.read + ptdh::MASK_WRITE_COMPUTE,
        _ => 0,
    }
}

/// The admission opWork every rule version before the pTDH row gives.
fn admission_before_ptdh(op: &Op, rules: &Rules, stored: &Stored) -> Option<u64> {
    let p = rules.prices();
    // The fee sponsors (P61 "Fee sponsors: rule version 11"): their own
    // figures.
    if let Some(w) = sponsor::admission(op, p) {
        return Some(w);
    }
    if let Some(w) = p.opened_op_work(op.code()) {
        // CAPABILITY_REVOKE's one read more under devices (P61 "Messaging
        // devices and records").
        let w = w + devices_extra(op.code(), rules);
        return Some(match op {
            // A wave's REP (P61 5.4): its WavesImport, Wave and RaterCount
            // reads, and the read group's isMember at its worst, whose 16
            // wallets serve the cap.
            Op::RatingSet(o) if o.target_kind == crate::ops::TARGET_WAVE => {
                w + wave_rating_work(rules) + membership_worst(rules).0
            }
            Op::RatingSet(_) => w + p.cap_wallet * MAX_WALLETS_CEILING,
            // The anchor's move reads p's other BoundAt entries, each at the
            // read price, as the handler meters them; under identity
            // policies, 1.9's unbinding rule's reads too.
            Op::IdentityRemove(_) => {
                let policy = if rules.identity_policies() { unbinding_policy_most(p) } else { 0 };
                let seat = if rules.validator_seat() { SEAT_UNBIND_READS * p.read } else { 0 };
                w + p.read * (MAX_WALLETS_CEILING - 1) + policy + seat
            }
            // The award pair keeps 1.13's extras over its own opWork: the
            // settle's list where AUTO is set, and AWARD_CLAIM's payout, with
            // no pending credit under rule version 6.
            Op::AwardDeliverySet(_) => w + DELIVERY_LISTS,
            Op::AwardClaim(o) => w + award_claim_payout_most(o.max_credits, rules),
            _ => w,
        });
    }
    // Escrow (P61 "Escrow: rule version 11"): its own figures.
    if let Some(w) = escrow::admission(op, p, rules.escrow_end_retries) {
        return Some(w);
    }
    let base = operation_base(op, rules)?;
    if let Op::Devnet(body) = op {
        if let Some(bound) = mirror::bound(op.code(), rules) {
            return Some(bound);
        }
        if op.code() == crate::champion_anchor::CODE {
            if !crate::champion_anchor::enabled(rules) {
                return None;
            }
            let present = p.read().checked_sub(p.absent())?;
            return base.checked_add(p.read() + present + crate::champion_anchor::EXPIRY_CHARGE);
        }
        if op.code() == crate::champion_governance::VOTE && rules.joint_19() {
            return Some(base);
        }
        if op.code() == crate::champion_governance::finding::CODE {
            let extra = crate::champion_governance::finding::admission_extra(body.value(), p)?;
            return base.checked_add(extra);
        }
        if body.is_shared_mandate_v2() {
            return base.checked_add(POLICY_READ_MAX);
        }
        if body.is_binding_release() {
            crate::binding_release::parse(body.row().code, body.value()).ok()?;
            return base.checked_add(p.read());
        }
        use crate::nft_rights as rights;
        if rights::display_domain(&rules.network_id) && matches!(body.row().code, rights::GRANT | rights::END) {
            let a = rights::parse(body.row().code, body.value()).ok()?;
            rights::display_check(&a, rules).ok()?;
        }
        let base = {
            if body.is_delivery() {
                if !crate::r19_bridge::delivery_profile(rules) || !rules.accepts_op(crate::r19_bridge::REFUND, 2) {
                    return None;
                }
                crate::r19_bridge::check_delivery(body.value()).ok()?;
            }
            base.checked_add(lock_extra(body, rules))?
        };
        if rules.joint_19() {
            if op.code() == crate::nft_works::BLOB_PUT {
                crate::nft_works::blob::parse_at(body.value(), rules).ok()?;
                return base.checked_add(blob_index_work(rules, true)?);
            }
            if let Some(cost) = lifecycle::bound(op.code(), p) {
                return Some(cost);
            }
            if matches!(op.code(), 0x1442 | 0x1443) {
                rights::parse_lock(op.code(), body.value()).ok()?;
                if op.code() == rights::LOCK && crate::binding_release::enabled(rules) {
                    return base.checked_add(p.read());
                }
                return Some(base);
            }
            if op.code() == rights::GRANT && !body.is_pool() {
                if let rights::Action::Grant(_, g) = rights::parse_book(op.code(), body.value()).ok()? {
                    if g.right == 4 {
                        return base.checked_add(p.trial?.display_replacement)?.checked_add(p.read());
                    }
                }
            }
        }
        if rights::composition_profile(rules) && matches!(op.code(), 0x144b..=0x144e) {
            let r = p.read();
            let i = u64::from(rules.max_recipe_inputs);
            let o = u64::from(rules.max_recipe_outputs);
            let extra = match rights::parse(op.code(), body.value()).ok()? {
                rights::Action::Compose(_, slots, _) => {
                    slots.iter().map(|(_, a)| a.len() as u64).sum::<u64>() * (2_000 + 2 * r)
                }
                rights::Action::Cite(_, cs) => cs.len() as u64 * (3_500 + 3 * r),
                rights::Action::Declare(_, a) => (2 * a.inputs.len() + a.outputs.len()) as u64 * (1_000 + r),
                // Recipe contents hidden in state. Keep the gated output reserve and
                // both 16-unit limits. Include work re-reads in per-serial BURN.
                rights::Action::Run(..) => {
                    3_000
                        + (i + o) * 2 * (1_000 + r)
                        + i * (4_000 + 3 * r)
                        + o * (p.trial?.recipe_output + 3 * r)
                        + 16 * (1_000 + p.absent())
                        + 16 * (1_000 + 6 * r)
                        + 2 * r
                }
                _ => return None,
            };
            return base.checked_add(extra);
        }
        if rules.direct_orders() && matches!(op.code(), 0x1420 | 0x1421) {
            return base.checked_add(crate::market_orders::admission_extra(body.row().code, body.value(), rules));
        }
        if rules.joint_19() && op.code() == 0x1465 {
            return base.checked_add(32 * approval_work(rules));
        }
        if rules.private_set() && op.code() == 0x1464 {
            return base.checked_add(u64::from(rules.max_set_members) * attestor_member_work(rules));
        }
        if body.is_pool() {
            if !rules.private_pool() || !rules.accepts_op(op.code(), 2) {
                return None;
            }
            return if op.code() == 0x1405 {
                rights::pool::collection(body.value(), rules).ok()?;
                base.checked_add(wallet_pool::create_extra(rules))
            } else {
                rights::pool::action(op.code(), body.value()).ok()?;
                Some(base)
            };
        }
        if rules.private_pool() && !rules.joint_19() && matches!(op.code(), rights::GRANT | rights::END) {
            return None;
        }
        if rules.private_identity_class() && body.is_class_add_v2() {
            if !rights::declarations_enabled(rules) {
                return None;
            }
            let d = rights::Declaration::parse(body.value(), rules).ok()?;
            if crate::actions::active(rules) && (d.vaultable || d.distribution.is_some()) {
                return base.checked_add(rights::class_reads(d.vaultable) * p.read());
            }
            if d.recipe {
                return base.checked_add(2 * p.read());
            }
            let world = if rules.joint_19() { 1000 + 2 * p.read() } else { 0 };
            return base.checked_add(identity::class_extra(rules) + world);
        }
        if rules.private_book() && matches!(op.code(), 0x1440 | 0x1441) {
            rights::parse_book(body.row().code, body.value()).ok()?;
        }
        if (rules.private_display() || rules.private_book()) && body.row().code == rights::GRANT {
            return base.checked_add(p.trial?.display_replacement);
        }
        if body.is_class_add_v2() {
            if !crate::nft_rights::declarations_enabled(rules) {
                return None;
            }
            // Draft Work, pot/vault exclusions, world and its attestor.
            // Each of the three draft checks may resolve an inherited maker.
            return base.checked_add(p.read() * if rules.heirs { 8 } else { 5 });
        }
        if body.row().code == crate::nft_rights::RUN && crate::nft_rights::declarations_enabled(rules) {
            // A recipe can burn up to 16 numbered units. Some serials are
            // fixed in the recipe and absent from the submitted list. Each
            // numbered burn meters one read. Reserve it without billing it.
            return base.checked_add(16 * p.read());
        }
        return base
            .checked_add(crate::standing::evidence_work(body.row().code, body.value()))?
            .checked_add(crate::r19_bridge::asset_work(body.row().code, body.value(), rules));
    }
    if let Some(extra) = row7_admission_extra(op, rules, stored) {
        return Some(base + extra);
    }
    let transfer = base_op_work_in(code::BALANCE_TRANSFER, rules)? + TRANSFER_PENDS;
    // A member's reads at the table's prices (`Prices::new_member`,
    // `bound_member`): every member new, of an identity for POLICY_SET and
    // RECOVERY_START, whose principal the body does not show.
    let members = |x: &shared::Policy, each: u64| each * x.members.len() as u64;
    let any_member = p.new_member + p.bound_member;
    let n = |len: usize| len as u64;
    Some(match op {
        Op::IdentityCreate(_) => {
            let wallets = u64::from(rules.max_wallets_per_identity);
            base + IDENTITY_PER_EXTRA_WALLET * wallets.saturating_sub(1)
                + (DELIVERY_READ + CLAIMABLE_MOVE + INCIDENT_MOVE) * wallets
        }
        Op::IdentityLeave => base + INCIDENT_MOVE,
        Op::AwardDeliverySet(_) => base + DELIVERY_LISTS,
        Op::AwardClaim(o) => base + award_claim_payout_most(o.max_credits, rules),
        // A credit that may pend counts the pending record's work; rule
        // version 1's credits at once (`handler_bound_bytes_under`), as a
        // created asset's does under any rule set (1.18, the network
        // draft E: `asset::created_transfer`).
        Op::BalanceTransfer(_) if !rules.pending_credits || asset::created_transfer(op, rules) => base,
        Op::BalanceTransfer(_) => transfer,
        // A wave's REP (P61 5.4): its WavesImport, Wave and RaterCount
        // reads, and the read group's isMember at its worst, whose 16
        // wallets serve the cap.
        Op::RatingSet(o) if o.target_kind == crate::ops::TARGET_WAVE => {
            base + wave_rating_work(rules) + membership_worst(rules).0
        }
        Op::RatingSet(_) => base + p.cap_wallet * MAX_WALLETS_CEILING,
        Op::IdentityKeep => base + KEEP_STARTS_ROUND,
        // Rule version 10: IDENTITY_EXIT's anchor move, as IDENTITY_REMOVE's,
        // over the 15 other wallets a principal can hold; and where the row
        // that counts it runs, the seat's read at its unbinding
        // (`seat_admission::exit_extra`, rule version 14).
        Op::IdentityExit(_) => {
            let policy = if rules.identity_policies() { unbinding_policy_most(p) } else { 0 };
            base + p.read * (MAX_WALLETS_CEILING - 1) + policy + crate::seat_admission::exit_extra(rules)
        }
        Op::PayoutSet(o) => {
            base + PAYOUT_PER_ACCOUNT * n(o.recipients.iter().filter(|r| r.kind == RECIPIENT_PRINCIPAL).count())
        }
        Op::PendingClaim(o) => base + CLAIM_PER_ITEM * n(o.pending_ids.len()),
        Op::NetworkCreate(o) => crate::network::create_work(o.creator_indices.len()) + o.action.guard_work_in(rules),
        Op::ProposalApprove2(o) => o.admission(rules.max_roster_keys),
        Op::ProposalExecute2(_) => crate::network::execute_bound(rules).0,
        Op::ProposalCreate(_) => base + POLICY_READ_MAX,
        // Under the wallet rules each entry also reads its wallet's own
        // record (`proposals::entry_record_read`).
        Op::ProposalApprove(o) => {
            base + POLICY_READ_MAX + (p.approval + crate::proposals::entry_record_read(rules)) * n(o.approvals.len())
        }
        // From rule version 15 (proposed, `proposal_actions`) every member's
        // mark is checked at execution, at its worst, since the body doesn't
        // show the bits.
        Op::ProposalExecute(o) => {
            let marks = if rules.proposal_actions() { crate::proposal_actions::MARK_CHECKS_MAX } else { 0 };
            base + POLICY_READ_MAX + p.rep_read * n(o.rep_reads.len()) + transfer + marks
        }
        // Rule version 15's forms (proposed, `proposal_actions`; 5.4): a
        // create's PROPOSAL_CREATE opWork, 2 RU a byte of the carried action
        // for its hashStruct and S's policy read; a member approval's 1.36
        // APPROVE base and one entry less its recovery, the hashing and S's
        // policy read (the held keys' reads are step 9's, by what it finds
        // of W); an execution's opWork, every member's mark check, S's policy
        // read and the named pair's action at its worst.
        Op::ProposalCreate2(o) => base + crate::proposal_actions::hashing(&o.action) + POLICY_READ_MAX,
        Op::ProposalApprove3(o) => {
            base + p.approval.saturating_sub(SECP256K1_SIG_WORK)
                + crate::proposal_actions::hashing(&o.action)
                + POLICY_READ_MAX
        }
        Op::ProposalExecute3(o) => {
            base + crate::proposal_actions::MARK_CHECKS_MAX + POLICY_READ_MAX + execute3_action(o.pair(), rules)?
        }
        Op::SharedCreate(x) => base + members(x, p.new_member),
        Op::RecoveryStart(x) => base + members(x, any_member),
        Op::PolicySet(x) => base + members(x, any_member) + shared::policy_set_work_at(x, true, p.subset),
        // P61, identity merges (rule version 10): the most wallets and every
        // unit asked, and with P65's row q's PtdhHolder and each moved
        // wallet's mask reads; IDENTITY_MERGE's entries after entry 0 are
        // step 9's bound's, from the list (`admission_bound_stored`).
        Op::IdentityMerge(o) => crate::merges::admission_op_work(o, rules),
        Op::IdentityMergeStep(o) => crate::merges::step_admission_op_work(o, rules),
        // Rule version 9's Policy version 2 (proposed), as opVersion 1's.
        Op::RecoveryStart2(x) => base + members(&x.policy.policy, any_member),
        Op::PolicySet2(x) => {
            base + members(&x.policy, any_member) + shared::policy_set_work_at(&x.policy, true, p.subset)
        }
        // P61 1.17: every cost line of SERVING_GRANT at its most.
        Op::ServingGrant(g) => {
            let (k, p) = (n(g.keys().len()), n(g.key_proofs().len()));
            let signed = matches!(g, crate::ai_ops::ServingGrant::Post(_));
            base + ai::grant_admission_extra(k, p, signed, crate::ai::signed_grant_prices_policy_read(rules))
        }
        // P61 "Private groups": what each adds as it goes, at its worst
        // (`private_groups::admission`); KEY_EPOCH_COMMIT's is its joiner
        // form's, the one a wallet signs. The epoch key's two take the
        // key-epoch bound at step 5 instead (`private_groups::epoch_bound`).
        Op::PrivateGroupCreate(_)
        | Op::KeyEpochCommit(_)
        | Op::KeyEpochProposal(_)
        | Op::KeyEpochRepair(_)
        | Op::PrivateGroupRestart(_)
        | Op::PrivateGroupPayerSet(_) => {
            let row = match op {
                Op::KeyEpochProposal(_) => crate::private_groups::Row::Proposal,
                _ => crate::private_groups::wallet_row(op.code())?,
            };
            crate::private_groups::admission(row, p)
        }
        // Every other operation, the model list's two among them: rule
        // version 12 takes no AuditRef, so MODEL_REGISTER reads no proof
        // kind.
        _ => base,
    })
}

/// AWARD_CLAIM's payout at its most for a body's `maxCredits` (1.13, 5.4),
/// with c = min(`maxCredits`, `maxPayoutCredits`): the reads of
/// min(59, 1 + c) routes, p's and its ACCOUNT recipients', each of 2 x 58
/// recipients; c credits and p's own; min(c, `maxPendingPerSender`) of
/// them pending, under a rule set with a principal's pending credits.
/// Without them (rule versions 6 to 10, 1.14) no credit pends, and under
/// held transfers (P61 "Held transfers from addresses") an award lands at
/// once, since only an address account's BALANCE_TRANSFER is held; so the
/// bound counts none, as the reference's `award_claim_payout_max` does.
///
/// Rule versions 1 to 5 never reach it: AWARD_CLAIM isn't one of their
/// operations, so step 1 refuses it (`Definition::runs`) before any work
/// is priced. The pending arm is rule set L's, whose AWARD_CLAIM runs with
/// pending credits (vectors only), and a later rule version's that opens
/// the award pair with them.
pub fn award_claim_payout_most(max_credits: u16, rules: &Rules) -> u64 {
    let p = rules.prices();
    let c = u64::from(max_credits.min(rules.max_payout_credits));
    let routes = (1 + c).min(1 + MAX_ROUTE_RECIPIENTS_CEILING);
    let route = p.route_read + p.route_per_recipient * 2 * MAX_ROUTE_RECIPIENTS_CEILING;
    let pends = match rules.pending_credits && !rules.held_transfers {
        true => c.min(u64::from(rules.max_pending_per_sender)) * p.credit_pends,
        false => 0,
    };
    routes * route + (c + 1) * p.credit + pends
}

/// sigWork of one signature, or `None` for a key type no rule version
/// runs. Key types 5 and 6 are priced whatever the rule set: step 3 refuses
/// them until rule version 9 lists them (`passkeys::open`).
pub fn sig_work(key_type: u8) -> Option<u64> {
    match key_type {
        1 => Some(SECP256K1_SIG_WORK),
        // A session key's Ed25519, and a group's epoch key's (key type 4,
        // P61 "Private groups"), which step 5 refuses under a rule set
        // without private groups.
        2 | 4 => Some(ED25519_SIG_WORK),
        crate::passkeys::KEY_TYPE_P256 => Some(P256_SIG_WORK),
        crate::passkeys::KEY_TYPE_WEBAUTHN => Some(WEBAUTHN_SIG_WORK),
        // Rule version 18: a contract wallet's entry, no recovery but its
        // record's read and the compute (`approvals::SIG_WORK`).
        crate::approvals::KEY_TYPE_CONTRACT => Some(crate::approvals::SIG_WORK),
        // Rule version 19: a delegate's entry, keyType 1's recovery and the
        // reads of its wallet's record and its own Receivable
        // (`wallet_delegates::SIG_WORK`).
        crate::wallet_delegates::KEY_TYPE_DELEGATE => Some(crate::wallet_delegates::SIG_WORK),
        _ => None,
    }
}

/// The co-signers' reads of a signature list at a rule set's prices (1.9,
/// `Prices::cosigner`): each role-2 entry's AddressBinding and Receivable,
/// IDENTITY_JOIN's joiner none, since its reads are its operation's. Counted
/// in opWork as the meter starts and in step 9's bound; 0 under rule
/// version 1's and rule set L's tables.
pub fn cosigner_reads(sigs: &[SigEntry], p: &Prices) -> u64 {
    p.cosigner.saturating_mul(sigs.iter().filter(|s| s.role == ROLE_COSIGNER).count() as u64)
}

/// `cosigner_reads` for an operation: none for IDENTITY_MERGE (P61, rule
/// version 10), whose every entry after entry 0, role 2 or role 5, its
/// AddressBinding present and its Receivable absent, is the section's own
/// count (`merges::per_entry`, 6,100), added as its handler starts and in
/// step 9's bound; so no role-2 entry of a merge is counted twice.
pub fn cosigner_reads_for(op_type: u16, sigs: &[SigEntry], p: &Prices) -> u64 {
    match op_type {
        crate::ops::code::IDENTITY_MERGE => 0,
        _ => cosigner_reads(sigs, p),
    }
}

/// sigWork of a signature list: role 0, each co-signer, IDENTITY_JOIN's
/// joiner (1.14), each of IDENTITY_MERGE's MERGE_SOURCE entries (P61,
/// rule version 10) and a mode-2 sponsor (role 1, P61 "Fee sponsors: rule
/// version 11"), each a secp256k1 signature's as a co-signer's. No rule
/// version before sponsorship's admits a role-1 entry (step 5).
///
/// No transaction under rule versions 1 to 5 carries a joiner: step 5's
/// signature-list rules (`envelope::check_signature_list`) take a role 4
/// entry on IDENTITY_JOIN alone, and step 1 refuses IDENTITY_JOIN under
/// those rule versions, which don't run it.
pub fn signatures_work(sigs: &[SigEntry]) -> Option<u64> {
    // Rule version 9's NEW_SIGNER entries (proposed) are verified as a
    // co-signer's; no earlier rule set admits one.
    sigs.iter()
        .filter(|s| {
            s.role == ROLE_SIGNER
                || s.role == ROLE_COSIGNER
                || s.role == crate::header::ROLE_JOINER
                || s.role == crate::header::ROLE_MERGE_SOURCE
                || s.role == crate::header::ROLE_SPONSOR
                || s.role == crate::wallet_rules::ROLE_NEW_SIGNER
                // Rule version 17's WALLET_COSIGNER entries (`cosign`), each
                // its key type's sigWork; no earlier rule set admits one.
                || s.role == crate::header::ROLE_WALLET_COSIGNER
        })
        .try_fold(0u64, |acc, s| acc.checked_add(sig_work(s.key_type)?))
}

/// The state bytes admission adds to the envelope's for an operation's
/// handler under `rules` (5.4): `handler_bound_bytes`, and for a
/// BALANCE_TRANSFER of a rule set with no pending credits, rule version
/// 1's, the recipient's new Balance record and ADDRESS number, 564 bytes,
/// as PENDING_CLAIM's. So an admitted transfer fails in its handler only
/// with 0x2901 or 0x1007 (CHAIN-SPEC 1.3).
pub fn handler_bound_bytes_under(op: &Op, rules: &Rules) -> u64 {
    let base = handler_bound_bytes_under_core(op, rules);
    let extra = trial_bounds::extra(op, rules).1;
    base + extra
}

fn handler_bound_bytes_under_core(op: &Op, rules: &Rules) -> u64 {
    if let Op::Devnet(b) = op {
        if crate::actions::active(rules) && matches!(op.code(), 0x1845 | 0x1849) {
            return b.row().state_bytes() + crate::beyond::court::admission_extra(op.code(), b.value()).1;
        }
        if b.work_version().is_some() && crate::actions::active(rules) {
            return b.row().state_bytes();
        }
    }
    match op {
        // A created asset's credit is never held (1.18, the network
        // draft E): a fresh recipient's 564, as rule version 1's.
        Op::BalanceTransfer(_) if asset::created_transfer(op, rules) => TRANSFER_HANDLER_STATE_BYTES,
        // A held credit's records, more than a fresh recipient's 564 (P61
        // "Held transfers", 5.4).
        Op::BalanceTransfer(_) if rules.held_transfers => crate::held_transfers::HELD_STATE_BYTES,
        Op::BalanceTransfer(_) if !rules.pending_credits => TRANSFER_HANDLER_STATE_BYTES,
        // Batch payments (rule version 18): each output's worst and the
        // records its held outputs share.
        Op::BatchTransfer(o) => crate::batch::handler_bound_bytes(o),
        Op::MixedRequest(o) => o.bounds(rules).map_or(0, |v| v.2),
        // The fee sponsors' worst new state (P61 "Fee sponsors: rule
        // version 11").
        Op::FeeSponsorSet(_) | Op::FeeSponsorRevoke(_) => sponsor::state_bytes(op).unwrap_or(0),
        // P65 12: the records a grant writes and the queued units' new
        // state it prepays, in the state its admission opWork takes; a
        // revoke's SETTLE entries; an end day's LAPSE entry and its lapse's
        // SETTLE entry.
        Op::PtdhGrant(o) => ptdh::GrantShape::of(o).admission(rules.prices(), u64::from(rules.state_ru_per_byte)).1,
        Op::PtdhRevoke(o) => ptdh::revoke_state_bytes(o.grant_ids.len() as u64),
        Op::PtdhEndSet(_) => ptdh::END_SET_STATE_BYTES,
        // The identity extras (E15): a rename writes HandleTakeBack. Rule
        // version 6 counts no other handler state for HANDLE_CLAIM.
        Op::HandleClaim(_) if rules.identity_extras => crate::identity_extras::TAKE_BACK_STATE_BYTES,
        // P61 1.17: a new Provider record at its most and the PROVIDER
        // number's three records; the most a Provider record grows.
        Op::ProviderRegister(_) => ai::REGISTER_STATE_BYTES,
        Op::ProviderUpdate(_) => ai::UPDATE_STATE_BYTES,
        // A grant's new keys' records, 290 bytes a proof.
        Op::ServingGrant(g) => ai::grant_state_bytes(g.key_proofs().len() as u64),
        // Messaging devices: a new MlsDevice record at its CE maxima, 3,399
        // bytes, more than the flat margin covers (P61 "Messaging devices
        // and records", "The bound").
        Op::MlsDeviceSet(_) => crate::mls_devices::RECORD_MAX_BYTES,
        // Escrow's worst new state (P61 "Escrow: rule version 11").
        Op::EscrowCreate(_) | Op::EscrowFund(_) | Op::EscrowRelease(_) | Op::EscrowRefund(_) | Op::EscrowCancel(_) => {
            escrow::state_bytes(op).unwrap_or(0)
        }
        // Rule version 12's created assets (`asset`); a created asset's
        // transfer stays within the transfer's 564 above.
        Op::AssetCreate(_) => asset::CREATE_STATE_BYTES,
        Op::AssetMint(_) => asset::MINT_STATE_BYTES,
        // Rule version 13: a first part's EthLeaf and its item's three
        // records; a header and its item's.
        Op::ExternalInputSubmit(_) => eth::INPUT_STATE_BYTES,
        Op::ExternalCheckpointSubmit(_) => eth::CHECKPOINT_STATE_BYTES,
        // Rule version 18: the lock's first Balance, the transfer and the
        // append's records; a refund's holder Balance.
        Op::BridgeLock(_) | Op::BridgeBurn(_) | Op::BridgeRefund(_) => bridge::state_bytes(op.code()),
        // Rule version 18's decision export and delivery jobs (P61 1.31):
        // an export's ResultExport and the append's records; a fund's at a
        // first job on an entry, its most; a claim's first Balance and
        // ADDRESS number; a settle's four funders' and a holder's Balance.
        Op::DecisionExport(_) | Op::DeliveryJobFund(_) | Op::DeliveryFeeClaim(_) | Op::DeliveryJobSettle(_) => {
            delivery::state_bytes(op.code(), true)
        }
        // Rule version 18: a proven approval's record, its item's three records
        // and the wallet's mark, 600 bytes.
        Op::ApprovalProve(_) => crate::approvals::PROVE_STATE_BYTES,
        // The destination may lack both balance and number. Count the counter
        // and both number mappings. Terminal E182 changes without growing.
        Op::Devnet(body)
            if body.row().code == crate::r19_bridge::REFUND && crate::r19_bridge::delivery_profile(rules) =>
        {
            TRANSFER_HANDLER_STATE_BYTES
        }
        // E182 v2 freezes both identities and records the disposition and its time.
        // Cold state includes escrow, queue head, bucket and item. Keep the v1 row unchanged.
        Op::Devnet(body)
            if crate::r19_bridge::other_asset(body.row().code, body.value(), rules)
                && crate::r19_bridge::personal_open(rules) =>
        {
            TrialQuotes::W1.personal_create_bytes + u64::from(crate::r19_bridge::person_locks(rules))
        }
        Op::Devnet(body) if body.is_pool() => match op.code() {
            0x1405 => crate::nft_rights::pool::collection(body.value(), rules)
                .ok()
                .and_then(|c| nft::state_bytes(&Op::CollectionCreate(c), rules))
                .map_or(0, |n| n + wallet_pool::create_bytes()),
            0x1440 => wallet_pool::book_bytes(),
            _ => 0,
        },
        Op::Devnet(body) if body.is_class_add_v2() && rules.private_identity_class() => {
            if crate::actions::active(rules) {
                if let Ok(c) = crate::nft_rights::Declaration::parse(body.value(), rules) {
                    if c.distribution.is_some() {
                        // Pot, list entry and the first count.
                        return nft::CLASS_BYTES + 218 + 110 + 78;
                    }
                    if c.vaultable {
                        // Composition is a bit in the class terms (0x1741).
                        return identity::class_bytes();
                    }
                }
            }
            if crate::nft_rights::Declaration::parse(body.value(), rules).is_ok_and(|d| d.recipe) {
                nft::CLASS_BYTES
            } else {
                identity::class_bytes() + if rules.joint_19() { 289 } else { 0 }
            }
        }
        Op::Devnet(body) if op.code() == crate::champion_governance::VOTE && rules.joint_19() => {
            // The tally and cursor keep their original widths. A final
            // portion may recreate the owner's balance on escrow release.
            if body.is_vote_advance() {
                67 + 20 + LEAF_OVERHEAD
            } else {
                66 + 13 + LEAF_OVERHEAD
            }
        }
        // E15A current and one history entry, including their four-byte headers.
        Op::Devnet(body) if body.is_constitution_text() && crate::champion_lifecycle::text_enabled(rules) => {
            (34 + 104 + 64) + (38 + 104 + 64)
        }
        // E124 and E125 are indexed by the work ID. Count the 34-byte
        // key and the 64-byte item overhead in addition to the full value.
        // Preserve the prior ceilings on every unmodified definition.
        Op::Devnet(body) => {
            use crate::nft_rights::{declarations_enabled, CITE, COMPOSE};
            match body.row().code {
                // A standing claim credits one bound wallet across all items.
                // Its first credit can also assign an ADDRESS number.
                crate::standing::CLAIM if crate::actions::active(rules) => CLAIM_HANDLER_STATE_BYTES,
                // Header, bps, flag, count, then 16 slots of four class references.
                COMPOSE if declarations_enabled(rules) => 34 + 64 + 11 + 16 * (5 + 4 * 33),
                // Header, count, then 16 (relation, work) pairs.
                CITE if declarations_enabled(rules) => 34 + 64 + 8 + 16 * 33,
                c if rules.direct_orders() && matches!(c, 0x1420 | 0x1421) => {
                    crate::market_orders::state_bytes(c, body.value())
                }
                // An auction can reserve all eight pooled lots until release.
                0x1422 if crate::actions::active(rules) => body.row().state_bytes() + 34 + 64 + 4 + market::HIGH_BYTES,
                crate::nft_rights::LOCK if rules.joint_19() => 265,
                crate::nft_rights::SET if rules.private_set() => 185 + 32 * u64::from(rules.max_set_members),
                crate::nft_rights::GRANT if rules.private_display() || rules.private_book() => {
                    TrialQuotes::W1.display_bytes
                }
                // Carry the existing reservation floor. Use wide arithmetic for larger slots.
                crate::nft_works::MACHINE_SET if rules.joint_19() => body.row().state_bytes().max(
                    176 + 65 * u64::from(rules.max_machine_states) + 43 * u64::from(rules.max_machine_transitions),
                ),
                crate::nft_works::SCRIPT_SET if rules.joint_19() => {
                    body.row().state_bytes().max(243 + 33 * u64::from(rules.max_script_deps))
                }
                crate::nft_works::ATTEST if rules.joint_19() => {
                    body.row().state_bytes().max(655 + u64::from(rules.max_attest_body_bytes))
                }
                _ => body.row().state_bytes(),
            }
        }
        // Rule version 19's pools (`pool`): each type's new state at most,
        // POOL_SWAP's with the Balance its clearing step may make new.
        Op::PoolCreate(_) | Op::PoolAddLiquidity(_) | Op::PoolRemoveLiquidity(_) | Op::PoolSwap(_) => {
            pool::state_bytes(op.code()).unwrap_or(0)
        }
        // Rule version 19: the appointment's worst new state, a first
        // WalletDelegate record, 126 bytes. The renounce rewrites a record
        // that stands, and counts none.
        Op::WalletDelegateSet(_) => crate::wallet_delegates::RECORD_BYTES,
        // Under identity policies every IDENTITY_REMOVE applies 1.9's
        // unbinding rule, whose rewrite grows p's AccountPolicy by at most
        // this; before them it writes no policy.
        // The identity control rule: a control change may wait, writing its
        // pending change (and under identity policies a removal may rewrite
        // p's policy instead).
        Op::IdentityJoin(_) if rules.control_rule() => CONTROL_CHANGE_STATE_BYTES,
        Op::IdentityRemove(_) if rules.control_rule() => CONTROL_CHANGE_STATE_BYTES.max(POLICY_REWRITE_GROWTH_BYTES),
        // A first POLICY_SET writes either a pending change holding its
        // policy or, at once, the AccountPolicy record that rule version 9
        // counts at its most: the larger.
        Op::PolicySet(x) if rules.control_rule() => {
            (CONTROL_CHANGE_STATE_BYTES + control_policy_bytes(x)).max(POLICY_RECORD_MOST_BYTES)
        }
        Op::IdentityRemove(_) if rules.identity_policies() => POLICY_REWRITE_GROWTH_BYTES,
        // IDENTITY_EXIT's LeftAt and, as IDENTITY_REMOVE's, 1.9's rewrite.
        Op::IdentityExit(_) if rules.identity_policies() => handler_bound_bytes(op) + POLICY_REWRITE_GROWTH_BYTES,
        // Under identity policies POLICY_SET, SHARED_CREATE and
        // RECOVERY_START write the account's AccountPolicy record, at most
        // all of it new: its key (34 bytes), 4.1's bound on its value and
        // the leaf overhead, 4,120 bytes.
        Op::PolicySet(_) | Op::SharedCreate(_) | Op::RecoveryStart(_) if rules.identity_policies() => {
            POLICY_RECORD_MOST_BYTES
        }
        // Under wallet rules (rule version 9, proposed) POLICY_SET and
        // RECOVERY_START at opVersion 2 and WALLET_LOCK write W's
        // AccountPolicy record, its value at most
        // `wallet_rules::WALLET_POLICY_VALUE_MAX_BYTES` (4,020), bounded as
        // version 1's: 4,120 bytes. POLICY_CANCEL at principal zero only
        // takes the pending change out of W's record, so it writes no more
        // than the record holds and needs no arm here. Where delayed large
        // payments are open (rule version 17) RECOVERY_START at opVersion
        // 2 writes W's PendingStarters too (`holds::pending_starters_bytes`).
        Op::RecoveryStart2(r) if rules.payments_held() => {
            34 + POLICY_VALUE_MAX_BYTES + LEAF_OVERHEAD + crate::holds::pending_starters_bytes(r.starters)
        }
        Op::PolicySet2(_) | Op::RecoveryStart2(_) | Op::WalletLock(_) => 34 + POLICY_VALUE_MAX_BYTES + LEAF_OVERHEAD,
        // Rule version 15 (proposed): an executed POLICY_SET or
        // RECOVERY_START writes S's AccountPolicy record, at most 4,120
        // bytes. A cancel takes out what the record holds, and a payment's
        // state is its transfer's, as 1.12's execution counts it. From rule
        // version 19 the first two add their flagged change's state at its
        // most (`execute3_flagged`).
        Op::NetworkCreate(o) => 978 + u64::from(rules.max_roster_keys).div_ceil(8) + o.action.extra_bytes(),
        Op::ProposalApprove2(_) => 0,
        Op::ProposalExecute2(_) => crate::network::execute_bound(rules).1,
        Op::ProposalExecute3(o)
            if matches!(
                o.pair(),
                crate::proposal_actions::PAIR_POLICY_SET | crate::proposal_actions::PAIR_RECOVERY_START
            ) =>
        {
            POLICY_RECORD_MOST_BYTES + execute3_flagged(o.pair(), rules).1
        }
        // Rule version 12: VALIDATOR_SEAT_SET writes ValidatorSeat[p], new
        // at most.
        Op::ValidatorSeatSet(_) => SEAT_STATE_BYTES,
        // Delayed large payments: HeldPayments at four holds, and a HOLD's
        // queue item with its bucket.
        Op::PaymentHold(o) => crate::holds::hold_state_bytes(o),
        // Rule version 12's 6529 NFT (`nft`).
        // Rule version 14's market (`market`).
        _ => nft::state_bytes(op, rules).or_else(|| market::state_bytes(op)).unwrap_or_else(|| handler_bound_bytes(op)),
    }
}

/// The state bytes admission adds to the envelope's for an operation's
/// handler under the later rule versions' operations
/// (`Rules::with_later_ops`), so none of PENDING_CLAIM's, IDENTITY_KEEP's
/// and IDENTITY_LEAVE's handlers fails with 0x1009. A rule set's own is
/// `handler_bound_bytes_under`.
pub fn handler_bound_bytes(op: &Op) -> u64 {
    match op {
        // P61 5.4: the count's Result at 16 winners, its key included.
        Op::SettlementRequest(_) => 1_273,
        Op::PendingClaim(_) => CLAIM_HANDLER_STATE_BYTES,
        Op::IdentityKeep => KEEP_HANDLER_STATE_BYTES,
        Op::IdentityLeave => LEAVE_HANDLER_STATE_BYTES,
        // The identity extras (P61's "Identity extras" section):
        // HANDLE_RELEASE's HandleTakeBack (121) and HANDLE_COOLDOWN_END item
        // with a 15-byte handle (QueueItem 148, QueueBucket 87, Queue 95);
        // IDENTITY_EXIT's LeftAt; a manager's new record and its two index
        // records (227 + 2 x 178).
        Op::HandleRelease(_) => crate::identity_extras::TAKE_BACK_STATE_BYTES + 330,
        Op::IdentityExit(_) => 130,
        Op::DelegationManagerSet(_) => 583,
        _ => 0,
    }
}

pub mod ai;
pub mod ai_channels;
pub mod ai_models;
pub mod asset;
pub mod bridge;
pub mod champions;
pub mod delivery;
pub mod escrow;
pub mod eth;
pub mod lifecycle;
pub mod market;
mod trial_bounds;
pub use trial_bounds::NftQuotes;
pub mod mirror;
pub mod nft;
#[cfg(test)]
mod registered;
pub mod wallet_pool;

/// NF3: first-write replaces the present header read by an absent one.
/// Count may be absent. BlobAt must be absent. The chunk and signer are in the base.
pub fn blob_index_work(rules: &Rules, count_exists: bool) -> Option<u64> {
    if !rules.joint_19() || !rules.accepts_op(crate::nft_works::BLOB_PUT, 1) {
        return None;
    }
    let p = rules.prices();
    let count = if count_exists { p.read() } else { p.absent() };
    (p.trial?.blob_index_compute + 2 * p.absent() + count).checked_sub(p.read())
}
pub(crate) mod authority;

/// Use the signed version to distinguish pooled rights from numbered rights.
pub fn operation_base(op: &crate::ops::Op, rules: &crate::rules::Rules) -> Option<u64> {
    if crate::actions::HIGH_FILLS.contains(&(op.code(), op.version())) && !rules.accepts_op(op.code(), op.version()) {
        return None;
    }
    if let Op::ModelRegister(o) = op {
        if crate::actions::model_panel::enabled(o, rules) {
            // As for each of the four model reads, reserve one present
            // lookup for the pinned kind, even if the handler refuses.
            return base_op_work_in(op.code(), rules)?.checked_add(rules.prices().read());
        }
    }
    if let Some(base) = crate::beyond::roles::nominal(op.code()) {
        return (crate::actions::active(rules) && rules.accepts_op(op.code(), op.version())).then_some(base);
    }
    if crate::beyond::VERSIONS.contains(&(op.code(), op.version())) {
        return (crate::actions::active(rules) && rules.accepts_op(op.code(), op.version()))
            .then(|| crate::beyond::version_bounds(op.code()).map(|v| v.0))
            .flatten();
    }
    if let Op::Devnet(body) = op {
        if matches!(op.code(), 0x1422 | 0x142b) && market::catalogue::priced(op.code(), rules) {
            // The signed form identifies the queue prepayment.
            let nominal = crate::market_ext::op_work(op.code())?;
            return rules
                .accepts_op(op.code(), op.version())
                .then(|| market::catalogue::fixed(op.code(), nominal, Some(body.fields())));
        }
        if op.code() == crate::champion_governance::VOTE && (body.is_vote_advance() || rules.joint_19()) {
            if body.is_vote_advance() {
                crate::champion_governance::advance(body.value()).ok()?;
            } else {
                crate::champion_governance::vote(body.value()).ok()?;
            }
            return member_work(rules, op.version());
        }
        if body.is_rotation_v3() || body.is_personal_act_v3() || body.is_voted_act_v4() {
            if !rules.accepts_op(op.code(), op.version()) {
                return None;
            }
            return if body.is_rotation_v3() {
                authority::rotation_base(rules)
            } else if body.is_personal_act_v3() {
                authority::act_base(rules)
            } else {
                crate::champion_lifecycle::voted::base(rules)
            };
        }
    }
    if matches!(op, Op::Devnet(body) if body.is_shared_mandate_v2()) {
        if !rules.accepts_op(op.code(), op.version()) {
            return None;
        }
        let p = rules.prices();
        // Thirteen mandate reads, one principal lookup and two writes, at the
        // current price schedule. AccountPolicy is metered by its actual size.
        return p
            .trial?
            .shared_mandate_base
            .checked_add(p.read().checked_mul(14)?)?
            .checked_add(p.commit().checked_mul(2)?);
    }
    if matches!(op, crate::ops::Op::Devnet(body) if body.is_binding_release()) {
        if !rules.accepts_op(op.code(), op.version()) {
            return None;
        }
        return base_op_work_in(op.code(), rules);
    }
    if let Op::MixedRequest(o) = op {
        return if rules.accepts_op(op.code(), 1) { Some(o.bounds(rules)?.0) } else { None };
    }
    if matches!(op, crate::ops::Op::ChampionUpdate(_) | crate::ops::Op::ChampionRelease(_))
        && crate::champion_lifecycle::registration(rules)
    {
        let origin = matches!(op, Op::ChampionUpdate(update)
            if update.fields & crate::champions::UPDATE_CHARTER != 0 && champions::amendments(rules));
        let notice = matches!(op, Op::ChampionRelease(_)) && champions::closure(rules);
        return base_op_work_in(op.code(), rules)?
            .checked_add((1 + u64::from(origin) + u64::from(notice)) * rules.prices().read());
    }
    if matches!(op, Op::ChampionList(_)) {
        let old = base_op_work_in(op.code(), rules)?
            .checked_add(u64::from(champions::closure(rules)) * rules.prices().read())?;
        return if rules.joint_19() && rules.champion_keys() {
            old.checked_add(champions::list_endorsements(rules)?)
        } else {
            Some(old)
        };
    }
    if let crate::ops::Op::Devnet(b) = op {
        use crate::champion_lifecycle::{EXECUTOR, RUNNER, WATCHER};
        if matches!(op.code(), RUNNER | WATCHER | EXECUTOR)
            && champions::closure(rules)
            && matches!(b.fields().get(2), Some(crate::schema::Value::Bool(true)))
        {
            return base_op_work_in(op.code(), rules)?.checked_add(rules.prices().read());
        }
        if op.code() == crate::champion_lifecycle::CONSTITUTION
            && (rules.joint_19() || b.is_constitution_text())
            && (!b.is_constitution_text() || !crate::champion_lifecycle::text_enabled(rules))
        {
            return None;
        }
        if b.is_pool() {
            if !rules.accepts_op(op.code(), 2) {
                return None;
            }
            return match op.code() {
                0x1405 => Some(nft::COLLECTION_CREATE),
                0x1440 => Some(wallet_pool::grant(rules)),
                0x1441 => Some(wallet_pool::end(rules)),
                _ => None,
            };
        }
    }
    base_op_work_in(op.code(), rules)
}

pub mod identity;
pub mod pool;
pub mod ptdh;
pub mod sponsor;

/// An AUTH item's work (8.1): consensus work, outside
/// every RU budget (8.3), metered per record. A price a record it reads
/// and one a record it writes (new, changed or deleted), each once an
/// item, the grant handler's included; a price a wallet check 9's cap
/// reads in the TDH day's list; 18,200, CAPABILITY_GRANT's opWork, for a
/// limited key. Each at the rule set's prices (`auth::Prices`).
pub mod auth {
    use super::{from_reads, COMMIT_RU, OLD_COMMIT_RU, OLD_READ_RU, READ_RU};

    /// An item's prices in one rule set (8.1): a record
    /// read and a record written; each wallet check 9's cap reads (the
    /// roster scan's wallet, 5.5); a limited key, CAPABILITY_GRANT's
    /// opWork; and the bound on an item's work, by what it does: the item
    /// (its account's binding, principal and ValidatorAuth read,
    /// Receivable, ValidatorAuth, RosterScan and a candidate entry
    /// written, and for 8.1's hooks its Incident or entry read and its
    /// AccountKeys read and written), each wallet the cap reads, each key
    /// it names, each key taken from another account, each old entry the
    /// walk passes, and a limited key. Rule version 1's rows are their
    /// reads at 3,700 and writes at 6,500.
    // Fields private for the same reason as `work::Prices`'.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Prices {
        read: u64,
        commit: u64,
        cap_wallet: u64,
        grant: u64,
        bound_item: u64,
        bound_wallet: u64,
        bound_named: u64,
        bound_taken: u64,
        bound_walked: u64,
        bound_limited: u64,
        bound_source: u64,
        bound_rejoin: u64,
    }

    impl Prices {
        pub(super) const V1: Prices = Prices {
            read: READ_RU,
            commit: COMMIT_RU,
            cap_wallet: from_reads(1_000, 0, READ_RU),
            grant: 18_200,
            bound_item: 7 * READ_RU + 5 * COMMIT_RU,
            bound_wallet: READ_RU + from_reads(1_000, 0, READ_RU),
            bound_named: 3 * READ_RU + 2 * COMMIT_RU,
            bound_taken: 4 * READ_RU + 8 * COMMIT_RU,
            bound_walked: 2 * READ_RU + 4 * COMMIT_RU,
            bound_limited: 4 * READ_RU + 14 * COMMIT_RU + 18_200,
            bound_source: 2 * READ_RU + COMMIT_RU,
            bound_rejoin: 6 * READ_RU + 3 * COMMIT_RU,
        };
        /// Rule set L's, the 9 November prices: the item's and
        /// a taken key's rows hold move 3's AccountKeys hooks.
        pub(super) const L: Prices = Prices {
            read: OLD_READ_RU,
            commit: OLD_COMMIT_RU,
            cap_wallet: 1_000,
            grant: 18_200,
            bound_item: 37_000,
            bound_wallet: 1_500,
            bound_named: 14_000,
            bound_taken: 52_000,
            bound_walked: 26_600,
            bound_limited: 110_000,
            // Rule version 2's two rows, which rule set L has none of its
            // own for: rule version 1's, AuthSource's and the TDH header's
            // 14,300 and the kind 3 row's 42,900 (8.1 in
            // draft F, its Prices).
            bound_source: 2 * READ_RU + COMMIT_RU,
            bound_rejoin: 6 * READ_RU + 3 * COMMIT_RU,
        };

        /// The fields' getters, the rows above.
        pub const fn read(&self) -> u64 {
            self.read
        }
        pub const fn commit(&self) -> u64 {
            self.commit
        }
        pub const fn cap_wallet(&self) -> u64 {
            self.cap_wallet
        }
        pub const fn grant(&self) -> u64 {
            self.grant
        }
        pub const fn bound_item(&self) -> u64 {
            self.bound_item
        }
        pub const fn bound_wallet(&self) -> u64 {
            self.bound_wallet
        }
        pub const fn bound_named(&self) -> u64 {
            self.bound_named
        }
        pub const fn bound_taken(&self) -> u64 {
            self.bound_taken
        }
        pub const fn bound_walked(&self) -> u64 {
            self.bound_walked
        }
        pub const fn bound_limited(&self) -> u64 {
            self.bound_limited
        }
        /// From rule version 2 on (8.1), a kind 1 or kind 2 item's row
        /// adds AuthSource's read and write and check 7's bound's TdhDay
        /// read.
        pub const fn bound_source(&self) -> u64 {
            self.bound_source
        }
        /// A kind 3 item's own row (8.1): KeyAuth, ValidatorAuth, Meta,
        /// RosterScan, the hooks' Incident and an address account's
        /// Principal read (6); ValidatorAuth, RosterScan and the candidate
        /// entry written (3). It reads and writes no AuthSource.
        pub const fn bound_rejoin(&self) -> u64 {
            self.bound_rejoin
        }
    }
}

/// A FAULTS item's work (8.5), per item kind at a
/// rule set's prices (`Rules::prices().faults`).
///
/// FAULTS' work is consensus work outside every RU budget, as AUTH's is
/// (8.3), and no block's validity depends on it: 2.4 gives VOTES, AUTH and
/// FAULTS no RU cap, "bounded by their items and bytes", as 5.4 repeats,
/// and 8.5's Work counts these figures in "a block's work" for the slot
/// margin only.
/// Every read is priced as a present one, since a record whose life has
/// ended can still be there until the deletion reaches it, and every write
/// at 5.4's write price, since nothing else bounds FAULTS' writes.
pub mod faults {
    use super::{COMMIT_RU, OLD_COMMIT_RU, OLD_READ_RU, READ_RU};

    /// A rule set's FAULTS prices: a record read and a record written, and
    /// 8.3's BLS prices, the same in both rule sets: a vote's signature
    /// check, each signer of its description, each count above 1, and a
    /// kind-3 key's decoding with its proof's decoding and verify.
    // Fields private for the same reason as `work::Prices`'.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Prices {
        read: u64,
        write: u64,
        vote: u64,
        signer: u64,
        above: u64,
        key: u64,
    }

    impl Prices {
        pub(super) const V1: Prices =
            Prices { read: READ_RU, write: COMMIT_RU, vote: 496_000, signer: 218, above: 6_976, key: 520_500 };
        pub(super) const L: Prices =
            Prices { read: OLD_READ_RU, write: OLD_COMMIT_RU, vote: 496_000, signer: 218, above: 6_976, key: 520_500 };

        /// The fields' getters, the prices above.
        pub const fn read(&self) -> u64 {
            self.read
        }
        pub const fn write(&self) -> u64 {
            self.write
        }
        pub const fn vote(&self) -> u64 {
            self.vote
        }
        pub const fn signer(&self) -> u64 {
            self.signer
        }
        pub const fn above(&self) -> u64 {
            self.above
        }
        pub const fn key(&self) -> u64 {
            self.key
        }
    }
}

/// One vote of a kind-1 item (8.5): its signature over the counted sum of
/// its description, a read of each part it cites, each signer, bit or
/// foreign key, each count above 1, and a read of each foreign key's
/// record, its point kept from kind 3. A kind-1 item is its two votes'.
pub fn faults_vote_work_at(p: &faults::Prices, parts: u64, signers: u64, above: u64, foreign: u64) -> u64 {
    p.vote() + parts * p.read() + signers * p.signer() + above * p.above() + foreign * p.read()
}

/// A kind-3 item of `keys` keys (8.5): each key's decoding and proof, the
/// read that finds it not held and its two records written (ForeignKey and
/// StagedAt), and the item's StagedScan, two reads and a write.
pub fn faults_keys_work_at(p: &faults::Prices, keys: u64) -> u64 {
    keys * (p.key() + p.read() + 2 * p.write()) + 2 * p.read() + p.write()
}

/// A kind-4 item (8.5): two reads and three writes, its EvidencePart and
/// StagedAt records and StagedScan.
pub fn faults_part_work_at(p: &faults::Prices) -> u64 {
    2 * p.read() + 3 * p.write()
}

/// The expired records' deletion at the end of FAULTS at its bound of
/// `entries` (8.5, 48 a block): StagedScan read, each entry's StagedAt and
/// record read and both deleted, the live entry that stops the walk read
/// with its record, and StagedScan written.
pub fn faults_expiry_work_at(p: &faults::Prices, entries: u64) -> u64 {
    p.read() + entries * 2 * (p.read() + p.write()) + 2 * p.read() + p.write()
}

/// An AUTH item's work under `rules` from what it read and wrote:
/// `auth_work_at` at the rule set's prices (`Rules::prices().auth`).
pub fn auth_work_in(reads: u64, writes: u64, cap_wallets: u64, limited: bool, rules: &Rules) -> u64 {
    auth_work_at(&rules.prices().auth, reads, writes, cap_wallets, limited)
}

/// An AUTH item's work at a rule set's prices `p`: `reads` and `writes`,
/// the distinct records, over both trees; `cap_wallets` the wallets its cap
/// read; `limited` whether it carries a limited key.
pub fn auth_work_at(p: &auth::Prices, reads: u64, writes: u64, cap_wallets: u64, limited: bool) -> u64 {
    p.read() * reads + p.commit() * writes + p.cap_wallet() * cap_wallets + if limited { p.grant() } else { 0 }
}

/// The bound an AUTH item's work stays within under `rules`:
/// `auth_work_bound_at` at the rule set's prices (`Rules::prices().auth`).
pub fn auth_work_bound_in(wallets: u64, named: u64, taken: u64, walked: u64, limited: bool, rules: &Rules) -> u64 {
    auth_work_bound_at(&rules.prices().auth, wallets, named, taken, walked, limited)
}

/// The bound `auth_work_at` stays within at the prices `p`: for `wallets`
/// the cap reads, `named` keys the item lists, `taken` of them from another
/// account, `walked` the old entries the walk passes (the account's
/// `listed` before), and a limited key.
pub fn auth_work_bound_at(p: &auth::Prices, wallets: u64, named: u64, taken: u64, walked: u64, limited: bool) -> u64 {
    p.bound_item()
        + p.bound_wallet() * wallets
        + p.bound_named() * named
        + p.bound_taken() * taken
        + p.bound_walked() * walked
        + if limited { p.bound_limited() } else { 0 }
}

/// The bound a kind 1 or kind 2 item's work stays within from rule
/// version 2 on (8.1): `auth_work_bound_at`'s with AuthSource's read and
/// write (`bound_source`), for an item with no limited key.
pub fn auth_work_bound_joined_at(p: &auth::Prices, wallets: u64, named: u64, taken: u64, walked: u64) -> u64 {
    auth_work_bound_at(p, wallets, named, taken, walked, false) + p.bound_source()
}

/// The bound a kind 3 item's work stays within (8.1): its own row and
/// each wallet check 9's cap reads, an address account's one wallet.
pub fn rejoin_work_bound_at(p: &auth::Prices, wallets: u64) -> u64 {
    p.bound_rejoin() + p.bound_wallet() * wallets
}

/// The policy read of a record whose value is `value_bytes` long: 12 RU a
/// byte.
pub fn policy_read(value_bytes: usize) -> u64 {
    POLICY_READ_PER_BYTE.saturating_mul(value_bytes as u64)
}

/// The margin a client adds over step 9's bound for its default maxWork
/// (P61 5.4's guidance at the reference; the identity
/// lead's ruling of 22 Nov): the bound counts the envelope's worst state
/// alone, so a handler that writes records runs past a maxWork at the
/// bound. 150,000 RU, 3,000 bytes at a stateRuPerByte of 50:
/// CAPABILITY_GRANT sets it, since a grant at its CE maxima (8 scopes, 4
/// budgets, a predecessor) with its first number counters writes about
/// 2,000 new bytes, 100,000 RU. Not a consensus rule; chain-api's draft and
/// the node's own transactions read it.
pub const CLIENT_WORK_MARGIN: u64 = 150_000;

/// Step 9's work bound (5.4): `admission opWork + sigWork + (236 +` the
/// handler's bound bytes`) x stateRuPerByte + policy`, 237 in place of 236
/// when entry 0 is keyType 3 (`envelope_state_bytes`), `policy` 48,264
/// when the principal holds an AccountPolicy record (`has_policy`), 0
/// otherwise; the admission opWork includes the co-signers' reads
/// (`cosigner_reads`), and under the identity control rule a control
/// change's reads only for a principal with no such record
/// (`admission_op_work_held`). A transaction whose `maxWork` is below it is inadmissible
/// with 0x1009, detail header field 14. `None` for an operation or a key
/// type rule version 1 doesn't run.
pub fn admission_bound(op: &Op, sigs: &[SigEntry], rules: &Rules, has_policy: bool) -> Option<u64> {
    admission_bound_stored(op, sigs, rules, has_policy, &Stored::most(rules))
}

/// `admission_bound` with what step 9 read of state (`Stored`): chain-exec's
/// step 9 reads the VoterBudget or Decision a rule-version-7 body names.
pub fn admission_bound_stored(
    op: &Op,
    sigs: &[SigEntry],
    rules: &Rules,
    has_policy: bool,
    stored: &Stored,
) -> Option<u64> {
    admission_bound_by(op, sigs, rules, has_policy, stored, None)
}

/// `admission_bound_stored` for a transaction with header `header`, as step
/// 9 checks it. Under held transfers (P61 "Held transfers from addresses",
/// 5.4) a BALANCE_TRANSFER that is never held keeps rule version 1's bound:
/// BALANCE_TRANSFER's opWork, 55,300, with no pending or held credit, and a
/// fresh recipient's 564 bytes. That is an identity's (a principal in the
/// header), and an address account's signed for a rule version below
/// heldFromRuleVersion, since step 9's gate (0x290E) refuses every one of
/// those whose credit would be held. Any other address account's transfer,
/// or one with no header (`admission_bound_stored`), counts a credit that
/// may be held. A created asset's transfer, whose credit never is, counts
/// its own figures whatever its header (1.18:
/// `asset::created_transfer`).
pub fn admission_bound_by(
    op: &Op,
    sigs: &[SigEntry],
    rules: &Rules,
    has_policy: bool,
    stored: &Stored,
    header: Option<&crate::header::TxHeader>,
) -> Option<u64> {
    if let (Some(h), Op::Devnet(body)) = (header, op) {
        use crate::nft_rights as rights;
        if rules.direct_orders()
            || rules.direct_allowances()
            || rules.private_set()
            || rules.private_book()
            || rules.private_pool()
            || body.is_pool()
            || (op.code() == crate::champion_governance::VOTE && rules.joint_19())
            || op.code() == crate::champion_governance::finding::CODE
            || body.is_constitution_text()
        {
            body.check(h, rules).ok()?;
        }
        if rights::display_domain(&rules.network_id) && matches!(body.row().code, rights::GRANT | rights::END) {
            rights::check(body.row().code, body.value(), h, rules).ok()?;
        }
    }
    if matches!(op, Op::Devnet(body) if body.is_delivery())
        && header.is_some_and(|h| !crate::r19_bridge::delivery_header_in(h, rules))
    {
        return None;
    }
    let never_held = rules.held_transfers
        && matches!(op, Op::BalanceTransfer(_))
        && !asset::created_transfer(op, rules)
        && header.is_some_and(|h| h.principal != crate::hash::ZERO32 || h.rule_version < rules.held_from_rule_version);
    let (op_work, bytes) = match never_held {
        true => (base_op_work_in(code::BALANCE_TRANSFER, rules)?, TRANSFER_HANDLER_STATE_BYTES),
        false => (admission_op_work_held(op, rules, stored, has_policy)?, handler_bound_bytes_under(op, rules)),
    };
    let op_work = if crate::r19_bridge::person_locks(rules)
        && op.code() == crate::r19_bridge::CLAIM
        && header.is_some_and(|h| h.principal == crate::hash::ZERO32)
    {
        op_work.checked_sub(TrialQuotes::W1.lock_claim)?
    } else {
        op_work
    };
    let op_work = if crate::ai_payments::extended(rules) && matches!(op.code(),0x1010..=0x1014|0x1016|0x1018..=0x101b) {
        op_work.checked_add(rules.prices().read())?
    } else {
        op_work
    };
    // Each new commitment checks the completion record once.
    let op_work = if matches!(op.code(), 0x1010 | 0x1012 | 0x1013)
        && crate::ai_payments::channel_cap(rules)
        && !crate::ai_payments::extended(rules)
    {
        op_work.checked_add(2 * rules.prices().read())?
    } else {
        op_work
    };
    let op_work = if (matches!(op.code(), 0x1010 | 0x1011 | 0x1018)
        || (op.code() == 0x1016 && crate::ai_payments::extended(rules)))
        && crate::ai_payments::index_hold(rules)
    {
        op_work.checked_add(rules.prices().read())?
    } else {
        op_work
    };
    // M-C and NF2b.4 BASKET_FILL count only opWork in addition to the
    // envelope. The meter still charges actual growth on every write.
    let bytes = if (rules.direct_orders3() && matches!(op.code(), 0x1420 | 0x1421))
        || (op.code() == 0x142c && market::catalogue::active(rules))
    {
        0
    } else {
        bytes
    };
    // NF4 and NF6 charge state at execution. Only their opWork and
    // normal envelope costs enter the admission minimum.
    let bytes = if (crate::nft_rights::composition_profile(rules) && matches!(op.code(), 0x144b..=0x144e))
        || (rules.private_book() && matches!(op.code(), 0x1440..=0x1443))
        || (rules.private_pool() && matches!(op.code(), 0x1440 | 0x1441))
        || (rules.private_set() && op.code() == 0x1464)
    {
        0
    } else {
        bytes
    };
    admission_envelope(op, sigs, rules, has_policy, op_work, bytes)
}

/// Price an ordinary mixed request against the selected parent state.
/// The lookup is evaluated once per distinct decision. A missing state
/// proof cannot stand in for an empty budget. No authorization is granted.
pub fn mixed_admission_bound_for(
    op: &Op,
    principal_zero: bool,
    sigs: &[SigEntry],
    rules: &Rules,
    has_policy: bool,
    lookup: impl FnMut(&Op) -> Option<Stored>,
) -> Option<u64> {
    let Op::MixedRequest(request) = op else { return None };
    let [signer] = sigs else { return None };
    if principal_zero || has_policy || signer.role != ROLE_SIGNER || signer.key_type != 1 || !request.ordinary(rules) {
        return None;
    }
    let (_, work, bytes) = request.stored_bounds(rules, lookup)?;
    // Build the one outer envelope at zero operation work. The existing
    // scalar path saturates large sums, while this bound must be exact.
    let fixed = admission_envelope(op, sigs, rules, false, 0, bytes)?;
    work.checked_add(fixed)
}

fn admission_envelope(
    op: &Op,
    sigs: &[SigEntry],
    rules: &Rules,
    has_policy: bool,
    op_work: u64,
    bytes: u64,
) -> Option<u64> {
    // Rule version 19: a control change that a contract wallet signed waits
    // at schemaVersion 2, its value at its most (`control_flagged_bytes`).
    let bytes = bytes + control_flagged_bytes(op, sigs, rules);
    // Rule version 19: the later entries' Receivables, which the envelope
    // writes where their signers have none (`later_receivable_bytes`).
    let bytes = bytes + later_receivable_bytes(op, sigs, rules, has_policy);
    // Rule version 9 (proposed): each NEW_SIGNER entry's Receivable; no
    // earlier rule set admits one.
    let new_signers = sigs.iter().filter(|s| s.role == crate::wallet_rules::ROLE_NEW_SIGNER).count() as u64;
    let state = (envelope_state_bytes(sigs) + bytes + crate::wallet_rules::NEW_SIGNER_STATE_BYTES * new_signers)
        .saturating_mul(u64::from(rules.state_ru_per_byte));
    // From rule version 17 (delayed large payments) each NEW_SIGNER key's
    // Receivable check costs a read, 3,700, as entry 0's does when it is
    // not W's own (chain-exec's bound adds that one, which needs W's
    // record); rule versions 9 to 15 leave them unpriced.
    let receivables = if rules.payments_held() { COLD_PRESENT_READ * new_signers } else { 0 };
    let policy = if has_policy { POLICY_READ_MAX } else { 0 };
    // P61, identity merges: each entry after entry 0 of IDENTITY_MERGE,
    // its AddressBinding and Receivable read, and under wallet rules its
    // wallet's AccountPolicy (`merges::per_entry_in`).
    let entries = match op {
        Op::IdentityMerge(_) => crate::merges::per_entry_in(rules).saturating_mul(sigs.len().saturating_sub(1) as u64),
        _ => 0,
    };
    // Rule version 19 (proposed): a change at opVersion 1 that an approval
    // or a delegate signed, of an account that holds a record, counts its
    // PendingTerms and POLICY_DUE item (`flagged_change_bound`).
    let flagged = match op {
        Op::PolicySet(_) | Op::RecoveryStart(_) if has_policy => flagged_change_bound(sigs, rules),
        _ => 0,
    };
    Some(
        op_work
            .saturating_add(entries)
            .saturating_add(flagged)
            .saturating_add(cosigner_reads_for(op.code(), sigs, rules.prices()))
            .saturating_add(signatures_work(sigs)?)
            .saturating_add(state)
            .saturating_add(policy)
            .saturating_add(receivables),
    )
}

/// `admission_bound_stored` for a transaction whose principal is zero or
/// not (`principal_zero`), with the principal's part (`by_principal`). A
/// draft (chain-api's `draft`) and `merges::units_that_fit` read it; they
/// have no header, so a BALANCE_TRANSFER counts a credit that may be held.
/// Step 9 reads `admission_bound_for_header`.
pub fn admission_bound_for(
    op: &Op,
    principal_zero: bool,
    sigs: &[SigEntry],
    rules: &Rules,
    has_policy: bool,
    stored: &Stored,
) -> Option<u64> {
    use crate::nft_rights as rights;
    if !principal_zero && rights::display_domain(&rules.network_id) && matches!(op.code(), rights::GRANT | rights::END)
    {
        return None;
    }
    if principal_zero && champions::closure(rules) && op.code() == crate::champion_lifecycle::DISSOLVE {
        return None;
    }
    if principal_zero && op.code() == crate::champion_governance::finding::CODE {
        return None;
    }
    if principal_zero && rules.joint_19() && op.code() == crate::champion_governance::VOTE {
        return None;
    }
    if principal_zero && rules.joint_19() && op.code() == crate::champion_lifecycle::CONSTITUTION {
        return None;
    }
    if principal_zero && rules.joint_19() && matches!(op.code(), 0x144b..=0x144e) {
        return None;
    }
    if principal_zero
        && ((rules.private_book()
            && matches!(op.code(), 0x1440..=0x1443)
            && !matches!(op,Op::Devnet(b) if b.is_pool() && op.code()==0x1441))
            || (rules.private_pool() && matches!(op,Op::Devnet(b) if b.is_pool() && op.code()!=0x1441))
            || (rules.private_identity_class() && matches!(op,Op::Devnet(b) if b.is_class_add_v2()))
            || (rules.private_set() && op.code() == 0x1464))
    {
        return None;
    }
    let bound = admission_bound_stored(op, sigs, rules, has_policy, stored)?;
    Some(by_principal(op, principal_zero, rules, bound))
}

/// Step 9's bound (chain-exec's `tx`): `admission_bound_by` for a
/// transaction with header `header`, so a BALANCE_TRANSFER that is never
/// held keeps its bound, with the principal's part (`by_principal`) for
/// the principal the header names. For every other operation it equals
/// `admission_bound_for` at that principal.
pub fn admission_bound_for_header(
    op: &Op,
    sigs: &[SigEntry],
    rules: &Rules,
    has_policy: bool,
    stored: &Stored,
    header: &crate::header::TxHeader,
) -> Option<u64> {
    let bound = admission_bound_by(op, sigs, rules, has_policy, stored, Some(header))?;
    Some(by_principal(op, header.principal == crate::hash::ZERO32, rules, bound))
}

/// The principal's part of step 9's bound, which step 9 and a draft both
/// read (`admission_bound_for_header`, `admission_bound_for`). The
/// admission opWork counts the envelope of a wallet of p, 22,000, or of a
/// wallet at principal zero, 12,200 (P61, delayed large payments,
/// the draft rules), and step 9
/// requires that opWork (5.4, lines 42702-42704):
/// - IDENTITY_MERGE_STEP with principal zero counts the address's
///   envelope, not a wallet of p's (P61, identity merges: 33,600 in place
///   of 43,400);
/// - PAYMENT_HOLD of a wallet of p counts 9,800 more, its envelope over
///   principal zero's: HOLD 58,540 and `holdIdWork` in place of 48,740
///   and `holdIdWork`, CANCEL 42,440 in place of 32,640 (lines
///   28414-28415).
///
/// Every other operation's bound is unchanged.
fn by_principal(op: &Op, principal_zero: bool, rules: &Rules, bound: u64) -> u64 {
    match op {
        Op::IdentityMergeStep(_) if principal_zero => {
            bound.saturating_sub(crate::merges::step_principal_extra(rules.prices()))
        }
        Op::PaymentHold(_) if !principal_zero => {
            bound.saturating_add(crate::holds::ENVELOPE_P_RU - crate::holds::ENVELOPE_ZERO_RU)
        }
        _ => bound,
    }
}

/// Step 9's work part: `maxWork` at least the bound
/// (`admission_bound`), else 0x1009 naming header field 14, `maxWork`.
pub fn check_bound(max_work: u64, bound: u64) -> Result<(), Reject> {
    if max_work < bound {
        return Err(Reject::header(codes::WORK_EXHAUSTED, 14));
    }
    Ok(())
}

/// The size of a record: key, value and leaf overhead; 0 when absent.
pub fn record_size(key: &[u8], value: Option<&[u8]>) -> u64 {
    value.map_or(0, |v| key.len() as u64 + v.len() as u64 + LEAF_OVERHEAD)
}

/// ruUsed: opWork + sigWork + stateRuPerByte x newStateBytes. Saturates,
/// so a sum past u64 still compares above any `maxWork`.
pub fn ru_used(op_work: u64, sig_work: u64, state_bytes: u64, state_ru_per_byte: u64) -> u64 {
    op_work.saturating_add(sig_work).saturating_add(state_bytes.saturating_mul(state_ru_per_byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_policy_read_at_its_maximum() {
        assert_eq!(POLICY_READ_MAX, 48_264);
        assert_eq!(policy_read(215), 2_580);
        let r = Rules::v1([0; 32]);
        // 236 bytes of envelope state at 50 RU a byte; the three bounds.
        assert_eq!(ENVELOPE_STATE_BYTES * u64::from(r.state_ru_per_byte), 11_800);
        assert_eq!(CLAIM_HANDLER_STATE_BYTES * u64::from(r.state_ru_per_byte), 28_200);
        assert_eq!(KEEP_HANDLER_STATE_BYTES * u64::from(r.state_ru_per_byte), 21_850);
        assert_eq!(LEAVE_HANDLER_STATE_BYTES * u64::from(r.state_ru_per_byte), 31_500);
    }

    /// 1.13's claim table: AWARD_CLAIM's least maxWork with one secp256k1
    /// signature and no policy, and its reserve at the floors for its 278
    /// bytes, 0.251, 0.314 and 4.411 $fake6529; maxCredits past
    /// `maxPayoutCredits` counts as 1,024. AWARD_DELIVERY_SET's admission
    /// is 11,300, and IDENTITY_CREATE's 104,300 with its 16 wallets' reads
    /// and moves.
    #[test]
    fn the_claim_table() {
        use crate::ops::{AwardClaim, AwardDeliverySet, IdentityCreate, MODE_CLAIM};
        // 1.13's table is rule set L's, at the 9 November prices.
        let r = Rules::with_later_ops([0; 32]);
        let sig = [SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] }];
        let floor = |kind| r.fee_resource(kind, 6).unwrap().1.min_base_fee;
        let reserve =
            |work: u64| 278 * floor(crate::rules::KIND_BYTES) + u128::from(work) * floor(crate::rules::KIND_RU);
        for (max_credits, least, at_floors) in [
            (0, 129_180, 251_168_000_000_000_000u128),
            (2, 168_340, 313_824_000_000_000_000),
            (1_024, 2_728_820, 4_410_592_000_000_000_000),
            (2_000, 2_728_820, 4_410_592_000_000_000_000),
        ] {
            let op = Op::AwardClaim(AwardClaim { amount: 0, max_credits });
            assert_eq!(admission_bound(&op, &sig, &r, false), Some(least), "{max_credits}");
            assert_eq!(reserve(least), at_floors, "{max_credits}");
        }
        assert_eq!(award_claim_payout_most(0, &r), 17_080);
        // Rule version 6 has no pending credits: the bound counts no
        // pending step (1.14), here 2 credits' worth less at maxCredits 2.
        let mut no_pending = r.clone();
        no_pending.pending_credits = false;
        let p = r.prices();
        assert_eq!(award_claim_payout_most(2, &r) - award_claim_payout_most(2, &no_pending), 2 * p.credit_pends);
        assert_eq!(award_claim_payout_most(0, &no_pending), award_claim_payout_most(0, &r));
        let row6 = Rules::row6_preview([0; 32]);
        let q = row6.prices();
        let routes = 3 * (q.route_read + q.route_per_recipient * 2 * MAX_ROUTE_RECIPIENTS_CEILING);
        assert_eq!(award_claim_payout_most(2, &row6), routes + 3 * q.credit);
        let set = Op::AwardDeliverySet(AwardDeliverySet { mode: MODE_CLAIM });
        assert_eq!(admission_op_work(&set, &r), Some(11_300));
        let create =
            Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: vec![] });
        // 27,300 + 3,000 x 15 + (500 + 1,500 + 1,000) x 16: each wallet's
        // incident move since draft G (5.7).
        assert_eq!(admission_op_work(&create, &r), Some(120_300));
        assert_eq!(admission_op_work(&Op::IdentityLeave, &r), Some(21_000));
    }
}

/// Recorded amounts of the private network only. These are the original
/// trial charges, including its upper bound for every MACHINE_SET and
/// the extra policy lookups for allowances. Neither is a repricing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkQuotes {
    pub approval_entry: u64,
    pub approve: u64,
    pub execute: u64,
    pub action: u64,
    pub pause_lift: u64,
}
impl NetworkQuotes {
    pub const W1: Self =
        Self { approval_entry: 2 * READ_RU, approve: 8_700, execute: 17_400, action: 21_800, pause_lift: 70_000 };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrialQuotes {
    selected: PriceTable,
    pub retirement_write: u64,
    pub reshare: u64,
    pub standing_topup: u64,
    pub standing_open_bytes: u64,
    pub standing_seat: u64,
    pub payment_reads: u64,
    pub(crate) lien_set: u64,
    pub(crate) lien_release: u64,
    pub(crate) seal_open: u64,
    pub(crate) display_replacement: u64,
    pub(crate) display_bytes: u64,
    pub(crate) set_create_compute: u64,
    pub(crate) set_member_compute: u64,
    pub(crate) stored_fill_bound: u64,
    pub(crate) right_end: u64,
    pub(crate) blob_index_compute: u64,
    pub(crate) lock: u64,
    pub(crate) unlock: u64,
    pub(crate) machine_max: u64,
    pub(crate) allowance_set: u64,
    pub(crate) allowance_transfer: u64,
    pub(crate) owner_policy: u64,
    pub allowance_end: u64,
    lock_create: u64,
    lock_claim: u64,
    lock_refund: u64,
    lock_delivery: u64,
    pub lock_end: u64,
    pub hashlock_other_asset: u64,
    binding_release: u64,
    draft_work: u64,
    custody_attest: u64,
    recipe_output: u64,
    /// Direct-mandate compute only. Read, commit and policy-byte charges are separate.
    pub(crate) shared_mandate_base: u64,
    mirror: mirror::Charges,
    pub personal_create_bytes: u64,
}

impl TrialQuotes {
    /// Use this quote's table for work assembled from multiple prices.
    pub const fn prices(&self) -> &'static Prices {
        Prices::of(self.selected)
    }

    pub const W1: Self = Self {
        selected: PriceTable::W1,
        retirement_write: 2 * READ_RU,
        reshare: (64 * (2 + 2 + 2 * 2 + 1) + 9) * READ_RU + 3 * COMMIT_RU + 114_800,
        standing_topup: 13_200,
        standing_open_bytes: 4_200,
        standing_seat: 12_600,
        payment_reads: 10 * READ_RU,
        lien_set: 22_200,
        lien_release: 13_200,
        seal_open: 13_200,
        display_replacement: 500,
        display_bytes: 180,
        set_create_compute: 10_300,
        set_member_compute: 1_000,
        stored_fill_bound: 175_000,
        right_end: 13_200,
        blob_index_compute: 2_000,
        lock: 22_200,
        unlock: 13_200,
        machine_max: 52_300,
        allowance_set: 18_200,
        allowance_transfer: 13_200,
        owner_policy: POLICY_READ_MAX + crate::wallet_rules::WALLET_POLICY_READ_MAX + 2 * READ_RU,
        allowance_end: 5_000,
        // Keep the starting work and existing asset surcharge. Add the identity checks.
        lock_create: (2 * 9 + 2) * READ_RU,
        // Pre-fee and execution each read lock, held balance, person and finality.
        // The successful reservation reads the lock and held balance once more.
        lock_claim: (2 * (2 + 9 + 1) + 2) * READ_RU,
        lock_refund: (2 + 4 + 1) * READ_RU,
        // Lock and escrow, finality, person with clock, pending-state exclusions,
        // challenge inputs, asset, original binding, payment, and held postcondition.
        lock_delivery: (2 + 1 + 10 + 6 + 4 + 4 + 2 + 4 + 1) * READ_RU,
        // One queue shape. Price the longer currency branch, including both probes.
        lock_end: V6_ITEM_COMPUTE + 6 * READ_RU,
        hashlock_other_asset: 3_000,
        binding_release: 13_200,
        draft_work: 13_200,
        custody_attest: 13_200,
        recipe_output: 70_000,
        shared_mandate_base: 250_000,
        // NF6.4. Two Owned counters on each route, and two address
        // bindings on return. The append also pays the active queue cost.
        mirror: mirror::Charges {
            export: 26_000 + 2_000,
            take: 15_000 + 2_000 + 1_000,
            reclaim: 15_000 + 2_000,
            append: 14_300,
            sent_count: 1_500,
            split_payment: 1_500,
            settle: 1_000,
            expiry: 6_400 + 14_000,
        },
        personal_create_bytes: (34 + 205) + (67 + 20) + (3 + 28) + (11 + 12) + (19 + 50) + 5 * LEAF_OVERHEAD,
    };
}

/// Additional work only. The transaction starts with the existing bridge price.
pub fn identity_refund_extra() -> u64 {
    TrialQuotes::W1.lock_refund + TrialQuotes::W1.prices().read()
}
pub fn lock_extra(body: &crate::devnet::Body, r: &Rules) -> u64 {
    use crate::r19_bridge as lock;
    if !lock::delivery_profile(r) {
        return 0;
    }
    let q = TrialQuotes::W1;
    match body.row().code {
        lock::CREATE if lock::other_asset(lock::CREATE, body.value(), r) => q.lock_create,
        lock::CLAIM => q.lock_claim,
        lock::REFUND if body.is_delivery() => {
            // The prior anchor must sign a replacement. The admitted body
            // explicitly omits this recovery only on the original anchor.
            // execute_delivery checks the prior address against the right.
            if lock::parse_delivery(body.value()).is_ok_and(|d| d.consent == [0; 65]) {
                q.lock_delivery
            } else {
                q.lock_delivery + SECP256K1_SIG_WORK
            }
        }
        lock::REFUND if lock::person_locks(r) => identity_refund_extra(),
        lock::REFUND => q.lock_refund,
        _ => 0,
    }
}

pub fn approval_work(r: &crate::rules::Rules) -> u64 {
    90000 + 3 * r.prices().read()
}
