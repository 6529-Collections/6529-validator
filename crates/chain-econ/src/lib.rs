//! The 6529 chain's money rules, in base units (18 decimals) of the
//! currency in force, `currencyAsset`: $fake6529 from genesis, $6529 from
//! the switch (P61 3.6).
//!
//! - `fees`: P61 section 6, fees by resource: each resource's base fee,
//!   which moves by at most `1/changeDenominator` a block toward a target
//!   scaled by the block's slots since its parent, never below its floor;
//!   header field 13; what a transaction reserves, is charged and gets
//!   back; and the block budget;
//! - `awards`: splitting a block's base fees and a day's awards by weight
//!   against the whole weight, with every share nobody earned accounted
//!   for, and a block's end (7.3): its votes' fee shares and the FeeShares
//!   that close and open;
//! - `daily`: P61 section 7 over its records: the day's issuance, the
//!   cuts the settle stores when it starts, each bucket's day from them,
//!   the cursor's walk, the credit fee and credit counts, and the settle's
//!   work;
//! - `delivery`: P61 1.13, award delivery, AUTO or CLAIM: where a
//!   payout goes by the receiving account's mode, an AUTO account's
//!   claimable paid with its own bucket, the mode's switch, claimables
//!   moved by merges and bindings, and AWARD_CLAIM's credit count and
//!   rest;
//! - `vesting`: one account's daily step, exactly as the award vesting
//!   specification gives it: one unvested balance, `ceil(U / 91)` released
//!   a day (all of it at one coin or less), forfeits to a pool that returns
//!   at the same pace;
//! - `linear`: 7.4 under `vestRule` 2, rule version 3's linear vesting
//!   (D181): each amount released in equal parts over `vestDivisor` days,
//!   kept as a bucket's or the forfeit pool's list of entries, one a day;
//! - `settle`: the in-memory settle the ledger vectors' format and their
//!   replayers run, in one step or in chunks across blocks. It gives
//!   `daily`'s numbers, which execution uses, for a day with no fold, one
//!   vesting rule set and nothing credited between chunks
//!   (`tests/settle_parity.rs`, which says where they differ);
//! - `switch`: P61 3.6, the switch to $6529: the switch step's bounds and
//!   price, and the deletion's cursor, unit by unit, within a block's
//!   budget;
//! - `arith`: `mul_div` with a 256-bit intermediate.
//!
//! Nothing is burned and nothing rounds away: every function returns what
//! it couldn't hand out, so the conservation sum (every balance of every
//! holder kind, the pools included) equals what was issued. Integer
//! arithmetic only, no I/O and no dependencies, so the executor calling it
//! builds for a zkVM unchanged.
//!
//! CHAIN-SPEC 1.13 and sections 6 and 7 are P61, 7.2's
//! u rule draft A's; their
//! vectors replay in `tests/spec_fees.rs` and `tests/spec_settle.rs`, and
//! in `reference/ledger.py`.

pub mod arith;
pub mod awards;
pub mod daily;
pub mod delivery;
pub mod fees;
pub mod linear;
pub mod settle;
pub mod switch;
pub mod vesting;

/// The cap on each asset's issued total, its Asset record's `cap`: 21e27
/// base units for $fake6529 and for $6529 alike (P61 1.6, 3.6). The
/// issuance a day settles is cut by the currency's own `issued`.
pub const SUPPLY_CAP: u128 = 21_000_000_000_000_000_000_000_000_000;

/// Why a money rule could not run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A sum past u128. No amount within the supply cap gets there: a
    /// system fault, and the node halts.
    Overflow,
    /// Accounts, voters or resources not strictly ascending by key (a
    /// duplicate included).
    NotAscending,
    /// The listed weights add up to more than the total weight.
    WeightsAboveTotal,
    /// A settle lists a key with no proposer or voter weight.
    NothingToSettle,
    /// A usage or a header entry names a resource the rule set doesn't
    /// price.
    UnknownResource(u8),
    /// A resource of the rule set has no entry where every resource needs
    /// one: in a block's header field 13, or in the base fees given for a
    /// block.
    MissingResource(u8),
    /// A block used more of a resource than its maximum.
    OverMaximum(u8),
    /// A block zero slots after its parent.
    ZeroSlots,
    /// `Fee::charge` for a transaction whose base fees at the work used
    /// come to more than its `maxFee`. `Fee::cover`'s check 2 refuses any
    /// transaction whose `worst` does, so step 9 admits none that gets
    /// this; for every other, the charge stays within `reserve`.
    OverMaxFee,
    /// A base fee above the supply cap, where every base fee stops (6.2).
    BaseFeeAboveCap(u8),
    /// A charge's `ruUsed` of 0 or above the transaction's `maxWork`
    /// (5.4: at least 1, at most `maxWork`).
    RuUsed,
    /// A rule set's fee resources break P61 §3.2's rules; the reason names
    /// the rule.
    InvalidRules(&'static str),
    /// Bytes that don't decode exactly.
    BadEncoding,
    /// A block includes a vote for a slot outside the vote window.
    VoteOutsideWindow,
    /// A block includes one key's vote for a slot twice.
    VoteTwice,
    /// A block includes a vote for slot 0, the anchor's, which no
    /// committee holds (7.3, 0x0414 VOTE_SLOT_ZERO).
    VoteSlotZero,
    /// A slot's committee weight `W_s` past a uint64, the roster's `W`
    /// (7.2, 8.1), which section 8 never gives.
    SlotWeight,
    /// A block includes a vote for a day whose settle is under way or has
    /// finished (7.3, 0x0413 VOTE_DAY_CLOSED).
    VoteDayClosed,
    /// A block's slot is not after the slots it follows.
    SlotOrder,
    /// FEE_POOL holds less than the live FeeShares owe: a state no rule
    /// makes.
    PoolShort,
    /// A proposer share above 10,000 basis points.
    InvalidShare,
    /// A settle's key names a bucket that is not its own key bucket dated to
    /// the day: one the settle doesn't list, an own bucket, another key's,
    /// or one that folds.
    UnknownBucket,
    /// A record that breaks its own invariant, such as a FeeShare that paid
    /// more than its amount.
    InvalidRecord,
    /// Two of a settle's buckets of one account carry different incident
    /// steps. An incident is its account's (P61, owner decision 13).
    IncidentMismatch,
    /// A chunk of the settle under way with no bucket.
    EmptyChunk,
    /// The forfeit pool doesn't hold a chunk's shares of `Q`, or its
    /// issuance would pass the supply cap: never so for a settle that
    /// became due by the rules.
    ChunkUnbacked,
    /// The caller found balances for a different number of buckets than
    /// the chunk settles. Only the count is checked: the balances are the
    /// caller's, in `SettleRun::next`'s order.
    ChunkMismatch,
    /// A day before `issuanceStartDay`, which has no issuance (7.1).
    BeforeIssuance,
    /// A settle starts while another is under way.
    SettleUnderWay,
    /// A settle's buckets are not its walk (7.5): an account's buckets
    /// apart, its own bucket not last or missing, or a bucket twice.
    WalkOrder,
    /// A settle's fold whose destination the walk does not reach after
    /// it, or an own bucket's fold that is not into the own bucket of the
    /// account its payout reaches, or is missing (7.5).
    FoldTarget,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Overflow => f.write_str("arithmetic past u128"),
            Error::NotAscending => f.write_str("keys not strictly ascending"),
            Error::WeightsAboveTotal => f.write_str("weights above the total weight"),
            Error::NothingToSettle => f.write_str("an account with nothing to settle"),
            Error::UnknownResource(r) => write!(f, "resource {r} is not in the rule set"),
            Error::MissingResource(r) => write!(f, "no field-13 entry for resource {r}"),
            Error::OverMaximum(r) => write!(f, "resource {r} over its block maximum"),
            Error::ZeroSlots => f.write_str("a block zero slots after its parent"),
            Error::OverMaxFee => f.write_str("base fees above maxFee"),
            Error::BaseFeeAboveCap(r) => write!(f, "resource {r}'s base fee above the supply cap"),
            Error::RuUsed => f.write_str("ruUsed of 0 or above maxWork"),
            Error::InvalidRules(why) => write!(f, "fee resources invalid: {why}"),
            Error::BadEncoding => f.write_str("bytes that don't decode exactly"),
            Error::VoteOutsideWindow => f.write_str("a vote outside its inclusion window"),
            Error::VoteTwice => f.write_str("a key's vote for a slot twice"),
            Error::VoteSlotZero => f.write_str("a vote for slot 0, which no committee holds"),
            Error::SlotWeight => f.write_str("a slot's committee weight past a uint64"),
            Error::VoteDayClosed => f.write_str("a vote for a day whose settle has started"),
            Error::SlotOrder => f.write_str("a slot not after the slots before it"),
            Error::PoolShort => f.write_str("FEE_POOL below what its shares owe"),
            Error::InvalidShare => f.write_str("a proposer share above 10,000 basis points"),
            Error::UnknownBucket => f.write_str("a key in a bucket the settle doesn't list"),
            Error::InvalidRecord => f.write_str("a record that breaks its own invariant"),
            Error::IncidentMismatch => f.write_str("buckets of one account with different incident steps"),
            Error::EmptyChunk => f.write_str("a chunk of the settle with no bucket"),
            Error::ChunkUnbacked => f.write_str("a chunk the forfeit pool or the supply cap can't back"),
            Error::ChunkMismatch => f.write_str("a chunk's balances that don't match its buckets"),
            Error::BeforeIssuance => f.write_str("a day before issuanceStartDay"),
            Error::SettleUnderWay => f.write_str("a settle under way"),
            Error::WalkOrder => f.write_str("a settle's buckets that are not its walk"),
            Error::FoldTarget => f.write_str("a settle's fold to a bucket its walk does not reach after it"),
        }
    }
}

impl std::error::Error for Error {}
