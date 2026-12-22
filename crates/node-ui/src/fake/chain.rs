//! The fake node's 6529 chain: one consistent, made-up story for each
//! chain flag, served through node-api's [`ChainApi`], so the page's
//! Awards, Send and chain authorization screens can be drawn and tested
//! against the shapes the real routes serve (node-api `chain`).
//!
//! The story's days follow the fake's own day; the $6529 switch stays on
//! day 20,819, 1 January 2027, unless a story has already passed it. Its
//! drafts carry real EIP-712 typed data: a transfer's `tx_id` is the
//! digest its wallet signs, computed here with `keys::eip712`, so the page's
//! own checks (assets/chain.js) pass or fail exactly as with a real node.
//! A draft's times come from the computer's clock, as the page checks them
//! against its own; everything else is fixed, so two renders of a story
//! are the same.

use keys::eip712::{self, Domain, StructType};
use keys::{keccak256, Address, B32};
use node_api::chain::{
    AccountKind, Amount, AsOf, AuthorizationDraft, AuthorizationDraftRequest, AuthorizationState,
    AuthorizationSubmitted, AuthorizationView, AwardDay, AwardDays, AwardKey, AwardParts, AwardsView, BaseFee,
    BlockPoint, CatchUp, ChainApi, ChainApiError, ChainDays, ChainKey, ChainMe, ChainMeKey, ChainReason, ChainState,
    ChainView, Currency, Direction, DraftFee, DraftKey, Fees, FinalPoint, KeyStatus, NamedSeat, NetworkBlocks,
    NetworkDay, NetworkDays, NextPayout, OtherWallet, OwnTurn, Projection, Refusal, ResourceKind, Role, RosterRun,
    SafePoint, SeatedKey, SignedDraft, Submitted, Switch, Today, Totals, Transfer, TransferDraft, TransferDraftRequest,
    TransferList, TransferState, TurnOutcome, TxList, VestRules, WalletTdh,
};
use node_api::NetworkParams;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Mutex;

use super::{ACCOUNT, HOLDER_TDH, OTHER_PUBKEY, PUBKEY, WALLETS, WRONG_WALLET};

mod days;
mod eth_prove;
mod explorer;
mod network;

pub use days::TdhStory;

const DAY_MS: u64 = 86_400_000;
/// One whole unit of the currency, in base units.
const E: u128 = 1_000_000_000_000_000_000;
/// The switch to $6529: Fri 1 Jan 2027 (P61 3.6).
pub const SWITCH_DAY: u32 = 20_819;
/// The vesting rule (P61 7.4): 1/91 a day, rounded up; whole at or below 1.
const VEST_DIVISOR: u128 = 91;
/// Rule version 3's (vestRule 2): each award in equal parts over 90 days.
const LINEAR_DIVISOR: u128 = 90;
/// The days the node's schedule of what is vesting covers at most.
const PROJECTION_DAYS: u32 = 182;
/// The fee floors and a transfer's figures at them (API-SAMPLES 1).
const BYTE_FEE: u128 = 160_000_000_000_000;
const RU_FEE: u128 = 1_600_000_000_000;
/// The work a transfer's draft may claim, and its size as signed.
const TRANSFER_MAX_WORK: u64 = 185_300;
const TRANSFER_BYTES: u128 = 342;
/// The worst a transfer can cost at the current base fees: all of its work
/// and its bytes (P61 6.3 `worst`).
const TRANSFER_WORST: u128 = TRANSFER_MAX_WORK as u128 * RU_FEE + TRANSFER_BYTES * BYTE_FEE;
/// What a transfer is expected to cost at the floors: between two addresses
/// both used before, 145,300 RU (P61 1.3: 0.2872; the worst, at
/// all of its maxWork, 0.3512), as the node's samples give it.
const TRANSFER_ESTIMATE: u128 = 287_200_000_000_000_000;
/// The most a transfer can cost, its drafts' maxFee: node-api's one rule,
/// 2.25 times the worst at the current base fees, which covers six full
/// blocks in a row of the largest rise, 1/8 each, before it goes in.
fn transfer_most() -> u128 {
    node_api::chain::transfer_most(Amount(TRANSFER_WORST)).0
}
// The estimate is never above the worst.
const _: () = assert!(TRANSFER_WORST >= TRANSFER_ESTIMATE);
/// The sentence the wallet shows for a chain authorization (P61 8.1).
pub const AUTH_PURPOSE: &str =
    "These keys may sign blocks and block votes for this account on the 6529 Network. They cannot move NFTs or funds.";

/// Addresses the stories send to and receive from (visibly synthetic).
pub const PAID: &str = "0x91c2000000000000000000000000000000004b2e";
pub const PAID_TOO: &str = "0x5be0000000000000000000000000000000007c30";
pub const FRIEND: &str = "0x3d700000000000000000000000000000000011af";
/// The root of the block that lost slot `slot` to the fake chain's own,
/// held off the chain (every 720th slot from slot 365).
pub fn fork_root_of(slot: u64) -> String {
    explorer::fork_root(slot)
}

/// The fake network's account `n`, 1 to 8 (`n` 3 has a fault on record).
pub fn network_account(n: u8) -> String {
    network::address(n)
}

/// The fake chain's holder `n`, 1 to 3, who sends and receives but doesn't
/// validate.
pub fn holder_account(n: u8) -> String {
    explorer::holder(n)
}

/// A contract: it has never signed on the chain.
pub const CONTRACT: &str = "0x5afe00000000000000000000000000000000c0de";

/// Which chain story the fake tells (`SCENARIO+awards` and the others in
/// fake_node).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainStory {
    /// Live, 20 days in, on $fake6529; a home over Tor, which makes blocks
    /// in its turns and votes as any validator does (`+awards`; rc.16 and
    /// rc.17 said a home over Tor only voted, wrongly).
    Live,
    /// The same, for the shots and tests that name its blocks
    /// (`+awardsblocks`).
    LiveBlocks,
    /// Live, with no other validator connected (`+awardsalone`).
    Alone,
    /// 40 days after the switch, on $6529, making blocks (`+awards6529`).
    After6529,
    /// The chain's first day: authorized, nothing settled yet
    /// (`+awardsfirst`).
    FirstDay,
    /// Four days before the chain starts, this wallet not yet authorized
    /// (`+awardssoon`).
    BeforeStart,
    /// Fetching blocks it lacks (`+awardscatch`).
    CatchingUp,
    /// This release can't follow the blocks (`+awardsstopped`).
    Stopped,
    /// The engine is turned off in config.toml (`+awardsoff`).
    Off,
    /// Off the roster: its keys left, and the best-effort walk pays its
    /// days about weekly; the next payout is the walk's estimate (P61 7.4,
    /// vector `offRosterLog`'s Z5) (`+awardsaway`).
    OffRoster,
    /// Back on the roster mid-week: its pending days are paid at its next
    /// settle (vector `offRosterLog`'s Z3) (`+awardsback`).
    Rejoined,
    /// The morning after: that settle paid the pending week together
    /// (`+awardspaid`).
    RejoinedPaid,
    /// Two days before the chain starts, its genesis cut ahead: a holder
    /// who signs before it is collected for the first roster
    /// (`+awardsgenesis`).
    Genesis,
    /// No chain announced: no network ID and no first day, so nothing to
    /// sign for yet (`+awardsnogenesis`).
    NoGenesis,
    /// The chain announced, its first roster's cut ahead, its first day
    /// not set yet (`+awardsannounced`).
    Announced,
    /// The live chain with sending closed on every validator, as rc.16 may
    /// ship: no transfers, so no fees earned either (`+awardsnosends`).
    NoSends,
    /// The chain's engine stopped after an error: `off` with reason error,
    /// and every read route answers 503, since there is no read to give
    /// (`+awardsofferror`).
    OffError,
    /// Live, 20 days in, on $fake6529, under rule version 3 from 10 days
    /// ago: each award released in equal parts over 90 days, what was
    /// vesting before then as one amount the day before (P61 7.4, vestRule
    /// 2, D181), and the node's schedule of it (`+awardslinear`).
    Linear,
}

impl ChainStory {
    /// Every story, in fake_node's order.
    pub const ALL: [ChainStory; 18] = [
        ChainStory::Live,
        ChainStory::LiveBlocks,
        ChainStory::Alone,
        ChainStory::After6529,
        ChainStory::FirstDay,
        ChainStory::BeforeStart,
        ChainStory::CatchingUp,
        ChainStory::Stopped,
        ChainStory::Off,
        ChainStory::OffRoster,
        ChainStory::Rejoined,
        ChainStory::RejoinedPaid,
        ChainStory::Genesis,
        ChainStory::NoGenesis,
        ChainStory::Announced,
        ChainStory::NoSends,
        ChainStory::OffError,
        ChainStory::Linear,
    ];

    /// Its flag in fake_node's arguments.
    pub fn name(self) -> &'static str {
        match self {
            ChainStory::Live => "awards",
            ChainStory::LiveBlocks => "awardsblocks",
            ChainStory::Alone => "awardsalone",
            ChainStory::After6529 => "awards6529",
            ChainStory::FirstDay => "awardsfirst",
            ChainStory::BeforeStart => "awardssoon",
            ChainStory::CatchingUp => "awardscatch",
            ChainStory::Stopped => "awardsstopped",
            ChainStory::Off => "awardsoff",
            ChainStory::OffRoster => "awardsaway",
            ChainStory::Rejoined => "awardsback",
            ChainStory::RejoinedPaid => "awardspaid",
            ChainStory::Genesis => "awardsgenesis",
            ChainStory::NoGenesis => "awardsnogenesis",
            ChainStory::Announced => "awardsannounced",
            ChainStory::NoSends => "awardsnosends",
            ChainStory::OffError => "awardsofferror",
            ChainStory::Linear => "awardslinear",
        }
    }

    /// The story a flag names.
    pub fn parse(flag: &str) -> Option<ChainStory> {
        ChainStory::ALL.iter().copied().find(|s| s.name() == flag)
    }
}

/// The fake node's chain.
#[derive(Debug)]
pub struct FakeChain {
    story: ChainStory,
    /// The fake's day and moment (ms), which the story's days follow.
    today: u32,
    now: u64,
    /// This computer's name, as the page names it.
    device: String,
    /// A draft's clock: the computer's own, or a fixed one for tests.
    wall: Option<u64>,
    network: NetworkParams,
    /// The TDH days on the chain (`+tdh...`); none: agreed as before that
    /// rule version.
    tdh: Option<TdhStory>,
    state: Mutex<Writes>,
}

/// What the holder did on the fake: drafts made and transfers sent.
#[derive(Debug, Default)]
struct Writes {
    nonce: u64,
    drafts: BTreeMap<String, Drafted>,
    sent: Vec<(Transfer, u64)>,
    auth_drafts: BTreeMap<String, String>,
    /// Each wallet's signed authorization, by the time it was signed.
    auth_signed: BTreeMap<String, u64>,
}

#[derive(Debug, Clone)]
struct Drafted {
    tx_id: String,
    to: String,
    amount: u128,
    used: bool,
}

/// One account's ledger of settled days, as a node keeps it.
struct Ledger {
    /// Newest first.
    days: Vec<AwardDay>,
    vesting: u128,
    released: u128,
    earned: u128,
    fees: u128,
    /// Under rule version 3's vesting, its entries after the last day.
    linear: Option<Linear>,
}

/// Rule version 3's vesting in the fake (P61 7.4, vestRule 2, D181): from
/// day A an amount x entering on day N releases floor(x / 90) on each day
/// after N and all it has left on N + 90. What was vesting before A enters
/// as one amount on A - 1. Each entry is (day, part, left).
#[derive(Clone, Debug)]
struct Linear {
    from_day: u32,
    entries: Vec<(u32, u128, u128)>,
}

impl Linear {
    fn from(day: u32) -> Linear {
        Linear { from_day: day, entries: Vec::new() }
    }

    /// Day `day`'s release of `u`, what is vesting: rule version 1's share
    /// before A; from A, what the entries release, what they don't hold
    /// entering first as one amount on the day before.
    fn release(&mut self, day: u32, u: u128) -> u128 {
        if day < self.from_day {
            return release(u);
        }
        let held: u128 = self.entries.iter().map(|e| e.2).sum();
        let extra = u.saturating_sub(held);
        if extra > 0 {
            let i = self.entries.partition_point(|e| e.0 < day - 1);
            self.entries.insert(i, (day - 1, extra / LINEAR_DIVISOR, extra));
        }
        let mut r = 0;
        for e in &mut self.entries {
            let x = if day >= e.0 + LINEAR_DIVISOR as u32 {
                e.2
            } else if day > e.0 {
                e.1.min(e.2)
            } else {
                0
            };
            e.2 -= x;
            r += x;
        }
        self.entries.retain(|e| e.2 > 0);
        r
    }

    /// Day `day`'s award, after its release: from A an entry of its own;
    /// before A it joins what is vesting, which enters at A.
    fn award(&mut self, day: u32, x: u128) {
        if x > 0 && day >= self.from_day {
            self.entries.push((day, x / LINEAR_DIVISOR, x));
        }
    }

    /// The node's schedule of what is vesting, `u`, from day `from` to
    /// `through`, as chain-api gives it: what is released by each day,
    /// cumulative, to the last release.
    fn projection(&self, u: u128, from: u32, through: u32) -> Vec<Amount> {
        let (mut l, mut u, mut sum, mut out) = (self.clone(), u, 0, Vec::new());
        for day in from..=through {
            if u == 0 {
                break;
            }
            let r = l.release(day, u);
            u -= r;
            sum += r;
            out.push(Amount(sum));
        }
        out
    }
}

/// The live chain's network, as a node on it answers: its genesis's
/// NETWORK_ID, 6529-chain-1's (chain_tx::ids::NETWORK_ID_CHAIN_1), which
/// `/chain`, the transfer drafts and the authorization drafts name, and
/// the 6529-validator family's registryDomain, which the grants bind.
fn live_chain() -> NetworkParams {
    NetworkParams {
        chain_id: chain_tx::ids::CHAIN_ID_CHAIN_1.to_string(),
        network_id: chain_tx::ids::NETWORK_ID_CHAIN_1,
        ..NetworkParams::mainnet_2()
    }
}

impl FakeChain {
    /// The story on the fake's `today` at `now_ms`, on this computer named
    /// `device`, on the main network's chain.
    pub fn new(story: ChainStory, today: u32, now_ms: u64, device: &str) -> Self {
        FakeChain {
            story,
            today,
            now: now_ms,
            device: device.to_string(),
            wall: None,
            network: live_chain(),
            tdh: None,
            state: Mutex::new(Writes { nonce: 4, ..Writes::default() }),
        }
    }

    /// How long after the next day's 00:00 UTC a day's settle starts at
    /// the earliest: 00:04 by 7.5's window alone; with the chain agreeing
    /// TDH days (a TDH story's rule version 5), the block after the next
    /// TDH day's apply, at 00:15 at the earliest, plus a 30-second slot.
    fn settle_after_ms(&self) -> u64 {
        if self.tdh.is_some_and(TdhStory::active) {
            930_000
        } else {
            240_000
        }
    }

    /// The TDH days on the chain in `story` (`+tdhfinal` and the others).
    pub fn with_tdh(mut self, story: TdhStory) -> Self {
        self.tdh = Some(story);
        self
    }

    /// The same, on a test network: its own NETWORK_ID.
    pub fn on_test_network(mut self) -> Self {
        if let Ok(n) = NetworkParams::devnet("fake") {
            self.network = n;
        }
        self
    }

    /// Drafts timed by a fixed clock (ms), for tests that compare output.
    pub fn with_wall_clock(mut self, ms: u64) -> Self {
        self.wall = Some(ms);
        self
    }

    fn wall(&self) -> u64 {
        self.wall.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(self.now)
        })
    }

    fn state(&self) -> ChainState {
        match self.story {
            ChainStory::Live
            | ChainStory::LiveBlocks
            | ChainStory::After6529
            | ChainStory::FirstDay
            | ChainStory::OffRoster
            | ChainStory::Rejoined
            | ChainStory::RejoinedPaid
            | ChainStory::NoSends
            | ChainStory::Linear => ChainState::Live,
            ChainStory::Alone => ChainState::NoPeers,
            ChainStory::BeforeStart | ChainStory::Genesis | ChainStory::NoGenesis | ChainStory::Announced => {
                ChainState::BeforeStart
            }
            ChainStory::CatchingUp => ChainState::CatchingUp,
            ChainStory::Stopped => ChainState::Stopped,
            ChainStory::Off | ChainStory::OffError => ChainState::Off,
        }
    }

    /// The chain's first day.
    fn start_day(&self) -> u32 {
        match self.story {
            ChainStory::FirstDay => self.today,
            ChainStory::BeforeStart => self.today + 4,
            ChainStory::Genesis => self.today + 2,
            // no first day yet: a day for the fake's own sums, never served
            ChainStory::NoGenesis | ChainStory::Announced => self.today + 4,
            // the same chain as the others' stories, 42 days before the switch
            ChainStory::After6529 => self.switch_day().saturating_sub(42),
            // the morning after Rejoined: the same chain, a day on
            ChainStory::RejoinedPaid => self.today.saturating_sub(21),
            _ => self.today.saturating_sub(20),
        }
    }

    /// Before the chain's first block, in every story that has one.
    fn before_start(&self) -> bool {
        matches!(
            self.story,
            ChainStory::BeforeStart | ChainStory::Genesis | ChainStory::NoGenesis | ChainStory::Announced
        )
    }

    /// No first day served: no genesis, or announced before entry 0.
    fn no_start(&self) -> bool {
        matches!(self.story, ChainStory::NoGenesis | ChainStory::Announced)
    }

    /// The genesis cut (ms): at 22:00 UTC the day before the start, in the
    /// story that has one; null in the others, which have none (holders
    /// join by AUTH after genesis).
    fn cut_time(&self) -> Option<u64> {
        match self.story {
            ChainStory::Genesis => Some(u64::from(self.start_day()) * DAY_MS - 2 * 3_600_000),
            // announced: the cut set two days ahead, the first day not yet
            ChainStory::Announced => Some(self.now + 2 * DAY_MS),
            _ => None,
        }
    }

    /// The switch's day: 1 January 2027, or 40 days before today in the
    /// story that has passed it.
    fn switch_day(&self) -> u32 {
        if self.story == ChainStory::After6529 {
            self.today.saturating_sub(40)
        } else {
            SWITCH_DAY
        }
    }

    fn switched(&self) -> bool {
        self.story == ChainStory::After6529
    }

    fn currency(&self) -> Currency {
        if self.switched() {
            Currency { symbol: "$6529".into(), asset_id: asset("$6529"), decimals: 18, test: false }
        } else {
            Currency { symbol: "$fake6529".into(), asset_id: asset("$fake6529"), decimals: 18, test: true }
        }
    }

    /// Whether the chain runs here with a key, so the validator makes blocks
    /// in its turns: at home over Tor too, as a node answers since rc.18.
    fn proposes(&self) -> bool {
        !matches!(self.story, ChainStory::Off | ChainStory::OffError | ChainStory::NoGenesis)
    }

    /// Day A: rule version 3, and vestRule 2 with it, in the story that has
    /// it, 10 days into the chain.
    fn linear_from(&self) -> Option<u32> {
        (self.story == ChainStory::Linear).then(|| self.start_day() + 10)
    }

    /// This computer's proposer turns in the head's epoch and the two
    /// before (GET /chain `own_turns`), in the stories that make blocks:
    /// the slots the fake chain gives this account's keys (network.rs, as
    /// the blocks table lists them), made an epoch after their slot,
    /// checked within it, to come after the head: at home over Tor too.
    /// None where the chain doesn't run here, before the start, or off the
    /// roster.
    fn own_turns(&self, head: Option<&BlockPoint>) -> Vec<OwnTurn> {
        let Some(b) = head.filter(|_| self.proposes() && self.state() == ChainState::Live) else {
            return Vec::new();
        };
        let (slot, epoch) = (b.slot, b.slot / 8);
        let key = Some(PUBKEY[2..10].to_string());
        (epoch.saturating_sub(2) * 8..(epoch + 1) * 8)
            .filter(|s| self.ours(*s))
            .map(|s| {
                let outcome = if s > slot {
                    TurnOutcome::ToCome
                } else if s + 8 > slot {
                    TurnOutcome::Checking
                } else {
                    TurnOutcome::Made
                };
                let block = (outcome != TurnOutcome::ToCome).then(|| explorer::block_root(s)[2..10].to_string());
                OwnTurn { slot: s, epoch: s / 8, key: key.clone(), outcome, block, why: None, reason: None, at: None }
            })
            .collect()
    }

    /// The head: the chain's last block at the fake's moment, the slot's
    /// own or, in an empty slot, the one before it.
    fn head(&self) -> Option<BlockPoint> {
        let start = u64::from(self.start_day()) * DAY_MS;
        if self.before_start() || self.now <= start {
            return None;
        }
        let mut slot = (self.now - start) / 30_000;
        if slot > 0 && slot.is_multiple_of(network::EMPTY_EVERY) {
            slot -= 1;
        }
        let height = Self::height_of(slot);
        Some(BlockPoint { height, slot, time: start + slot * 30_000, root: explorer::block_root(slot) })
    }

    // ------------------------------------------------------------ the ledger
    fn ledger(&self) -> Ledger {
        match self.story {
            ChainStory::FirstDay
            | ChainStory::BeforeStart
            | ChainStory::Genesis
            | ChainStory::NoGenesis
            | ChainStory::Announced => {
                Ledger { days: vec![], vesting: 0, released: 0, earned: 0, fees: 0, linear: None }
            }
            ChainStory::After6529 => {
                let first = self.switch_day();
                let mut l = ledger(first, self.today - first, 27_000, 11, "$6529");
                // the $fake6529 days the node's ledger keeps, read-only
                let fake = ledger(first - 3, 3, 13_500, 7, "$fake6529");
                l.days.extend(fake.days);
                l
            }
            ChainStory::OffRoster | ChainStory::Rejoined | ChainStory::RejoinedPaid => {
                // On the roster, paid each morning: earning until its keys'
                // last vote, then nothing through the 7 days of its lease.
                // From the day it left, its days wait for the next payout,
                // unsettled and so not listed (P61 7.4: a listed day is paid
                // in the step that settles it).
                let first = self.start_day() + 1;
                let voted = self.last_vote_day();
                let mut l = ledger(first, voted + 1 - first, 13_500, 7, "$fake6529");
                let mut u = l.vesting;
                let mut lease = vec![];
                for day in voted + 1..self.left_day() {
                    let r = release(u);
                    u -= r;
                    l.released += r;
                    lease.push(AwardDay {
                        day,
                        date: date_of(day),
                        currency: "$fake6529".into(),
                        award: AwardParts { total: Amount(0), blocks_part: Amount(0), votes_part: Amount(0) },
                        blocks: Some(0),
                        released: Amount(r),
                        fees: Amount(0),
                        forfeited: Amount(0),
                        credit_fees: Amount(0),
                        vesting_after: Amount(u),
                        settled_height: 2_880 * u64::from(day - first + 1),
                        final_: true,
                        paid_day: Some(day + 1),
                        off_ms: Some(0),
                    });
                }
                // The morning after the rejoin, its first settle back on the
                // roster paid those days together: nothing earned off the
                // roster, then the rejoin day's votes.
                if self.story == ChainStory::RejoinedPaid {
                    for day in self.left_day()..self.today {
                        let r = release(u);
                        u -= r;
                        l.released += r;
                        let award = if day + 1 == self.today { 1_341_855 * E / 100 } else { 0 };
                        u += award;
                        l.earned += award;
                        lease.push(AwardDay {
                            day,
                            date: date_of(day),
                            currency: "$fake6529".into(),
                            award: AwardParts {
                                total: Amount(award),
                                blocks_part: Amount(0),
                                votes_part: Amount(award),
                            },
                            blocks: Some(0),
                            released: Amount(r),
                            fees: Amount(0),
                            forfeited: Amount(0),
                            credit_fees: Amount(0),
                            vesting_after: Amount(u),
                            settled_height: 2_880 * u64::from(self.today - first),
                            final_: true,
                            paid_day: Some(self.today),
                            off_ms: Some(0),
                        });
                    }
                }
                lease.reverse();
                lease.extend(l.days);
                l.days = lease;
                l.vesting = u;
                l
            }
            // no transfers anywhere: no transfer fees to earn
            ChainStory::NoSends => {
                let first = self.start_day() + 1;
                let mut l = ledger(first, self.today - first, 13_500, 7, "$fake6529");
                for d in &mut l.days {
                    d.fees = Amount(0);
                }
                l.fees = 0;
                l
            }
            ChainStory::Linear => {
                let first = self.start_day() + 1;
                let linear = self.linear_from().map(Linear::from);
                ledger_vested(first, self.today - first, 13_500, 7, "$fake6529", linear)
            }
            _ => {
                let first = self.start_day() + 1;
                ledger(first, self.today - first, 13_500, 7, "$fake6529")
            }
        }
    }

    /// The day the account left the roster in the payout stories: the
    /// first day of the next payout's span (vector offRosterLog's Z5, Z3).
    fn left_day(&self) -> u32 {
        if self.story == ChainStory::RejoinedPaid {
            self.today - 7
        } else {
            self.today - 6
        }
    }

    /// Its keys' last counted vote: the lease, 7 days, ended at the fix
    /// that left it off (P61 3.2 `leaseMs`, 8.1).
    fn last_vote_day(&self) -> u32 {
        self.left_day() - 8
    }

    /// The account's run on the roster (GET /awards `roster`).
    fn roster(&self) -> RosterRun {
        match self.story {
            ChainStory::OffRoster => RosterRun {
                on: false,
                since_day: None,
                last_vote_day: Some(self.last_vote_day()),
                left_day: Some(self.left_day()),
                // the next release's rejoin by its own key; none here
                rejoined_day: None,
                voted_since_joined: None,
                listed: None,
            },
            // back today: earning from today, its pending week paid tomorrow
            ChainStory::Rejoined => RosterRun {
                on: true,
                since_day: Some(self.today),
                last_vote_day: Some(self.today),
                left_day: None,
                rejoined_day: None,
                voted_since_joined: None,
                listed: None,
            },
            ChainStory::RejoinedPaid => RosterRun {
                on: true,
                since_day: Some(self.today - 1),
                last_vote_day: Some(self.today),
                left_day: None,
                rejoined_day: None,
                voted_since_joined: None,
                listed: None,
            },
            ChainStory::BeforeStart
            | ChainStory::FirstDay
            | ChainStory::Genesis
            | ChainStory::NoGenesis
            | ChainStory::Announced => RosterRun {
                on: false,
                since_day: None,
                last_vote_day: None,
                left_day: None,
                rejoined_day: None,
                voted_since_joined: None,
                listed: None,
            },
            _ => RosterRun {
                on: true,
                since_day: Some(self.start_day() + 1),
                last_vote_day: Some(self.today),
                left_day: None,
                rejoined_day: None,
                voted_since_joined: None,
                listed: None,
            },
        }
    }

    /// The next payout (P61 7.4's settle.next_payout): on the roster, the
    /// next morning's, holding today's release; off the roster and just
    /// back on it, the walk's or the rejoin's, holding the week's pending
    /// days, `expected` only off the roster.
    fn next_payout(&self, l: &Ledger) -> Option<NextPayout> {
        let pending = matches!(self.story, ChainStory::OffRoster | ChainStory::Rejoined);
        let first = if pending { self.left_day() } else { self.today };
        let (mut u, mut linear) = (l.vesting, l.linear.clone());
        let mut amount = 0;
        for day in first..=self.today {
            let r = linear.as_mut().map_or_else(|| release(u), |x| x.release(day, u));
            u -= r;
            amount += r;
        }
        (amount > 0).then(|| NextPayout {
            day: self.today + 1,
            date: date_of(self.today + 1),
            time: u64::from(self.today + 1) * DAY_MS + self.settle_after_ms(),
            amount: Amount(amount),
            first_day: first,
            last_day: self.today,
            expected: self.story == ChainStory::OffRoster,
        })
    }

    /// Under rule version 3's vesting, the node's schedule of what is
    /// vesting (GET /awards `projection`): from today to the last release,
    /// at most 182 days, and for the test currency to the last release
    /// paid before the switch.
    fn projection(&self, l: &Ledger) -> Option<Projection> {
        let linear = l.linear.as_ref()?;
        let mut through = self.today + PROJECTION_DAYS - 1;
        if self.currency().test {
            through = through.min(self.switch_day().saturating_sub(2));
        }
        Some(Projection { from_day: self.today, released: linear.projection(l.vesting, self.today, through) })
    }

    // ------------------------------------------------------------ transfers
    /// The story's transfers, newest first, as the account's list holds
    /// them.
    fn story_transfers(&self) -> Vec<Transfer> {
        if !matches!(self.story, ChainStory::Live | ChainStory::LiveBlocks | ChainStory::Alone | ChainStory::After6529)
        {
            return vec![];
        }
        let at = |back_days: u32, h: u64, m: u64| u64::from(self.today - back_days) * DAY_MS + (h * 60 + m) * 60_000;
        // each in the chain's block at its time, final 17 slots later
        let done = |id: &str, dir, to: &str, whole: u128, fee: Option<u128>, time: u64| {
            let (height, time) = self.block_at_ms(time);
            Transfer {
                id: label(id),
                dir,
                counterparty: to.into(),
                amount: Amount(whole * E),
                fee: fee.map(Amount),
                max_fee: Amount(transfer_most()),
                state: TransferState::Final,
                height: Some(height),
                time,
                final_time: Some(time + explorer::FINAL_AFTER_MS),
                final_eta: None,
                safe: true,
                error: None,
                result_recorded: true,
                held: None,
                held_unknown: false,
                fee_paid_by: None,
                batch_of: None,
            }
        };
        if self.story == ChainStory::After6529 {
            return vec![done("sent", Direction::Out, PAID, 12_000, Some(fee(2203)), at(9, 18, 5))];
        }
        vec![
            done("sent", Direction::Out, PAID, 5_000, Some(fee(2201)), at(2, 16, 20)),
            done("received", Direction::In, FRIEND, 500, None, at(5, 9, 12)),
            done("older", Direction::Out, PAID_TOO, 1_000, Some(fee(2198)), at(7, 21, 47)),
        ]
    }

    /// The holder's latest send, 10,000 to [`PAID`], as each state shows
    /// it, for the Send screens: one transfer can be in one state at a
    /// time, so these answer `GET /transfers/{id}` beside the list without
    /// being in it, and the balances don't count them. Only on a running
    /// chain's stories.
    pub fn send_examples(&self) -> Vec<Transfer> {
        if !matches!(self.story, ChainStory::Live | ChainStory::LiveBlocks | ChainStory::Alone | ChainStory::After6529)
        {
            return vec![];
        }
        let height = self.head().map_or(0, |b| b.height);
        let one = |state: TransferState| Transfer {
            id: label(&format!("latest send, {state:?}")),
            dir: Direction::Out,
            counterparty: PAID.into(),
            amount: Amount(10_000 * E),
            fee: None,
            max_fee: Amount(transfer_most()),
            state,
            height: None,
            time: self.now - 60_000,
            final_time: None,
            final_eta: None,
            safe: matches!(state, TransferState::Final),
            error: None,
            result_recorded: true,
            held: None,
            held_unknown: false,
            fee_paid_by: None,
            batch_of: None,
        };
        let mut waiting = one(TransferState::WaitingForBlock);
        waiting.time = self.now - 20_000;
        let mut in_block = one(TransferState::InBlock);
        in_block.height = Some(height.saturating_sub(2));
        in_block.fee = Some(Amount(fee(2201)));
        in_block.final_eta = Some(self.now + 480_000);
        let mut fin = one(TransferState::Final);
        fin.time = self.now - 660_000;
        fin.height = Some(height.saturating_sub(22));
        fin.fee = Some(Amount(fee(2201)));
        fin.final_time = Some(self.now - 60_000);
        let mut failed = one(TransferState::Failed);
        failed.height = Some(height.saturating_sub(2));
        failed.fee = Some(Amount(fee(2200)));
        failed.error = Some(Refusal {
            code: "0x1007".into(),
            detail: 0,
            words: "A transfer of 15,000.00 from this wallet, sent from another computer, went first. It left 6,620.59, less than 10,000.00.".into(),
        });
        let mut refused = one(TransferState::Refused);
        refused.error = Some(Refusal {
            code: "0x0305".into(),
            detail: 13,
            words: "Fees rose past the most you signed for. Nothing was sent. Sign again for the new fee.".into(),
        });
        let mut expired = one(TransferState::Expired);
        expired.time = self.now - 4_200_000;
        vec![waiting, in_block, fin, failed, refused, expired]
    }

    /// A transfer sent through the fake, where it is by now: waiting for
    /// 10 seconds, then in a block, safe 20 seconds later, final 20 seconds
    /// after that.
    fn progressed(&self, t: &Transfer, sent_at: u64) -> Transfer {
        let now = self.wall();
        let mut t = t.clone();
        let height = self.head().map_or(0, |b| b.height);
        if now >= sent_at + 10_000 {
            t.state = TransferState::InBlock;
            t.height = Some(height);
            t.fee = Some(Amount(fee(2201)));
            t.final_eta = Some(sent_at + 50_000);
        }
        // safe an epoch, here 20 seconds, before final
        t.safe = now >= sent_at + 30_000;
        if now >= sent_at + 50_000 {
            t.state = TransferState::Final;
            t.final_time = Some(sent_at + 50_000);
            t.final_eta = None;
        }
        t
    }

    fn all_transfers(&self) -> Vec<Transfer> {
        let w = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let mut list: Vec<Transfer> = w.sent.iter().rev().map(|(t, at)| self.progressed(t, *at)).collect();
        drop(w);
        list.extend(self.story_transfers());
        list
    }

    fn awards_view(&self) -> AwardsView {
        let l = self.ledger();
        // the story's transfers and those sent on this fake, as far as they
        // have gone: a send's amount and fee leave the balance once a block
        // has it (tools/send-e2e.mjs checks both)
        let story = self.all_transfers();
        let moved = |s: TransferState| matches!(s, TransferState::Final | TransferState::InBlock);
        let sent: u128 = story.iter().filter(|t| t.dir == Direction::Out && moved(t.state)).map(|t| t.amount.0).sum();
        let received: u128 =
            story.iter().filter(|t| t.dir == Direction::In && moved(t.state)).map(|t| t.amount.0).sum();
        let fees_paid: u128 = story.iter().filter(|t| t.dir == Direction::Out).filter_map(|t| t.fee.map(|f| f.0)).sum();
        let spendable = (l.released + l.fees + received).saturating_sub(sent + fees_paid);
        let watcher = self.before_start();
        let settles_at = u64::from(self.today + 1) * DAY_MS + self.settle_after_ms();
        // what its blocks table counts for the head's day (network.rs)
        let (blocks, votes) = self.own_today();
        let head = self.head();
        AwardsView {
            account: ACCOUNT.into(),
            kind: AccountKind::Address,
            role: if watcher { Role::Watcher } else { Role::Signer },
            spendable: Amount(spendable),
            vesting: Amount(l.vesting),
            next_payout: self.next_payout(&l),
            projection: self.projection(&l),
            roster: self.roster(),
            today: (!watcher).then(|| Today {
                day: self.today,
                date: date_of(self.today),
                blocks,
                votes,
                estimate: Amount(match self.story {
                    ChainStory::FirstDay | ChainStory::OffRoster => 0,
                    ChainStory::After6529 => 9_800 * E,
                    _ => 8_200 * E,
                }),
                settles_at,
            }),
            totals: Totals {
                earned: Amount(l.earned),
                released: Amount(l.released),
                fees_earned: Amount(l.fees),
                received: Amount(received),
                sent: Amount(sent),
                fees_paid: Amount(fees_paid),
                forfeited: Amount(0),
            },
            // the fake's ledger covers every day
            totals_from_day: None,
            incident: None,
            as_of: AsOf { height: head.as_ref().map_or(0, |b| b.height), time: self.now, final_: false },
            keys: if watcher {
                vec![]
            } else {
                vec![AwardKey { code: "9f3a2c71".into(), name: Some(self.device.clone()), share: "1.0000".into() }]
            },
        }
    }

    // ------------------------------------------------------------ drafts
    fn transfer_typed(&self, to: &Address, amount: u128, nonce: u64, wall: u64) -> (Value, String) {
        let header = Header {
            rule_version: self.chain().rule_version,
            principal: [0; 32],
            key_id: address_word(&Address::parse(ACCOUNT).unwrap_or(Address([0; 20]))),
            nonce,
            not_before: wall - 60_000,
            expires_at: wall + 3_600_000,
            max_fee: transfer_most(),
            max_work: TRANSFER_MAX_WORK,
        };
        let body = Body { asset_id: parse32(&self.currency().asset_id), amount, recipient: address_word(to) };
        let id = transfer_digest(&self.network.network_id, &header, &body);
        (transfer_json(&self.network.network_id, &header, &body), id)
    }

    fn auth_view(&self, wallet: &Address) -> AuthorizationView {
        let w = node_api::hex::h(&wallet.0);
        let holder = w == ACCOUNT;
        let other = WALLETS.iter().position(|x| *x == w);
        let tdh = if holder {
            HOLDER_TDH
        } else if let Some(i) = other {
            [402_118, 98_300][i]
        } else {
            0
        };
        let start = self.start_day();
        // signed on this fake (POST /chain/authorization), or in the story
        let mine = self.state.lock().unwrap_or_else(|p| p.into_inner()).auth_signed.get(&w).copied();
        let signed = (holder && !self.before_start()) || mine.is_some();
        // signed before the cut: kept as sent, and collected once the cut
        // has put it on the first roster (H13)
        let for_first = mine.is_some_and(|at| self.cut_time().is_some_and(|cut| at < cut));
        let collected = for_first && self.cut_time().is_some_and(|cut| self.now >= cut);
        let joins = if for_first {
            start
        } else if self.before_start() || self.story == ChainStory::FirstDay {
            start + 1
        } else {
            start
        };
        let tdh_day = self.today.saturating_sub(1);
        // identity weight (P61 8.1 "The weight is the identity's", draft B):
        // a seated account's `counted` is ValidatorAuth.weight, the
        // account's whole TDH, and its own `wallet_tdh` is null; a wallet
        // the chain hasn't seated has no `counted` (C2, H13's view)
        // (sent and not yet collected or applied: not seated)
        let seated = signed && (collected || mine.is_none());
        // Today's roster read: once the chain runs, for an authorization in
        // a block; it seats the key while the account is in_roster.
        let roster_read = signed && !self.before_start() && mine.is_none();
        let in_roster = roster_read && !matches!(self.story, ChainStory::FirstDay | ChainStory::OffRoster);
        AuthorizationView {
            wallet: w.clone(),
            state: if !signed {
                AuthorizationState::None
            } else if collected {
                AuthorizationState::Collected
            } else if mine.is_some() {
                AuthorizationState::Sent
            } else if self.story == ChainStory::FirstDay {
                AuthorizationState::InBlock
            } else if self.story == ChainStory::OffRoster {
                AuthorizationState::LeftRoster
            } else {
                AuthorizationState::InRoster
            },
            auth_version: if signed { Some(mine.unwrap_or(u64::from(start) * DAY_MS - 3 * DAY_MS)) } else { None },
            tdh: WalletTdh {
                day: tdh_day,
                date: date_of(tdh_day),
                wallet_tdh: if seated { None } else { Some(tdh.to_string()) },
                counted: if seated { Some(ACCOUNT_TDH.to_string()) } else { None },
            },
            other_wallets: if holder || other.is_some() {
                let mut ws: Vec<OtherWallet> = WALLETS
                    .iter()
                    .zip([402_118u64, 98_300])
                    .filter(|(x, _)| **x != w)
                    // not seated: another wallet of the identity holds the seat
                    .map(|(x, t)| OtherWallet {
                        wallet: (*x).into(),
                        wallet_tdh: t.to_string(),
                        counted: "0".into(),
                        state: AuthorizationState::None,
                    })
                    .collect();
                if !holder {
                    ws.insert(
                        0,
                        OtherWallet {
                            wallet: ACCOUNT.into(),
                            wallet_tdh: HOLDER_TDH.to_string(),
                            counted: ACCOUNT_TDH.to_string(),
                            state: AuthorizationState::InRoster,
                        },
                    );
                }
                ws
            } else {
                vec![]
            },
            keys: if signed {
                vec![ChainKey {
                    code: "9f3a2c71".into(),
                    pubkey: PUBKEY.into(),
                    name: Some(self.device.clone()),
                    share: 10_000,
                    status: KeyStatus::Named,
                    seated: roster_read.then_some(in_roster),
                }]
            } else {
                vec![]
            },
            // known before the chain starts, or once in a block; on the
            // first roster no account is first-day
            joins_day: (!self.no_start() || !self.before_start()).then_some(joins),
            full_weight_day: (!self.no_start() || !self.before_start()).then_some(if collected {
                joins
            } else {
                joins + 1
            }),
            first_spendable_day: (!self.no_start() || !self.before_start()).then_some(joins + 2),
            cut_time: self.cut_time(),
            id: (signed && !self.before_start()).then(|| label(&format!("authorization {w}"))),
            height: (signed && !self.before_start() && mine.is_none())
                .then(|| self.head().map_or(1, |b| b.height.min(2_880) / 2)),
            left_day: (signed && self.story == ChainStory::OffRoster).then(|| self.left_day()),
            // the fake's genesis leaves nobody out
            left_out: None,
            seated_keys: roster_read.then(Vec::new),
            // only for a key change on today's roster: none here
            named_from_day: None,
            named_seat: None,
            named_left_out: None,
            seat_block: None,
            seat_from_tdh_day: None,
        }
    }

    fn no_genesis(&self) -> bool {
        self.story == ChainStory::NoGenesis
    }

    /// The holder's authorization as it reads in each state its story can
    /// show, for the status screens (tools/chainshots.mjs): before the
    /// start, collected (with a cut) and kept; after it, sent, in a block,
    /// on the roster, off it and superseded.
    pub fn auth_states(&self) -> Vec<AuthorizationView> {
        let base = {
            let mut v = self.auth_view(&Address::parse(ACCOUNT).expect("the holder"));
            v.keys = vec![ChainKey {
                code: "9f3a2c71".into(),
                pubkey: PUBKEY.into(),
                name: Some(self.device.clone()),
                share: 10_000,
                status: KeyStatus::Named,
                seated: None,
            }];
            v.auth_version = Some(self.now - 3_600_000);
            (v.seated_keys, v.named_from_day) = (None, None);
            v
        };
        let start = self.start_day();
        let id = Some(label(&format!("authorization {ACCOUNT}")));
        let with = |state,
                    joins: Option<u32>,
                    full: Option<u32>,
                    height: Option<u64>,
                    left: Option<u32>,
                    id: Option<String>| {
            let mut v = base.clone();
            v.state = state;
            v.joins_day = joins;
            v.full_weight_day = full;
            v.first_spendable_day = joins.map(|j| j + 2);
            v.height = height;
            v.left_day = left;
            v.id = id;
            v
        };
        let h = self.head().map_or(0, |b| b.height);
        let on = |state, left: Option<u32>| {
            let mut v = self.auth_view(&Address::parse(ACCOUNT).expect("the holder"));
            v.state = state;
            v.keys = base
                .keys
                .iter()
                .map(|k| ChainKey { seated: Some(state == AuthorizationState::InRoster), ..k.clone() })
                .collect();
            (v.seated_keys, v.named_from_day) = (Some(vec![]), None);
            // on the first roster from the first day, it came in by genesis:
            // no pool item and no block
            let by_block = v.joins_day != Some(start);
            v.id = by_block.then(|| label(&format!("authorization {ACCOUNT}")));
            v.height = by_block.then_some(41);
            v.left_day = left;
            v
        };
        if self.no_genesis() {
            // nothing signed: signing opens when a release announces the chain
            return vec![];
        }
        if self.before_start() {
            // no first day served yet: the days it joins aren't known
            let first = (!self.no_start()).then_some(start);
            // kept: before the cut for the first roster, else the day after
            // the start
            let mut out = if self.cut_time().is_some_and(|cut| self.now < cut) {
                vec![with(AuthorizationState::Sent, first, first, None, None, None)]
            } else {
                let known = (!self.no_start()).then_some(start + 1);
                vec![with(AuthorizationState::Sent, known, known.map(|d| d + 1), None, None, None)]
            };
            if self.cut_time().is_some() {
                out.insert(0, with(AuthorizationState::Collected, first, first, None, None, None));
            }
            return out;
        }
        if !matches!(self.state(), ChainState::Live | ChainState::NoPeers) {
            return vec![];
        }
        let t = self.today;
        vec![
            with(AuthorizationState::Sent, None, None, None, None, id.clone()),
            with(AuthorizationState::InBlock, Some(t + 1), Some(t + 2), Some(h.saturating_sub(40)), None, id.clone()),
            // signed before the start and in its first blocks: the holder's
            // own days, as GET /chain/authorization gives them
            on(AuthorizationState::InRoster, None),
            on(AuthorizationState::LeftRoster, Some(t - 6)),
            // the holder's own leave: its latest authorization names no keys
            {
                let mut v = on(AuthorizationState::Left, Some(t - 3));
                v.keys = vec![];
                v
            },
            with(AuthorizationState::Superseded, None, None, None, None, id),
        ]
    }

    /// The holder's authorization in a key change, for the pages: on
    /// today's roster, its latest authorization naming another computer's
    /// new key, which today's roster, fixed the day before, doesn't seat
    /// yet. Two forms: the old key dropped and still seated, and the old
    /// key no longer listed at all, among `seated_keys`. Both seated from
    /// tomorrow. None before the chain runs.
    pub fn auth_key_change(&self) -> Vec<AuthorizationView> {
        if self.no_genesis() || self.before_start() || !matches!(self.state(), ChainState::Live | ChainState::NoPeers) {
            return vec![];
        }
        let t = self.today;
        let on = || {
            let mut v = self.auth_view(&Address::parse(ACCOUNT).expect("the holder"));
            v.state = AuthorizationState::InRoster;
            v.keys = vec![ChainKey {
                code: "9f3a2c71".into(),
                pubkey: PUBKEY.into(),
                name: Some(self.device.clone()),
                share: 10_000,
                status: KeyStatus::Named,
                seated: Some(true),
            }];
            (v.seated_keys, v.named_from_day) = (Some(vec![]), None);
            v
        };
        let new_key = |v: &AuthorizationView| ChainKey {
            code: OTHER_PUBKEY[OTHER_PUBKEY.len() - 8..].to_string(),
            pubkey: OTHER_PUBKEY.into(),
            name: None,
            seated: Some(false),
            ..v.keys[0].clone()
        };
        vec![
            // Pending: the latest authorization names another computer's
            // new key and drops this one's, which today's roster, fixed
            // yesterday, still seats; tonight's fix should seat the new key
            // from tomorrow, and this node hasn't read it yet.
            {
                let mut v = on();
                v.keys =
                    vec![new_key(&v), ChainKey { status: KeyStatus::Dropped, seated: Some(true), ..v.keys[0].clone() }];
                (v.named_from_day, v.named_seat) = (Some(t + 1), Some(NamedSeat::Pending));
                v
            },
            // Fixed: the old key no longer listed at all, so among the keys
            // today's roster seats; tomorrow's fixed roster lists the new one.
            {
                let mut v = on();
                v.keys = vec![new_key(&v)];
                v.seated_keys = Some(vec![SeatedKey { code: "9f3a2c71".into(), pubkey: PUBKEY.into() }]);
                (v.named_from_day, v.named_seat) = (Some(t + 1), Some(NamedSeat::Fixed));
                v
            },
            // Left out: tomorrow's fixed roster came after the authorization
            // and doesn't list the new key; today's seat stays the old key's.
            {
                let mut v = on();
                v.keys =
                    vec![new_key(&v), ChainKey { status: KeyStatus::Dropped, seated: Some(true), ..v.keys[0].clone() }];
                v.named_seat = Some(NamedSeat::LeftOut);
                let k = &v.keys[0];
                v.named_left_out = Some(vec![SeatedKey { code: k.code.clone(), pubkey: k.pubkey.clone() }]);
                v
            },
        ]
    }
}

impl FakeChain {
    /// While catching up, the engine doesn't answer a write within its 2 s:
    /// the routes send 503, and the page says to try again.
    fn writable(&self) -> Result<(), ChainApiError> {
        if self.story == ChainStory::CatchingUp {
            Err(ChainApiError::Unavailable)
        } else {
            Ok(())
        }
    }
}

impl ChainApi for FakeChain {
    fn chain(&self) -> ChainView {
        let state = self.state();
        let start = self.start_day();
        let head = self.head();
        let live = matches!(state, ChainState::Live | ChainState::NoPeers);
        // the head state's records, for operators: made up, growing with the
        // chain; null before its first block
        let state_records = head.as_ref().map(|b| 41_200 + b.height * 3);
        let own_turns = self.own_turns(head.as_ref());
        ChainView {
            state,
            reason: match state {
                ChainState::Stopped => Some(ChainReason::ReleaseTooOld),
                ChainState::Off if self.story == ChainStory::OffError => Some(ChainReason::Error),
                ChainState::Off => Some(ChainReason::Config),
                _ => None,
            },
            // The fake chain schedules no validator seat.
            seat_default: false,
            rule_version: if self.tdh.is_some_and(TdhStory::active) {
                node_api::chain::TDH_AGREE_RULE_VERSION
            } else if self.linear_from().is_some() {
                3
            } else if self.switched() {
                2
            } else {
                1
            },
            // announced once a release names the chain; never with no genesis
            network_id: (!self.no_genesis()).then(|| node_api::hex::h32(&self.network.network_id)),
            registry_domain: node_api::hex::h32(&self.network.registry_domain),
            proposes: self.proposes(),
            proposes_why: None,
            start_day: (!self.no_start()).then_some(start),
            start_date: (!self.no_start()).then(|| date_of(start)),
            // T0: the fake's chain starts at 11:00 UTC on its first day
            start_time: (!self.no_start()).then(|| u64::from(start) * DAY_MS + 11 * 3_600_000),
            finalized: head.as_ref().filter(|_| live || state == ChainState::CatchingUp).map(|b| FinalPoint {
                height: b.height.saturating_sub(16),
                slot: b.slot.saturating_sub(17),
                time: b.time.saturating_sub(510_000),
                root: label(&format!("final {}", b.slot)),
                epoch: b.slot.saturating_sub(17) / 8,
                tdh_day: Some(start),
            }),
            // an epoch of 8 slots newer than the final block, as on a chain
            // that justifies every epoch
            safe: head.as_ref().filter(|_| live || state == ChainState::CatchingUp).map(|b| SafePoint {
                height: b.height.saturating_sub(8),
                slot: b.slot.saturating_sub(9),
                time: b.time.saturating_sub(270_000),
                root: label(&format!("safe {}", b.slot)),
                epoch: b.slot.saturating_sub(9) / 8,
            }),
            catch_up: (state == ChainState::CatchingUp).then(|| CatchUp {
                have: head.as_ref().map_or(0, |b| b.height * 7 / 8),
                target: head.as_ref().map_or(0, |b| b.height),
                seconds_left: Some(170),
            }),
            head,
            slot_ms: 30_000,
            epoch_slots: 8,
            final_after_ms: 600_000,
            safe_after_ms: 360_000,
            currency: self.currency(),
            switch: (self.switched() || self.today < SWITCH_DAY).then(|| Switch {
                day: self.switch_day(),
                date: date_of(self.switch_day()),
                to_symbol: "$6529".into(),
            }),
            rules: match self.linear_from() {
                Some(_) => VestRules { vest_divisor: 90, vest_dust: Amount(E), vest_rule: 2 },
                None => VestRules { vest_divisor: 91, vest_dust: Amount(E), vest_rule: 1 },
            },
            fees: Fees {
                base: vec![
                    BaseFee { resource: 1, kind: ResourceKind::Bytes, per_unit: Amount(BYTE_FEE) },
                    BaseFee { resource: 2, kind: ResourceKind::Ru, per_unit: Amount(RU_FEE) },
                ],
                transfer_estimate: Amount(TRANSFER_ESTIMATE),
                transfer_max_work: TRANSFER_MAX_WORK,
                transfer_most: Amount(transfer_most()),
                transfer_sponsored: None,
            },
            state_records,
            // no rule change coming in the fake's stories, but the one that
            // agrees TDH days on the chain in `+tdhsoon`
            pending: match self.tdh {
                Some(TdhStory::Soon) => {
                    let day = self.today + 2;
                    let time = u64::from(day) * DAY_MS;
                    vec![node_api::chain::PendingRules {
                        rule_version: node_api::chain::TDH_AGREE_RULE_VERSION,
                        day,
                        date: date_of(day),
                        slot: (time - u64::from(start) * DAY_MS) / 30_000,
                        time,
                    }]
                }
                _ => Vec::new(),
            },
            sync: None,
            own_turns,
            own_turns_day: None,
            // rule version 1's blockMaxHomeBytes and slot, as the node
            // computes it: about 100 MB a day
            hide_block_turns_upload: node_api::chain::hide_block_turns_upload(16_384, 30_000),
            refetch: None,
            tdh_days: None,
        }
    }

    fn awards(&self) -> Result<AwardsView, ChainApiError> {
        match self.story {
            ChainStory::Off => Err(ChainApiError::NotFound),
            // no read to give: the engine stopped after an error
            ChainStory::OffError => Err(ChainApiError::Unavailable),
            _ => Ok(self.awards_view()),
        }
    }

    fn award_days(&self, from: Option<u32>, to: Option<u32>) -> Result<AwardDays, ChainApiError> {
        if self.story == ChainStory::Off {
            return Err(ChainApiError::NotFound);
        }
        if self.story == ChainStory::OffError {
            return Err(ChainApiError::Unavailable);
        }
        let days = self.ledger().days;
        let pick: Vec<AwardDay> = if from.is_none() && to.is_none() {
            days.into_iter().take(30).collect()
        } else {
            let lo = from.unwrap_or(0);
            let hi = to.unwrap_or(u32::MAX);
            days.into_iter().filter(|d| d.day >= lo && d.day <= hi).take(64).collect()
        };
        Ok(AwardDays { account: ACCOUNT.into(), days: pick })
    }

    fn network_days(&self, from: Option<u32>, to: Option<u32>, limit: u32) -> Result<NetworkDays, ChainApiError> {
        self.net_days(from, to, limit)
    }

    fn network_day(&self, day: u32, after: u32, limit: u32) -> Result<NetworkDay, ChainApiError> {
        self.net_day(day, after, limit)
    }

    fn network_blocks(
        &self,
        day: u32,
        after_slot: Option<u64>,
        limit: u32,
        proposer: Option<&str>,
    ) -> Result<NetworkBlocks, ChainApiError> {
        self.net_blocks(day, after_slot, limit, proposer.map(str::to_ascii_lowercase).as_deref())
    }

    fn transfers(&self, before: Option<&str>, limit: usize) -> Result<TransferList, ChainApiError> {
        let all = self.all_transfers();
        let from = match before {
            Some(id) => all.iter().position(|t| t.id == id).map_or(all.len(), |i| i + 1),
            None => 0,
        };
        let rest: Vec<Transfer> = all.into_iter().skip(from).collect();
        let more = rest.len() > limit;
        Ok(TransferList { transfers: rest.into_iter().take(limit).collect(), more, next: None })
    }

    fn transfer(&self, id: &str) -> Result<Transfer, ChainApiError> {
        let id = id.to_ascii_lowercase();
        self.all_transfers().into_iter().chain(self.send_examples()).find(|t| t.id == id).ok_or(ChainApiError::NotFound)
    }

    fn address(&self, address: &str) -> Result<node_api::chain::AddressView, ChainApiError> {
        let a = Address::parse(address)
            .map_err(|_| ChainApiError::BadRequest("an address is 0x and 40 hex digits".into()))?;
        let a = node_api::hex::h(&a.0);
        let last_sent = self
            .all_transfers()
            .iter()
            .filter(|t| {
                t.dir == Direction::Out
                    && t.counterparty == a
                    && matches!(t.state, TransferState::Final | TransferState::InBlock)
            })
            .map(|t| t.time)
            .max();
        Ok(node_api::chain::AddressView { own: a == ACCOUNT, last_sent, signed: a != CONTRACT, address: a })
    }

    fn draft_transfer(&self, request: TransferDraftRequest) -> Result<TransferDraft, ChainApiError> {
        self.writable()?;
        // no network announced: nothing to sign for, before any other check
        if self.no_genesis() {
            return Err(ChainApiError::Refused(Refusal::not_open()));
        }
        if !matches!(self.state(), ChainState::Live | ChainState::NoPeers) {
            return Err(ChainApiError::BadRequest("the chain isn't taking transfers on this computer".into()));
        }
        let to = Address::parse(&request.to)
            .map_err(|_| ChainApiError::BadRequest("an address is 0x and 40 hex digits".into()))?;
        let to_hex = node_api::hex::h(&to.0);
        if request.amount.0 == 0 {
            return Err(ChainApiError::BadRequest("an amount above 0".into()));
        }
        if to_hex == ACCOUNT {
            return Err(ChainApiError::Refused(Refusal {
                code: "0x2901".into(),
                detail: 0,
                words: "That's the address you're sending from. Nothing was sent.".into(),
            }));
        }
        let spendable = self.awards_view().spendable.0;
        if request.amount.0 + transfer_most() > spendable {
            return Err(ChainApiError::Refused(Refusal {
                code: "0x1007".into(),
                detail: 0,
                // chain-api words.rs's row (one source for the words)
                words: "This transfer, with the fee at its highest, comes to more than the wallet holds after its other transfers. Nothing was sent."
                    .into(),
            }));
        }
        let wall = self.wall();
        let mut w = self.state.lock().unwrap_or_else(|p| p.into_inner());
        w.nonce += 1;
        let nonce = w.nonce;
        let (typed, tx_id) = self.transfer_typed(&to, request.amount.0, nonce, wall);
        let draft_id = format!("d-{nonce:06}");
        w.drafts.insert(
            draft_id.clone(),
            Drafted { tx_id: tx_id.clone(), to: to_hex, amount: request.amount.0, used: false },
        );
        Ok(TransferDraft {
            draft_id,
            typed_data: typed,
            tx_id,
            fee: DraftFee { estimate: Amount(TRANSFER_ESTIMATE), most: Amount(transfer_most()) },
            expires: wall + 3_600_000,
            replaces: None,
            duplicate_of: None,
            sponsor: None,
        })
    }

    fn submit_transfer(&self, signed: SignedDraft) -> Result<Submitted, ChainApiError> {
        self.writable()?;
        if self.no_genesis() {
            return Err(ChainApiError::Refused(Refusal::not_open()));
        }
        if keys::hex::decode_fixed::<65>(&signed.signature).is_err() {
            return Err(ChainApiError::BadRequest("a signature is 0x and 130 hex digits".into()));
        }
        let wall = self.wall();
        let mut w = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let Some(d) = w.drafts.get_mut(&signed.draft_id) else {
            return Err(ChainApiError::Refused(Refusal {
                code: "draft_expired".into(),
                detail: 0,
                words: "This was ready to sign for an hour and wasn't signed, so it lapsed. Nothing was sent.".into(),
            }));
        };
        if d.used {
            return Err(ChainApiError::Refused(Refusal {
                code: "draft_used".into(),
                detail: 0,
                words: "This transfer was sent already. Nothing more was sent.".into(),
            }));
        }
        d.used = true;
        let d = d.clone();
        let t = Transfer {
            id: d.tx_id.clone(),
            dir: Direction::Out,
            counterparty: d.to,
            amount: Amount(d.amount),
            fee: None,
            max_fee: Amount(transfer_most()),
            state: TransferState::WaitingForBlock,
            height: None,
            time: wall,
            final_time: None,
            final_eta: None,
            safe: false,
            error: None,
            result_recorded: true,
            held: None,
            held_unknown: false,
            fee_paid_by: None,
            batch_of: None,
        };
        w.sent.push((t, wall));
        Ok(Submitted { id: d.tx_id })
    }

    fn me(&self) -> Result<ChainMe, ChainApiError> {
        let v = self.auth_view(&Address::parse(ACCOUNT).expect("the holder"));
        let named = v.keys.iter().any(|k| k.pubkey == PUBKEY);
        Ok(ChainMe {
            keys: vec![ChainMeKey {
                code: "9f3a2c71".into(),
                pubkey: PUBKEY.into(),
                wallet: named.then(|| ACCOUNT.into()),
            }],
            // the wallet naming this computer's key, else the grant's account
            wallet: Some(ACCOUNT.into()),
        })
    }

    fn authorization(&self, wallet: &str) -> Result<AuthorizationView, ChainApiError> {
        let a =
            Address::parse(wallet).map_err(|_| ChainApiError::BadRequest("a wallet is 0x and 40 hex digits".into()))?;
        Ok(self.auth_view(&a))
    }

    fn draft_authorization(&self, request: AuthorizationDraftRequest) -> Result<AuthorizationDraft, ChainApiError> {
        self.writable()?;
        let a = Address::parse(&request.wallet)
            .map_err(|_| ChainApiError::BadRequest("a wallet is 0x and 40 hex digits".into()))?;
        let view = self.auth_view(&a);
        // no network announced: nothing to sign for (node-api's NOT_OPEN)
        if self.no_genesis() {
            return Err(ChainApiError::Refused(Refusal::not_open()));
        }
        if view.tdh.wallet_tdh.as_deref() == Some("0") {
            return Err(ChainApiError::Refused(Refusal {
                code: "0x2C16".into(),
                detail: 2,
                // chain-api words.rs's row
                words: "This wallet's account holds no TDH on the day the chain reads, so it can't authorize. Nothing changed. Switch to a wallet of an account with TDH.".into(),
            }));
        }
        // The keys the chain names for the wallet, shares kept, and this
        // computer's: the average of the others' shares, or all when alone.
        let mut keys: Vec<DraftKey> = view
            .keys
            .iter()
            .filter(|k| k.status == KeyStatus::Named)
            .map(|k| DraftKey {
                code: k.code.clone(),
                pubkey: k.pubkey.clone(),
                name: k.name.clone(),
                share: k.share,
                new: false,
            })
            .collect();
        if !keys.iter().any(|k| k.pubkey == PUBKEY) {
            let share = if keys.is_empty() {
                10_000
            } else {
                (keys.iter().map(|k| u32::from(k.share)).sum::<u32>() / keys.len() as u32) as u16
            };
            keys.push(DraftKey {
                code: "9f3a2c71".into(),
                pubkey: PUBKEY.into(),
                name: Some(self.device.clone()),
                share,
                new: true,
            });
        }
        let wall = self.wall();
        let typed = json!({
            "domain": { "name": "6529 Validator", "version": "1", "salt": node_api::hex::h32(&self.network.registry_domain) },
            "primaryType": "ValidatorAuthorization",
            "types": {
                "EIP712Domain": fields(&[("string", "name"), ("string", "version"), ("bytes32", "salt")]),
                "ValidatorAuthorization": fields(AUTH_TYPE.members),
                "ValidatorKey": fields(&[("bytes", "pubkey"), ("uint16", "share")]),
                "CapabilityGrantBody": fields(GRANT_BODY),
                "BudgetLimit": fields(&[("uint8", "kind"), ("bytes32", "assetId"), ("uint128", "limit")]),
                "Scope": fields(&[("uint16", "objectKind"), ("bytes32", "objectId")]),
            },
            "message": {
                "purpose": AUTH_PURPOSE,
                "wallet": view.wallet.clone(),
                "authVersion": wall.to_string(),
                "refBlockNumber": "21000000",
                "refBlockHash": label("eth block 21000000"),
                "keys": keys.iter().map(|k| json!({ "pubkey": k.pubkey, "share": k.share })).collect::<Vec<_>>(),
                "networkId": node_api::hex::h32(&self.network.network_id),
                "principal": node_api::hex::h32(&[0; 32]),
                "machineGroup": node_api::hex::h32(&[0; 32]),
                "limitedKey": [],
            },
        });
        let mut w = self.state.lock().unwrap_or_else(|p| p.into_inner());
        w.nonce += 1;
        let draft_id = format!("a-{:06}", w.nonce);
        w.auth_drafts.insert(draft_id.clone(), view.wallet.clone());
        Ok(AuthorizationDraft { draft_id, typed_data: typed, auth_version: wall, keys, expires: wall + 3_600_000 })
    }

    fn submit_authorization(&self, signed: SignedDraft) -> Result<AuthorizationSubmitted, ChainApiError> {
        self.writable()?;
        if self.no_genesis() {
            return Err(ChainApiError::Refused(Refusal::not_open()));
        }
        if keys::hex::decode_fixed::<65>(&signed.signature).is_err() {
            return Err(ChainApiError::BadRequest("a signature is 0x and 130 hex digits".into()));
        }
        let mut w = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match w.auth_drafts.get(&signed.draft_id).cloned() {
            Some(wallet) => {
                let at = self.wall();
                w.auth_signed.insert(wallet.clone(), at);
                // kept as sent; the cut collects it for the first roster
                Ok(AuthorizationSubmitted {
                    id: label(&format!("authorization {wallet} {}", signed.draft_id)),
                    state: AuthorizationState::Sent,
                })
            }
            None => Err(ChainApiError::Refused(Refusal {
                code: "draft_expired".into(),
                detail: 0,
                words: "This was ready to sign for an hour and wasn't signed, so it lapsed. Nothing was signed.".into(),
            })),
        }
    }

    fn find(&self, q: &str) -> Result<node_api::chain::Find, ChainApiError> {
        self.ex_find(q)
    }

    fn block(&self, id: &node_api::chain::BlockId) -> Result<node_api::chain::ChainBlock, ChainApiError> {
        self.ex_block(id)
    }

    fn tx(&self, id: &str) -> Result<node_api::chain::TxView, ChainApiError> {
        self.ex_tx(&id.to_ascii_lowercase())
    }

    fn account(&self, account: &str) -> Result<node_api::chain::ChainAccount, ChainApiError> {
        self.ex_account(&account.to_ascii_lowercase())
    }

    fn eth_prove(&self, body: &[u8]) -> node_api::chain::IdAnswer {
        self.eth_prove_answer(body)
    }

    fn chain_days(&self) -> Result<ChainDays, ChainApiError> {
        match self.story {
            ChainStory::Off => Err(ChainApiError::NotFound),
            ChainStory::OffError => Err(ChainApiError::Unavailable),
            _ => Ok(match self.tdh {
                Some(t) => self.days_of(t),
                None => ChainDays::inactive(None, None),
            }),
        }
    }

    fn account_transfers(
        &self,
        account: &str,
        before: Option<&str>,
        limit: usize,
    ) -> Result<TransferList, ChainApiError> {
        self.ex_account_transfers(&account.to_ascii_lowercase(), before, limit)
    }

    fn account_txs(&self, account: &str, before: Option<&str>, limit: usize) -> Result<TxList, ChainApiError> {
        self.ex_account_txs(&account.to_ascii_lowercase(), before, limit)
    }
}

// ---------------------------------------------------------------- EIP-712
/// `TxHeader` (P28 7.1, rule version 1's fields).
pub const TX_HEADER: StructType = StructType {
    name: "TxHeader",
    members: &[
        ("uint32", "ruleVersion"),
        ("bytes32", "principal"),
        ("uint8", "keyType"),
        ("bytes32", "keyId"),
        ("bytes32", "authRef"),
        ("uint32", "nonceLane"),
        ("uint64", "nonce"),
        ("uint64", "notBefore"),
        ("uint64", "expiresAt"),
        ("uint64", "ethRefNumber"),
        ("bytes32", "ethRefHash"),
        ("uint8", "feeMode"),
        ("bytes32", "sponsorRef"),
        ("uint128", "maxFee"),
        ("uint64", "maxWork"),
        ("uint128", "tipPerRU"),
    ],
};
/// `BalanceTransferBody` (P40 10.1).
pub const TRANSFER_BODY: StructType = StructType {
    name: "BalanceTransferBody",
    members: &[
        ("bytes32", "assetId"),
        ("uint128", "amount"),
        ("uint8", "recipientKind"),
        ("bytes32", "recipient"),
        ("bytes32", "memo"),
    ],
};
/// `BalanceTransfer(TxHeader header,BalanceTransferBody body)`.
pub const BALANCE_TRANSFER: StructType =
    StructType { name: "BalanceTransfer", members: &[("TxHeader", "header"), ("BalanceTransferBody", "body")] };
/// `ValidatorAuthorization` (P61 8.1).
pub const AUTH_TYPE: StructType = StructType {
    name: "ValidatorAuthorization",
    members: &[
        ("string", "purpose"),
        ("address", "wallet"),
        ("uint64", "authVersion"),
        ("uint64", "refBlockNumber"),
        ("bytes32", "refBlockHash"),
        ("ValidatorKey[]", "keys"),
        ("bytes32", "networkId"),
        ("bytes32", "principal"),
        ("bytes32", "machineGroup"),
        ("CapabilityGrantBody[]", "limitedKey"),
    ],
};
/// P40 6.6's grant body, which an authorization's `limitedKey` holds.
const GRANT_BODY: &[(&str, &str)] = &[
    ("uint8", "granteeKind"),
    ("bytes32", "grantee"),
    ("uint8", "granteeKeyType"),
    ("bytes", "granteePublicKey"),
    ("uint16[]", "ops"),
    ("uint16", "flags"),
    ("Scope[]", "scopes"),
    ("BudgetLimit[]", "budgets"),
    ("uint64", "notBefore"),
    ("uint64", "expiresAt"),
    ("uint8", "acceptMode"),
];

/// A transfer's header, with the fields rule version 1 lets vary; the
/// others are fixed: key type 1, lane 0, fee mode 3, no sponsor, tip,
/// Ethereum reference or grant.
#[derive(Clone, Debug)]
pub struct Header {
    pub rule_version: u32,
    pub principal: B32,
    pub key_id: B32,
    pub nonce: u64,
    pub not_before: u64,
    pub expires_at: u64,
    pub max_fee: u128,
    pub max_work: u64,
}

/// A transfer's body: to an address, with no memo.
#[derive(Clone, Debug)]
pub struct Body {
    pub asset_id: B32,
    pub amount: u128,
    pub recipient: B32,
}

/// The txId of a BALANCE_TRANSFER: the EIP-712 digest its wallet signs
/// (P28 7.2), as `0x` and 64 hex digits.
pub fn transfer_digest(network_id: &B32, h: &Header, b: &Body) -> String {
    let zero = [0u8; 32];
    let header = eip712::hash_struct(
        &eip712::type_hash(&eip712::encode_type("TxHeader", &[TX_HEADER])),
        &[
            eip712::word_uint(u128::from(h.rule_version)),
            h.principal,
            eip712::word_uint(1),
            h.key_id,
            zero,
            eip712::word_uint(0),
            eip712::word_uint(u128::from(h.nonce)),
            eip712::word_uint(u128::from(h.not_before)),
            eip712::word_uint(u128::from(h.expires_at)),
            eip712::word_uint(0),
            zero,
            eip712::word_uint(3),
            zero,
            eip712::word_uint(h.max_fee),
            eip712::word_uint(u128::from(h.max_work)),
            eip712::word_uint(0),
        ],
    );
    let body = eip712::hash_struct(
        &eip712::type_hash(&eip712::encode_type("BalanceTransferBody", &[TRANSFER_BODY])),
        &[b.asset_id, eip712::word_uint(b.amount), eip712::word_uint(2), b.recipient, zero],
    );
    let message = eip712::hash_struct(
        &eip712::type_hash(&eip712::encode_type("BalanceTransfer", &[BALANCE_TRANSFER, TX_HEADER, TRANSFER_BODY])),
        &[header, body],
    );
    let domain = Domain {
        name: Some("6529 Network".into()),
        version: Some("1".into()),
        salt: Some(*network_id),
        ..Domain::default()
    };
    node_api::hex::h32(&eip712::digest(&domain.separator(), &message))
}

/// The typed data a wallet signs for that transfer: numbers up to 32 bits
/// as JSON numbers, wider ones as decimal strings, as wallets take them.
fn transfer_json(network_id: &B32, h: &Header, b: &Body) -> Value {
    let z = node_api::hex::h32(&[0; 32]);
    let s = |t: StructType| fields(t.members);
    json!({
        "domain": { "name": "6529 Network", "version": "1", "salt": node_api::hex::h32(network_id) },
        "primaryType": "BalanceTransfer",
        "types": {
            "EIP712Domain": fields(&[("string", "name"), ("string", "version"), ("bytes32", "salt")]),
            "BalanceTransfer": s(BALANCE_TRANSFER),
            "TxHeader": s(TX_HEADER),
            "BalanceTransferBody": s(TRANSFER_BODY),
        },
        "message": {
            "header": {
                "ruleVersion": h.rule_version,
                "principal": node_api::hex::h32(&h.principal),
                "keyType": 1,
                "keyId": node_api::hex::h32(&h.key_id),
                "authRef": z,
                "nonceLane": 0,
                "nonce": h.nonce.to_string(),
                "notBefore": h.not_before.to_string(),
                "expiresAt": h.expires_at.to_string(),
                "ethRefNumber": "0",
                "ethRefHash": z,
                "feeMode": 3,
                "sponsorRef": z,
                "maxFee": h.max_fee.to_string(),
                "maxWork": h.max_work.to_string(),
                "tipPerRU": "0",
            },
            "body": {
                "assetId": node_api::hex::h32(&b.asset_id),
                "amount": b.amount.to_string(),
                "recipientKind": 2,
                "recipient": node_api::hex::h32(&b.recipient),
                "memo": z,
            },
        },
    })
}

fn fields(members: &[(&str, &str)]) -> Value {
    Value::Array(members.iter().map(|(ty, name)| json!({ "name": name, "type": ty })).collect())
}

/// The fake account's TDH as the chain reads its consolidation
/// (`identityTDH`), a little above its three wallets' own sum, as a
/// consolidation's TDH can be. Under identity weight it is what the seated
/// wallet counts for (P61 8.1, draft B).
const ACCOUNT_TDH: u64 = 1_895_520;

/// An address as a 32-byte word: 12 zero bytes, then the address.
pub fn address_word(a: &Address) -> B32 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&a.0);
    w
}

// ---------------------------------------------------------------- small helpers
fn release(u: u128) -> u128 {
    if u == 0 {
        0
    } else if u <= E {
        u
    } else {
        u.div_ceil(VEST_DIVISOR)
    }
}

/// A fee in ten-thousandths of a unit (2201 is 0.2201).
fn fee(tenk: u128) -> u128 {
    tenk * E / 10_000
}

/// A made-up hash, stable for its label.
fn label(s: &str) -> String {
    node_api::hex::h32(&keccak256(format!("fake 6529 chain: {s}").as_bytes()))
}

/// The currencies' asset IDs, as the chain derives them (chain_tx::ids):
/// `DerivedId(0, 0, ASSET)` for $6529 and `DerivedId(0, 1, ASSET)` for
/// $fake6529, the id a real transfer names.
fn asset(symbol: &str) -> String {
    node_api::hex::h32(&if symbol == "$6529" { chain_tx::ids::asset_6529() } else { chain_tx::ids::asset_fake6529() })
}

fn parse32(s: &str) -> B32 {
    node_api::hex::parse32(s).unwrap_or([0; 32])
}

/// `count` settled days from `first`, about `per_day` whole units a day,
/// one of them short: the release, the award and the fees of each, as the
/// settle runs them (P61 7.4: release, then the award).
fn ledger(first: u32, count: u32, per_day: u128, seed: u64, currency: &str) -> Ledger {
    ledger_vested(first, count, per_day, seed, currency, None)
}

/// `ledger`, vested from day A by rule version 3's rule when `linear` is
/// given, A in it.
fn ledger_vested(first: u32, count: u32, per_day: u128, seed: u64, currency: &str, linear: Option<Linear>) -> Ledger {
    let mut linear = linear;
    let mut r = seed;
    let mut rnd = move || {
        r = (r.wrapping_mul(1_103_515_245).wrapping_add(12_345)) % 2_147_483_648;
        r as f64 / 2_147_483_648.0
    };
    let (mut u, mut rel, mut earned, mut fees) = (0u128, 0u128, 0u128, 0u128);
    let mut days = Vec::with_capacity(count as usize);
    for i in 0..count {
        let day = first + i;
        let r_ = linear.as_mut().map_or_else(|| release(u), |l| l.release(day, u));
        u -= r_;
        rel += r_;
        let short = if count >= 7 && i == count - 7 { 0.74 } else { 1.0 };
        let award = ((per_day as f64) * (0.97 + rnd() * 0.06) * short * 100.0).round() as u128 * E / 100;
        u += award;
        earned += award;
        if let Some(l) = linear.as_mut() {
            l.award(day, award);
        }
        let f = ((0.6 + rnd() * 1.8) * 100.0).round() as u128 * E / 100;
        fees += f;
        days.push(AwardDay {
            day,
            date: date_of(day),
            currency: currency.into(),
            award: AwardParts { total: Amount(award), blocks_part: Amount(0), votes_part: Amount(award) },
            blocks: Some(0),
            released: Amount(r_),
            fees: Amount(f),
            forfeited: Amount(0),
            credit_fees: Amount(0),
            vesting_after: Amount(u),
            settled_height: 2_880 * u64::from(i + 1),
            final_: true,
            paid_day: Some(day + 1),
            off_ms: Some(if count >= 7 && i == count - 7 { 6 * 3_600_000 } else { 0 }),
        });
    }
    days.reverse();
    Ledger { days, vesting: u, released: rel, earned, fees, linear }
}

/// `2026-11-22` for a cycle day (days since 1 January 1970).
pub fn date_of(day: u32) -> String {
    // Howard Hinnant's civil_from_days.
    let z = i64::from(day) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The keys the fake's account names on its other computer, for tests.
pub const OTHER_COMPUTER_PUBKEY: &str = OTHER_PUBKEY;
/// A wallet with no TDH, for tests.
pub const NO_TDH_WALLET: &str = WRONG_WALLET;

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u32 = 20_797; // Thu 10 Dec 2026
    fn at(story: ChainStory) -> FakeChain {
        FakeChain::new(story, DAY, u64::from(DAY) * DAY_MS + (14 * 60 + 32) * 60_000, "Mac mini")
            .with_wall_clock(u64::from(DAY) * DAY_MS + (14 * 60 + 32) * 60_000)
    }

    #[test]
    fn the_most_is_two_and_a_quarter_times_the_worst() {
        assert_eq!(transfer_most(), TRANSFER_WORST * 9 / 4);
        let v = at(ChainStory::Live).chain();
        assert_eq!(v.fees.transfer_most.0, TRANSFER_WORST * 9 / 4);
        assert!(v.fees.transfer_most.0 > v.fees.transfer_estimate.0, "the most is above the about");
        let d = at(ChainStory::Live).draft_transfer(TransferDraftRequest::new(PAID.into(), Amount(E))).unwrap();
        assert_eq!(d.fee.most, v.fees.transfer_most, "the draft's most is the chain's");
        assert_eq!(d.typed_data["message"]["header"]["maxFee"], v.fees.transfer_most.0.to_string());
    }

    /// The spec's offRosterLog cases: Z5 off the roster, paid around the
    /// next day for the week before it, `expected`; Z3 back on it, the same
    /// span at its next settle, not `expected`.
    #[test]
    fn payouts_off_the_roster_and_back() {
        for (story, day, expected) in [(ChainStory::OffRoster, 20_780, true), (ChainStory::Rejoined, 20_782, false)] {
            let c = FakeChain::new(story, day, u64::from(day) * DAY_MS + 14 * 3_600_000, "Mac mini");
            let a = c.awards().unwrap();
            let np = a.next_payout.unwrap();
            assert_eq!(
                (np.day, np.first_day, np.last_day, np.expected),
                (day + 1, day - 6, day, expected),
                "{story:?}"
            );
            let days = c.award_days(None, None).unwrap().days;
            // only settled days are listed, each paid the morning after; the
            // days since it left wait for the next payout
            assert!(days.iter().all(|d| d.paid_day == Some(d.day + 1) && d.day < day - 6), "{story:?}");
            // the 7 days of its lease earned nothing, and its last vote's did
            assert!(days.iter().take(7).all(|d| d.award.total.0 == 0), "{story:?}");
            assert!(days[7].award.total.0 > 0, "{story:?}");
            let r = a.roster;
            assert_eq!(r.on, story == ChainStory::Rejoined, "{story:?}");
            // what is vesting and what was released still add up
            assert_eq!(a.totals.earned.0, a.totals.released.0 + a.vesting.0, "{story:?}");
        }
        // the morning after the rejoin: that week paid together today, the
        // next payout tomorrow's, for today
        let c = FakeChain::new(ChainStory::RejoinedPaid, 20_783, 20_783 * DAY_MS + 14 * 3_600_000, "Mac mini");
        let a = c.awards().unwrap();
        let np = a.next_payout.unwrap();
        assert_eq!((np.day, np.first_day, np.last_day, np.expected), (20_784, 20_783, 20_783, false));
        let days = c.award_days(None, None).unwrap().days;
        assert!(days.iter().take(7).all(|d| d.paid_day == Some(20_783) && d.day >= 20_776));
        assert!(days.iter().skip(7).all(|d| d.paid_day == Some(d.day + 1)));
        assert!(days[0].award.total.0 > 0 && days.iter().skip(1).take(6).all(|d| d.award.total.0 == 0));
        assert_eq!(a.totals.earned.0, a.totals.released.0 + a.vesting.0);
        // one ledger: the morning after, it paid what Rejoined said it would
        let before = FakeChain::new(ChainStory::Rejoined, 20_782, 20_782 * DAY_MS + 14 * 3_600_000, "Mac mini");
        let said = before.awards().unwrap().next_payout.unwrap();
        let paid: u128 = days.iter().take(7).map(|d| d.released.0).sum();
        assert_eq!((said.first_day, said.last_day, said.amount.0), (days[6].day, days[0].day, paid));
        let rest = before.award_days(None, None).unwrap().days;
        assert_eq!(&days[7..], &rest[..], "the days before are the same days");
        let auth = at(ChainStory::OffRoster).authorization(ACCOUNT).unwrap();
        assert_eq!(auth.state, AuthorizationState::LeftRoster);
    }

    #[test]
    fn dates() {
        assert_eq!(date_of(0), "1970-01-01");
        assert_eq!(date_of(20_777), "2026-11-20");
        assert_eq!(date_of(SWITCH_DAY), "2027-01-01");
    }

    /// The spec's own vector, 1/tx/T4 (P28 7.2): an identity's
    /// transfer, so its principal isn't zero.
    #[test]
    fn the_digest_is_the_specs_tx_id() {
        let h = Header {
            rule_version: 1,
            principal: parse32("0x15e9bf487b79f2785b7026f2949f2affad63173af06313474317113737581a97"),
            key_id: parse32("0x00000000000000000000000045fecbe4e9dbbb1ffb5a27ebb4eb78f7d0fde9f0"),
            nonce: 1,
            not_before: 1_794_445_200_000,
            expires_at: 1_794_448_800_000,
            max_fee: E,
            max_work: 100_000,
        };
        let b = Body {
            asset_id: parse32("0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e"),
            amount: 25 * E,
            recipient: parse32("0x000000000000000000000000ee5c9c469ad48537b6385396cdf815551289f271"),
        };
        let net = NetworkParams::mainnet_2().network_id;
        assert_eq!(transfer_digest(&net, &h, &b), "0xab3d0b7cebba80dc423d8e01577a8c97ef79ef33acada7818d5b52455c3f7b78");
    }

    #[test]
    fn the_ledger_adds_up() {
        let a = at(ChainStory::Live).awards_view();
        let t = &a.totals;
        assert_eq!(t.earned.0, t.released.0 + a.vesting.0, "earned = released + still vesting");
        assert_eq!(t.released.0 + t.fees_earned.0 + t.received.0 - t.sent.0 - t.fees_paid.0, a.spendable.0);
        let days = at(ChainStory::Live).award_days(None, None).unwrap().days;
        assert_eq!(days.len(), 19);
        assert_eq!(days[0].vesting_after, a.vesting, "the newest day's still vesting is the account's");
        let np = a.next_payout.unwrap();
        assert_eq!(np.amount.0, a.vesting.0.div_ceil(91));
        assert_eq!((np.first_day, np.last_day, np.expected), (DAY, DAY, false), "today's release, the next morning");
    }

    /// Rule version 3's story: from day A, 10 days ago, each award in equal
    /// parts over 90 days, and what was vesting before A as one amount on
    /// the day before. The node's schedule starts with the next payout and,
    /// for the test currency, stops at the last release paid before the
    /// switch; whole, it ends with all that vests on the newest award's day
    /// plus 90.
    #[test]
    fn the_linear_story_releases_each_award_in_equal_parts() {
        let c = at(ChainStory::Linear);
        let v = c.chain();
        assert_eq!((v.rule_version, v.rules.vest_rule, v.rules.vest_divisor), (3, 2, 90));
        let a = c.awards().unwrap();
        assert_eq!(a.totals.earned.0, a.totals.released.0 + a.vesting.0, "earned = released + still vesting");
        let days = c.award_days(None, None).unwrap().days;
        let day = |d: u32| days.iter().find(|x| x.day == d).unwrap();
        let a_day = DAY - 10;
        assert_eq!(day(a_day).released.0, day(a_day - 1).vesting_after.0 / 90, "A's: a 90th of what vested before");
        assert_eq!(day(a_day - 1).released.0, day(a_day - 2).vesting_after.0.div_ceil(91), "before A: 1/91");
        let np = a.next_payout.unwrap();
        let p = a.projection.unwrap();
        assert_eq!((p.from_day, p.released[0]), (DAY, np.amount), "the first figure is the next payout");
        assert_eq!(p.released.len() as u32, (SWITCH_DAY - 2) - DAY + 1, "to 30 Dec, paid the morning of the 31st");
        let whole = c.ledger().linear.unwrap().projection(a.vesting.0, DAY, DAY + 181);
        assert_eq!(whole.len() as u32, (DAY - 1 + 90) - DAY + 1, "the newest award's day plus 90");
        assert_eq!(whole.last(), Some(&a.vesting));
        assert_eq!(&whole[..p.released.len()], &p.released[..]);
        assert!(at(ChainStory::Live).awards().unwrap().projection.is_none(), "none under vestRule 1");
    }

    #[test]
    fn a_draft_is_signed_by_this_wallet_and_followed_by_its_digest() {
        let c = at(ChainStory::Live);
        let d = c.draft_transfer(TransferDraftRequest::new(PAID.into(), Amount(1_000 * E))).unwrap();
        let h = &d.typed_data["message"]["header"];
        assert_eq!(h["keyId"], format!("0x000000000000000000000000{}", &ACCOUNT[2..]));
        assert_eq!(h["maxWork"], TRANSFER_MAX_WORK.to_string());
        assert_eq!(d.tx_id.len(), 66);
        // sent, it is followed by that ID until it is final
        let s = c
            .submit_transfer(SignedDraft {
                draft_id: d.draft_id.clone(),
                signature: format!("0x{}", "ab".repeat(65)),
                proof: None,
            })
            .unwrap();
        assert_eq!(s.id, d.tx_id);
        assert_eq!(c.transfer(&d.tx_id).unwrap().state, TransferState::WaitingForBlock);
        assert!(
            matches!(c.submit_transfer(SignedDraft { draft_id: d.draft_id, signature: format!("0x{}", "ab".repeat(65)), proof: None  }), Err(ChainApiError::Refused(r)) if r.code == "draft_used")
        );
        // too much, and to itself
        assert!(
            matches!(c.draft_transfer(TransferDraftRequest::new(PAID.into(), Amount(1_000_000 * E))), Err(ChainApiError::Refused(r)) if r.code == "0x1007")
        );
        // words.rs's row, word for word, with single spaces
        if let Err(ChainApiError::Refused(r)) =
            c.draft_transfer(TransferDraftRequest::new(PAID.into(), Amount(1_000_000 * E)))
        {
            assert_eq!(
                r.words,
                "This transfer, with the fee at its highest, comes to more than the wallet holds after its other transfers. Nothing was sent."
            );
        }
        assert!(
            matches!(c.draft_transfer(TransferDraftRequest::new(ACCOUNT.into(), Amount(E))), Err(ChainApiError::Refused(r)) if r.code == "0x2901")
        );
    }

    #[test]
    fn every_story_answers() {
        for s in ChainStory::ALL {
            let c = at(s);
            let v = c.chain();
            assert_eq!(v.state == ChainState::Off, c.awards().is_err(), "{s:?}");
            let json = serde_json::to_string(&v).unwrap();
            let back: ChainView = serde_json::from_str(&json).unwrap();
            assert_eq!(back, v, "{s:?} round-trips");
        }
        assert_eq!(at(ChainStory::After6529).chain().currency.symbol, "$6529");
        let after = at(ChainStory::After6529);
        let sw = after.chain().switch.unwrap().day;
        let around = after.award_days(Some(sw - 3), Some(sw + 1)).unwrap().days;
        assert_eq!(
            around.iter().map(|d| d.currency.as_str()).collect::<Vec<_>>(),
            ["$6529", "$6529", "$fake6529", "$fake6529", "$fake6529"]
        );
        assert_eq!(at(ChainStory::BeforeStart).awards().unwrap().role, Role::Watcher);
        assert_eq!(at(ChainStory::BeforeStart).chain().state_records, None, "no records before the start");
        assert!(at(ChainStory::Live).chain().state_records.is_some());
    }

    /// The fake node's own chain follows its scenario's day and machine.
    #[test]
    fn a_fake_node_tells_its_chain_on_its_own_day() {
        let node = crate::fake::FakeNode::on(crate::fake::Scenario::Final, crate::fake::Machine::Pc);
        let c = node.fake_chain(ChainStory::Live);
        let v = c.chain();
        assert_eq!(v.start_day.map(|d| d + 20), Some(crate::fake::Scenario::Final.today()));
        assert_eq!(c.awards().unwrap().keys[0].name.as_deref(), Some("Desktop PC"));
        assert_eq!(v.network_id, Some(node_api::hex::h32(&chain_tx::ids::NETWORK_ID_CHAIN_1)), "the live chain's ID");
        let test = crate::fake::FakeNode::on(crate::fake::Scenario::Final, crate::fake::Machine::Mac).on_test_network();
        assert_ne!(test.fake_chain(ChainStory::Live).chain().network_id, v.network_id, "a test network has its own ID");
    }

    /// Signed before the cut, collected for the first roster from the first
    /// day; with no genesis, no day named; the statuses each story shows.
    #[test]
    fn the_first_roster_and_no_genesis() {
        let c = at(ChainStory::Genesis);
        let v = c.chain();
        assert_eq!((v.state, v.start_day), (ChainState::BeforeStart, Some(c.today + 2)));
        let before = c.authorization(ACCOUNT).unwrap();
        assert_eq!((before.state, before.cut_time), (AuthorizationState::None, c.cut_time()));
        let d = c.draft_authorization(AuthorizationDraftRequest { wallet: ACCOUNT.into() }).unwrap();
        let sig = format!("0x{}", "11".repeat(65));
        let r = c.submit_authorization(SignedDraft { draft_id: d.draft_id, signature: sig, proof: None }).unwrap();
        assert_eq!(r.state, AuthorizationState::Sent, "kept until the cut");
        let after = c.authorization(ACCOUNT).unwrap();
        assert_eq!(after.state, AuthorizationState::Sent);
        assert_eq!(after.joins_day, v.start_day, "the first roster's day");
        assert_eq!(c.me().unwrap().keys[0].wallet.as_deref(), Some(ACCOUNT));
        let none = at(ChainStory::NoGenesis);
        assert_eq!((none.chain().start_day, none.chain().start_date), (None, None));
        assert!(none.auth_states().is_empty(), "nothing signed");
        assert_eq!(none.chain().network_id, None, "no chain announced");
        let ann = at(ChainStory::Announced);
        assert!(ann.chain().network_id.is_some() && ann.chain().start_day.is_none(), "announced before entry 0");
        let a0 = ann.auth_states();
        assert_eq!(
            (a0[0].state, a0[0].joins_day),
            (AuthorizationState::Collected, None),
            "on the first roster, its day not set"
        );
        assert!(
            ann.draft_authorization(AuthorizationDraftRequest { wallet: ACCOUNT.into() }).is_ok(),
            "signing is open"
        );
        let refused = none.draft_authorization(AuthorizationDraftRequest { wallet: ACCOUNT.into() });
        assert!(matches!(refused, Err(ChainApiError::Refused(r)) if r.code == "not_open"), "nothing to sign for yet");
        assert_eq!(at(ChainStory::Genesis).auth_states()[0].state, AuthorizationState::Collected);
        let live: Vec<_> = at(ChainStory::Live).auth_states().iter().map(|a| a.state).collect();
        assert_eq!(
            live,
            [
                AuthorizationState::Sent,
                AuthorizationState::InBlock,
                AuthorizationState::InRoster,
                AuthorizationState::LeftRoster,
                AuthorizationState::Left,
                AuthorizationState::Superseded
            ]
        );
        // The key change: in the roster, the new key not seated yet, from
        // tomorrow; the old key seated, dropped or no longer listed.
        let live = at(ChainStory::Live);
        let states = live.auth_states();
        let seats = |v: &AuthorizationView| v.keys.iter().map(|k| (k.status, k.seated)).collect::<Vec<_>>();
        let change = live.auth_key_change();
        let (changed, unlisted) = (&change[0], &change[1]);
        assert!(change.iter().all(|v| v.state == AuthorizationState::InRoster));
        assert!(at(ChainStory::BeforeStart).auth_key_change().is_empty(), "none before the chain runs");
        assert_eq!(seats(changed), [(KeyStatus::Named, Some(false)), (KeyStatus::Dropped, Some(true))]);
        assert_eq!((changed.seated_keys.clone(), changed.named_from_day), (Some(vec![]), Some(live.today + 1)));
        assert_eq!(seats(unlisted), [(KeyStatus::Named, Some(false))]);
        assert_eq!(unlisted.seated_keys.as_ref().map(|k| k[0].code.as_str()), Some("9f3a2c71"));
        assert_eq!(seats(&states[2]), [(KeyStatus::Named, Some(true))], "in the roster, its key seated");
        // The three seats of the named key: pending, fixed, left out.
        let named = |v: &AuthorizationView| (v.named_seat, v.named_from_day, v.named_left_out.as_ref().map(Vec::len));
        assert_eq!(change.len(), 3);
        assert_eq!(named(changed), (Some(NamedSeat::Pending), Some(live.today + 1), None));
        assert_eq!(named(unlisted), (Some(NamedSeat::Fixed), Some(live.today + 1), None));
        assert_eq!(named(&change[2]), (Some(NamedSeat::LeftOut), None, Some(1)));
        assert_eq!(change[2].named_left_out.as_ref().map(|k| k[0].pubkey.as_str()), Some(OTHER_PUBKEY));
        assert_eq!(states[2].named_seat, None, "no key change, no seat state");
    }

    #[test]
    fn writes_wait_while_catching_up() {
        let c = at(ChainStory::CatchingUp);
        let req = TransferDraftRequest::new(PAID.into(), Amount(E));
        assert_eq!(c.draft_transfer(req).unwrap_err(), ChainApiError::Unavailable);
        let auth = AuthorizationDraftRequest { wallet: ACCOUNT.into() };
        assert_eq!(c.draft_authorization(auth).unwrap_err(), ChainApiError::Unavailable);
    }

    #[test]
    fn the_authorization_names_this_computers_key() {
        let c = at(ChainStory::BeforeStart);
        let v = c.authorization(ACCOUNT).unwrap();
        assert_eq!(v.state, AuthorizationState::None);
        // not seated yet: the wallet's own TDH as information, no count
        assert_eq!(v.tdh.wallet_tdh, Some(HOLDER_TDH.to_string()));
        assert_eq!(v.tdh.counted, None, "the chain hasn't seated it");
        assert!(v.other_wallets.iter().all(|w| w.counted == "0"), "one seat per identity");
        // seated: the account's whole TDH, the identity's
        let live = at(ChainStory::Live).authorization(ACCOUNT).unwrap();
        assert_eq!(live.tdh.counted, Some(ACCOUNT_TDH.to_string()));
        assert_eq!(live.tdh.wallet_tdh, None);
        let d = c.draft_authorization(AuthorizationDraftRequest { wallet: ACCOUNT.into() }).unwrap();
        assert_eq!(d.keys.len(), 1);
        assert!(d.keys[0].new);
        assert_eq!(d.typed_data["message"]["purpose"], AUTH_PURPOSE);
        assert!(
            matches!(c.draft_authorization(AuthorizationDraftRequest { wallet: NO_TDH_WALLET.into() }), Err(ChainApiError::Refused(r)) if r.code == "0x2C16")
        );
    }
}
