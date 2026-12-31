//! What the local API's readers see of the chain (ENGINE.md 8): one
//! [`ChainRead`] the driver builds after each pass, immutable once made and
//! shared as an `Arc`, so a reader never waits on a pass and never touches
//! the engine.
//!
//! It holds plain results, never a State: a State clone kept between passes
//! would make the driver's next write copy its whole key index (H2, H4).
//! So it holds the head's, the safe and the finalized block's points
//! ([`safe_point`] says which block is safe), the blocks above
//! the finalized one that the head descends from, the base fees for the next
//! slot, the rule schedule, this computer's own accounts and keys, and the
//! index the driver writes. A query that needs state at an arbitrary key is
//! an API command, run inside a pass on the driver thread.

pub mod days;
pub mod evidence;
pub mod payout;
pub mod ports;

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

use chain_econ::fees::{FeeResource, FeeRules};
use chain_econ::linear::VestEntry;
use chain_exec::awards::holder;
use chain_exec::consensus::RosterEntry;
use chain_exec::fees::base_fees_of;
use chain_exec::money::balance;
use chain_exec::typed::{
    self, Asset, AwardDay, Bucket, BucketAt, Incident, KeyAuth, KeyAuthAt, KeyDay, Roster, SettleAccount,
    SettleCursorRecord, ValidatorAuth, VestEntries,
};
use chain_exec::ExecError;
use chain_state::keys::{self, HolderKind};
use chain_state::state::StateView;
use chain_tx::consensus::ChainCheckpoint;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::rules::Rules;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::Schedule;

use crate::engine::{Engine, EngineError};
use crate::store::index::{Index, OnChain, MARK_EVERY};
use crate::store::{BlockInfo, Known, Store, StoreError};

/// A block's place: what the API's `head` and `finalized` give.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Point {
    pub root: B32,
    pub slot: u64,
    pub height: u64,
    /// Its slot's start, Unix ms.
    pub time_ms: u64,
}

/// One of this computer's validator keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnKey {
    pub key_id: B32,
    /// The name the holder gave it on this computer, if any.
    pub name: Option<String>,
}

/// An account this computer signs for: the account its awards are credited
/// to, and its keys here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnAccount {
    /// The account's principal on the chain.
    pub account: B32,
    /// The wallet address of an address account; `None` for an identity.
    pub address: Option<[u8; 20]>,
    pub keys: Vec<OwnKey>,
}

/// One of the account's buckets as the head's state holds it (7.3): its
/// key (zero for the own bucket), its daily record and what it holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BucketRead {
    pub key_id: B32,
    /// `Bucket.lastDay` and its daily record (7.6), as the last settle left
    /// it.
    pub last_day: u32,
    pub cycle: u32,
    pub award: u128,
    pub released: u128,
    pub fees: u128,
    pub forfeited: u128,
    pub charged: u128,
    /// `Balance[UNVESTED, holder]` and `Balance[FEE_ACCRUAL, holder]`.
    pub unvested: u128,
    pub fee_accrual: u128,
    /// Under vestRule 2 (7.4, D181), the bucket's `VestEntries` as the last
    /// settle left them: its unvested amounts, one entry a day it took
    /// something. Empty under vestRule 1, which keeps none, and for a
    /// bucket with no record.
    pub entries: Vec<VestEntry>,
}

/// One of the account's keys as the head's state holds it: each key its
/// `KeyAuthAt` list names, NAMED and DROPPED.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRead {
    pub key_id: B32,
    /// `KeyAuth.pubkey`, whose last 4 bytes are the page's key code.
    pub pubkey: [u8; 48],
    /// This computer's key: the name the holder gave it here, if any.
    pub own: bool,
    pub name: Option<String>,
    /// `KeyAuth` names it for the account (status NAMED).
    pub named: bool,
    /// `KeyAuth.share`, 1 to 10,000, while named.
    pub share: u16,
    /// Its weight on the day's roster, 0 when the roster has no entry of it
    /// for the account.
    pub slice: u64,
    /// The day's `KeyDay`, when it names the account: the blocks the key
    /// made and its votes the chain first included, each vote weighing
    /// the key's slice (8.3's `w`), so `votes` is the weight over the
    /// slice.
    pub blocks: u32,
    pub votes: u32,
    pub vote_weight: u128,
}

impl Default for KeyRead {
    fn default() -> KeyRead {
        KeyRead {
            key_id: ZERO32,
            pubkey: [0; 48],
            own: false,
            name: None,
            named: false,
            share: 0,
            slice: 0,
            blocks: 0,
            votes: 0,
            vote_weight: 0,
        }
    }
}

/// An own account as the head's state holds it: what the awards view
/// reads, computed inside the pass so the read keeps no State.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountRead {
    pub account: B32,
    pub address: Option<[u8; 20]>,
    /// `Balance[ADDRESS, account]`: what it can spend.
    pub spendable: u128,
    /// The wallet's next nonce in the head's state, read with `spendable`
    /// from the same state: a transfer of the wallet below it has paid in
    /// `spendable` or never will. 0 for an identity's account.
    pub next_nonce: u64,
    /// The wallet's next nonce in the finalized state: a transfer below it
    /// that no block of the chain holds can never land.
    pub final_next_nonce: u64,
    /// The buckets' unvested amounts together.
    pub vesting: u128,
    pub buckets: Vec<BucketRead>,
    /// The account's keys, in `KeyAuthAt` order.
    pub keys: Vec<KeyRead>,
    /// `ValidatorAuth` exists and names a key.
    pub authorized: bool,
    /// `ValidatorAuth.lastVoteMs`, 0 without one.
    pub last_vote_ms: u64,
    /// `ValidatorAuth.authorizedMs`: its latest authorization's or
    /// rejoin's time, 0 without one.
    pub authorized_ms: u64,
    /// `ValidatorAuth.candidateAt` above 0: on the chain's candidate list.
    pub listed: bool,
    /// Whether each day whose Roster record the head's state still keeps
    /// (8.1's retention, about a week) has the account on it, ascending.
    pub rosters: Vec<(u32, bool)>,
    /// `Incident.lastIncidentDay`: the latest day an incident of the
    /// account opened, 0 for none.
    pub incident_day: u32,
    /// The UTC day these were read for: the head's.
    pub day: u32,
    /// The head's state couldn't be read for it: nothing else here holds.
    pub unread: bool,
    /// 7.4's next payout at the head, under the head's rule set
    /// ([`next_payout_of`]). `None` on neither of the settle's lists, for
    /// an account the state couldn't be read for, with no rule set at the
    /// head, and when chain-exec's read of it fails (a state read error,
    /// or rule values 3.2 refuses): the page then shows no next payout,
    /// and the rest of the account still reads.
    pub next_payout: Option<payout::Payout>,
}

impl AccountRead {
    /// Whether the account is on day `day`'s roster, when the head's state
    /// still keeps that day's.
    pub fn on(&self, day: u32) -> Option<bool> {
        self.rosters.iter().find(|(d, _)| *d == day).map(|(_, on)| *on)
    }
}

/// What the pass reads of the head's day for every account: today's award
/// inputs (7.1, 7.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DayRead {
    pub day: u32,
    /// `AwardDay[day].voteTotal`: `T_v` so far, the committee weight of
    /// the day's slots slot processing has reached.
    pub vote_total: u128,
    /// `Asset[currencyAsset].issued` at the head.
    pub issued: u128,
    /// The day's first slot, and the last slot the head's state has
    /// processed: the head's.
    pub first_slot: u64,
    pub head_slot: u64,
    /// `SettleCursor.finishedDay` at the head: the last day whose settle
    /// walk has finished (7.5), 0 before any.
    pub finished_day: u32,
}

/// The roster lists the store holds beside the state.
pub trait RosterRead {
    /// The list under `(day, root)`, entries ascending by keyId.
    fn list(&self, day: u32, root: &B32) -> Option<&[RosterEntry]>;
}

impl<S: Store> RosterRead for S {
    fn list(&self, day: u32, root: &B32) -> Option<&[RosterEntry]> {
        self.roster(day, root)
    }
}

/// The blocks the store holds, as a query reads them: one block a call,
/// each from the store's memory but [`BlockRead::block_bytes`], one checked
/// read of a block's bytes.
pub trait BlockRead {
    /// What the store knows of `root` ([`Store::known`]).
    fn known(&self, root: &B32) -> Option<Known>;

    /// A valid block's bytes, checked against their checksum
    /// ([`Store::block_bytes`]): `Err` for a read that failed or bytes that
    /// no longer match, which a query never serves.
    fn block_bytes(&self, root: &B32) -> Result<Option<Vec<u8>>, StoreError>;

    /// The valid blocks at `slot`, by root ([`Store::roots_at`]).
    fn roots_at(&self, slot: u64) -> Vec<B32>;
}

impl<S: Store> BlockRead for S {
    fn known(&self, root: &B32) -> Option<Known> {
        Store::known(self, root)
    }

    fn block_bytes(&self, root: &B32) -> Result<Option<Vec<u8>>, StoreError> {
        Store::block_bytes(self, root)
    }

    fn roots_at(&self, slot: u64) -> Vec<B32> {
        Store::roots_at(self, slot)
    }
}

/// A block on the finalized chain found by its height ([`final_at`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Walked {
    pub block: BlockInfo,
    /// Its child on the finalized chain, when the walk came down through
    /// it; `None` when the walk started at the block.
    pub child: Option<B32>,
}

/// The block at `height` on the finalized chain, walked down through
/// parents in the store's memory from `from`: a final block at or above it
/// and at most [`MARK_EVERY`] heights up, an index mark
/// ([`Index::walk_from`]) or the finalized block. A final block's
/// ancestors are all final, so the walk stays on the finalized chain.
/// `None`, never another block, when `from` is out of reach, or a block on
/// the way is missing, invalid or not at the height it should be.
pub fn final_at(blocks: &dyn BlockRead, from: (u64, B32), height: u64) -> Option<Walked> {
    let (top, mut at) = from;
    if top < height || top - height > MARK_EVERY {
        return None;
    }
    let mut child = None;
    for want in (height..=top).rev() {
        let Some(Known::Valid(info)) = blocks.known(&at) else { return None };
        if info.height != want || info.root != at {
            return None;
        }
        if want == height {
            return Some(Walked { block: info, child });
        }
        child = Some(at);
        at = info.parent;
    }
    None
}

/// A store with no blocks, for the tests of queries that read none.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoBlocks;

impl BlockRead for NoBlocks {
    fn known(&self, _: &B32) -> Option<Known> {
        None
    }

    fn block_bytes(&self, _: &B32) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(None)
    }

    fn roots_at(&self, _: u64) -> Vec<B32> {
        Vec::new()
    }
}

/// 7.4's next payout of `account` at `view`, the head's state, under
/// `rules`, the head's rule set (chain-exec's `awards::next_payout`, whose
/// doc asks for the rule set in force at the head): `Ok(None)` on neither
/// of the settle's lists.
pub fn next_payout_of<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    account: &B32,
) -> Result<Option<payout::Payout>, ExecError> {
    Ok(chain_exec::awards::next_payout(view, rules, account)?.map(|p| payout::Payout {
        day: p.day,
        first_day: p.first_day,
        last_day: p.last_day,
        expected: p.expected,
    }))
}

/// Wallet `address`'s next nonce in `view`: its namespace is (zero, its
/// address word, lane 0), P61 1.3.
pub fn wallet_nonce<V: StateView + ?Sized>(view: &V, address: &[u8; 20]) -> Result<u64, ExecError> {
    let mut word = ZERO32;
    word[12..].copy_from_slice(address);
    chain_exec::nonce::expected(view, &ZERO32, &word, 0)
}

/// How far back the read looks for Roster records: more than 8.1 keeps.
const ROSTER_DAYS: u32 = 16;

impl AccountRead {
    /// Account `own` as `view`, the head's state, holds it on UTC day `day`,
    /// with the roster lists `rosters` holds; its balances in `currency`,
    /// the currency asset of the rule set in force at the head.
    pub fn of<V: StateView + ?Sized>(
        view: &V,
        rosters: &dyn RosterRead,
        own: &OwnAccount,
        day: u32,
        currency: &B32,
    ) -> Result<AccountRead, ExecError> {
        let a = own.account;
        let mut r = AccountRead { account: a, address: own.address, day, ..AccountRead::default() };
        r.spendable = balance(view, HolderKind::Address, &a, currency)?;
        if let Some(address) = &own.address {
            r.next_nonce = wallet_nonce(view, address)?;
        }
        let sa_key = keys::settle_account(&a);
        let sa = chain_state::records::exists(view, &sa_key)?
            .then(|| typed::get::<SettleAccount, _>(view, &sa_key))
            .transpose()?;
        let mut bucket_keys = vec![ZERO32];
        if let Some(sa) = &sa {
            for i in 1..sa.buckets {
                bucket_keys.push(typed::get::<BucketAt, _>(view, &keys::bucket_at(&a, i))?.key_id);
            }
        }
        for k in bucket_keys {
            let h = holder(&a, &k);
            let b = typed::get::<Bucket, _>(view, &keys::bucket(&a, &k))?;
            let read = BucketRead {
                key_id: k,
                last_day: b.last_day,
                cycle: b.cycle,
                award: b.award,
                released: b.released,
                fees: b.fees,
                forfeited: b.forfeited,
                charged: b.charged,
                unvested: balance(view, HolderKind::Unvested, &h, currency)?,
                fee_accrual: balance(view, HolderKind::FeeAccrual, &h, currency)?,
                entries: typed::get::<VestEntries, _>(view, &keys::vest_entries(&a, &k))?.entries,
            };
            r.vesting = r.vesting.checked_add(read.unvested).ok_or(ExecError::Invariant("unvested past u128"))?;
            r.buckets.push(read);
        }
        let va_key = keys::validator_auth(&a);
        if chain_state::records::exists(view, &va_key)? {
            let va = typed::get::<ValidatorAuth, _>(view, &va_key)?;
            r.authorized = va.keys > 0;
            r.last_vote_ms = va.last_vote_ms;
            r.authorized_ms = va.authorized_ms;
            r.listed = va.candidate_at != 0;
        }
        // The account's keys: KeyAuthAt from index 0 while it exists.
        let mut ids = Vec::new();
        for i in 0..=u8::MAX {
            let k = keys::key_auth_at(&a, i);
            if !chain_state::records::exists(view, &k)? {
                break;
            }
            ids.push(typed::get::<KeyAuthAt, _>(view, &k)?.key_id);
        }
        // This computer's keys the list lacks still show, as not named.
        for k in &own.keys {
            if !ids.contains(&k.key_id) {
                ids.push(k.key_id);
            }
        }
        let today = roster_list(view, rosters, day)?;
        for id in ids {
            let ka = typed::get::<KeyAuth, _>(view, &keys::key_auth(&id))?;
            let mine = own.keys.iter().find(|k| k.key_id == id);
            let named = ka.account == a && ka.status == KeyAuth::NAMED;
            let slice = today.and_then(|l| entry(l, &id)).filter(|e| e.account == a).map_or(0, |e| e.weight);
            let kd = typed::get::<KeyDay, _>(view, &keys::key_day(day, &id))?;
            let (blocks, vote_weight) = if kd.account == a { (kd.blocks, kd.votes) } else { (0, 0) };
            let votes = if slice == 0 { 0 } else { u32::try_from(vote_weight / u128::from(slice)).unwrap_or(u32::MAX) };
            r.keys.push(KeyRead {
                key_id: id,
                pubkey: if ka.account == a { ka.pubkey.0 } else { [0; 48] },
                own: mine.is_some(),
                name: mine.and_then(|k| k.name.clone()),
                named,
                share: if named { ka.share } else { 0 },
                slice,
                blocks,
                votes,
                vote_weight,
            });
        }
        let key_ids: Vec<B32> = r.keys.iter().map(|k| k.key_id).collect();
        for d in day.saturating_sub(ROSTER_DAYS)..=day {
            if let Some(list) = roster_list(view, rosters, d)? {
                let on = key_ids.iter().any(|id| entry(list, id).is_some_and(|e| e.account == a));
                r.rosters.push((d, on));
            }
        }
        r.incident_day = typed::get::<Incident, _>(view, &keys::incident(&a))?.last_incident_day;
        Ok(r)
    }
}

/// Day `day`'s roster list, when the state keeps its Roster record and the
/// store its list.
fn roster_list<'r, V: StateView + ?Sized>(
    view: &V,
    rosters: &'r dyn RosterRead,
    day: u32,
) -> Result<Option<&'r [RosterEntry]>, ExecError> {
    let k = keys::roster(day);
    if !chain_state::records::exists(view, &k)? {
        return Ok(None);
    }
    let rec = typed::get::<Roster, _>(view, &k)?;
    Ok(rosters.list(day, &rec.roster_root))
}

/// Key `id`'s entry in a roster list, which is ascending by keyId.
fn entry<'l>(list: &'l [RosterEntry], id: &B32) -> Option<&'l RosterEntry> {
    list.binary_search_by(|e| e.key_id.cmp(id)).ok().and_then(|i| list.get(i))
}

impl DayRead {
    /// Day `day`'s award inputs in `view`, the head's state at slot
    /// `head_slot`, under `sched`.
    pub fn of<V: StateView + ?Sized>(
        view: &V,
        sched: &Schedule,
        day: u32,
        head_slot: u64,
    ) -> Result<DayRead, ExecError> {
        let vote_total = typed::get::<AwardDay, _>(view, &keys::award_day(day))?.vote_total;
        let first_slot = sched.slot_at_ms(u64::from(day).saturating_mul(DAY_MS)).unwrap_or(0);
        let rules = sched.rules_at(head_slot).ok_or(ExecError::Invariant("a slot past the rule schedule"))?;
        let issued = typed::get::<Asset, _>(view, &keys::asset(&rules.currency_asset))?.issued;
        let finished_day = typed::get::<SettleCursorRecord, _>(view, &keys::settle_cursor())?.finished_day;
        Ok(DayRead { day, vote_total, issued, first_slot, head_slot, finished_day })
    }
}

/// The chain as one pass of the driver left it. A clone shares its index
/// and holds no State.
#[derive(Clone, Debug)]
pub struct ChainRead {
    pub head: Point,
    pub finalized: Point,
    /// The finalized checkpoint's epoch.
    pub finalized_epoch: u64,
    /// The latest TDH day the chain had applied at the finalized block
    /// (`Meta.tdhCycleCurrent` in its state), 0 before any: what a release's
    /// chain checkpoint names (`chain_checkpoint.py write`).
    pub finalized_tdh_day: u32,
    /// The safe block, Ethereum's "safe" tag: fork choice's justified
    /// checkpoint's block, or the highest block of the head's chain it
    /// descends from ([`safe_point`]). The blocks on the head's chain at or
    /// below it are safe, final ones too.
    pub safe: Point,
    /// The epoch of the justified checkpoint that makes `safe` safe; at the
    /// finalized block, the later of it and `finalized_epoch`.
    pub safe_epoch: u64,
    /// The blocks above the finalized one the head descends from: with the
    /// final ones, the index rows on the head's chain.
    pub above_final: BTreeSet<B32>,
    /// 6.2's base fee of each resource for the head's child, `(resource,
    /// per unit)`.
    pub base_fees: Vec<(u8, u128)>,
    pub schedule: Arc<Schedule>,
    pub own: Arc<Vec<OwnAccount>>,
    /// Each own account as the head's state holds it, in `own`'s order;
    /// one the state couldn't be read for is marked `unread`.
    pub accounts: Vec<AccountRead>,
    /// The head's day's award inputs; `None` when the state couldn't be
    /// read for them.
    pub day: Option<DayRead>,
    /// The head state's record count, both trees (5.4).
    pub state_records: u64,
    /// The index, written by the driver only; a reader holds its lock for
    /// one query.
    pub index: Arc<RwLock<Index>>,
    /// When the pass made it, Unix ms.
    pub at_ms: u64,
    /// The TDH days the chain agrees by attestation, as the pass left them
    /// ([`days::DaysIndex`], rule version 5): the read port fills it, and
    /// `GET /chain/days` reads it without touching the state.
    pub days: Arc<days::DaysRead>,
}

impl OnChain for ChainRead {
    fn above_final(&self, root: &B32) -> bool {
        self.above_final.contains(root)
    }

    fn final_height(&self) -> u64 {
        self.finalized.height
    }

    fn safe_height(&self) -> u64 {
        self.safe.height
    }
}

/// How far [`safe_point`] walks down from the justified checkpoint's block
/// to the head's chain: a catch-up's batch, or a branch's blocks above where
/// it parts from the head's, past which the finalized block stands in.
pub const SAFE_WALK: usize = 4_096;

/// The safe block of a read whose head's chain holds `above_final` over its
/// finalized block `finalized`, of epoch `finalized_epoch`, with fork
/// choice's store's justified checkpoint `justified` (P61 8.8 `justified`),
/// `at` giving a held block's point and parent: the highest block of the
/// head's chain that the checkpoint's block is or descends from, with the
/// checkpoint's epoch. That is the checkpoint's block itself whenever the
/// head's chain holds it, the usual case. With none, or no way down to the
/// head's chain within [`SAFE_WALK`] blocks, the finalized block.
///
/// This is Ethereum's "safe" block, consensus-specs' safe-block rule
/// (`get_safe_beacon_block_root` returns `store.justified_checkpoint.root`),
/// read from the store fork choice keeps (8.8), not from a state:
/// - the head walk starts at the store's `justified`, so the head always
///   descends from its block, and with it from every block that block
///   descends from: no vote weight moves the head below them. They leave
///   the chain only when `justified` itself moves to another branch, which
///   takes a conflicting checkpoint justified there: more than two thirds
///   of the active weight, which under 8.4's floor can be just over a third
///   of W - F (fork choice's "justified-branch" alert);
/// - the head state's `currJustified` (8.4) is one block's view: it lags
///   the store's at an epoch's start, before the epoch's first block, and a
///   state on another branch can name another;
/// - the store's `unrealizedJustified` is a checkpoint fork choice doesn't
///   start its walk from until the next epoch's tick, so a block below it
///   is not yet kept by the walk.
///
/// The engine's head can trail fork choice's: in the pass where the
/// justified checkpoint's weights come before its blocks are imported, in
/// a catch-up whose batches carry `justified` past the head, and while fork
/// choice waits for a new checkpoint's weights (`Head::NoWeights`). The
/// walk down to the head's chain keeps the safe block where it was then,
/// never below it, and calls no block off that chain safe. So while the
/// node runs, the safe block moves back only on a "justified-branch"
/// alert, to where the two branches part. A restart can move it back with
/// no alert: the restore sets aside a written justified checkpoint that is
/// off the finalized one's chain, or the node takes a release's checkpoint.
pub fn safe_point(
    justified: Option<ChainCheckpoint>,
    finalized: Point,
    finalized_epoch: u64,
    above_final: &BTreeSet<B32>,
    at: impl Fn(&B32) -> Option<(Point, B32)>,
) -> (Point, u64) {
    let Some(j) = justified else { return (finalized, finalized_epoch) };
    let mut r = j.root;
    for _ in 0..=SAFE_WALK {
        if r == finalized.root {
            // Or a later epoch's checkpoint on the finalized block itself,
            // after empty slots.
            return (finalized, finalized_epoch.max(j.epoch));
        }
        let Some((p, parent)) = at(&r) else { break };
        if above_final.contains(&r) {
            return if p.height > finalized.height { (p, j.epoch) } else { (finalized, finalized_epoch) };
        }
        r = parent;
    }
    (finalized, finalized_epoch)
}

/// The fee rules of a rule set (3.2's `feeResource` keys), as 6.2 reads
/// them.
pub fn fee_rules_of(rules: &Rules) -> Option<FeeRules> {
    let resources = rules
        .fee_resources
        .iter()
        .map(|(id, r)| {
            let res = FeeResource {
                kind: r.kind,
                section_id: r.section_id,
                target_per_slot: r.target_per_slot,
                max_per_block: r.max_per_block,
                min_base_fee: r.min_base_fee,
                change_denominator: r.change_denominator,
            };
            (*id, res)
        })
        .collect();
    FeeRules::new(resources).ok()
}

impl ChainRead {
    /// The read of `engine` as it stands, with the rule schedule `schedule`
    /// (the engine's, shared once), this computer's `own` accounts and the
    /// driver's `index`, at `now_ms`. `finalized_epoch` is fork choice's
    /// finalized checkpoint's; with none, the finalized block's epoch.
    /// `justified` is fork choice's store's justified checkpoint, which
    /// gives the safe block ([`safe_point`]); with none, the finalized
    /// block is the safe one.
    pub fn build<S: Store, P: Clone + Ord + core::fmt::Debug>(
        engine: &Engine<S, P>,
        schedule: Arc<Schedule>,
        own: Arc<Vec<OwnAccount>>,
        index: Arc<RwLock<Index>>,
        finalized_epoch: Option<u64>,
        justified: Option<ChainCheckpoint>,
        now_ms: u64,
    ) -> Result<ChainRead, EngineError> {
        let tree = engine.tree();
        let sched = engine.sched();
        let base = tree.base();
        let slot_ms = |slot: u64| sched.slot_start_ms(slot).unwrap_or(0);
        let finalized = Point { root: base.root, slot: base.slot, height: base.height, time_ms: slot_ms(base.slot) };
        let head_root = tree.head();
        let head = match tree.get(&head_root) {
            Some(h) => {
                Point { root: head_root, slot: h.record.slot, height: h.record.height, time_ms: slot_ms(h.record.slot) }
            }
            None => finalized,
        };
        let above_final: BTreeSet<B32> = tree.branch(&head_root).map(|v| v.into_iter().collect()).unwrap_or_default();
        let day = u32::try_from(head.time_ms / DAY_MS).unwrap_or(u32::MAX);
        let view = tree.head_state();
        // The head's rule set: the currency it pays in, and the one the
        // next payout reads under.
        let head_rules = sched.rules_at(head.slot);
        let currency = head_rules.map(|r| r.currency_asset).unwrap_or_default();
        // An account the state couldn't be read for stays, marked, so a
        // reader never takes another account for it.
        let accounts = own
            .iter()
            .map(|o| {
                let mut r = AccountRead::of(view, engine.store(), o, day, &currency).unwrap_or_else(|_| AccountRead {
                    account: o.account,
                    address: o.address,
                    unread: true,
                    day,
                    ..AccountRead::default()
                });
                if !r.unread {
                    r.next_payout = head_rules.and_then(|x| next_payout_of(view, x, &o.account).ok().flatten());
                }
                // A nonce the finalized state used is used for good; 0, so
                // nothing reads as replaced, when it can't be read.
                if let Some(address) = o.address.filter(|_| !r.unread) {
                    r.final_next_nonce = wallet_nonce(&base.state, &address).unwrap_or(0);
                }
                r
            })
            .collect();
        let (app, registration) = view.len();
        let base_fees = sched
            .rules_at(head.slot.saturating_add(1))
            .and_then(fee_rules_of)
            .and_then(|fr| base_fees_of(view, &fr).ok())
            .unwrap_or_default();
        let finalized_epoch = finalized_epoch.or_else(|| sched.epoch(base.slot)).unwrap_or(0);
        let (safe, safe_epoch) = safe_point(justified, finalized, finalized_epoch, &above_final, |r| {
            tree.get(r).map(|h| {
                let s = h.record.slot;
                (Point { root: *r, slot: s, height: h.record.height, time_ms: slot_ms(s) }, h.record.parent)
            })
        });
        Ok(ChainRead {
            head,
            finalized,
            finalized_epoch,
            finalized_tdh_day: typed::get::<typed::Meta, _>(&base.state, &keys::meta())
                .map_or(0, |m| m.tdh_cycle_current),
            safe,
            safe_epoch,
            above_final,
            base_fees,
            schedule,
            own,
            accounts,
            day: DayRead::of(view, sched, day, head.slot).ok(),
            state_records: app.saturating_add(registration),
            index,
            at_ms: now_ms,
            days: Arc::default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use chain_exec::money::credit;
    use chain_exec::typed::{put, BlsKey};
    use chain_state::State;

    use super::*;

    const A: B32 = [0xa1; 32];
    const K1: B32 = [0x61; 32];
    const K2: B32 = [0x62; 32];
    const DAY: u32 = 20_770;

    struct Lists(Vec<RosterEntry>);

    impl RosterRead for Lists {
        fn list(&self, day: u32, root: &B32) -> Option<&[RosterEntry]> {
            (day == DAY && *root == [0x71; 32]).then_some(self.0.as_slice())
        }
    }

    fn entry(key_id: B32, account: B32, weight: u64) -> RosterEntry {
        RosterEntry { key_id, pubkey: [0; 48], account, weight, first: false, active: true }
    }

    fn named(s: &mut State, i: u8, k: &B32, share: u16, status: u8) {
        put(s, &keys::key_auth_at(&A, i), &KeyAuthAt { key_id: *k }).unwrap();
        let ka = KeyAuth { account: A, pubkey: BlsKey([k[0]; 48]), share, status, changed_day: DAY - 1, index: i };
        put(s, &keys::key_auth(k), &ka).unwrap();
    }

    /// An account as the head's state holds it: its balances and buckets
    /// with their VestEntries, its keys through KeyAuthAt with today's
    /// KeyDay and roster slice, the kept rosters it is on, and its
    /// incident's day. Its votes are the KeyDay's weight over the key's
    /// slice.
    #[test]
    fn an_account_reads_whole_from_the_heads_state() {
        let mut s = State::new();
        credit(&mut s, HolderKind::Address, &A, &chain_tx::ids::asset_fake6529(), 9).unwrap();
        put(&mut s, &keys::settle_account(&A), &SettleAccount { index: 4, buckets: 2 }).unwrap();
        put(&mut s, &keys::bucket_at(&A, 1), &BucketAt { key_id: K1 }).unwrap();
        let bucket =
            Bucket { index: 1, last_day: DAY - 1, cycle: DAY - 1, award: 50, released: 2, ..Bucket::default() };
        put(&mut s, &keys::bucket(&A, &K1), &bucket).unwrap();
        credit(&mut s, HolderKind::Unvested, &holder(&A, &K1), &chain_tx::ids::asset_fake6529(), 48).unwrap();
        credit(&mut s, HolderKind::Unvested, &holder(&A, &ZERO32), &chain_tx::ids::asset_fake6529(), 7).unwrap();
        credit(&mut s, HolderKind::FeeAccrual, &holder(&A, &K1), &chain_tx::ids::asset_fake6529(), 3).unwrap();
        let entries =
            vec![VestEntry { day: DAY - 2, part: 0, left: 18 }, VestEntry { day: DAY - 1, part: 0, left: 30 }];
        put(&mut s, &keys::vest_entries(&A, &K1), &VestEntries { entries: entries.clone() }).unwrap();
        let va = ValidatorAuth { keys: 1, last_vote_ms: 1_000, ..ValidatorAuth::default() };
        put(&mut s, &keys::validator_auth(&A), &va).unwrap();
        named(&mut s, 0, &K1, 10_000, KeyAuth::NAMED);
        named(&mut s, 1, &K2, 0, KeyAuth::DROPPED);
        put(&mut s, &keys::key_day(DAY, &K1), &KeyDay { account: A, blocks: 3, votes: 70, index: 0 }).unwrap();
        put(&mut s, &keys::roster(DAY), &Roster { roster_root: [0x71; 32], ..Roster::default() }).unwrap();
        put(&mut s, &keys::incident(&A), &Incident { last_incident_day: DAY - 2, ..Incident::default() }).unwrap();
        let lists = Lists(vec![entry(K1, A, 10), entry(K2, [0xb2; 32], 4)]);
        let own =
            OwnAccount { account: A, address: None, keys: vec![OwnKey { key_id: K1, name: Some("Mac mini".into()) }] };
        let r = AccountRead::of(&s, &lists, &own, DAY, &chain_tx::ids::asset_fake6529()).unwrap();
        assert_eq!((r.spendable, r.vesting), (9, 55));
        assert_eq!(r.buckets.len(), 2);
        assert_eq!((r.buckets[1].key_id, r.buckets[1].award, r.buckets[1].fee_accrual), (K1, 50, 3));
        assert_eq!((&r.buckets[1].entries, r.buckets[0].entries.len()), (&entries, 0), "VestEntries, none for the own");
        assert!(r.authorized);
        assert_eq!(r.last_vote_ms, 1_000);
        let k1 = &r.keys[0];
        assert!(k1.own && k1.named);
        assert_eq!((k1.share, k1.slice, k1.blocks, k1.votes, k1.vote_weight), (10_000, 10, 3, 7, 70));
        assert_eq!(k1.name.as_deref(), Some("Mac mini"));
        assert_eq!(k1.pubkey, [0x61; 48]);
        let k2 = &r.keys[1];
        assert!(!k2.own && !k2.named, "a dropped key, its roster entry another account's");
        assert_eq!((k2.share, k2.slice, k2.votes), (0, 0, 0));
        assert_eq!(r.rosters, vec![(DAY, true)]);
        assert_eq!((r.on(DAY), r.on(DAY - 1)), (Some(true), None));
        assert_eq!(r.incident_day, DAY - 2);
    }

    /// A key of this computer the account's list doesn't hold still shows,
    /// not named; with no records the account reads as empty.
    #[test]
    fn an_own_key_the_account_doesnt_name_shows_unnamed() {
        let s = State::new();
        let own = OwnAccount { account: A, address: Some([0xa1; 20]), keys: vec![OwnKey { key_id: K1, name: None }] };
        let r = AccountRead::of(&s, &Lists(Vec::new()), &own, DAY, &chain_tx::ids::asset_fake6529()).unwrap();
        assert_eq!(r.keys.len(), 1);
        assert!(r.keys[0].own && !r.keys[0].named);
        assert!(!r.authorized && r.rosters.is_empty() && r.buckets.len() == 1);
        assert_eq!((r.spendable, r.vesting, r.incident_day, r.next_nonce), (0, 0, 0, 0));
    }

    /// A query reads the store's blocks as the store answers: what it knows
    /// of a root, a block's bytes, the roots at a slot.
    #[test]
    fn a_query_reads_the_stores_blocks() {
        use crate::store::mem::MemStore;
        use crate::store::BlockRecord;
        let mut st = MemStore::new();
        let rec = BlockRecord {
            root: [7; 32],
            parent: [0; 32],
            slot: 3,
            height: 1,
            day: 0,
            beside: chain_block::frame::Beside::default(),
        };
        st.put_block(&rec, b"bytes").unwrap();
        let blocks: &dyn BlockRead = &st;
        assert_eq!(blocks.known(&[7; 32]), Some(Known::Valid(rec.info())));
        assert_eq!(blocks.block_bytes(&[7; 32]).unwrap(), Some(b"bytes".to_vec()));
        assert_eq!((blocks.roots_at(3), blocks.roots_at(4)), (vec![[7; 32]], vec![]));
        assert_eq!(blocks.known(&[8; 32]), None);
        let none: &dyn BlockRead = &NoBlocks;
        assert!(none.known(&[7; 32]).is_none() && none.block_bytes(&[7; 32]).unwrap().is_none());
    }

    /// The wallet's next nonce comes from the state its balance does: its
    /// namespace (zero, its address word, lane 0).
    #[test]
    fn the_wallets_next_nonce_is_read_with_its_balance() {
        let mut s = State::new();
        let mut word = ZERO32;
        word[12..].copy_from_slice(&[0xa1; 20]);
        chain_exec::nonce::set_next(&mut s, &ZERO32, &word, 0, 3).unwrap();
        chain_exec::nonce::set_next(&mut s, &ZERO32, &word, 1, 9).unwrap();
        credit(&mut s, HolderKind::Address, &A, &chain_tx::ids::asset_fake6529(), 5).unwrap();
        let own = OwnAccount { account: A, address: Some([0xa1; 20]), keys: Vec::new() };
        let r = AccountRead::of(&s, &Lists(Vec::new()), &own, DAY, &chain_tx::ids::asset_fake6529()).unwrap();
        assert_eq!((r.spendable, r.next_nonce), (5, 3), "lane 0's");
        assert_eq!(wallet_nonce(&s, &[0xa2; 20]).unwrap(), 0, "another wallet's");
        let identity = OwnAccount { address: None, ..own };
        assert_eq!(
            AccountRead::of(&s, &Lists(Vec::new()), &identity, DAY, &chain_tx::ids::asset_fake6529())
                .unwrap()
                .next_nonce,
            0
        );
    }

    /// The next payout's read: chain-exec's over the same state, each
    /// field in its place. Off the roster it is the best-effort walk's
    /// estimate (`expected`), over several days.
    #[test]
    fn the_next_payout_is_chain_execs_off_the_roster() {
        use chain_exec::typed::{OffRosterAccount, OffRosterWalk, SettleCursorRecord};
        let rules = Rules::v1([7; 32]);
        let mut s = State::new();
        put(&mut s, &keys::settle_cursor(), &SettleCursorRecord { finished_day: DAY, day: 0, ..Default::default() })
            .unwrap();
        put(&mut s, &keys::bucket(&A, &ZERO32), &Bucket { cycle: DAY - 6, ..Bucket::default() }).unwrap();
        put(&mut s, &keys::off_roster_account(&A), &OffRosterAccount { place: 3 }).unwrap();
        put(&mut s, &keys::off_roster_walk(), &OffRosterWalk { count: 5, next: 0, left: 5 }).unwrap();
        let got = next_payout_of(&s, &rules, &A).unwrap().expect("off the roster");
        let want = chain_exec::awards::next_payout(&s, &rules, &A).unwrap().unwrap();
        assert_eq!(
            (got.day, got.first_day, got.last_day, got.expected),
            (want.day, want.first_day, want.last_day, want.expected)
        );
        assert!(got.expected, "the best-effort walk's estimate");
        assert!(got.first_day < got.last_day && got.last_day < got.day, "several days, paid later: {got:?}");
        assert_eq!(next_payout_of(&s, &rules, &[0xb9; 32]).unwrap(), None, "on neither list");
    }
}
