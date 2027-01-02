//! [`OwnDays`]: this node's own TDH days, as the daily path computed them,
//! kept under `<data>/chain/<tag>/days/` and read by the engine through
//! [`Daily`].
//!
//! The daily path hands each computed day over once, right after it
//! computes it ([`OwnDays::derive`], then [`OwnDays::put`], called off
//! the daily path's thread by the node's feed; [`OwnDays::computed`] does
//! both). The day is derived ([`super::derive`]) and written
//! whole to `days/<day>.bin` before it is given out: `day()` is `Some` only
//! for a day whose file is whole and whose lists give the roots and counts
//! of its item. A day the daily path couldn't hand over (a capture that
//! failed, a crash between the computation and the file) is never given
//! out: the engine holds the block that applies it and follows nothing
//! past it. Only a block at or below a trusted checkpoint takes its day as
//! an old day, its lists fetched on `chain-tdh-lists` (P61 5.2): from rc.22
//! the release's chain checkpoint (below). Any other block waits for good:
//! the node's CHAIN_DAY_MISSING says so (`node::chain_engine::import_log`).
//! The daily path is never asked to compute a day again, and nothing here
//! takes a lock it waits on but OwnDays' own write lock, held for one
//! day's write (the engine's and the feed's threads take it for the
//! chain's days). A day it computed that never reached here (computed
//! before the chain bridge existed, or a hand-over lost) is worked out again
//! by the node's backfill (`node::backfill`): from the eth store alone, on
//! the node's compute lane, then [`OwnDays::computed_again`], which writes
//! the same file the hand-over writes and marks it `<day>.again`. A block
//! whose item differs from such a day is held, never marked invalid
//! ([`super::Daily::again`]).
//!
//! **The file:** `"6529-own-tdh-day"` and a format byte 1; the
//! TDH_DAILY_APPLY body (284 bytes); the wallet, change, pair and actor
//! lists, each a uint32 count and the entries as `chain-tdh-lists` carries
//! them ([`super::chunks`]); then the keccak256 of everything before it.
//! Written to a temporary name, flushed, renamed over `<day>.bin`. A file
//! that fails its hash or its roots is damaged: reported, never given out.
//!
//! **Which days:** the genesis day (entry 0's activation day, whose change
//! list is empty) and later. Day N after it needs day N - 1's wallet list
//! for its change list: this node's own day N - 1, else the engine's
//! applied lists of it ([`OwnDays::set_prev_lists`]). Under rule version 5
//! the order is the other way ([`OwnDays::set_follow_chain`]): the chain's
//! applied day N - 1 first, else this node's own. A node whose own day
//! differed once would otherwise differ every day after (design 2.1). A
//! day N made on its own N - 1 before the chain applied another is made
//! again on the chain's when the signer asks for it
//! ([`Daily::follow_applied`]). A file goes only
//! when it is both [`KEEP_DAYS`] below the newest day and below the day
//! before the chain's latest applied one ([`OwnDays::set_applied`]), so a
//! halt never loses a day the chain has still to apply.
//!
//! **The chain's days (rc.22).** A day at or below the release's chain
//! checkpoint comes as an old day: the engine takes the block's item as
//! carried and its lists fetched from peers, on the release's chain. Once
//! such a block is final the engine gives the day here
//! ([`Daily::chain_day`], [`OwnDays::take_chain_day`]): written as any day
//! is and marked `<day>.chain`, in place of a day of this node's own that
//! differs. So a node that never computed day N makes day N + 1's change
//! list from the chain's N, and a day of its own made on another N is
//! made again. Once the engine trusts the checkpoint the run uses
//! ([`OwnDays::set_checkpoint`], [`Daily::trusted_release`]), the backfill
//! wants no day at or below its TDH day ([`OwnDays::old_through`]), and a
//! pending day there is let go: the chain gives those days.
//!
//! **The identity switch's rule (0.28.0).** From the switch's day C on, TDH
//! groups wallets by the switch (tdh-v1.5), not NFTDelegation's events. A
//! release whose schedule had no switch computed those days under tdh-v1.4
//! and wrote them here. At start the node's wiring names the rule in force
//! ([`OwnDays::set_rule_from`]): each own day from C on under another rule
//! is set aside, kept in `old-rule/`, and never given out; the daily
//! path, which the node has computing the day again, hands it over anew, or
//! the backfill works it out again. The chain's days stand.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chain_exec::daily::TdhDailyApply;
use chain_exec::params::DAY_MS;
use chain_exec::tdh::{self, Lists, TdhLeaf};
use chain_tx::hash::{keccak256, B32};
use commit::tdh::{build_export, CycleHeader, Sinks};
use tdh_core::consolidation::DelegationEvent;
use tdh_core::registry::Registry;
use tdh_core::snapshot::CycleOutput;

use super::chunks::{read_entries, Entries, List, Reader};
use super::derive::{own_day_on, with_changes, Computed, DeriveError, DevnetTdh, Prev};
use super::{Daily, DayFacts, OwnDay};

/// The file's first bytes.
pub const MAGIC: &[u8; 16] = b"6529-own-tdh-day";
/// A day's facts file's first bytes (`<day>.facts`, [`OwnDays::put_facts`]).
pub const FACTS_MAGIC: &[u8; 16] = b"6529-tdh-facts-1";
/// A facts file's length: the magic, the history root and count, the
/// source class, then the keccak256 of all before it.
const FACTS_LEN: usize = 16 + 32 + 8 + 1 + 32;

/// The folder, inside the days' own, of API mode's token rows
/// ([`OwnDays::keep_tokens`]): `tokens/<day>.bin`, `"6529-tdh-tokens1"`,
/// a uint32 count, the rows (cid, contract, tokenId, tokenTDH: 92 bytes
/// each, ascending as the token list), then the keccak256 of everything
/// before it.
pub const TOKENS_DIR: &str = "tokens";
const TOKENS_MAGIC: &[u8; 16] = b"6529-tdh-tokens1";

/// One leaf of a day's token list (P28 4.4), as the export builds it:
/// ascending by (cid, contract, tokenId).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenRow {
    pub cid: B32,
    pub contract: [u8; 20],
    /// The token id, uint256 big-endian.
    pub token_id: [u8; 32],
    pub token_tdh: u64,
}

/// The token list's root (`tokenRoot`) over `rows`.
pub fn token_root(rows: &[TokenRow]) -> B32 {
    let leaves: Vec<B32> = rows
        .iter()
        .map(|r| {
            commit::tdh::TokenLeaf {
                cid: r.cid,
                contract: tdh_core::types::Address(r.contract),
                token_id: tdh_core::bignum::U256(r.token_id),
                token_tdh: r.token_tdh,
            }
            .hash()
        })
        .collect();
    commit::tree::root("6529.TdhTokenRoot.v1", &leaves)
}

fn encode_tokens(rows: &[TokenRow]) -> Vec<u8> {
    let mut b = Vec::with_capacity(16 + 4 + rows.len() * 92 + 32);
    b.extend_from_slice(TOKENS_MAGIC);
    b.extend_from_slice(&u32::try_from(rows.len()).unwrap_or(u32::MAX).to_be_bytes());
    for r in rows {
        b.extend_from_slice(&r.cid);
        b.extend_from_slice(&r.contract);
        b.extend_from_slice(&r.token_id);
        b.extend_from_slice(&r.token_tdh.to_be_bytes());
    }
    let h = keccak256(&b);
    b.extend_from_slice(&h);
    b
}

fn decode_tokens(b: &[u8]) -> Option<Vec<TokenRow>> {
    let (body, h) = b.split_at(b.len().checked_sub(32)?);
    if keccak256(body) != *h || body.get(..16)? != TOKENS_MAGIC {
        return None;
    }
    let n = u32::from_be_bytes(body.get(16..20)?.try_into().ok()?) as usize;
    let rows = body.get(20..)?;
    if rows.len() != n.checked_mul(92)? {
        return None;
    }
    rows.chunks_exact(92)
        .map(|c| {
            Some(TokenRow {
                cid: c[..32].try_into().ok()?,
                contract: c[32..52].try_into().ok()?,
                token_id: c[52..84].try_into().ok()?,
                token_tdh: u64::from_be_bytes(c[84..].try_into().ok()?),
            })
        })
        .collect()
}
/// The file format.
pub const FORMAT: u8 = 1;
/// Days kept below the newest written.
pub const KEEP_DAYS: u32 = 8;
/// The folder, inside the days' own, that holds what a release before
/// rc.21 must never read as a computed day: the days worked out again
/// until the switch slot ([`OwnDays::set_switch`]) and their marks, and
/// the pending days an older release left ([`OwnDays::open`]).
pub const AGAIN_DIR: &str = "again";
/// Where, inside [`AGAIN_DIR`], the first rc.21 start moves the pending
/// days an older release derived: their actor lists may come from a
/// window with no B_(N-1), and the backfill works those days out again.
pub const OLD_PENDING_DIR: &str = "pending-before-rc21";
/// The mark, inside [`AGAIN_DIR`], that the first rc.21 open has moved
/// the older pending days aside.
const OPENED: &str = "opened-by-rc21";
/// The folder, inside the days' own, that keeps the days of this node's own
/// set aside for carrying another TDH rule than the one in force for them
/// ([`OwnDays::set_rule_from`]): `<day>.own` for a day in place,
/// `<day>.apart` for one in [`AGAIN_DIR`], `<day>.pending` for a pending
/// one. A name that holds other bytes keeps them, and the file takes the
/// first free `<name>.1`, `<name>.2`. Kept, never read again. The node's
/// store sets its cycles aside under the same name.
pub const OLD_RULE: &str = "old-rule";

static TMP: AtomicU64 = AtomicU64::new(0);

/// What the daily path computed for a day, as the node's feed hands it
/// over: the cycle header and the records of the computation.
#[derive(Clone, Copy, Debug)]
pub struct ComputedInput<'a> {
    pub header: &'a CycleHeader,
    /// tdh-core's output, which the export is rebuilt from.
    pub output: &'a CycleOutput,
    pub registry: &'a Registry,
    /// The export rule the computation ran under (chain 2: sinks kept).
    pub sinks: Sinks,
    /// The day's delegation events, from its canonical input.
    pub events: &'a [DelegationEvent],
    /// B_(N-1), from the input's previous cutoff.
    pub prev_cutoff: u64,
}

/// Why a computed day was not kept.
#[derive(Debug)]
pub enum BridgeError {
    /// Before the genesis day: the chain never applies it.
    BeforeGenesis,
    /// Day N - 1 isn't held, so day N's change list can't be made.
    NoPrevDay(u32),
    /// A day held a moment ago can no longer be read (its file damaged).
    Gone(u32),
    /// The export can't be rebuilt.
    Export(String),
    Derive(DeriveError),
    Io(io::Error),
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BridgeError::BeforeGenesis => write!(f, "the day is before the chain's genesis day"),
            BridgeError::NoPrevDay(d) => write!(
                f,
                "day {d} isn't held, so the next day's change list can't be made; the next day waits for finality \
                 and comes as an old day, its lists fetched from peers"
            ),
            BridgeError::Gone(d) => write!(f, "day {d} was held and can't be read now"),
            BridgeError::Export(e) => write!(f, "the export can't be rebuilt: {e}"),
            BridgeError::Derive(e) => write!(f, "{e}"),
            BridgeError::Io(e) => write!(f, "the day's file: {e}"),
        }
    }
}

impl std::error::Error for BridgeError {}

/// Day N - 1's applied wallet list as the engine holds it, for a day N
/// whose day before this node didn't compute itself.
pub type PrevLists = Box<dyn Fn(u32) -> Option<Arc<Vec<TdhLeaf>>> + Send + Sync>;

/// What a day written tells the engine's driver: the blocks waiting for it
/// are judged in its next pass ([`OwnDays::set_on_written`]).
pub type OnWritten = Arc<dyn Fn(u32) + Send + Sync>;

/// The latest TDH day the chain applied (`Meta.tdhCycleCurrent` at the
/// engine's head), or `None` before the first.
pub type Applied = Box<dyn Fn() -> Option<u32> + Send + Sync>;

/// Whether day N's change list is made on the chain's applied day N - 1
/// first (rule version 5 in force when day N applies).
pub type FollowChain = Box<dyn Fn(u32) -> bool + Send + Sync>;

/// This node's own TDH days.
pub struct OwnDays {
    dir: PathBuf,
    genesis_day: u32,
    held: Mutex<BTreeMap<u32, Arc<OwnDay>>>,
    damaged: Mutex<Vec<u32>>,
    prev_lists: Mutex<Option<PrevLists>>,
    applied: Mutex<Option<Applied>>,
    /// Rule version 5's order for the day before ([`OwnDays::set_follow_chain`]).
    /// None: rule versions 1 to 4's.
    follow_chain: Mutex<Option<FollowChain>>,
    /// The days' facts read or written ([`OwnDays::put_facts`]), the last
    /// [`KEEP_DAYS`].
    facts: Mutex<BTreeMap<u32, DayFacts>>,
    /// A devnet's wallet list for the chain ([`DevnetTdh`]); `None` off a
    /// devnet.
    devnet: Option<DevnetTdh>,
    on_written: Mutex<Option<OnWritten>>,
    /// The days kept pending, derived without their change list
    /// ([`OwnDays::derive_pending`]), each in `<day>.pending`.
    pending: Mutex<BTreeSet<u32>>,
    /// [`AGAIN_DIR`] under `dir`.
    again_dir: PathBuf,
    /// Whether the switch slot is reached: until it is, a day worked out
    /// again is written to [`AGAIN_DIR`]; once it is, those move into
    /// place ([`OwnDays::set_switch`]). None: reached.
    switch: Mutex<Option<Switch>>,
    /// The days in [`AGAIN_DIR`] moved into place.
    placed: std::sync::atomic::AtomicBool,
    /// API mode's token rows ([`OwnDays::keep_tokens`]): off on a validator.
    tokens: std::sync::atomic::AtomicBool,
    details: Arc<Mutex<super::details::Cache>>,
    profiles: std::sync::OnceLock<super::profiles::History>,
    /// The days worked out again ([`OwnDays::computed_again`]), each marked
    /// by `<day>.again` in [`AGAIN_DIR`]; and of those, the ones another
    /// validator's block has matched (`<day>.matched`), and the other
    /// validators' keys whose blocks differed from one in its change, pair
    /// or actor lists alone (`<day>.differed`, a keyId in hex a line), kept
    /// across restarts.
    again: Mutex<BTreeSet<u32>>,
    /// Of this node's own days (unmarked), the ones worked out again since
    /// and found the same (`<day>.verified`), or not: those the day worked
    /// out again replaces (`<day>.replaces`, also marked `.again`), read
    /// from [`AGAIN_DIR`] first until the switch slot moves them over.
    verified: Mutex<BTreeSet<u32>>,
    replaces: Mutex<BTreeSet<u32>>,
    /// The days an older release left, held at rc.21's first open
    /// (`<day>.older`): the ones checked ([`OwnDays::to_verify`]), and
    /// carried in no block of this node's until checked.
    older: Mutex<BTreeSet<u32>>,
    matched: Mutex<BTreeSet<u32>>,
    differed: Mutex<BTreeMap<u32, BTreeSet<B32>>>,
    /// Whether a keyId is one of this computer's own: its blocks' matches
    /// don't count ([`Daily::proposable`]). None: none are.
    own: Mutex<Option<OwnKeys>>,
    /// Whether the engine has read its head's applied day yet: the backfill
    /// wants no day before ([`OwnDays::wanted`]). None: it has.
    read: Mutex<Option<Read>>,
    /// The days the chain gave as old days ([`OwnDays::take_chain_day`]),
    /// each marked `<day>.chain` in [`AGAIN_DIR`].
    chain: Mutex<BTreeSet<u32>>,
    /// The release's chain checkpoint the run uses
    /// ([`OwnDays::set_checkpoint`]), and whether the engine trusts it yet
    /// ([`Daily::trusted_release`]). None: no checkpoint.
    old: Mutex<Option<Old>>,
    /// Held while a day is written ([`OwnDays::put_as`]).
    write: Mutex<()>,
    /// The chain's days whose write failed ([`Daily::chain_day`]), by day,
    /// tried again at the engine's next hand-off and at the feed's tick
    /// ([`OwnDays::retry_chain_days`]) until written or no longer needed.
    unwritten: Mutex<BTreeMap<u32, (TdhDailyApply, Arc<Lists>)>>,
    /// The TDH rule in force from a day on ([`OwnDays::set_rule_from`]):
    /// the identity switch's tdh-v1.5 from its day C. None: no switch.
    rule_from: Mutex<Option<(u32, B32)>>,
    /// The days with a file under another rule than the one in force that
    /// couldn't be set aside yet: never read nor given out, nor written
    /// over, until it is ([`OwnDays::retry_old_rule`]); and of those, the
    /// ones whose failure was said this run.
    stale: Mutex<BTreeSet<u32>>,
    stale_said: Mutex<BTreeSet<u32>>,
    /// The days with a file set aside into [`OLD_RULE`], this run or an
    /// earlier one ([`Daily::set_aside_for_rule`]).
    aside_days: Mutex<BTreeSet<u32>>,
}

/// What setting a day's files aside did ([`OwnDays::set_rule_from`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Aside {
    /// No file under another rule than the one in force.
    NotStale,
    /// Moved into [`OLD_RULE`].
    Moved,
    /// One couldn't be moved: the day waits.
    Failed,
}

/// The most chain's days kept for a retry: the lowest goes first. Only the
/// finalized state's applied day and the day before it are ever needed.
pub const UNWRITTEN_MAX: usize = 2;

/// How often the feed's thread tries again the chain's days whose write
/// failed ([`OwnDays::retry_chain_days`]), at most: its tick, 10 s.
pub const RETRY_EVERY_S: u64 = 10;

/// The release's chain checkpoint, as OwnDays keeps it.
#[derive(Clone, Copy, Debug)]
struct Old {
    epoch: u64,
    root: B32,
    /// The latest TDH day the chain had applied at its block, at least.
    day: u32,
    /// The engine took it as trusted: the days at or below `day` come from
    /// the chain as old days.
    trusted: bool,
}

/// What [`OwnDays::take_chain_day`] did with a day the chain applied as an
/// old day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainDay {
    /// Written as the chain's: this node held no such day.
    Written,
    /// Written as the chain's in place of this node's own day, which
    /// differed.
    Replaced,
    /// This node holds the same day already: nothing written but its mark.
    Held,
    /// Before the genesis day, or below the day before the chain's latest
    /// applied one or the release checkpoint's TDH day once trusted: no
    /// day's change list needs it any more.
    Passed,
    /// Its lists don't give its item's roots and counts: never written.
    Refused,
}

/// Whether a keyId is this computer's own.
pub type OwnKeys = Box<dyn Fn(&B32) -> bool + Send + Sync>;

/// Whether the chain's switch slot is reached, by this computer's clock.
pub type Switch = Box<dyn Fn() -> bool + Send + Sync>;

/// How many other validators' keys must have differed from a day worked
/// out again, in its lists alone, with none matching, before this node's
/// own blocks stop carrying it ([`Daily::proposable`]): 2. One key alone,
/// a node with a wrong day or a proposer putting junk in the item, would
/// stop every node that sees its block first.
pub const DIFFERED_KEYS: usize = 2;

fn hex_of(k: &B32) -> String {
    k.iter().map(|b| format!("{b:02x}")).collect()
}

fn key_of_hex(line: &str) -> Option<B32> {
    let line = line.trim();
    if line.len() != 64 || !line.is_ascii() {
        return None;
    }
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&line[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(k)
}

/// Whether the engine has read its head's applied TDH day yet.
pub type Read = Box<dyn Fn() -> bool + Send + Sync>;

/// How long [`OwnDays::finish_pending`] goes on asking the engine for the
/// lists of days before pending ones, in one call: 10 s. Each ask can wait
/// as long when the engine is slow or halted, and pending days whose day
/// before nobody gives would each cost one.
pub const FINISH_READS_MS: u64 = 10_000;

/// What [`OwnDays::finish_pending`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Finished {
    /// The days written whole, in order.
    pub written: Vec<u32>,
    /// Pending days let go, with why: a file that doesn't read, or a day
    /// the change list can't be made for.
    pub dropped: Vec<(u32, String)>,
}

impl std::fmt::Debug for OwnDays {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnDays").field("dir", &self.dir).field("genesis_day", &self.genesis_day).finish()
    }
}

impl OwnDays {
    /// The days under `dir`, made if missing; temporary files a crash left
    /// are removed. Files are read when first asked for.
    ///
    /// The first open by rc.21 or later (no [`AGAIN_DIR`] yet) moves the
    /// pending days an older release left into [`OLD_PENDING_DIR`]: they
    /// were derived with no check that the day had its B_(N-1), and the
    /// backfill works them out again. Nothing is deleted.
    pub fn open(dir: PathBuf, genesis_day: u32) -> io::Result<OwnDays> {
        fs::create_dir_all(&dir)?;
        let again_dir = dir.join(AGAIN_DIR);
        let opened = again_dir.join(OPENED);
        let first = !opened.exists();
        fs::create_dir_all(&again_dir)?;
        let mut pending = BTreeSet::new();
        for e in fs::read_dir(&dir)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if name.contains(".tmp") {
                fs::remove_file(e.path())?;
            } else if let Some(d) = name.strip_suffix(".bin").and_then(|n| n.parse::<u32>().ok()) {
                // A day an older release left: checked before it is carried.
                if first {
                    write_atomic(&again_dir, &again_dir.join(format!("{d}.older")), b"")?;
                }
            } else if let Some(d) = name.strip_suffix(".pending").and_then(|n| n.parse::<u32>().ok()) {
                if first {
                    let aside = again_dir.join(OLD_PENDING_DIR);
                    fs::create_dir_all(&aside)?;
                    fs::rename(e.path(), aside.join(&name))?;
                } else {
                    pending.insert(d);
                }
            }
        }
        if first {
            // Marked once every older pending day is aside: a crash before
            // moves the rest at the next open.
            write_atomic(&again_dir, &opened, b"")?;
        }
        let (mut again, mut matched, mut differed) = (BTreeSet::new(), BTreeSet::new(), BTreeMap::new());
        let (mut verified, mut replaces, mut older) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let mut chain = BTreeSet::new();
        for e in fs::read_dir(&again_dir)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            let day = |suffix: &str| name.strip_suffix(suffix).and_then(|n| n.parse::<u32>().ok());
            if name.contains(".tmp") {
                fs::remove_file(e.path())?;
            } else if let Some(d) = day(".again") {
                again.insert(d);
            } else if let Some(d) = day(".matched") {
                matched.insert(d);
            } else if let Some(d) = day(".verified") {
                verified.insert(d);
            } else if let Some(d) = day(".older") {
                older.insert(d);
            } else if let Some(d) = day(".replaces") {
                replaces.insert(d);
            } else if let Some(d) = day(".chain") {
                chain.insert(d);
            } else if let Some(d) = day(".differed") {
                // A line that isn't a keyId is skipped: the file is only
                // ever written whole, so none should be.
                let keys = fs::read_to_string(e.path()).unwrap_or_default();
                differed.insert(d, keys.lines().filter_map(key_of_hex).collect());
            }
        }
        Ok(OwnDays {
            dir,
            again_dir,
            switch: Mutex::new(None),
            placed: std::sync::atomic::AtomicBool::new(false),
            tokens: std::sync::atomic::AtomicBool::new(false),
            details: Arc::default(),
            profiles: std::sync::OnceLock::new(),
            genesis_day,
            held: Mutex::new(BTreeMap::new()),
            damaged: Mutex::new(Vec::new()),
            prev_lists: Mutex::new(None),
            applied: Mutex::new(None),
            follow_chain: Mutex::new(None),
            facts: Mutex::new(BTreeMap::new()),
            devnet: None,
            on_written: Mutex::new(None),
            pending: Mutex::new(pending),
            again: Mutex::new(again),
            verified: Mutex::new(verified),
            replaces: Mutex::new(replaces),
            older: Mutex::new(older),
            matched: Mutex::new(matched),
            differed: Mutex::new(differed),
            own: Mutex::new(None),
            read: Mutex::new(None),
            chain: Mutex::new(chain),
            old: Mutex::new(None),
            write: Mutex::new(()),
            unwritten: Mutex::new(BTreeMap::new()),
            rule_from: Mutex::new(None),
            stale: Mutex::new(BTreeSet::new()),
            stale_said: Mutex::new(BTreeSet::new()),
            aside_days: Mutex::new(BTreeSet::new()),
        })
    }

    /// From day `from` on, the TDH rule `rule` is in force: the identity
    /// switch's tdh-v1.5 from its first day (P26 §6.0, the node's wiring
    /// from `membership::Days::v15_from`). A day of this node's own from
    /// `from` on that carries another rule was computed by a release whose
    /// schedule had no switch (0.27.x through day C 00:00, grouping by
    /// NFTDelegation's events), and its root is one no node of the switch
    /// signs. Each such day, in place, apart in [`AGAIN_DIR`] or pending, is
    /// set aside now into [`OLD_RULE`], kept, with one line in the log, and
    /// from then on is never given out ([`Daily::day`]): the daily path
    /// computes it again under the rule in force and hands it over
    /// ([`OwnDays::computed`]), or the backfill works it out again
    /// ([`OwnDays::wanted`], [`OwnDays::computed_again`]), as for any day not
    /// held. A file that can't be moved (held open, the folder's rights)
    /// keeps its day out until it is, said once: never read, never written
    /// over, tried again by the feed's tick ([`OwnDays::retry_old_rule`]).
    /// The chain's days ([`OwnDays::take_chain_day`]) stand whatever rule
    /// they carry, and no day before `from` is looked at. A second call
    /// finds nothing more to set aside. Gives the days set aside.
    pub fn set_rule_from(&self, from: u32, rule: B32) -> Vec<u32> {
        *lock(&self.rule_from) = Some((from, rule));
        // The days an earlier run set aside: `<day>.own`, `<day>.apart`,
        // `<day>.pending`, a `.<n>` after any.
        let kept = fs::read_dir(self.dir.join(OLD_RULE))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().to_string_lossy().split('.').next().and_then(|d| d.parse::<u32>().ok()));
        lock(&self.aside_days).extend(kept);
        let listed = |dir: &Path| -> Vec<String> {
            fs::read_dir(dir)
                .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
                .unwrap_or_default()
        };
        let day_of = |name: &str| {
            [".bin", ".pending"].iter().find_map(|x| name.strip_suffix(x)).and_then(|n| n.parse::<u32>().ok())
        };
        let days: BTreeSet<u32> = listed(&self.dir)
            .iter()
            .chain(listed(&self.again_dir).iter())
            .filter_map(|n| day_of(n.as_str()))
            .filter(|d| *d >= from && !self.from_chain(*d))
            .collect();
        let _writing = lock(&self.write);
        days.into_iter().filter(|d| self.set_aside_day(*d) == Aside::Moved).collect()
    }

    /// The days whose file under another rule than the one in force
    /// couldn't be set aside yet ([`OwnDays::set_rule_from`]).
    pub fn old_rule_waiting(&self) -> Vec<u32> {
        lock(&self.stale).iter().copied().collect()
    }

    /// Tries again to set aside the files [`OwnDays::old_rule_waiting`]
    /// names, a day at a time under the write lock: called by the feed every
    /// [`RETRY_EVERY_S`] s. Gives the days set aside now.
    pub fn retry_old_rule(&self) -> Vec<u32> {
        let mut moved = Vec::new();
        for day in self.old_rule_waiting() {
            let _writing = lock(&self.write);
            if self.set_aside_day(day) == Aside::Moved {
                moved.push(day);
            }
        }
        moved
    }

    /// Whether `item`, day `item.cycle_day` of this node's own, carries
    /// another TDH rule than the one in force for its day
    /// ([`OwnDays::set_rule_from`]). The chain's day never does: it stands.
    fn old_rule(&self, item: &TdhDailyApply) -> bool {
        let day = item.cycle_day;
        let in_force = *lock(&self.rule_from);
        in_force.is_some_and(|(from, rule)| day >= from && item.tdh_rule_id != rule) && !self.from_chain(day)
    }

    /// [`OwnDays::move_aside`], then what a day set aside leaves
    /// ([`OwnDays::after_aside`]).
    fn set_aside_day(&self, day: u32) -> Aside {
        let done = self.move_aside(day);
        if done != Aside::NotStale {
            self.after_aside(day);
        }
        done
    }

    /// Sets aside each file of day `day`, in place, apart or pending, that
    /// carries another rule than the one in force ([`OwnDays::set_rule_from`]),
    /// and keeps the day out ([`OwnDays::old_rule_waiting`]) while one
    /// can't be moved. Called under the write lock, so no write of the day
    /// comes between the look and the move.
    fn move_aside(&self, day: u32) -> Aside {
        if lock(&self.rule_from).is_none() {
            return Aside::NotStale;
        }
        let files = [
            (self.path(day), format!("{day}.own")),
            (self.again_bin(day), format!("{day}.apart")),
            (self.pending_path(day), format!("{day}.pending")),
        ];
        let mut done = Aside::NotStale;
        for (path, name) in files {
            match self.set_aside(day, &path, &name) {
                Aside::Failed => done = Aside::Failed,
                Aside::Moved if done == Aside::NotStale => done = Aside::Moved,
                _ => {}
            }
        }
        if done == Aside::Failed {
            lock(&self.stale).insert(day);
        } else {
            lock(&self.stale).remove(&day);
        }
        done
    }

    /// Moves `path`, a file of day `day`, into [`OLD_RULE`] as `name` when it
    /// holds day `day` under another TDH rule than the one in force, and
    /// says so. A move that fails is said once a run.
    fn set_aside(&self, day: u32, path: &Path, name: &str) -> Aside {
        let Some(item) = item_of_file(path).filter(|i| i.cycle_day == day) else { return Aside::NotStale };
        if !self.old_rule(&item) {
            return Aside::NotStale;
        }
        let want = lock(&self.rule_from).map(|(_, r)| r).unwrap_or_default();
        let dir = self.dir.join(OLD_RULE);
        let moved = fs::create_dir_all(&dir).and_then(|()| kept_name(&dir, name, path)).and_then(|to| {
            fs::rename(path, &to)?;
            #[cfg(unix)]
            for d in [&dir, &self.dir, &self.again_dir] {
                fs::File::open(d)?.sync_all()?;
            }
            Ok(to)
        });
        match moved {
            Ok(to) => {
                lock(&self.aside_days).insert(day);
                tracing::warn!(
                    "chain: TDH day {day} as this validator computed it carries TDH rule 0x{}, not 0x{}, the rule in \
                     force from the identity switch's day on (tdh-v1.5); a release before the switch computed it, so \
                     it is set aside as {} and worked out again",
                    &hex_of(&item.tdh_rule_id)[..16],
                    &hex_of(&want)[..16],
                    to.display()
                );
                Aside::Moved
            }
            Err(e) => {
                if lock(&self.stale_said).insert(day) {
                    tracing::warn!(
                        "chain: TDH day {day} carries another TDH rule than the one in force and couldn't be set \
                         aside ({e}); it isn't given out or written over, and setting it aside is tried again every \
                         {RETRY_EVERY_S} s"
                    );
                }
                Aside::Failed
            }
        }
    }

    /// What a day set aside leaves: not held in memory, not pending, and,
    /// with no copy of it left, none of its marks as this node's own.
    fn after_aside(&self, day: u32) {
        lock(&self.held).remove(&day);
        lock(&self.damaged).retain(|d| *d != day);
        if !self.pending_path(day).exists() {
            lock(&self.pending).remove(&day);
        }
        if !self.path(day).exists() && !self.again_bin(day).exists() {
            self.forget_own_marks(day);
            if lock(&self.replaces).remove(&day) {
                let _ = fs::remove_file(self.again_dir.join(format!("{day}.replaces")));
            }
        }
    }

    /// Sets day `day`'s files aside that carry another TDH rule than the
    /// one in force, found on a read ([`Daily::day`]), under the write lock.
    /// When the lock is held (a write, or a caller holding it), the day is
    /// kept out, and the next write or the feed's tick sets it aside.
    fn set_aside_read(&self, day: u32) {
        match self.write.try_lock() {
            Ok(_writing) => {
                self.set_aside_day(day);
            }
            Err(std::sync::TryLockError::Poisoned(p)) => {
                let _writing = p.into_inner();
                self.set_aside_day(day);
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                lock(&self.stale).insert(day);
            }
        }
    }

    /// The release's chain checkpoint this run uses, `(epoch, root)`, with
    /// its TDH day: the chain had applied at least that day at the
    /// checkpoint's block. Once the engine trusts that checkpoint
    /// ([`Daily::trusted_release`] with the same epoch and root), every day
    /// at or below its TDH day comes as an old day, its lists fetched from
    /// peers on the release's chain, and is given here once its block is
    /// final ([`OwnDays::take_chain_day`]). From then the backfill wants
    /// none of them ([`OwnDays::wanted`]), none is checked
    /// ([`OwnDays::to_verify`]) or missing ([`OwnDays::missing_day`]), a
    /// pending one is let go ([`OwnDays::finish_pending`]), and none below
    /// the day before it is written ([`OwnDays::take_chain_day`]). Until
    /// then, and for a release the engine refused, nothing changes: the
    /// engine wants this node's own days.
    pub fn set_checkpoint(&self, epoch: u64, root: B32, day: u32) {
        *lock(&self.old) = Some(Old { epoch, root, day, trusted: false });
    }

    /// The release checkpoint's TDH day, and whether the engine trusts the
    /// checkpoint yet ([`OwnDays::set_checkpoint`]).
    pub fn old_days(&self) -> Option<(u32, bool)> {
        lock(&self.old).map(|o| (o.day, o.trusted))
    }

    /// The last day that comes from the chain as an old day: the release
    /// checkpoint's TDH day once the engine trusts the checkpoint.
    pub fn old_through(&self) -> Option<u32> {
        self.old_days().and_then(|(day, trusted)| trusted.then_some(day))
    }

    /// The first day the old days leave to this node: the day after
    /// [`OwnDays::old_through`], 0 without one.
    fn after_old(&self) -> u32 {
        self.old_through().map_or(0, |d| d.saturating_add(1))
    }

    /// The first day the chain will apply that this node must hold itself:
    /// the day after the chain's latest applied one (the genesis day while
    /// none is), past the old days.
    fn first_own(&self) -> u32 {
        let from = match self.applied() {
            Some(a) => a.saturating_add(1).max(self.genesis_day),
            None => self.genesis_day,
        };
        from.max(self.after_old())
    }

    /// Whether day `day` is the chain's, given as an old day.
    pub fn from_chain(&self, day: u32) -> bool {
        lock(&self.chain).contains(&day)
    }

    /// Whether day `day` may be read from [`AGAIN_DIR`]: a day worked out
    /// again, the chain's, or one that replaces this node's own.
    fn apart(&self, day: u32) -> bool {
        lock(&self.again).contains(&day) || self.from_chain(day) || lock(&self.replaces).contains(&day)
    }

    /// Takes day `item.cycle_day` as the chain applied it at a finalized
    /// block that 2.8 step 7 took as an old day ([`Daily::chain_day`]), with
    /// `lists`: written whole as any day is, then marked `<day>.chain`. A day
    /// of this node's own that differs gives way (the stress test's item
    /// (a)): before the switch slot the chain's goes to [`AGAIN_DIR`],
    /// marked `.replaces`, read first and moved over at the switch; after
    /// it, in place. This node's own next day, made on another day N (the
    /// day this one replaces, or the engine's held lists of N before its
    /// block was final), is made again on the chain's
    /// ([`OwnDays::remake_next`]). The same day held already is kept as it
    /// is, marked the chain's. A day the chain needs no more is passed over
    /// ([`ChainDay::Passed`]). From then on a write of this node's own over
    /// the chain's day is passed over ([`OwnDays::put`]). The engine may give
    /// a day more than once.
    ///
    /// # Errors
    ///
    /// The disk.
    pub fn take_chain_day(&self, item: &TdhDailyApply, lists: &Lists) -> io::Result<ChainDay> {
        self.take_chain_day_as(item, lists, false)
    }

    /// [`OwnDays::take_chain_day`]; `checked` when `lists` gave the item's
    /// roots at an earlier try (a retry), so they aren't hashed again.
    fn take_chain_day_as(&self, item: &TdhDailyApply, lists: &Lists, checked: bool) -> io::Result<ChainDay> {
        let day = item.cycle_day;
        // The applied day stays, and the day before it, as the files keep
        // them (`put_at`): below, no change list reads the day. Nor below
        // the day before the release checkpoint's, once trusted: the first
        // day this node works out itself is past it.
        let below = |floor: u32| day < floor.saturating_sub(1);
        if day < self.genesis_day || self.applied().is_some_and(below) || self.old_through().is_some_and(below) {
            return Ok(ChainDay::Passed);
        }
        // The `.chain` mark goes to disk last, once the next day is made on
        // this one: a crash or a failure before leaves the day unmarked, so
        // the engine gives it again and this finishes the job.
        if let Some(held) = self.mark_if_same(item)? {
            // The next day may have been made on another day before this
            // one: the engine's held lists of it. On the day held, whose
            // lists gave its item's roots when read.
            self.remake_next(day, &held.lists.leaves)?;
            self.write_chain_mark(day)?;
            return Ok(ChainDay::Held);
        }
        if !checked && !gives_roots(item, lists) {
            return Ok(ChainDay::Refused);
        }
        let replaced = self.day(day).is_some();
        self.place_over(day)?;
        self.put_as(Arc::new(OwnDay { item: *item, lists: lists.clone() }), !self.is_placed(), true, None)?;
        // The next day may have been made on another day before this one:
        // this node's own, or the engine's held lists of it.
        self.remake_next(day, &lists.leaves)?;
        self.write_chain_mark(day)?;
        Ok(if replaced { ChainDay::Replaced } else { ChainDay::Written })
    }

    /// Writes day `day`'s `.chain` mark to disk, if it isn't there.
    fn write_chain_mark(&self, day: u32) -> io::Result<()> {
        let mark = self.again_dir.join(format!("{day}.chain"));
        if !mark.is_file() {
            write_atomic(&self.again_dir, &mark, b"")?;
        }
        Ok(())
    }

    /// Day `item.cycle_day` when it is held as `item` already, then held as
    /// the chain's in memory (its `.chain` mark on disk comes last, from the
    /// caller): a crash between a write and its mark, a mark that failed, or
    /// this node's own day the same. Decided under the write lock, so no
    /// write of the day comes between the look and the mark.
    fn mark_if_same(&self, item: &TdhDailyApply) -> io::Result<Option<Arc<OwnDay>>> {
        let day = item.cycle_day;
        let _writing = lock(&self.write);
        let Some(held) = self.day(day).filter(|d| d.item == *item) else { return Ok(None) };
        lock(&self.chain).insert(day);
        self.forget_own_marks(day);
        Ok(Some(held))
    }

    /// Lets go of the marks of day `day` as this node's own (`.again`,
    /// `.matched`, `.differed`, `.verified`, `.older`): the day is the
    /// chain's now.
    fn forget_own_marks(&self, day: u32) {
        for (suffix, set) in [("again", &self.again), ("verified", &self.verified), ("older", &self.older)] {
            if lock(set).remove(&day) {
                let _ = fs::remove_file(self.again_dir.join(format!("{day}.{suffix}")));
            }
        }
        self.forget_compared(day);
    }

    /// Writes again each of the chain's days whose write failed, the latest
    /// first ([`UNWRITTEN_MAX`] at most): called at each of the engine's
    /// hand-offs and by the feed every [`RETRY_EVERY_S`] s, so a day a disk
    /// error kept back is never lost, though finality has moved on. A day
    /// written, held the same, or no longer needed is let go; one that
    /// fails again stays. Gives the days written.
    pub fn retry_chain_days(&self) -> Vec<u32> {
        let todo: Vec<(TdhDailyApply, Arc<Lists>)> = lock(&self.unwritten).values().rev().cloned().collect();
        let mut written = Vec::new();
        for (item, lists) in todo {
            let day = item.cycle_day;
            let Ok(taken) = self.take_chain_day_as(&item, &lists, true) else { continue };
            lock(&self.unwritten).remove(&day);
            if matches!(taken, ChainDay::Written | ChainDay::Replaced) {
                tracing::info!("chain: TDH day {day}, the chain's, was written on a retry");
                written.push(day);
            }
        }
        written
    }

    /// The chain's days whose write failed, waiting for a retry.
    pub fn unwritten(&self) -> Vec<u32> {
        lock(&self.unwritten).keys().copied().collect()
    }

    /// Whether the days apart are in place: the switch slot is reached.
    fn is_placed(&self) -> bool {
        self.settle();
        self.placed.load(Ordering::Acquire)
    }

    /// Marks day `day` `.replaces`: its file on disk first, then in memory,
    /// so a mark that failed to write is written by the next try.
    fn mark_replaces(&self, day: u32) -> io::Result<()> {
        let mark = self.again_dir.join(format!("{day}.replaces"));
        if !mark.is_file() {
            write_atomic(&self.again_dir, &mark, b"")?;
        }
        lock(&self.replaces).insert(day);
        Ok(())
    }

    /// Readies day `day` for a write that takes the place of the one held:
    /// before the switch slot, marked `.replaces`, so the write apart is read
    /// first, over the file in place, until the switch moves it over; after
    /// it, a copy left apart goes, as it would be read first.
    fn place_over(&self, day: u32) -> io::Result<()> {
        if !self.is_placed() {
            self.mark_replaces(day)?;
        } else if self.again_bin(day).exists() {
            fs::remove_file(self.again_bin(day))?;
        }
        Ok(())
    }

    /// This node's own day `day + 1` made again on the chain's day `day`'s
    /// wallet list `before`, which its change list reads, when it was made
    /// on another. Nothing for a day not held, the chain's, or one that
    /// comes out the same. The engine judges again the blocks it marked
    /// invalid against the old day.
    fn remake_next(&self, day: u32, before: &[TdhLeaf]) -> io::Result<()> {
        let next = day.saturating_add(1);
        if self.from_chain(next) {
            return Ok(());
        }
        let Some(own) = self.day(next) else {
            // Held but not read now (a file another program holds open): the
            // chain's day waits to be given again.
            if self.holds(next) {
                return Err(io::Error::other(format!("TDH day {next} doesn't read just now")));
            }
            return Ok(());
        };
        // A wallet list not ascending: the chain's was checked by its roots,
        // so none comes here; the day stays as it is.
        let Ok(fresh) = with_changes(&own, before) else { return Ok(()) };
        if fresh == *own {
            return Ok(());
        }
        self.place_over(next)?;
        // Written only if the day is still the one read: a write that came
        // between (the backfill's check of it) stands, and nothing is said.
        let fresh = Arc::new(fresh);
        let held = self.put_as(fresh.clone(), !self.is_placed(), false, Some(&own))?;
        if *held != *fresh {
            return Ok(());
        }
        // Other validators' blocks were compared with the day as it was.
        self.forget_compared(next);
        tracing::warn!(
            "chain: TDH day {next} as this validator held it was made on another day {day} than the chain's; its \
             change list is made again on the chain's day {day}"
        );
        Ok(())
    }

    /// Lets go of what other validators' blocks were found against day `day`
    /// worked out again (`.matched`, `.differed`): the day changed.
    fn forget_compared(&self, day: u32) {
        if lock(&self.matched).remove(&day) {
            let _ = fs::remove_file(self.again_dir.join(format!("{day}.matched")));
        }
        if lock(&self.differed).remove(&day).is_some() {
            let _ = fs::remove_file(self.again_dir.join(format!("{day}.differed")));
        }
    }

    /// Whether the chain's switch slot is reached (by this computer's
    /// clock; the node's wiring sets it from the release's constant). Until
    /// it is, a day worked out again is written to [`AGAIN_DIR`], where no
    /// release before rc.21 looks, so going back to one stays safe; once it
    /// is, those days move into place. Unset, it is reached.
    pub fn set_switch(&self, f: impl Fn() -> bool + Send + Sync + 'static) {
        *lock(&self.switch) = Some(Box::new(f));
    }

    /// Moves the days worked out again into place once the switch slot is
    /// reached: each `again/<day>.bin` becomes `<day>.bin`, unless that is
    /// there already (it is read first anyway). A move that fails is tried
    /// again on the next call.
    fn settle(&self) {
        if self.placed.load(Ordering::Acquire) || !lock(&self.switch).as_ref().is_none_or(|f| f()) {
            return;
        }
        if let Ok(rd) = fs::read_dir(&self.again_dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let Some(d) = name.strip_suffix(".bin").and_then(|n| n.parse::<u32>().ok()) else { continue };
                let to = self.path(d);
                let over = lock(&self.replaces).contains(&d);
                if (over || !to.exists()) && fs::rename(e.path(), &to).is_err() {
                    return;
                }
            }
        }
        #[cfg(unix)]
        let _ = fs::File::open(&self.dir).and_then(|f| f.sync_all());
        self.placed.store(true, Ordering::Release);
    }

    /// Which keyIds are this computer's own: a block of its own that
    /// matches a day worked out again proves nothing ([`Daily::proposable`]).
    pub fn set_own(&self, f: impl Fn(&B32) -> bool + Send + Sync + 'static) {
        *lock(&self.own) = Some(Box::new(f));
    }

    /// Whether the engine has read its head's applied day yet: until then
    /// "none applied" and "not read" look the same, and the backfill wants
    /// no day ([`OwnDays::wanted`]).
    pub fn set_read(&self, f: impl Fn() -> bool + Send + Sync + 'static) {
        *lock(&self.read) = Some(Box::new(f));
    }

    /// Writes the mark `<day>.<suffix>` and keeps `day` in `set`.
    fn mark(&self, day: u32, suffix: &str, set: &Mutex<BTreeSet<u32>>) {
        if lock(set).insert(day) {
            let _ = write_atomic(&self.again_dir, &self.again_dir.join(format!("{day}.{suffix}")), b"");
        }
    }

    /// Notes another validator's key whose block differed from day `day`,
    /// worked out again, in its lists alone: `<day>.differed` is written
    /// whole with every such key.
    fn note_differed(&self, day: u32, key: &B32) {
        let mut all = lock(&self.differed);
        let keys = all.entry(day).or_default();
        if keys.insert(*key) {
            let text: String = keys.iter().map(|k| format!("{}\n", hex_of(k))).collect();
            let _ = write_atomic(&self.again_dir, &self.again_dir.join(format!("{day}.differed")), text.as_bytes());
        }
    }

    /// The days of a devnet's chain, derived with `devnet`'s wallet list in
    /// place of the export's (`derive`'s module doc): every node of the
    /// devnet gives the same.
    #[must_use]
    pub fn on_devnet(mut self, devnet: DevnetTdh) -> OwnDays {
        self.devnet = Some(devnet);
        self
    }

    /// Where the chain's latest applied TDH day comes from: the engine's
    /// head state. The node's wiring sets it. Files are removed only below
    /// it ([`OwnDays::put`]); until it is set, none is.
    pub fn set_applied(&self, f: impl Fn() -> Option<u32> + Send + Sync + 'static) {
        *lock(&self.applied) = Some(Box::new(f));
    }

    fn applied(&self) -> Option<u32> {
        lock(&self.applied).as_ref().and_then(|f| f())
    }

    pub fn genesis_day(&self) -> u32 {
        self.genesis_day
    }

    /// Whether day N's change list is made on the chain's applied day N - 1
    /// before this node's own (rule version 5 in force when day N applies;
    /// design 2.1, step 1). The engine gives the applied list
    /// ([`OwnDays::set_prev_lists`]) only for a day a chain it holds has
    /// applied under rule version 5. The node's wiring sets it from the
    /// schedule; unset, this node's own day comes first.
    pub fn set_follow_chain(&self, f: impl Fn(u32) -> bool + Send + Sync + 'static) {
        *lock(&self.follow_chain) = Some(Box::new(f));
    }

    fn follows_chain(&self, day: u32) -> bool {
        lock(&self.follow_chain).as_ref().is_some_and(|f| f(day))
    }

    fn facts_path(&self, day: u32) -> PathBuf {
        self.dir.join(format!("{day}.facts"))
    }

    /// Notes day `day`'s facts as the daily path hands them over with the
    /// day ([`DayFacts`]), in memory alone, so the daily path's thread does
    /// no write: they go to disk with the day's next write
    /// ([`OwnDays::put_facts`]), and are read from memory until then.
    pub fn note_facts(&self, day: u32, f: DayFacts) {
        let mut kept = lock(&self.facts);
        kept.insert(day, f);
        let floor = kept.keys().next_back().map_or(0, |d| d.saturating_sub(KEEP_DAYS));
        kept.retain(|d, _| *d >= floor);
    }

    /// Day `day`'s facts noted in memory, to disk when the file isn't
    /// there yet. A write that fails is said and tried again with the next
    /// write of the day.
    fn keep_noted_facts(&self, day: u32) {
        let noted = lock(&self.facts).get(&day).copied();
        if let Some(f) = noted {
            if !self.facts_path(day).is_file() {
                if let Err(e) = self.put_facts(day, &f) {
                    tracing::warn!("chain: TDH day {day}'s history root and source class weren't kept: {e}");
                }
            }
        }
    }

    /// Keeps day `day`'s facts as the daily path handed them over with the
    /// day ([`DayFacts`]): `<day>.facts`, written whole, beside the day's
    /// file, and gone with it. The signer reads them under rule version 5.
    ///
    /// # Errors
    ///
    /// The disk.
    pub fn put_facts(&self, day: u32, f: &DayFacts) -> io::Result<()> {
        let mut b = Vec::with_capacity(FACTS_LEN);
        b.extend_from_slice(FACTS_MAGIC);
        b.extend_from_slice(&f.history_root);
        b.extend_from_slice(&f.history_count.to_be_bytes());
        b.push(f.source_class);
        let h = keccak256(&b);
        b.extend_from_slice(&h);
        write_atomic(&self.dir, &self.facts_path(day), &b)?;
        let mut kept = lock(&self.facts);
        kept.insert(day, *f);
        let floor = kept.keys().next_back().map_or(0, |d| d.saturating_sub(KEEP_DAYS));
        kept.retain(|d, _| *d >= floor);
        Ok(())
    }

    /// Day `day`'s facts ([`OwnDays::put_facts`]); `None` for a day with
    /// none, or a file that fails its hash.
    pub fn facts(&self, day: u32) -> Option<DayFacts> {
        if let Some(f) = lock(&self.facts).get(&day) {
            return Some(*f);
        }
        let b = fs::read(self.facts_path(day)).ok()?;
        let body = FACTS_LEN - 32;
        if b.len() != FACTS_LEN || &b[..16] != FACTS_MAGIC || keccak256(&b[..body]) != b[body..] {
            return None;
        }
        let mut history_root = [0u8; 32];
        history_root.copy_from_slice(&b[16..48]);
        let history_count = u64::from_be_bytes(b[48..56].try_into().ok()?);
        let f = DayFacts { history_root, history_count, source_class: b[56] };
        lock(&self.facts).insert(day, f);
        Some(f)
    }

    /// Where day N - 1's wallet list comes from when this node didn't
    /// compute day N - 1 itself: the engine's applied lists of that day,
    /// from a block it executed or lists it fetched. The node's wiring
    /// sets it.
    pub fn set_prev_lists(&self, f: impl Fn(u32) -> Option<Arc<Vec<TdhLeaf>>> + Send + Sync + 'static) {
        *lock(&self.prev_lists) = Some(Box::new(f));
    }

    /// What each day written calls, with the day, once it is whole on disk
    /// and held: the engine's driver judges the blocks waiting for it in
    /// its next pass (`Inboxes::tdh_waker`), and gives each the verdict its
    /// import after the write would give, in or invalid. The engine asks
    /// for a day only when it judges a block, so without this a block that
    /// came before its day waited for it until a restart. The node's wiring
    /// sets it. One hook: the last set replaces any before it.
    pub fn set_on_written(&self, f: impl Fn(u32) + Send + Sync + 'static) {
        *lock(&self.on_written) = Some(Arc::new(f));
    }

    /// The day this node is due to hold by `now_ms` and doesn't: the lowest
    /// day above the chain's applied one (from the genesis day before any is
    /// applied) and at or below the latest due day, whose start plus
    /// `expected_after_ms` has passed, that [`Daily`] gives nothing for. The
    /// chain applies days in order, so that is the day its next TDH block
    /// waits on. Without the applied day, only the latest due day is looked
    /// at. The engine holds the block that applies it. A day at or below
    /// the release checkpoint's ([`OwnDays::old_through`]) is never
    /// missing: it comes from the chain.
    pub fn missing_day(&self, now_ms: u64, expected_after_ms: u64) -> Option<u32> {
        let due = u32::try_from(now_ms.checked_sub(expected_after_ms)? / DAY_MS).ok()?;
        let from = match lock(&self.applied).as_ref() {
            Some(f) => f().map_or(self.genesis_day, |a| a.saturating_add(1)).max(self.genesis_day),
            None => due.max(self.genesis_day),
        };
        (from.max(self.after_old())..=due).find(|d| self.day(*d).is_none())
    }

    /// Days whose file failed its check, for status.
    pub fn damaged(&self) -> Vec<u32> {
        lock(&self.damaged).clone()
    }

    fn path(&self, day: u32) -> PathBuf {
        self.dir.join(format!("{day}.bin"))
    }

    fn pending_path(&self, day: u32) -> PathBuf {
        self.dir.join(format!("{day}.pending"))
    }

    /// A day worked out again before the switch slot.
    fn again_bin(&self, day: u32) -> PathBuf {
        self.again_dir.join(format!("{day}.bin"))
    }

    fn again_path(&self, day: u32) -> PathBuf {
        self.again_dir.join(format!("{day}.again"))
    }

    /// Takes a day worked out again from this computer's stored Ethereum
    /// data for the chain (the backfill), as [`OwnDays::computed`] takes the
    /// daily path's: derived and written whole, its file byte for byte what
    /// the hand-over writes. Marked first by `again/<day>.again`, so a crash
    /// between the two never leaves such a day unmarked; the mark is a file
    /// apart so `<day>.bin` stays the format every release reads. Before the
    /// switch slot the day goes to `again/<day>.bin` ([`OwnDays::set_switch`]).
    /// A day held already is kept as it is, unmarked: `None`.
    pub fn computed_again(&self, c: &ComputedInput<'_>) -> Result<Option<Arc<OwnDay>>, BridgeError> {
        let day = c.header.cycle_day;
        if self.day(day).is_some() {
            return Ok(None);
        }
        let own = self.derive(c)?.ok_or(BridgeError::Gone(day))?;
        write_atomic(&self.again_dir, &self.again_path(day), b"").map_err(BridgeError::Io)?;
        lock(&self.again).insert(day);
        let aside = !self.placed.load(Ordering::Acquire);
        let written = self.put_at(Arc::new(own), aside).map_err(BridgeError::Io)?;
        // The chain's day came first and stands: nothing worked out again.
        if self.from_chain(day) {
            lock(&self.again).remove(&day);
            let _ = fs::remove_file(self.again_path(day));
            return Ok(None);
        }
        Ok(Some(written))
    }

    /// Whether day `day`'s change list can be made now: the genesis day (and
    /// any before it) needs no day before; any other needs day N - 1, this
    /// node's own or the chain's ([`OwnDays::take_chain_day`]), else the
    /// engine's applied lists of it ([`OwnDays::set_prev_lists`]). The
    /// backfill asks before it works a day out again, which costs the day's
    /// input and both programs. Not to be called on the engine's own thread.
    pub fn day_before_held(&self, day: u32) -> bool {
        day <= self.genesis_day
            || self.day(day - 1).is_some()
            || lock(&self.prev_lists).as_ref().is_some_and(|f| f(day - 1).is_some())
    }

    /// Whether the engine has read its head's applied day ([`Self::set_read`]):
    /// before, [`Self::wanted`] wants nothing.
    pub fn read_yet(&self) -> bool {
        lock(&self.read).as_ref().is_none_or(|f| f())
    }

    /// The days the chain will apply that this node holds neither whole
    /// nor pending, in order, from the day after the chain's latest applied
    /// one (the genesis day while none is) through `through`, at most `max`:
    /// what the backfill works out again. None at or below the release
    /// checkpoint's day ([`OwnDays::old_through`]): the chain gives
    /// those.
    pub fn wanted(&self, through: u32, max: usize) -> Vec<u32> {
        self.settle();
        if !self.read_yet() {
            return Vec::new();
        }
        let pending = lock(&self.pending).clone();
        (self.first_own()..=through).filter(|d| !pending.contains(d) && !self.holds(*d)).take(max).collect()
    }

    /// The days an older release left (held at rc.21's first open), unmarked,
    /// that the chain will apply and that haven't been checked yet, in
    /// order, through `through`, at most `max`: the backfill checks each
    /// once against its own Ethereum data ([`OwnDays::verified_again`]). The
    /// days this release hands over itself need no check, nor the old days
    /// and the chain's.
    pub fn to_verify(&self, through: u32, max: usize) -> Vec<u32> {
        if !self.read_yet() {
            return Vec::new();
        }
        let (verified, older) = (lock(&self.verified).clone(), lock(&self.older).clone());
        (self.first_own()..=through)
            .filter(|d| {
                older.contains(d) && !verified.contains(d) && !self.again(*d) && !self.from_chain(*d) && self.holds(*d)
            })
            .take(max)
            .collect()
    }

    /// Checks this node's own day `c.header.cycle_day`, as it handed it to
    /// the chain when it came, against the same day worked out again from
    /// its stored Ethereum data and checked (the backfill): `Some(false)`
    /// when they are the same, `Some(true)` when they differ and the day
    /// worked out again takes its place, `None` for a day not held. An
    /// older release derived a first day with no B_(N-1) check, whose actor
    /// list could start at block 0; its blocks then marked the network's
    /// invalid. The replacement is marked `.again` and `.replaces` and,
    /// before the switch slot, written to [`AGAIN_DIR`], where no older
    /// release looks: the older file stays as it was until the switch moves
    /// the new one over it. Each day is checked once (`.verified`).
    pub fn verified_again(&self, c: &ComputedInput<'_>) -> Result<Option<bool>, BridgeError> {
        let day = c.header.cycle_day;
        let Some(held) = self.day(day) else { return Ok(None) };
        // The chain's day stands: it is the day the release's chain applied.
        if self.again(day) || self.from_chain(day) {
            return Ok(Some(false));
        }
        let fresh = self.derive_fresh(c)?;
        if fresh == *held {
            self.mark(day, "verified", &self.verified);
            return Ok(Some(false));
        }
        // `.replaces` first, then the day, then `.again` and `.verified`: a
        // crash before the day is whole leaves it unmarked as worked out
        // again, so the next pass checks it again and finishes the job.
        self.mark_replaces(day).map_err(BridgeError::Io)?;
        let aside = !self.placed.load(Ordering::Acquire);
        self.put_at(Arc::new(fresh), aside).map_err(BridgeError::Io)?;
        // The chain's day came meanwhile and stands: nothing replaced.
        if self.from_chain(day) {
            return Ok(Some(false));
        }
        write_atomic(&self.again_dir, &self.again_path(day), b"").map_err(BridgeError::Io)?;
        lock(&self.again).insert(day);
        self.mark(day, "verified", &self.verified);
        Ok(Some(true))
    }

    /// Whether day `day` is held whole, without reading it back: in memory,
    /// or its file there and not found damaged.
    fn holds(&self, day: u32) -> bool {
        if lock(&self.stale).contains(&day) {
            return false;
        }
        lock(&self.held).contains_key(&day)
            || ((self.path(day).exists() || (self.apart(day) && self.again_bin(day).exists()))
                && !lock(&self.damaged).contains(&day))
    }

    /// The days kept pending, ascending.
    pub fn pending(&self) -> Vec<u32> {
        lock(&self.pending).iter().copied().collect()
    }

    /// Takes a day the daily path computed: derives it and writes it whole,
    /// then gives it out. A day already held is kept as it is.
    pub fn computed(&self, c: &ComputedInput<'_>) -> Result<Arc<OwnDay>, BridgeError> {
        match self.derive(c)? {
            Some(own) => self.put(own).map_err(BridgeError::Io),
            None => self.day(c.header.cycle_day).ok_or(BridgeError::Gone(c.header.cycle_day)),
        }
    }

    /// A day the daily path computed whose day before this node doesn't
    /// hold yet ([`BridgeError::NoPrevDay`]), to keep pending: derived now
    /// with its change list empty, to be written to `<day>.pending`
    /// ([`OwnDays::put_pending`]) and given out only once
    /// [`OwnDays::finish_pending`] has made its change list from day N - 1's
    /// wallet list. The daily path never computes a day again, and a new
    /// validator computes its first days before its chain has applied the
    /// day before them: without this they were let go, and the chain here
    /// stopped at the first block applying one. `None` for a day held
    /// already. The genesis day needs no day before it, so it is never kept
    /// pending ([`BridgeError::BeforeGenesis`] for it and any before).
    pub fn derive_pending(&self, c: &ComputedInput<'_>) -> Result<Option<OwnDay>, BridgeError> {
        let day = c.header.cycle_day;
        if day <= self.genesis_day {
            return Err(BridgeError::BeforeGenesis);
        }
        if self.day(day).is_some() {
            return Ok(None);
        }
        let export = build_export(c.output, c.registry, c.sinks).map_err(BridgeError::Export)?;
        let own = own_day_on(
            &Computed {
                header: c.header,
                export: &export,
                events: c.events,
                registry: c.registry,
                prev_cutoff: c.prev_cutoff,
            },
            Prev::FirstDay,
            self.devnet.as_ref(),
        )
        .map_err(BridgeError::Derive)?;
        self.put_tokens(day, &export, c);
        Ok(Some(own))
    }

    /// Writes a day [`OwnDays::derive_pending`] gave whole to
    /// `<day>.pending`. It isn't given out until finished.
    pub fn put_pending(&self, own: &OwnDay) -> io::Result<()> {
        let day = own.item.cycle_day;
        write_atomic(&self.dir, &self.pending_path(day), &encode(own))?;
        lock(&self.pending).insert(day);
        Ok(())
    }

    /// Writes whole each pending day whose day before is now at hand, in
    /// order: this node's own day N - 1, else the engine's applied lists of
    /// it ([`OwnDays::set_prev_lists`]), so one day finished lets the next
    /// follow. A day whose day before isn't at hand is passed over, so one
    /// that never finishes holds up no later day the chain gives the lists
    /// before of; a pending day below the floor the files keep, the day
    /// before the chain's applied one, goes first, as the chain needs it no
    /// more (the applied day and the day before it stay for a reorg that
    /// applies the day again). Each day written goes as
    /// [`OwnDays::put_shared`] puts any, its hook waking the engine. A disk
    /// error stops the call; the next tries again. The engine's reads stop
    /// once [`FINISH_READS_MS`] has passed in a call, so a slow or halted
    /// engine holds the caller that long at most, and a little more. Not to
    /// be called on the engine's own thread: the applied lists are read
    /// through the engine.
    ///
    /// This recovers a day whose day before comes later, by this node's own
    /// write or by the chain applying it. A day the daily path never
    /// computed at all stays missing, and the chain here waits at the block
    /// that applies it, as before.
    pub fn finish_pending(&self) -> Finished {
        let mut done = Finished::default();
        if let Some(applied) = self.applied() {
            for day in self.pending().into_iter().filter(|d| *d < applied.saturating_sub(1)) {
                done.dropped.push((day, format!("the chain has applied TDH days up to {applied}")));
                self.unpend(day);
            }
        }
        // The old days come from the chain (`old_through`).
        if let Some(old) = self.old_through() {
            for day in self.pending().into_iter().filter(|d| *d <= old) {
                done.dropped.push((
                    day,
                    format!("the chain gives TDH days up to {old} as old days, their lists fetched from peers"),
                ));
                self.unpend(day);
            }
        }
        let started = std::time::Instant::now();
        for day in self.pending() {
            if self.day(day).is_some() {
                self.unpend(day);
                continue;
            }
            let own_prev = self.day(day - 1).map(|d| Arc::new(d.lists.leaves.clone()));
            let reads = started.elapsed().as_millis() < u128::from(FINISH_READS_MS);
            let prev =
                own_prev.or_else(|| reads.then(|| lock(&self.prev_lists).as_ref().and_then(|f| f(day - 1))).flatten());
            let Some(before) = prev else { continue };
            let read = fs::read(self.pending_path(day)).ok().and_then(|b| decode(&b));
            let Some(kept) = read.filter(|d| d.item.cycle_day == day) else {
                done.dropped.push((day, "its pending file doesn't read".into()));
                self.unpend(day);
                continue;
            };
            match with_changes(&kept, &before) {
                Ok(own) => match self.put(own) {
                    // The chain's day came first and stands: nothing written.
                    Ok(_) if self.from_chain(day) => {
                        done.dropped.push((day, "the chain's day came first and stands".into()));
                    }
                    Ok(_) => done.written.push(day),
                    // The disk: tried again at the next call.
                    Err(_) => break,
                },
                Err(e) => {
                    done.dropped.push((day, e.to_string()));
                    self.unpend(day);
                }
            }
        }
        done
    }

    /// `day` is pending no more: its file goes.
    fn unpend(&self, day: u32) {
        if lock(&self.pending).remove(&day) {
            let _ = fs::remove_file(self.pending_path(day));
        }
    }

    /// The day the daily path computed, derived and not yet written; `None`
    /// when it is held already. [`OwnDays::put`] writes it.
    pub fn derive(&self, c: &ComputedInput<'_>) -> Result<Option<OwnDay>, BridgeError> {
        let day = c.header.cycle_day;
        if day < self.genesis_day {
            return Err(BridgeError::BeforeGenesis);
        }
        if self.day(day).is_some() {
            return Ok(None);
        }
        self.derive_fresh(c).map(Some)
    }

    /// [`OwnDays::derive`] whether the day is held or not.
    fn derive_fresh(&self, c: &ComputedInput<'_>) -> Result<OwnDay, BridgeError> {
        let day = c.header.cycle_day;
        if day < self.genesis_day {
            return Err(BridgeError::BeforeGenesis);
        }
        // Day N - 1's wallet list: none on the genesis day, else this node's
        // own day N - 1, else the engine's applied lists of it. Under rule
        // version 5 the chain's applied day N - 1 comes first.
        let first = day == self.genesis_day;
        let engine = || lock(&self.prev_lists).as_ref().and_then(|f| f(day - 1));
        let chain_prev = if !first && self.follows_chain(day) { engine() } else { None };
        let own_prev = if first || chain_prev.is_some() { None } else { self.day(day - 1) };
        let engine_prev = match (first, &chain_prev, &own_prev) {
            (false, None, None) if self.follows_chain(day) => return Err(BridgeError::NoPrevDay(day - 1)),
            (false, None, None) => Some(engine().ok_or(BridgeError::NoPrevDay(day - 1))?),
            _ => None,
        };
        let prev = match (&chain_prev, &own_prev, &engine_prev) {
            (Some(l), _, _) => Prev::Day(l),
            (None, Some(d), _) => Prev::Day(&d.lists.leaves),
            (None, None, Some(l)) => Prev::Day(l),
            (None, None, None) => Prev::FirstDay,
        };
        let export = build_export(c.output, c.registry, c.sinks).map_err(BridgeError::Export)?;
        let own = own_day_on(
            &Computed {
                header: c.header,
                export: &export,
                events: c.events,
                registry: c.registry,
                prev_cutoff: c.prev_cutoff,
            },
            prev,
            self.devnet.as_ref(),
        )
        .map_err(BridgeError::Derive)?;
        self.put_tokens(day, &export, c);
        Ok(own)
    }

    /// API mode's token rows (`/v1/tdh/days/{day}/tokens`): from now on,
    /// each day derived here also writes its export's token leaves, which
    /// the day file doesn't keep, to `tokens/<day>.bin` ([`TOKENS_DIR`]).
    /// Only a node in API mode turns it on; a validator's days are as
    /// before.
    pub fn keep_tokens(&self) {
        self.tokens.store(true, Ordering::Release);
    }

    /// Cutoff details of a locally computed day matching both applied roots.
    pub fn details(&self, day: u32, wallet: &B32, token: &B32) -> Option<Arc<super::details::Details>> {
        lock(&self.details)
            .get(day, wallet, token)
            .or_else(|| self.profiles(day)?.details.clone().filter(|d| d.matches(wallet, token)))
    }

    /// API mode enables this before the engine opens its finalized state.
    pub fn keep_profiles(&self, dir: PathBuf) -> io::Result<()> {
        self.profiles
            .set(super::profiles::History::open(dir, self.details.clone())?)
            .map_err(|_| io::Error::other("TDH profile index already open"))
    }

    pub fn profiles(&self, day: u32) -> Option<Arc<super::profiles::Snapshot>> {
        self.profiles.get()?.get(day)
    }

    /// Writes `export`'s token leaves for `day` when [`OwnDays::keep_tokens`]
    /// is on, keeping the newest [`KEEP_DAYS`] days of them. Not consensus:
    /// a write that fails leaves the day without token rows.
    fn put_tokens(&self, day: u32, export: &commit::tdh::Export, c: &ComputedInput<'_>) {
        if !self.tokens.load(Ordering::Acquire) {
            return;
        }
        if let Some(details) = super::details::Details::capture(c, export) {
            lock(&self.details).put(day, details);
            if let Some(history) = self.profiles.get() {
                history.refresh();
            }
        }
        let dir = self.dir.join(TOKENS_DIR);
        if fs::create_dir_all(&dir).is_err() {
            return;
        }
        let rows: Vec<TokenRow> = export
            .token_leaves
            .iter()
            .map(|l| TokenRow { cid: l.cid, contract: l.contract.0, token_id: l.token_id.0, token_tdh: l.token_tdh })
            .collect();
        let _ = write_atomic(&dir, &dir.join(format!("{day}.bin")), &encode_tokens(&rows));
        let Ok(rd) = fs::read_dir(&dir) else { return };
        let mut days: Vec<(u32, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.contains(".tmp") {
                    return None;
                }
                name.strip_suffix(".bin").and_then(|n| n.parse().ok()).map(|d| (d, e.path()))
            })
            .collect();
        days.sort_unstable();
        while days.len() > KEEP_DAYS as usize {
            let _ = fs::remove_file(days.remove(0).1);
        }
    }

    /// Day `day`'s token leaves as this node derived the day, when they
    /// give `root` and `count`, the day's `tokenRoot` and `tokenCount`;
    /// `None` otherwise (not derived here, before [`OwnDays::keep_tokens`],
    /// or a file that doesn't check).
    pub fn tokens(&self, day: u32, root: &B32, count: u32) -> Option<Vec<TokenRow>> {
        let bytes = fs::read(self.dir.join(TOKENS_DIR).join(format!("{day}.bin"))).ok()?;
        let rows = decode_tokens(&bytes)?;
        (u32::try_from(rows.len()).ok()? == count && token_root(&rows) == *root).then_some(rows)
    }

    /// Writes `own` whole under its day, then holds it. Memory keeps the
    /// days at most [`KEEP_DAYS`] below it; a day memory lets go is read
    /// from its file again when asked for. Files go only below
    /// min(day - [`KEEP_DAYS`], applied - 1), with `applied` the chain's
    /// latest applied TDH day ([`OwnDays::set_applied`]): a day the chain
    /// has still to apply is never removed, however long it halted, and the
    /// applied day stays for the next day's change list. Until the applied
    /// day is known no file goes.
    ///
    /// The chain's day ([`OwnDays::take_chain_day`]) stands: a day of this
    /// node's own written over it, as a hand-over derived before the chain's
    /// day came can be, is passed over and the chain's given back. Only a
    /// chain's day that no longer reads gives way.
    pub fn put(&self, own: OwnDay) -> io::Result<Arc<OwnDay>> {
        self.put_shared(Arc::new(own))
    }

    /// [`OwnDays::put`] of a day already shared, as a retried write holds it.
    pub fn put_shared(&self, own: Arc<OwnDay>) -> io::Result<Arc<OwnDay>> {
        self.put_at(own, false)
    }

    /// [`OwnDays::put_shared`], to `again/<day>.bin` when `aside`.
    fn put_at(&self, own: Arc<OwnDay>, aside: bool) -> io::Result<Arc<OwnDay>> {
        self.put_as(own, aside, false, None)
    }

    /// [`OwnDays::put_at`]; `chain` for the chain's day, marked
    /// `<day>.chain` once whole; with `expect`, only while the day held is
    /// still that one. One write at a time: the checks that a write of this
    /// node's own doesn't go over the chain's day or a newer write, its
    /// change list made on the chain's day before it
    /// ([`OwnDays::on_chains_day_before`]), and the write, are one step.
    /// Gives the day written, or the day that stands.
    fn put_as(&self, own: Arc<OwnDay>, aside: bool, chain: bool, expect: Option<&OwnDay>) -> io::Result<Arc<OwnDay>> {
        let day = own.item.cycle_day;
        // Read first: a read that fails (a halted engine's) leaves nothing
        // written.
        let applied = self.applied();
        let writing = lock(&self.write);
        if let Some(e) = expect {
            match self.day(day) {
                Some(d) if *d == *e => {}
                // Another write came between, or the day went: nothing
                // written, and the caller learns it by the day given back.
                other => return Ok(other.unwrap_or_else(|| Arc::new(e.clone()))),
            }
        }
        // A file of the day under another rule than the one in force is set
        // aside first, kept; one that can't be is never written over
        // ([`OwnDays::set_rule_from`]). The day's marks stay: this write
        // takes its place.
        if self.move_aside(day) == Aside::Failed {
            return Err(io::Error::other(format!(
                "TDH day {day} holds a file under another TDH rule that couldn't be set aside, so it isn't written \
                 over"
            )));
        }
        let own = if chain {
            own
        } else {
            if self.from_chain(day) {
                if let Some(d) = self.day(day) {
                    drop(writing);
                    // Nothing pending of it any more: the chain's day stands.
                    self.unpend(day);
                    return Ok(d);
                }
                // Not read now, but neither damaged nor gone (a file another
                // program holds open a moment): the write waits for its next
                // try, the chain's day kept.
                let gone = !self.path(day).exists() && !self.again_bin(day).exists();
                if !gone && !lock(&self.damaged).contains(&day) {
                    return Err(io::Error::other(format!("TDH day {day}, the chain's, doesn't read just now")));
                }
                // The chain's day damaged or gone: this node's own takes its
                // place, and a damaged copy apart is read first no more.
                lock(&self.chain).remove(&day);
                let _ = fs::remove_file(self.again_dir.join(format!("{day}.chain")));
                if !aside {
                    let _ = fs::remove_file(self.again_bin(day));
                    if lock(&self.replaces).remove(&day) {
                        let _ = fs::remove_file(self.again_dir.join(format!("{day}.replaces")));
                    }
                }
            }
            self.on_chains_day_before(own)
        };
        if aside {
            write_atomic(&self.again_dir, &self.again_bin(day), &encode(&own))?;
        } else {
            write_atomic(&self.dir, &self.path(day), &encode(&own))?;
        }
        let mut held = lock(&self.held);
        held.insert(day, own.clone());
        let in_memory = day.saturating_sub(KEEP_DAYS);
        held.retain(|d, _| *d >= in_memory);
        drop(held);
        lock(&self.damaged).retain(|d| *d != day);
        // The chain's day, in memory at once, so no write of this node's own
        // goes over it; its mark on disk comes last
        // ([`OwnDays::take_chain_day`]).
        if chain {
            lock(&self.chain).insert(day);
            self.forget_own_marks(day);
        }
        drop(writing);
        self.unpend(day);
        self.keep_noted_facts(day);
        if let Some(applied) = applied {
            // The applied day stays for the next day's change list, and the
            // day before it too: a reorg across the block that applied it
            // takes the head back to a state at applied - 1, whose next TDH
            // block applies the applied day again and reads applied - 1's
            // wallet list.
            let floor = in_memory.min(applied.saturating_sub(1));
            if let Ok(rd) = fs::read_dir(&self.again_dir) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let Some(d) =
                        [".bin", ".again", ".matched", ".differed", ".verified", ".replaces", ".older", ".chain"]
                            .iter()
                            .find_map(|x| name.strip_suffix(x))
                            .and_then(|n| n.parse::<u32>().ok())
                    else {
                        continue;
                    };
                    if d < floor {
                        let _ = fs::remove_file(e.path());
                        for set in
                            [&self.again, &self.matched, &self.verified, &self.replaces, &self.older, &self.chain]
                        {
                            lock(set).remove(&d);
                        }
                        lock(&self.differed).remove(&d);
                    }
                }
            }
            if let Ok(rd) = fs::read_dir(&self.dir) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let day_file = name.strip_suffix(".bin").or_else(|| name.strip_suffix(".facts"));
                    if let Some(d) = day_file.and_then(|n| n.parse::<u32>().ok()) {
                        if d < floor {
                            let _ = fs::remove_file(e.path());
                        }
                    } else if let Some(d) = name.strip_suffix(".pending").and_then(|n| n.parse::<u32>().ok()) {
                        // A pending day below the floor never finishes: the
                        // chain has applied past it.
                        if d < floor {
                            self.unpend(d);
                        }
                    }
                }
            }
        }
        // Last, the day whole on disk and held: the driver's next pass
        // judges the blocks waiting for it. Called with no lock held, so a
        // hook may call back into OwnDays.
        let hook = lock(&self.on_written).clone();
        if let Some(f) = hook {
            f(day);
        }
        Ok(own)
    }

    /// `own`, a day of this node's own, its change list made again on the
    /// day before it when that is the chain's and `own` was made on another
    /// (derived before the chain's day came, on this node's own day or the
    /// engine's held lists of it). The same day otherwise.
    fn on_chains_day_before(&self, own: Arc<OwnDay>) -> Arc<OwnDay> {
        let day = own.item.cycle_day;
        if day <= self.genesis_day || !self.from_chain(day - 1) {
            return own;
        }
        let Some(before) = self.day(day - 1) else { return own };
        match with_changes(&own, &before.lists.leaves) {
            Ok(fresh) if fresh != *own => Arc::new(fresh),
            _ => own,
        }
    }
}

impl Daily for OwnDays {
    fn profile_history(&self) -> Option<&super::profiles::History> {
        self.profiles.get()
    }

    fn profile_details(&self, item: &TdhDailyApply) -> Option<Arc<super::details::Details>> {
        self.details(item.cycle_day, &item.wallet_root, &item.token_root)
    }

    fn facts(&self, day: u32) -> Option<DayFacts> {
        OwnDays::facts(self, day)
    }

    /// Day `before.cycle_day + 1` made again on the chain's applied day
    /// before it, `leaves` its wallet list, when this node made it on
    /// another ([`OwnDays::remake_next`]): written as any day is. A day not
    /// held, or the same, is left as it is.
    fn follow_applied(&self, before: &TdhDailyApply, leaves: &[TdhLeaf]) {
        if let Err(e) = self.remake_next(before.cycle_day, leaves) {
            tracing::warn!(
                "chain: TDH day {} can't be made again on the chain's day {} just now ({e}); it is tried again when                  the day is next asked for",
                before.cycle_day.saturating_add(1),
                before.cycle_day
            );
        }
    }

    /// A day worked out again, unless the chain's has taken its place.
    fn again(&self, day: u32) -> bool {
        lock(&self.again).contains(&day) && !self.from_chain(day)
    }

    fn chain_day(&self, item: &TdhDailyApply, lists: &Lists) {
        let day = item.cycle_day;
        // A day kept for a retry had its lists checked when it was kept.
        let kept = lock(&self.unwritten).get(&day).filter(|(i, _)| i == item).map(|(_, l)| l.clone());
        let lists = kept.as_deref().unwrap_or(lists);
        let taken = self.take_chain_day_as(item, lists, kept.is_some());
        let wrote = matches!(taken, Ok(ChainDay::Written | ChainDay::Replaced));
        if taken.is_ok() {
            lock(&self.unwritten).remove(&day);
        }
        match taken {
            Ok(ChainDay::Written) => tracing::info!(
                "chain: TDH day {day} came from the chain as an old day, its lists fetched from peers and checked; \
                 this validator holds it now, for the next day's change list"
            ),
            Ok(ChainDay::Replaced) => tracing::warn!(
                "chain: TDH day {day} as the chain applied it, an old day under the release's checkpoint, differs \
                 from the day this validator held; the chain's takes its place"
            ),
            Ok(ChainDay::Held | ChainDay::Passed) => {}
            Ok(ChainDay::Refused) => tracing::warn!(
                "chain: TDH day {day} as the chain applied it doesn't give its item's roots here; this validator \
                 doesn't hold it as the chain's"
            ),
            Err(e) => {
                tracing::warn!(
                    "chain: TDH day {day} as the chain applied it can't be written ({e}); it is tried again at the \
                     next hand-off that writes and every {RETRY_EVERY_S} s"
                );
                // Kept with its lists checked once, so a retry needn't hash
                // them again.
                if kept.is_some() || gives_roots(item, lists) {
                    let lists = kept.clone().unwrap_or_else(|| Arc::new(lists.clone()));
                    let mut unwritten = lock(&self.unwritten);
                    unwritten.insert(day, (*item, lists));
                    while unwritten.len() > UNWRITTEN_MAX {
                        unwritten.pop_first();
                    }
                }
            }
        }
        // A day an earlier hand-off couldn't write, once this one wrote: the
        // disk takes writes again. While it doesn't, the feed's tick tries.
        if wrote {
            self.retry_chain_days();
        }
    }

    fn old_through(&self) -> Option<u32> {
        OwnDays::old_through(self)
    }

    fn set_aside_for_rule(&self, day: u32) -> bool {
        lock(&self.aside_days).contains(&day) || lock(&self.stale).contains(&day)
    }

    /// A chain's day found damaged since isn't held: the engine gives it
    /// again. One kept for a retry counts as held: the feed's tick writes it,
    /// not the engine's thread at each finalization.
    fn holds_chain_day(&self, day: u32) -> bool {
        (self.from_chain(day) && !lock(&self.damaged).contains(&day)) || lock(&self.unwritten).contains_key(&day)
    }

    fn trusted_release(&self, epoch: u64, root: &B32) {
        let mut old = lock(&self.old);
        let Some(o) = old.as_mut().filter(|o| o.epoch == epoch && o.root == *root) else { return };
        if !o.trusted {
            o.trusted = true;
            tracing::info!(
                "chain: TDH days up to {} come from the chain as old days, under the release's chain checkpoint \
                 (epoch {epoch}); this validator doesn't work them out",
                o.day
            );
        }
    }

    fn is_own(&self, key: &B32) -> bool {
        lock(&self.own).as_ref().is_some_and(|own| own(key))
    }

    fn compared(&self, day: u32, matched: bool, proposer: &B32) {
        // This node's own blocks match its own day by construction, which
        // proves nothing either way.
        if !self.again(day) || self.is_own(proposer) {
            return;
        }
        if matched {
            self.mark(day, "matched", &self.matched);
        } else {
            self.note_differed(day, proposer);
        }
    }

    fn proposable(&self, day: u32) -> bool {
        // The chain's day is the one the release's chain applied.
        if self.from_chain(day) {
            return true;
        }
        // A day an older release left goes in no block of this node's until
        // checked: it may be wrong, and a block of it kept on this node's
        // own head would never be checked again.
        if lock(&self.older).contains(&day) && !lock(&self.verified).contains(&day) && !self.again(day) {
            return false;
        }
        !self.again(day)
            || lock(&self.matched).contains(&day)
            || lock(&self.differed).get(&day).map_or(0, BTreeSet::len) < DIFFERED_KEYS
    }

    fn day(&self, day: u32) -> Option<Arc<OwnDay>> {
        self.settle();
        // A file under another rule than the one in force that couldn't be
        // set aside yet: not read again until it is.
        if lock(&self.stale).contains(&day) {
            return None;
        }
        let in_memory = lock(&self.held).get(&day).cloned();
        if let Some(d) = in_memory {
            // A day under another rule than the one in force is never given
            // out: its file is set aside below.
            if !self.old_rule(&d.item) {
                return Some(d);
            }
            lock(&self.held).remove(&day);
        }
        // A damaged file is read once: the engine asks each pass while a
        // block waits for the day, and a new hand-over replaces the file.
        if lock(&self.damaged).contains(&day) {
            return None;
        }
        // In place first, but for a day the day worked out again or the
        // chain's replaces; a day worked out again or the chain's before the
        // switch slot from the folder apart.
        let (first, then) = if lock(&self.replaces).contains(&day) {
            (self.again_bin(day), Some(self.path(day)))
        } else {
            (self.path(day), self.apart(day).then(|| self.again_bin(day)))
        };
        // The next file only when the first isn't there: a first file that
        // doesn't read just now gives nothing, rather than the one it
        // replaces.
        let bytes = match fs::read(first) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => fs::read(then?).ok()?,
            Err(_) => return None,
        };
        match decode(&bytes).filter(|d| d.item.cycle_day == day) {
            // Computed under another rule than the one in force: set aside,
            // never given out ([`OwnDays::set_rule_from`]).
            Some(own) if self.old_rule(&own.item) => {
                self.set_aside_read(day);
                None
            }
            Some(own) => {
                let own = Arc::new(own);
                let mut held = lock(&self.held);
                // A write that landed while this read the file stands.
                let own = held.entry(day).or_insert(own).clone();
                // Read-backs never grow memory past KEEP_DAYS + 1 days: the
                // lowest others go first, the day just read stays.
                while held.len() > KEEP_DAYS as usize + 1 {
                    let Some(low) = held.keys().copied().find(|d| *d != day) else { break };
                    held.remove(&low);
                }
                Some(own)
            }
            None => {
                let mut damaged = lock(&self.damaged);
                if !damaged.contains(&day) {
                    damaged.push(day);
                }
                None
            }
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A day's file bytes.
pub fn encode(own: &OwnDay) -> Vec<u8> {
    let l = &own.lists;
    let mut out = Vec::with_capacity(16 + 1 + 284 + 16 + l.leaves.len() * 69 + 32);
    out.extend_from_slice(MAGIC);
    out.push(FORMAT);
    out.extend_from_slice(&own.item.encode());
    for entries in [
        Entries::Wallets(l.leaves.clone()),
        Entries::Changes(l.changes.clone()),
        Entries::Pairs(l.pairs.clone()),
        Entries::Actors(l.actors.clone()),
    ] {
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        entries.encode_into(&mut out);
    }
    let h = keccak256(&out);
    out.extend_from_slice(&h);
    out
}

/// A day from its file's bytes, or `None` when they fail the hash, the
/// format, or the item's roots and counts.
pub fn decode(bytes: &[u8]) -> Option<OwnDay> {
    let body_len = bytes.len().checked_sub(32)?;
    let (body, hash) = bytes.split_at(body_len);
    if keccak256(body) != hash || !body.starts_with(MAGIC) || body.get(MAGIC.len()) != Some(&FORMAT) {
        return None;
    }
    let start = MAGIC.len() + 1;
    let item_bytes = body.get(start..start + TdhDailyApply::BODY_LEN)?;
    let item =
        TdhDailyApply::decode_item(&[&chain_exec::daily::TDH_DAILY_APPLY.to_be_bytes()[..], item_bytes].concat())
            .ok()?;
    let mut r = Reader::new(&body[start + TdhDailyApply::BODY_LEN..]);
    let mut lists = Lists::default();
    for list in [List::Wallets, List::Changes, List::Pairs, List::Actors] {
        let n = r.u32().ok()? as usize;
        match read_entries(&mut r, list, n).ok()? {
            Entries::Wallets(v) => lists.leaves = v,
            Entries::Changes(v) => lists.changes = v,
            Entries::Pairs(v) => lists.pairs = v,
            Entries::Actors(v) => lists.actors = v,
        }
    }
    if !r.done() {
        return None;
    }
    gives_roots(&item, &lists).then_some(OwnDay { item, lists })
}

/// Where a file set aside as `name` in `dir` goes ([`OLD_RULE`]): `name`
/// when free, or when it holds `from`'s bytes already (the same file set
/// aside before, a start after a crash); else the first free `name.<n>`,
/// so a copy kept earlier with other bytes (the day computed again under
/// the old rule by an older release run since) keeps its place.
fn kept_name(dir: &Path, name: &str, from: &Path) -> io::Result<PathBuf> {
    let bytes = fs::read(from)?;
    let mut to = dir.join(name);
    for n in 1u32.. {
        match fs::read(&to) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(to),
            Ok(b) if b == bytes => return Ok(to),
            _ => to = dir.join(format!("{name}.{n}")),
        }
    }
    Err(io::Error::other(format!("no free name for {name} in {}", dir.display())))
}

/// The item of a day's file (or a pending day's), read from its first bytes
/// alone, without the hash or the lists checked: `None` for a file that
/// doesn't read or isn't a day's.
fn item_of_file(path: &Path) -> Option<TdhDailyApply> {
    use std::io::Read;
    let mut head = [0u8; 16 + 1 + TdhDailyApply::BODY_LEN];
    fs::File::open(path).ok()?.read_exact(&mut head).ok()?;
    if head[..16] != MAGIC[..] || head[16] != FORMAT {
        return None;
    }
    TdhDailyApply::decode_item(&[&chain_exec::daily::TDH_DAILY_APPLY.to_be_bytes()[..], &head[17..]].concat()).ok()
}

/// Whether `lists` give `item`'s four roots and counts.
fn gives_roots(item: &TdhDailyApply, lists: &Lists) -> bool {
    tdh::wallet_root(&lists.leaves) == item.wallet_root
        && lists.leaves.len() as u64 == u64::from(item.wallet_count)
        && tdh::changes_root(&lists.changes) == item.changes_root
        && lists.changes.len() as u64 == u64::from(item.changes_count)
        && tdh::pairs_root(&lists.pairs) == item.pairs_root
        && lists.pairs.len() as u64 == u64::from(item.pairs_count)
        && tdh::actors_root(&lists.actors) == item.actors_root
        && lists.actors.len() as u64 == u64::from(item.actors_count)
}

/// Writes `bytes` to `path` so a crash leaves the old file or the new one:
/// a temporary file in the same folder, flushed, renamed over it, and on
/// Unix the folder flushed.
fn write_atomic(dir: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = dir.join(format!("{name}.tmp-{}-{}", std::process::id(), TMP.fetch_add(1, Ordering::Relaxed)));
    let res = (|| {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}
