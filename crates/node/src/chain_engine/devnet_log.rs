//! A devnet's chain log lines for the devnet scripts, which score its
//! proposers against the planner's (rule version 3's evidence run). On a
//! devnet only (`NetworkKind::Devnet`, never a mainnet NETWORK_ID); a node
//! of any other network runs the engine's draw and index port as they are:
//!
//! - once an epoch, the proposer the planner drew for each of its slots,
//!   when it draws the epoch, and again if a later draw of it differs:
//!   `devnet: epoch E's proposers from slot S: K0 K1 ...`, each key the
//!   first 4 bytes of its keyId in hex, in slot order ([`LoggedDraw`]);
//! - each roster the planner's epochs draw from, once:
//!   `devnet: day D's roster R: K/A/W ...`, R its root's first 8 bytes,
//!   and each entry in the roster's order its keyId K and account A in
//!   full and its weight W, which a roster slot's draw reads;
//! - each block the engine keeps, its own or a peer's, at import:
//!   `devnet: block kept at slot S height H from key K root R parent P`,
//!   the roots their first 8 bytes ([`LoggedIndex`]), or `devnet: block
//!   kept, root R, its bytes don't read`. A slot's block on the final
//!   chain is the one the walk from a final root by parents reaches; a
//!   slot it skips had none.
//!
//! - each kept block's TDH items (rule version 5's activation devnet), at
//!   import, after its kept line: `devnet: block R tdh apply day N root X`
//!   for its TDH_DAILY_APPLY, X the item's dayRoot; `devnet: block R tdh
//!   attest day N round D root X class C bits I,J,...` for each
//!   TDH_ATTEST, X 0 for ABSTAIN and the bits the set signers' indices in
//!   Roster(D), the order of the roster line; and once the block's state
//!   reads, for each (day, round) its items name and its apply's day in its
//!   own round, `devnet: block R tdh passed day N round D root X weight W`
//!   when `TdhPassed[(N, D)]` holds after the block, W its root's tally.
//!   Roots are their first 8 bytes. A block off the head pays one state
//!   rebuild for these reads, and only a block with a TDH item reads;
//!
//! - the vesting switch (rule version 3's day A, vestRule 2), over the
//!   settle walk that makes it: the core turns what each Unvested balance
//!   holds beyond its entries into one entry of day A - 1 when the bucket
//!   settles its first linear day, A, so in the walk that settles day A,
//!   on day A + 1, over one block or several ([`LoggedIndex`]). It reads
//!   no state before day A + 1, then each kept block's own state, and its
//!   parent's only when that could have ended the walk, from the cursors
//!   of the last [`SEEN`] blocks kept when it is one of them. At the block
//!   that ends the walk, it finds the walk's first block back by parents,
//!   those cursors again, and says, together:
//!   `devnet: vest walk starts at slot S root R parent P`; for each bucket
//!   vesting on that parent `devnet: vest switch account H: unvested
//!   before U after V, entries D:P:L ...` (H its Balance holder, U on the
//!   parent, V and the entries at the end); and `devnet: vest walk ends at
//!   slot S root R: balances before T1 after T2`, the total of every
//!   balance of the currency on each side. Each branch's walk is said,
//!   until the finalized block has settled day A; the evidence run takes
//!   the one on the final chain. Its cost: from day A + 1 until then, a
//!   block kept off the head pays one state rebuild from the finalized
//!   block for its own cursor, which a stall in finality makes dearer; the
//!   head's own reads are free.
//!
//! Neither changes what it wraps: the draw's key and plan and the index's
//! writes are the engine's. The roster line reads the epoch's view again,
//! once a roster.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use chain_block::codec::Block;
use chain_exec::consensus::RosterEntry;
use chain_node::driver::draw::{advanced, Drawn, EngineDraw};
use chain_node::driver::duties::Plan;
use chain_node::driver::join::Reads;
use chain_node::driver::planner::{Draw, Key};
use chain_node::driver::ports::{Cx, IndexPort};
use chain_node::engine::finalize::Finalization;
use chain_node::sm::forkchoice::SlotClock;
use chain_node::store::Store;
use chain_tx::hash::B32;

use super::run::DiskChain;

/// The first `n` bytes of `b`, in hex, no `0x`.
fn short(b: &[u8], n: usize) -> String {
    b.iter().take(n).map(|x| format!("{x:02x}")).collect()
}

/// The epochs a [`LoggedDraw`] remembers its last line of: the planner
/// draws the current epoch and the next.
const KEEP_EPOCHS: u64 = 4;

/// The rosters a [`LoggedDraw`] remembers having said: a day's, the next
/// day's, and a branch's at most.
const KEEP_ROSTERS: usize = 8;

/// The planner's line, `devnet: epoch E's proposers from slot S: K0 K1 ...`.
pub fn plan_line(epoch: u64, first_slot: u64, proposers: &[B32]) -> String {
    let keys: Vec<String> = proposers.iter().map(|k| short(k, 4)).collect();
    format!("devnet: epoch {epoch}'s proposers from slot {first_slot}: {}", keys.join(" "))
}

/// The backups' line (P61 8.2 from rule version 4), `devnet: epoch E's
/// backups from slot S: K - K ...`, `-` for a slot with none; `None` when
/// no slot of the epoch has one.
pub fn backups_line(epoch: u64, first_slot: u64, backups: &[Option<B32>]) -> Option<String> {
    if backups.iter().all(Option::is_none) {
        return None;
    }
    let keys: Vec<String> = backups.iter().map(|b| b.as_ref().map_or("-".to_string(), |k| short(k, 4))).collect();
    Some(format!("devnet: epoch {epoch}'s backups from slot {first_slot}: {}", keys.join(" ")))
}

/// The roster's line, `devnet: day D's roster R: K/A/W ...`.
pub fn roster_line(day: u32, root: &B32, entries: &[RosterEntry]) -> String {
    let e: Vec<String> =
        entries.iter().map(|x| format!("{}/{}/{}", short(&x.key_id, 32), short(&x.account, 32), x.weight)).collect();
    format!("devnet: day {day}'s roster {}: {}", short(root, 8), e.join(" "))
}

/// The import's line, `devnet: block kept at slot S height H from key K
/// root R parent P`.
pub fn kept_line(slot: u64, height: u64, proposer: &B32, root: &B32, parent: &B32) -> String {
    format!(
        "devnet: block kept at slot {slot} height {height} from key {} root {} parent {}",
        short(proposer, 4),
        short(root, 8),
        short(parent, 8)
    )
}

/// The TDH apply's line, `devnet: block R tdh apply day N root X`.
pub fn apply_line(root: &B32, day: u32, day_root: &B32) -> String {
    format!("devnet: block {} tdh apply day {day} root {}", short(root, 8), short(day_root, 8))
}

/// A TDH attestation's line, `devnet: block R tdh attest day N round D
/// root X class C bits I,J,...`.
pub fn attest_line(root: &B32, a: &chain_exec::attest::TdhAttest) -> String {
    let n = u32::try_from(a.signers.len() * 8).unwrap_or(u32::MAX);
    let bits: Vec<String> =
        (0..n).filter(|i| chain_tx::consensus::participates(&a.signers, *i)).map(|i| i.to_string()).collect();
    format!(
        "devnet: block {} tdh attest day {} round {} root {} class {} bits {}",
        short(root, 8),
        a.day,
        a.round,
        short(&a.day_root, 8),
        a.source_class,
        if bits.is_empty() { "-".to_string() } else { bits.join(",") }
    )
}

/// The passed line, `devnet: block R tdh passed day N round D root X
/// weight W`.
pub fn passed_line(root: &B32, day: u32, round: u32, day_root: &B32, weight: u64) -> String {
    format!(
        "devnet: block {} tdh passed day {day} round {round} root {} weight {weight}",
        short(root, 8),
        short(day_root, 8)
    )
}

/// Says block `root`'s TDH items and, after it, the (day, round)s past
/// the bar ([`apply_line`], [`attest_line`], [`passed_line`]). Nothing for
/// a block with no SYSTEM item.
fn tdh_lines(chain: &DiskChain, root: &B32, block: &Block) {
    use chain_exec::attest::{self, TdhAttest, TDH_ATTEST};
    use chain_exec::daily::{TdhDailyApply, TDH_DAILY_APPLY};
    let Some(sec) = block.body.section(chain_block::codec::SEC_SYSTEM) else { return };
    let mut pairs: Vec<(u32, u32)> = Vec::new();
    let mut applies: Vec<u32> = Vec::new();
    for item in &sec.items {
        let kind = item.get(..2).map(|k| u16::from_be_bytes([k[0], k[1]]));
        if kind == Some(TDH_DAILY_APPLY) {
            if let Ok(a) = TdhDailyApply::decode_item(item) {
                tracing::info!("{}", apply_line(root, a.cycle_day, &attest::day_root(&a)));
                applies.push(a.cycle_day);
            }
        } else if kind == Some(TDH_ATTEST) {
            let mut r = chain_tx::schema::Reader::new(&item[2..]);
            if let Ok(a) = TdhAttest::decode_body(&mut r) {
                tracing::info!("{}", attest_line(root, &a));
                if !pairs.contains(&(a.day, a.round)) {
                    pairs.push((a.day, a.round));
                }
            }
        }
    }
    if pairs.is_empty() && applies.is_empty() {
        return;
    }
    let slot = block.header.slot;
    let lines = chain.at(root, |p, inp| {
        let round = inp.sched.slot_start_ms(slot).map(attest::round_of);
        let mut all = pairs.clone();
        for d in &applies {
            if let Some(r) = round {
                if !all.contains(&(*d, r)) {
                    all.push((*d, r));
                }
            }
        }
        all.into_iter()
            .filter_map(|(d, r)| {
                let passed = attest::passing(p.state, d, r).ok().flatten()?;
                let w = attest::tally(p.state, d, r, &passed.day_root).map(|t| t.weight).unwrap_or(0);
                Some(passed_line(root, d, r, &passed.day_root, w))
            })
            .collect::<Vec<_>>()
    });
    for line in lines.ok().flatten().unwrap_or_default() {
        tracing::info!("{line}");
    }
}

/// The engine's draw, saying each epoch's proposers and each roster once.
#[derive(Default)]
pub struct LoggedDraw {
    /// The proposers last said of each recent epoch.
    said: Mutex<BTreeMap<u64, Vec<B32>>>,
    /// The roster roots said, the latest last.
    rosters: Mutex<Vec<B32>>,
}

impl LoggedDraw {
    /// Whether `proposers` of `epoch` differ from the last said of it; if
    /// so they are noted as said.
    fn news(&self, epoch: u64, proposers: &[B32]) -> bool {
        let mut said = self.said.lock().unwrap_or_else(|e| e.into_inner());
        if said.get(&epoch).is_some_and(|p| p == proposers) {
            return false;
        }
        said.insert(epoch, proposers.to_vec());
        said.retain(|e, _| e.saturating_add(KEEP_EPOCHS) > epoch);
        true
    }

    /// Whether roster `root` is new to the log; if so it is noted as said.
    fn new_roster(&self, root: &B32) -> bool {
        let mut said = self.rosters.lock().unwrap_or_else(|e| e.into_inner());
        if said.contains(root) {
            return false;
        }
        said.push(*root);
        if said.len() > KEEP_ROSTERS {
            said.remove(0);
        }
        true
    }

    /// A roster `new_roster` noted whose entries didn't read: tried again
    /// at the next draw.
    fn unsaid_roster(&self, root: &B32) {
        self.rosters.lock().unwrap_or_else(|e| e.into_inner()).retain(|r| r != root);
    }

    /// Epoch `epoch`'s day and its roster's entries on the chain of `head`,
    /// as the draw reads them at the epoch's first slot.
    fn roster(cx: &Cx<'_, DiskChain>, head: &B32, epoch: u64) -> Option<(u32, Vec<RosterEntry>)> {
        let first = cx.choice.clock().first_slot(epoch);
        let read = cx.chain.at(head, |parent, inp| {
            advanced(parent, inp, first, |_, lists| {
                let day = u32::try_from(inp.sched.cycle_day(first)?).ok()?;
                let n = lists.len(day).ok()?;
                let entries = (0..n).map(|i| lists.entry(day, i).ok()).collect::<Option<Vec<_>>>()?;
                Some((day, entries))
            })
        });
        read.ok().flatten().flatten().flatten()
    }
}

impl Draw<DiskChain> for LoggedDraw {
    fn key(&self, cx: &Cx<'_, DiskChain>, head: &B32, epoch: u64) -> Drawn<Key> {
        let key = EngineDraw.key(cx, head, epoch)?;
        if self.new_roster(&key.roster_root) {
            match LoggedDraw::roster(cx, head, epoch) {
                Some((day, entries)) => tracing::info!("{}", roster_line(day, &key.roster_root, &entries)),
                None => self.unsaid_roster(&key.roster_root),
            }
        }
        Ok(key)
    }

    fn plan(&self, cx: &Cx<'_, DiskChain>, head: &B32, epoch: u64, own: &[B32]) -> Drawn<Plan> {
        let plan = EngineDraw.plan(cx, head, epoch, own)?;
        if self.news(epoch, &plan.proposers) {
            let first = cx.choice.clock().first_slot(epoch);
            tracing::info!("{}", plan_line(epoch, first, &plan.proposers));
            if let Some(line) = backups_line(epoch, first, &plan.backups) {
                tracing::info!("{line}");
            }
        }
        Ok(plan)
    }
}

/// The API's index port, saying each block kept.
pub struct LoggedIndex {
    pub inner: Box<dyn IndexPort<DiskChain>>,
    /// The vesting switch's walk, watched ([`VestWalk`]).
    pub vest: VestWalk,
}

/// How many kept blocks' cursors the vest reader keeps: a parent's, and a
/// walk's blocks back to its first, read with no rebuild.
const SEEN: usize = 64;

/// The vesting switch's walk, watched: the settle cursors of the last
/// [`SEEN`] blocks kept from day A + 1, and whether the finalized block has
/// settled day A.
#[derive(Debug, Default)]
pub struct VestWalk {
    seen: VecDeque<(B32, Cur)>,
    done: bool,
}

impl VestWalk {
    /// Keeps block `root`'s cursor, the oldest let go past [`SEEN`].
    fn saw(&mut self, root: B32, c: Cur) {
        if self.seen.len() >= SEEN {
            self.seen.pop_front();
        }
        self.seen.push_back((root, c));
    }

    /// Block `root`'s cursor, kept or else read.
    fn cursor(&self, chain: &DiskChain, root: &B32) -> Option<Cur> {
        match self.seen.iter().rev().find(|(r, _)| r == root) {
            Some((_, c)) => Some(*c),
            None => cursor_at(chain, root),
        }
    }
}

impl IndexPort<DiskChain> for LoggedIndex {
    fn kept(&mut self, chain: &DiskChain, root: &B32) {
        self.inner.kept(chain, root);
        let block = chain.store().block_bytes(root).ok().flatten().and_then(|b| Block::decode(&b).ok());
        match block {
            Some(b) => {
                let h = &b.header;
                tracing::info!("{}", kept_line(h.slot, h.height, &h.proposer_key_id, root, &h.parent_root));
                tdh_lines(chain, root, &b);
                if !self.vest.done {
                    vest_walk(&mut self.vest, chain, root, &h.parent_root, h.slot);
                }
            }
            None => tracing::info!("devnet: block kept, root {}, its bytes don't read", short(root, 8)),
        }
    }

    /// Handed on, so a port within that reads the blocks about to be
    /// finalized, while the tree still holds them, hears of each.
    fn finalizing(&mut self, chain: &DiskChain, to: &B32) {
        self.inner.finalizing(chain, to);
    }

    fn finalized(&mut self, chain: &DiskChain, f: &Finalization) {
        self.inner.finalized(chain, f);
        if !self.vest.done {
            vest_final(&mut self.vest, chain);
        }
    }

    fn ran(&mut self, from_ms: u64, to_ms: u64) {
        self.inner.ran(from_ms, to_ms);
    }
}

/// The draw a node's planner runs: [`LoggedDraw`] on a devnet, the
/// engine's own elsewhere.
pub fn draw(devnet: bool) -> Box<dyn Draw<DiskChain>> {
    if devnet {
        Box::new(LoggedDraw::default())
    } else {
        Box::new(EngineDraw)
    }
}

/// The index port a node runs: `inner` in a [`LoggedIndex`] on a devnet,
/// as it is elsewhere.
pub fn index(inner: Box<dyn IndexPort<DiskChain>>, devnet: bool) -> Box<dyn IndexPort<DiskChain>> {
    if devnet {
        Box::new(LoggedIndex { inner, vest: VestWalk::default() })
    } else {
        inner
    }
}

/// The slot vestRule 2 starts in `sched`, if an entry starts it.
fn vest_rule_2_from(sched: &chain_tx::schedule::Schedule) -> Option<u64> {
    let n = sched.entries().len();
    (0..n).find(|i| sched.rules(*i).is_some_and(|r| r.vest_rule == 2)).map(|i| sched.entries()[i].activation_slot)
}

/// Every record of `prefix` in `view`, ascending.
fn scan(view: &dyn chain_state::state::StateScan, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let Ok(page) = view.range(prefix, after.as_deref(), 4_096) else { return out };
        let n = page.len();
        after = page.last().map(|x| x.0.clone());
        out.extend(page);
        if n < 4_096 {
            return out;
        }
    }
}

/// Each balance of `asset` in `view` by key, its kind the key's byte after
/// the family's two.
fn balances(view: &dyn chain_state::state::StateScan, asset: &B32) -> Vec<(u8, B32, u128)> {
    let prefix = chain_state::keys::family::BALANCE.to_be_bytes();
    scan(view, &prefix)
        .into_iter()
        .filter(|(k, _)| k.len() == 2 + 1 + 32 + 32 && k.get(35..) == Some(&asset[..]))
        .filter_map(|(k, _)| {
            let holder: B32 = k.get(3..35)?.try_into().ok()?;
            let kind = chain_state::keys::HolderKind::from_u8(k[2])?;
            let amount = chain_exec::money::balance(view, kind, &holder, asset).ok()?;
            Some((k[2], holder, amount))
        })
        .collect()
}

/// A block's settle cursor, as the vest reader reads it: whether a walk is
/// under way after the block and the last day it settles (0 with none),
/// and the last day whose settle finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cur {
    under_way: bool,
    walk_last: u32,
    finished: u32,
}

/// The settle cursor of the state of block `root`.
fn cursor_at(chain: &DiskChain, root: &B32) -> Option<Cur> {
    let c = chain.at(root, |p, _| chain_exec::awards::settle_cursor(p.state).ok()).ok().flatten().flatten()?;
    Some(Cur { under_way: c.under_way(), walk_last: c.walk_last(), finished: c.finished_day })
}

/// Whether a block whose cursor is `here` can end the walk that settles
/// day `day_a`: no walk under way after it, and day A settled. It does when
/// its parent hadn't settled day A ([`ends_walk`]).
fn may_end(day_a: u32, here: Cur) -> bool {
    !here.under_way && here.finished >= day_a
}

/// Whether a block that [`may_end`] the walk does, its parent's cursor
/// `parent`: the parent hadn't settled day A, so the walk ending at the
/// block settled it, whether the walk fits the block or began before.
fn ends_walk(day_a: u32, parent: Cur) -> bool {
    parent.finished < day_a
}

/// The first block of the walk settling day `day_a` that ends at block
/// `end`, and that block's parent: back by parents from `end`'s, `parent`
/// with cursor `parent_cur`, while the walk under way after the parent
/// reaches day A. The core starts no walk while one is under way, so a
/// walk of earlier days only never comes right before day A's; the stop
/// there is a defence. `None` when a parent or a cursor doesn't read, or
/// past `max` blocks.
fn walk_start(
    day_a: u32,
    end: B32,
    parent: B32,
    parent_cur: Cur,
    parent_of: impl Fn(&B32) -> Option<B32>,
    cursor: impl Fn(&B32) -> Option<Cur>,
    max: usize,
) -> Option<(B32, B32)> {
    let (mut first, mut before, mut c) = (end, parent, parent_cur);
    for _ in 0..max {
        if !c.under_way || c.walk_last < day_a {
            return Some((first, before));
        }
        first = before;
        before = parent_of(&first)?;
        c = cursor(&before)?;
    }
    None
}

/// The most blocks a vest walk is followed back.
const WALK_BLOCKS: usize = 4_096;

/// Day A, vestRule 2's first day, in `sched`, if an entry starts it.
fn vest_day(sched: &chain_tx::schedule::Schedule) -> Option<u32> {
    vest_rule_2_from(sched).and_then(|a| sched.cycle_day(a)).and_then(|d| u32::try_from(d).ok())
}

/// Watches the vesting switch at the block `root` on `parent`, at `slot`
/// (the module doc): from day A + 1, the block's own cursor (the head's,
/// held, as a block kept moves the head), kept, and its parent's when the
/// block could end the walk. At a block that ends the walk settling day A, the
/// walk's first block, the balances before and after, said together.
fn vest_walk(w: &mut VestWalk, chain: &DiskChain, root: &B32, parent: &B32, slot: u64) {
    let sched = chain.sched();
    let Some(day_a) = vest_day(sched) else {
        w.done = true;
        return;
    };
    // The walk that settles day A, each bucket's first linear day, turns
    // what it held under rule version 1 into its entry of A - 1. It runs
    // on day A + 1: no block before reads a state here. A state read off
    // the head is built again from the finalized block, so a read at every
    // block would slow the node itself.
    if sched.cycle_day(slot).and_then(|d| u32::try_from(d).ok()).is_none_or(|d| d <= day_a) {
        return;
    }
    let Some(here) = cursor_at(chain, root) else { return };
    w.saw(*root, here);
    if !may_end(day_a, here) {
        return;
    }
    let Some(pc) = w.cursor(chain, parent) else { return };
    if !ends_walk(day_a, pc) {
        return;
    }
    let tree = chain.tree();
    let parent_of = |r: &B32| tree.get(r).map(|h| h.record.parent);
    let cursor = |r: &B32| w.cursor(chain, r);
    let unseen = || {
        tracing::info!(
            "devnet: vest walk ends at slot {slot} root {}, but it can't be read back to its start, so it isn't said",
            short(root, 8)
        )
    };
    let Some((first, before)) = walk_start(day_a, *root, *parent, pc, parent_of, cursor, WALK_BLOCKS) else {
        return unseen();
    };
    let first_slot = tree.get(&first).map_or(slot, |h| h.record.slot);
    let Some(asset) = sched.rules_at(slot).map(|r| r.currency_asset) else { return unseen() };
    let unvested = chain_state::keys::HolderKind::Unvested as u8;
    let Some(then) = chain.at(&before, |p, _| balances(p.state, &asset)).ok().flatten() else {
        return unseen();
    };
    let vesting: Vec<(B32, u128)> = then.iter().filter(|x| x.0 == unvested && x.2 > 0).map(|x| (x.1, x.2)).collect();
    let total_before: u128 = then.iter().map(|x| x.2).sum();
    let after = chain
        .at(root, |p, _| {
            let rows = balances(p.state, &asset);
            let mut by_holder: BTreeMap<B32, Vec<String>> = BTreeMap::new();
            for (k, _) in scan(p.state, &chain_state::keys::family::VEST_ENTRIES.to_be_bytes()) {
                let (Some(acct), Some(key)) = (k.get(2..34), k.get(34..66)) else { continue };
                let (Ok(acct), Ok(key)) = (B32::try_from(acct), B32::try_from(key)) else { continue };
                let read = chain_exec::typed::get::<chain_exec::typed::VestEntries, _>(
                    p.state,
                    &chain_state::keys::vest_entries(&acct, &key),
                );
                by_holder.entry(chain_exec::awards::holder(&acct, &key)).or_default().extend(
                    read.map(|r| r.entries)
                        .unwrap_or_default()
                        .iter()
                        .map(|e| format!("{}:{}:{}", e.day, e.part, e.left)),
                );
            }
            (rows, by_holder)
        })
        .ok()
        .flatten();
    let Some((rows, by_holder)) = after else { return unseen() };
    tracing::info!(
        "devnet: vest walk starts at slot {first_slot} root {} parent {}",
        short(&first, 8),
        short(&before, 8)
    );
    for (holder, u) in &vesting {
        let v = rows.iter().find(|x| x.0 == unvested && x.1 == *holder).map_or(0, |x| x.2);
        let list = by_holder.get(holder).map(|l| l.join(" ")).unwrap_or_default();
        tracing::info!(
            "devnet: vest switch account {}: unvested before {u} after {v}, entries {list}",
            short(holder, 32)
        );
    }
    let total_after: u128 = rows.iter().map(|x| x.2).sum();
    tracing::info!(
        "devnet: vest walk ends at slot {slot} root {}: balances before {total_before} after {total_after}",
        short(root, 8)
    );
}

/// Stops the watch once the finalized block has settled day A: the walk
/// that settled it on the final chain was said, and no other branch's
/// can be final.
fn vest_final(w: &mut VestWalk, chain: &DiskChain) {
    let Some(day_a) = vest_day(chain.sched()) else {
        w.done = true;
        return;
    };
    if chain_exec::awards::settle_cursor(&chain.tree().base().state).is_ok_and(|c| c.finished_day >= day_a) {
        w.done = true;
        w.seen.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A block can end day A's walk only with no walk after it and day A
    /// settled; it does when its parent hadn't settled day A, after one
    /// block of walk or several, and not after a later day's walk.
    #[test]
    fn a_walk_ends_at_the_block_that_first_settles_day_a() {
        let c = |under_way, finished| Cur { under_way, walk_last: if under_way { 11 } else { 0 }, finished };
        assert!(!may_end(10, c(true, 9)), "a walk under way");
        assert!(!may_end(10, c(false, 9)), "day A - 1's walk ended here, after a stall");
        assert!(may_end(10, c(false, 10)));
        assert!(ends_walk(10, c(false, 9)), "a walk that fits one block");
        assert!(ends_walk(10, c(true, 9)), "the last block of a walk of several");
        assert!(!ends_walk(10, c(false, 10)), "a block after the walk, or a restart past it");
        assert!(!ends_walk(10, c(true, 10)), "a later day's walk");
    }

    /// Back from a walk's last block to its first, by parents while the
    /// walk under way reaches day A: over several blocks, one, and none
    /// past a parent the tree doesn't hold or past `max`; a walk of days
    /// before A, which a block finished as it started A's, is not A's.
    #[test]
    fn a_walks_first_block_is_found_back_by_parents() {
        // Blocks 1 to 6 in a line, block n's parent n - 1; day A's walk
        // (to day 10) under way after blocks 3, 4 and 5, ending at block 6.
        let r = |n: u8| [n; 32];
        let parent_of = |x: &B32| (x[0] > 1).then(|| r(x[0] - 1));
        let under = |under_way: bool| Cur { under_way, walk_last: if under_way { 10 } else { 0 }, finished: 9 };
        let cursor = |x: &B32| Some(under((3..=5).contains(&x[0])));
        let (c5, c2) = (cursor(&r(5)).unwrap(), cursor(&r(2)).unwrap());
        assert_eq!(walk_start(10, r(6), r(5), c5, parent_of, cursor, 100), Some((r(3), r(2))), "several blocks");
        assert_eq!(walk_start(10, r(3), r(2), c2, parent_of, cursor, 100), Some((r(3), r(2))), "one block");
        assert_eq!(walk_start(10, r(6), r(5), c5, parent_of, cursor, 2), None, "past max");
        let held = |x: &B32| (x[0] > 4).then(|| r(x[0] - 1));
        assert_eq!(walk_start(10, r(6), r(5), c5, held, cursor, 100), None, "a parent the tree doesn't hold");
        // The defence: a walk of day 9 under way after blocks 1 and 2,
        // finished by block 3, which starts day 10's (the core doesn't).
        let stalled = |x: &B32| {
            Some(match x[0] {
                1 | 2 => Cur { under_way: true, walk_last: 9, finished: 8 },
                3..=5 => under(true),
                _ => under(false),
            })
        };
        assert_eq!(walk_start(10, r(6), r(5), c5, parent_of, stalled, 100), Some((r(3), r(2))), "day 10's only");
    }

    /// The vesting switch is said at rule version 3's first slot, the one
    /// vestRule 2 starts at, and not at all on a schedule without it.
    #[test]
    fn the_vest_switch_is_rule_version_3s_first_slot() {
        use chain_tx::rules::{Rules, DAY_MS};
        use chain_tx::schedule::{rule_entry, Entry, Schedule};
        let nid = [5; 32];
        let r = Rules::v1(nid);
        let d0 = r.issuance_start_day;
        let e0 = Entry::new(1, r.params(), 0, u64::from(d0) * DAY_MS);
        let s1 = Schedule::new(vec![e0.clone()], nid);
        assert_eq!(vest_rule_2_from(&s1), None);
        let rv2 = rule_entry(&s1, 2, Some(d0 + 1)).unwrap();
        let s2 = Schedule::new(vec![e0.clone(), rv2.clone()], nid);
        assert_eq!(vest_rule_2_from(&s2), None, "rule version 2 keeps vestRule 1");
        let rv3 = rule_entry(&s2, 3, Some(d0 + 2)).unwrap();
        let s3 = Schedule::new(vec![e0, rv2, rv3.clone()], nid);
        assert_eq!(vest_rule_2_from(&s3), Some(rv3.activation_slot));
    }

    #[test]
    fn the_lines_name_each_slots_key_and_each_blocks_place() {
        let k = |b: u8| [b; 32];
        assert_eq!(
            plan_line(12, 96, &[k(0xab), k(1), k(0xab)]),
            "devnet: epoch 12's proposers from slot 96: abababab 01010101 abababab"
        );
        // Each slot's backup from rule version 4, none at an epoch's first.
        assert_eq!(
            backups_line(12, 96, &[None, Some(k(2)), Some(k(0xab))]).as_deref(),
            Some("devnet: epoch 12's backups from slot 96: - 02020202 abababab")
        );
        assert_eq!(backups_line(12, 96, &[None, None]), None, "before rule version 4");
        let e = |b: u8, w: u64| RosterEntry {
            key_id: k(b),
            pubkey: [0; 48],
            account: k(b + 1),
            weight: w,
            first: false,
            active: true,
        };
        assert_eq!(
            roster_line(20_747, &k(9), &[e(1, 5), e(3, 70)]),
            format!(
                "devnet: day 20747's roster 0909090909090909: {}/{}/5 {}/{}/70",
                "01".repeat(32),
                "02".repeat(32),
                "03".repeat(32),
                "04".repeat(32)
            )
        );
        assert_eq!(
            kept_line(97, 80, &k(0xab), &k(2), &k(0xff)),
            "devnet: block kept at slot 97 height 80 from key abababab root 0202020202020202 parent ffffffffffffffff"
        );
    }

    /// Rule version 5's lines: the apply's dayRoot, an attestation's set
    /// bits least significant first (Participation's layout), ABSTAIN's
    /// root 0, and the passed root with its tally.
    #[test]
    fn the_tdh_lines_name_each_item_and_each_pass() {
        let k = |b: u8| [b; 32];
        assert_eq!(
            apply_line(&k(2), 20_750, &k(0xcd)),
            "devnet: block 0202020202020202 tdh apply day 20750 root cdcdcdcdcdcdcdcd"
        );
        let a = chain_exec::attest::TdhAttest {
            day: 20_750,
            round: 20_750,
            day_root: k(0xcd),
            history_root: k(7),
            history_count: 9,
            source_class: 2,
            signers: vec![0b0000_0101, 0b1000_0000],
            aggregate: [0; 96],
        };
        assert_eq!(
            attest_line(&k(2), &a),
            "devnet: block 0202020202020202 tdh attest day 20750 round 20750 root cdcdcdcdcdcdcdcd class 2 bits 0,2,15"
        );
        let abstain = chain_exec::attest::TdhAttest { day_root: [0; 32], signers: vec![0], ..a };
        assert_eq!(
            attest_line(&k(2), &abstain),
            "devnet: block 0202020202020202 tdh attest day 20750 round 20750 root 0000000000000000 class 2 bits -"
        );
        assert_eq!(
            passed_line(&k(2), 20_749, 20_750, &k(0xcd), 12),
            "devnet: block 0202020202020202 tdh passed day 20749 round 20750 root cdcdcdcdcdcdcdcd weight 12"
        );
    }

    /// An epoch's proposers are said when first drawn, and again only when
    /// a draw of it differs; the epochs remembered stay a few.
    #[test]
    fn an_epochs_proposers_are_said_once_unless_they_change() {
        let d = LoggedDraw::default();
        let (a, b) = (vec![[1; 32], [2; 32]], vec![[2; 32], [1; 32]]);
        assert!(d.news(10, &a));
        assert!(!d.news(10, &a), "the same draw again");
        assert!(d.news(11, &a), "the next epoch");
        assert!(d.news(10, &b), "a redraw that differs");
        assert!(!d.news(10, &b));
        for e in 12..40 {
            assert!(d.news(e, &a));
        }
        let kept: Vec<u64> = d.said.lock().unwrap().keys().copied().collect();
        assert_eq!(kept, vec![36, 37, 38, 39], "the last {KEEP_EPOCHS} epochs");
        // A roster once, again after a failed read, and a few kept.
        assert!(d.new_roster(&[1; 32]) && !d.new_roster(&[1; 32]));
        d.unsaid_roster(&[1; 32]);
        assert!(d.new_roster(&[1; 32]));
        for r in 2..20u8 {
            assert!(d.new_roster(&[r; 32]));
        }
        assert_eq!(d.rosters.lock().unwrap().len(), KEEP_ROSTERS);
        assert!(d.new_roster(&[1; 32]), "long gone");
    }

    /// Not zero-sized, so each box of it has its own address.
    struct Quiet(#[allow(dead_code)] u8);

    impl IndexPort<DiskChain> for Quiet {
        fn kept(&mut self, _: &DiskChain, _: &B32) {}
        fn finalized(&mut self, _: &DiskChain, _: &Finalization) {}
        fn ran(&mut self, _: u64, _: u64) {}
    }

    /// Off a devnet the index port is the one given, not a wrapper of it.
    #[test]
    fn only_a_devnet_wraps_the_index_port() {
        let at = |p: &dyn IndexPort<DiskChain>| p as *const dyn IndexPort<DiskChain> as *const u8;
        let inner: Box<dyn IndexPort<DiskChain>> = Box::new(Quiet(0));
        let was = at(&*inner);
        assert_eq!(at(&*index(inner, false)), was, "as it is");
        let inner: Box<dyn IndexPort<DiskChain>> = Box::new(Quiet(0));
        let was = at(&*inner);
        assert_ne!(at(&*index(inner, true)), was, "wrapped");
    }

    /// A port that notes each finalizing call it hears.
    struct Heard(std::sync::Arc<Mutex<Vec<B32>>>);

    impl IndexPort<DiskChain> for Heard {
        fn kept(&mut self, _: &DiskChain, _: &B32) {}
        fn finalizing(&mut self, _: &DiskChain, to: &B32) {
            self.0.lock().unwrap().push(*to);
        }
        fn finalized(&mut self, _: &DiskChain, _: &Finalization) {}
        fn ran(&mut self, _: u64, _: u64) {}
    }

    /// A devnet's index hands finalizing on to the port it wraps, in
    /// order, as it does kept and finalized. Must-fail: no finalizing in
    /// LoggedIndex, and the port within hears nothing.
    #[test]
    fn a_devnet_index_hands_finalizing_on() {
        use chain_node::driver::Peer;
        use chain_node::engine::daily::GivenDays;
        use chain_node::engine::Engine;
        use chain_node::store::disk::DiskStore;
        use std::sync::Arc;
        let dir = std::env::temp_dir().join(format!("node-devnet-finalizing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let g = super::super::start::tests::genesis();
        let store = DiskStore::open(&dir).unwrap();
        let bls = Arc::new(chain_block::testing::Keyed);
        let (chain, _) =
            Engine::open(store, &g.anchor, g.schedule.clone(), bls, Arc::new(GivenDays::new()), Peer::Own).unwrap();
        let heard = Arc::new(Mutex::new(Vec::new()));
        let mut ix = index(Box::new(Heard(heard.clone())), true);
        ix.finalizing(&chain, &g.anchor.root);
        ix.finalizing(&chain, &[9; 32]);
        assert_eq!(*heard.lock().unwrap(), vec![g.anchor.root, [9; 32]]);
        drop(ix);
        drop(chain);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
