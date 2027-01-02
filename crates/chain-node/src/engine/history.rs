//! Reopen the accepted ancestor states for a Rule 19 application. The only
//! trusted starting point is the engine's own finalized post-state. Undo
//! records are an index, never authority. The previous header independently
//! commits to both state roots on every step. For a fork above the finalized
//! root we follow the requested parent, never a same-height sibling.

pub(crate) mod export;
mod numbers;
pub(super) mod profiles;
mod recover;
pub(super) use numbers::Cache;
mod rosters;
mod stores;
use super::tree::{Held, Tree};
use crate::store::{Known, Store, StoreError};
use chain_block::{
    codec::{Block, SEC_TXS},
    frame::Parent,
    roots::{body_roots, results_root, TxResult},
};
use chain_exec::{
    consensus::ffg::Finality,
    fees::{ChampionFrame, ChampionItem},
    handlers::standing::follow::{
        retained::{Archive, HistoricalProof, View},
        Checkpoint,
    },
    typed, ExecError,
};
use chain_state::{
    keys,
    state::{check_entry, Diff, StateView},
    State, StateCommitment, StateProof,
};
use chain_tx::{
    block::SignedBlockHeader,
    envelope::{admit, Admitted},
    hash::B32,
    schedule::Schedule,
    schema::Reader,
};
pub use rosters::Rosters;
pub(crate) use stores::StorePath;

fn missing() -> ExecError {
    ExecError::Input("missing or inconsistent accepted Champion history")
}

fn bad_record() -> StoreError {
    StoreError::Refused("inconsistent finalized Champion history")
}

fn length(out: &mut Vec<u8>, n: usize) -> Result<(), StoreError> {
    out.extend_from_slice(&u32::try_from(n).map_err(|_| bad_record())?.to_be_bytes());
    Ok(())
}

/// At finalization the previous values are still available. Write their
/// undo record before the durable state change. A crash can leave an extra
/// file, but the accepted parent walk will never select an orphan file.
pub(super) fn remember<S: Store>(store: &mut S, h: &Held, sched: &Schedule) -> Result<(), StoreError> {
    if h.header.rule_version < 19 || start(sched).is_none() {
        return Ok(());
    }
    let finalized = store.finalized().ok_or_else(bad_record)?;
    if finalized.root != h.header.parent_root
        || finalized.height.checked_add(1) != Some(h.record.height)
        || h.header.block_root() != h.record.root
        || h.header.height != h.record.height
        || h.applied.prepared.over_roots() != store.finalized_state().roots()
        || h.applied.prepared.roots() != (h.applied.commitment.app_state_root, h.applied.commitment.registration_root)
        || h.applied.commitment.hash() != h.header.state_commitment
        || results_root(&h.applied.results) != h.header.results_root
    {
        return Err(bad_record());
    }
    rosters::remember_lists(store, h)?;
    let bytes = encode(store.finalized_state(), h.applied.prepared.diff(), &h.applied.results)?;
    let bytes = stores::journal(store.finalized_state(), h.applied.before_store(), bytes)?;
    store.put_history(&h.record.root, &bytes)
}

fn encode(before: &State, writes: &Diff, results: &[TxResult]) -> Result<Vec<u8>, StoreError> {
    let mut bytes = Vec::new();
    length(&mut bytes, results.len())?;
    for result in results {
        bytes.extend_from_slice(&result.tx_id);
        bytes.extend_from_slice(&result.code.to_be_bytes());
        bytes.extend_from_slice(&result.detail.to_be_bytes());
        bytes.extend_from_slice(&result.fee_paid.to_be_bytes());
        bytes.extend_from_slice(&result.ru_used.to_be_bytes());
    }
    length(&mut bytes, writes.len())?;
    for k in writes.keys() {
        length(&mut bytes, k.len())?;
        bytes.extend_from_slice(k);
        // Empty values cannot be records. Zero means proved absence.
        let v = before.get(k).map_err(|_| bad_record())?.unwrap_or_default();
        length(&mut bytes, v.len())?;
        bytes.extend_from_slice(&v);
    }
    Ok(bytes)
}

fn bytes<'a>(r: &mut Reader<'a>) -> Option<&'a [u8]> {
    let n = usize::try_from(r.u32().ok()?).ok()?;
    r.take(n).ok()
}

fn decode(buf: &[u8]) -> Option<(Vec<TxResult>, Diff)> {
    let mut r = Reader::new(buf);
    let mut results = Vec::new();
    for _ in 0..r.u32().ok()? {
        results.push(TxResult {
            tx_id: r.b32().ok()?,
            code: r.u16().ok()?,
            detail: r.u32().ok()?,
            fee_paid: r.u128().ok()?,
            ru_used: r.u64().ok()?,
        });
    }
    let mut undo = Diff::new();
    for _ in 0..r.u32().ok()? {
        let key = bytes(&mut r)?;
        let raw = bytes(&mut r)?;
        let value = (!raw.is_empty()).then_some(raw);
        check_entry(key, value).ok()?;
        if undo.last_key_value().is_some_and(|(k, _)| k.as_slice() >= key) {
            return None;
        }
        undo.insert(key.to_vec(), value.map(<[u8]>::to_vec));
    }
    r.finish().ok()?;
    Some((results, undo))
}

/// The predecessor and every accepted height above it on one branch.
/// State forks share their immutable tree and key index nodes.
struct Point {
    before: std::sync::OnceLock<State>,
    state: State,
    header: SignedBlockHeader,
    fields: StateCommitment,
    sections: Vec<(u16, B32)>,
    txs: Vec<Vec<u8>>,
    results: Vec<TxResult>,
    lists: Vec<u16>,
    store_prefix: Option<Diff>,
}

impl Point {
    fn verified(
        state: State,
        block: Block,
        fields: StateCommitment,
        results: Option<Vec<TxResult>>,
        sched: &Schedule,
    ) -> Result<Self, ExecError> {
        let h = &block.header;
        if h.try_encode().is_err()
            || fields.hash() != h.state_commitment
            || h.network_id != fields.network_id
            || h.height != fields.height
            || h.rule_version != fields.rule_version
            || state.is_witness()
            || state.roots() != (fields.app_state_root, fields.registration_root)
        {
            return Err(missing());
        }
        let (roots, lists) = Self::contents(&block, results.as_deref(), sched)?;
        let txs = block.body.sections.into_iter().filter(|s| s.id == SEC_TXS).flat_map(|s| s.items).collect();
        Ok(Self {
            before: std::sync::OnceLock::new(),
            state,
            header: block.header,
            fields,
            sections: roots.sections,
            txs,
            lists,
            store_prefix: None,
            results: results.unwrap_or_default(),
        })
    }

    fn contents(
        block: &Block,
        results: Option<&[TxResult]>,
        sched: &Schedule,
    ) -> Result<(chain_block::roots::BodyRoots, Vec<u16>), ExecError> {
        let h = &block.header;
        let rules = sched.rules_at(h.slot).ok_or_else(missing)?;
        let mut ids = Vec::new();
        let mut lists = Vec::new();
        let roots = body_roots(&block.body, |i, raw| {
            let a = admit(raw, rules).map_err(|_| missing())?;
            if a.tx.network_id != h.network_id {
                return Err(missing());
            }
            if a.tx.op_type == chain_tx::ops::code::CHAMPION_LIST
                && a.tx.op_version == 1
                && h.rule_version >= 19
                && rules.joint_19()
            {
                lists.push(u16::try_from(i).map_err(|_| missing())?);
            }
            ids.push(a.tx_id);
            Ok(a.tx.tx_leaf(&a.tx_id))
        })?;
        if roots.body_root != h.body_root
            || h.body_encoding != chain_block::codec::BODY_ENCODING
            || usize::try_from(h.body_bytes).ok() != Some(block.body.encoded_len())
        {
            return Err(missing());
        }
        if let Some(rows) = results {
            if rows.len() != ids.len() || !rows.iter().map(|r| r.tx_id).eq(ids) || results_root(rows) != h.results_root
            {
                return Err(missing());
            }
        }
        Ok((roots, lists))
    }
}

pub struct Bundle<'s> {
    numbers: Cache,
    schedule: &'s Schedule,
    archive: Archive<'s>,
    stores: stores::Recovered<'s>,
    tip: Checkpoint,
    first: u64,
    points: Vec<Point>,
    through: usize,
}

impl Bundle<'_> {
    pub fn view(&self) -> Result<View<'_>, ExecError> {
        if let Some(branch) = self.stores.get() {
            return Ok(branch
                .view(self.tip)
                .map_err(|_| missing())?
                .with_proofs(self)
                .with_terms(self.numbers.terms()?));
        }
        Ok(self.archive.view(self.tip).map_err(|_| missing())?.with_proofs(self).with_terms(self.numbers.terms()?))
    }
    pub fn checkpoint(&self) -> Checkpoint {
        self.tip
    }
    pub fn numbered(&self, height: u64) -> Option<&chain_exec::ordered::Numbered> {
        self.numbers.get(height)
    }
    pub fn first_slot(&self) -> u64 {
        self.first
    }
    fn at(&self, height: u64) -> Option<&Point> {
        self.points.get(usize::try_from(height.checked_sub(self.points.first()?.header.height)?).ok()?)
    }
    pub fn snapshot(&self, height: u64) -> Option<(&State, &SignedBlockHeader, &StateCommitment)> {
        let p = self.at(height)?;
        Some((&p.state, &p.header, &p.fields))
    }
    /// The first accepted crossing with an available immediate predecessor.
    pub fn crossing(&self, close_ms: u64) -> Option<u64> {
        let i = self.points.partition_point(|p| p.fields.native_time < close_ms);
        if i == 0 {
            return None;
        }
        Some(self.points.get(i)?.header.height)
    }
    pub fn before_transactions(&self, height: u64) -> Option<&State> {
        self.at(height)?.before.get()
    }
    /// Recompute from the immediately preceding accepted state, without
    /// consulting any saved prefix or exercising the original TXS again.
    /// This runs only for a close exactly on the block's native time.
    pub fn replay_before_transactions<V: chain_tx::sig::Verifier, S: Store>(
        &self,
        height: u64,
        store: &S,
        inputs: &chain_block::frame::Inputs<'_, V>,
    ) -> Result<(), ExecError> {
        use chain_block::{
            copy::match_bytes,
            frame::{self, Gate},
        };

        let cut = self.at(height).ok_or_else(missing)?;
        let prior = self.at(height.checked_sub(1).ok_or_else(missing)?).ok_or_else(missing)?;
        let parent_id = prior.header.block_root();
        let h = &cut.header;
        if h.parent_root != parent_id
            || h.rule_version < 19
            || inputs.sched.entries() != self.schedule.entries()
            || inputs.sched.rules_at(h.slot).map(|r| r.network_id) != Some(h.network_id)
        {
            return Err(missing());
        }
        if cut.before.get().is_some() {
            return Ok(());
        }
        let root = h.block_root();
        let bytes = store.block_bytes(&root).map_err(|_| missing())?.ok_or_else(missing)?;
        let matched = match_bytes(&bytes, &h.network_id, inputs.sched, inputs.bls).map_err(|_| missing())?;
        if matched.block().header != *h {
            return Err(missing());
        }
        let beside = store.beside(&parent_id).map_err(|_| missing())?.ok_or_else(missing)?;
        let old = &prior.header;
        let fields = beside.finalized_commitment(&prior.state, inputs.sched, old.slot, old.height)?;
        if fields != prior.fields {
            return Err(missing());
        }
        let parent = Parent::new(&prior.state, parent_id, old.slot, old.height, &beside);
        let Gate::Ready(step) = frame::process_slots(&parent, h, h.slot, inputs)? else {
            return Err(missing());
        };
        let checked = frame::check_copy(&step, &matched, &h.network_id, inputs.bls)?.map_err(|_| missing())?;
        let (state, diff) = frame::replay_before_transactions(&parent, step, checked, inputs)?;
        if state.is_witness() || prior.state.prepare(diff).map_err(|_| missing())?.roots() != state.roots() {
            return Err(missing());
        }
        if let Err(other) = cut.before.set(state) {
            if cut.before.get().map(State::roots) != Some(other.roots()) {
                return Err(missing());
            }
        }
        Ok(())
    }

    pub fn txs(&self, height: u64) -> Option<&[Vec<u8>]> {
        Some(&self.at(height)?.txs)
    }
    pub fn items(&self) -> Vec<Vec<ChampionItem<'_>>> {
        self.items_before(self.through)
    }

    fn items_before(&self, through: usize) -> Vec<Vec<ChampionItem<'_>>> {
        self.points
            .iter()
            .skip(1)
            .take(through)
            .map(|p| {
                p.txs
                    .iter()
                    .zip(&p.results)
                    .enumerate()
                    .map(|(i, (bytes, r))| ChampionItem {
                        list: self.numbers.lists(p.header.height).and_then(|l| l.row(i)),
                        bytes,
                        code: r.code,
                        detail: r.detail,
                        fee_paid: r.fee_paid,
                        ru_used: r.ru_used,
                    })
                    .collect()
            })
            .collect()
    }
    pub fn frames<'a>(&'a self, items: &'a [Vec<ChampionItem<'a>>]) -> Result<Vec<ChampionFrame<'a>>, ExecError> {
        self.frames_before(items, self.through)
    }

    fn frames_before<'a>(
        &'a self,
        items: &'a [Vec<ChampionItem<'a>>],
        through: usize,
    ) -> Result<Vec<ChampionFrame<'a>>, ExecError> {
        if items.len() != through || through > self.through {
            return Err(missing());
        }
        self.points
            .iter()
            .skip(1)
            .zip(items)
            .map(|(p, rows)| {
                if rows.len() != p.txs.len()
                    || !rows.iter().enumerate().all(|(i, item)| {
                        match (self.numbers.lists(p.header.height).and_then(|l| l.row(i)), item.list) {
                            (Some(a), Some(b)) => std::ptr::eq(a, b),
                            (None, None) => u16::try_from(i).is_ok_and(|n| p.lists.binary_search(&n).is_err()),
                            _ => false,
                        }
                    })
                    || !rows.iter().zip(&p.txs).zip(&p.results).all(|((i, tx), r)| {
                        i.bytes == tx
                            && i.code == r.code
                            && i.detail == r.detail
                            && i.fee_paid == r.fee_paid
                            && i.ru_used == r.ru_used
                    })
                {
                    return Err(missing());
                }
                Ok(ChampionFrame { header: &p.header, sections: &p.sections, items: rows })
            })
            .collect()
    }
}

impl HistoricalProof for Bundle<'_> {
    fn proof_at(&self, at: &Checkpoint, key: &[u8]) -> Option<StateProof> {
        let p = self.at(at.height)?;
        if p.header.block_root() != at.root {
            return None;
        }
        Archive::witness(&p.header, &p.fields, &p.state, key).ok()
    }
}

fn start(sched: &Schedule) -> Option<u64> {
    sched.entries().iter().find(|e| e.rule_version == 19).map(|e| e.activation_slot)
}

fn read_block<S: Store>(store: &S, id: &B32, height: u64) -> Result<Block, ExecError> {
    let Some(Known::Valid(accepted)) = store.known(id) else {
        return Err(missing());
    };
    let buf = store.block_bytes(id).map_err(|_| missing())?.ok_or_else(missing)?;
    let block = Block::decode(&buf).map_err(|_| missing())?;
    let h = &block.header;
    if accepted.root != *id
        || accepted.height != height
        || h.height != height
        || accepted.slot != h.slot
        || h.parent_root != accepted.parent
        || h.try_encode().is_err()
        || h.block_root() != *id
    {
        return Err(missing());
    }
    Ok(block)
}

pub(super) fn check_time(until: Option<std::time::Instant>) -> Result<(), ExecError> {
    if until.is_some_and(|end| std::time::Instant::now() >= end) {
        return Err(ExecError::Input("local storage preview timed out"));
    }
    Ok(())
}

fn finalized<S: Store>(
    tree: &Tree,
    store: &S,
    sched: &Schedule,
    first: u64,
    until: Option<std::time::Instant>,
) -> Result<Vec<Point>, ExecError> {
    let base = tree.base();
    let held = store.finalized().ok_or_else(missing)?;
    if held.root != base.root || held.height != base.height || store.finalized_state().roots() != base.state.roots() {
        return Err(missing());
    }
    let (mut root, mut height, mut state) = (base.root, base.height, base.state.fork());
    let mut points = Vec::new();
    loop {
        check_time(until)?;
        let block = read_block(store, &root, height)?;
        let slot = block.header.slot;
        let beside = store.beside(&root).map_err(|_| missing())?.ok_or_else(missing)?;
        let fields = beside.finalized_commitment(&state, sched, slot, height).map_err(|_| missing())?;
        if slot < first {
            if block.header.rule_version != 18 {
                return Err(missing());
            }
            points.push(Point::verified(state, block, fields, None, sched)?);
            break;
        }
        let buf = store.history(&root).map_err(|_| missing())?.ok_or_else(missing)?;
        let (buf, prefix) = stores::split(&buf, sched, slot).ok_or_else(missing)?;
        let (rows, undo) = decode(buf).ok_or_else(missing)?;
        root = block.header.parent_root;
        height = height.checked_sub(1).ok_or_else(missing)?;
        points.push(Point::verified(state.fork(), block, fields, Some(rows), sched)?);
        points.last_mut().ok_or_else(missing)?.store_prefix = prefix;
        state.apply(&undo).map_err(|_| missing())?;
    }
    points.reverse();
    Ok(points)
}

pub fn capture<'s, S: Store>(
    tree: &Tree,
    store: &S,
    parent: &Parent<'_>,
    sched: &'s Schedule,
    candidates: &[Admitted],
) -> Result<Option<Bundle<'s>>, ExecError> {
    capture_at(tree, store, parent, sched, candidates, parent.slot)
}

/// Use the executing slot for an activation block. Its accepted parent is
/// still on the previous rule, including when one or more slots were empty.
pub fn capture_at<'s, S: Store>(
    tree: &Tree,
    store: &S,
    parent: &Parent<'_>,
    sched: &'s Schedule,
    _candidates: &[Admitted],
    slot: u64,
) -> Result<Option<Bundle<'s>>, ExecError> {
    capture_before(tree, store, parent, sched, slot, None)
}

/// Only a local preflight can set an early deadline. Execution, replay
/// and ordinary previews do not depend on a wall clock.
pub(super) fn capture_before<'s, S: Store>(
    tree: &Tree,
    store: &S,
    parent: &Parent<'_>,
    sched: &'s Schedule,
    slot: u64,
    until: Option<std::time::Instant>,
) -> Result<Option<Bundle<'s>>, ExecError> {
    let Some(first) = start(sched).filter(|&s| s <= slot) else {
        return Ok(None);
    };
    let mut points = finalized(tree, store, sched, first, until)?;
    for id in tree.branch(&parent.root).map_err(|_| missing())? {
        check_time(until)?;
        let held = tree.get(&id).ok_or_else(missing)?;
        let block = read_block(store, &id, held.record.height)?;
        let before = points.last().ok_or_else(missing)?;
        let mut state = before.state.fork();
        if held.header != block.header
            || held.record.slot != block.header.slot
            || held.record.height != block.header.height
            || held.record.root != id
            || held.applied.results_root != block.header.results_root
            || held.applied.field13 != block.header.resources
            || held.record.parent != before.header.block_root()
            || held.applied.prepared.over_roots() != state.roots()
        {
            return Err(missing());
        }
        state.commit(held.applied.prepared.clone()).map_err(|_| missing())?;
        if block.header.slot < first {
            if block.header.rule_version != 18 {
                return Err(missing());
            }
            points.clear();
        }
        points.push(Point::verified(
            state,
            block,
            held.applied.commitment.clone(),
            Some(held.applied.results.clone()),
            sched,
        )?);
        points.last_mut().ok_or_else(missing)?.store_prefix = held.applied.before_store().cloned();
    }
    let mut archive = Archive::new(sched).map_err(|_| missing())?;
    let mut end = None;
    for p in &points {
        check_time(until)?;
        end = Some(archive.append(&p.header, &p.fields).map_err(|_| missing())?)
    }
    let tip = end.ok_or_else(missing)?;
    let last = points.last().ok_or_else(missing)?;
    if tip.root != parent.root
        || tip.height != parent.height
        || last.header.slot != parent.slot
        || last.state.roots() != parent.state.roots()
    {
        return Err(missing());
    }
    let f = typed::get::<Finality, _>(parent.state, &keys::finality())?.finalized;
    let t = sched.epoch_first_slot(f.epoch).ok_or_else(missing)?;
    let through = points.partition_point(|p| p.header.slot <= t).saturating_sub(1);
    if t >= first && points[through].header.block_root() != f.root {
        return Err(missing());
    }
    check_time(until)?;
    let numbers = Cache::for_path(tree, store, &points, sched, until)?;
    Ok(Some(Bundle { numbers, schedule: sched, archive, stores: Default::default(), tip, first, points, through }))
}

#[cfg(test)]
mod tests;
