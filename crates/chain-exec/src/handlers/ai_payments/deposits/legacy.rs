//! Count every remaining old obligation before new commitments.
use super::*;
use chain_state::state::{Entries, StateError};
use chain_tx::rules::Rules;
use chain_tx::work::ai_channels::MIGRATION_LIMITS;
use std::cell::Cell;

#[cfg(feature = "test-clock")]
pub use chain_tx::ai_payments::INDEX_NETWORK as NETWORK;
const CURSOR: &[u8] = &[0xe1, 0x35];
const BAD: ExecError = ExecError::Invariant("invalid AI migration checkpoint");
pub const LIMIT: u64 = 600_000;
const COMPUTE: u64 = 10_300;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Index,
    /// Only the last verified scan step can create a completion record.
    Complete,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    pub work: u64,
    pub steps: u64,
    pub reads: u64,
    /// Every applied key in each step, counting repeated cursor updates.
    pub writes: u64,
    pub bytes: u64,
    pub indexed: u64,
    pub finished: bool,
}

#[derive(Clone, Copy)]
struct Cursor {
    mode: Mode,
    cut: u64,
    bucket: u64,
    seq: u64,
    stop: u64,
}
impl Cursor {
    fn load(s: &dyn StateView, cursor: &[u8]) -> Result<Option<Self>, ExecError> {
        let Some(v) = s.get(cursor).map_err(AccessError::from)? else { return Ok(None) };
        if v.len() != 37 || v[..2] != *cursor || v[2..4] != [0, 1] {
            return Err(BAD);
        }
        let mode = match v[4] {
            1 => Mode::Index,
            3 => Mode::Complete,
            _ => return Err(BAD),
        };
        let n = |i| u64::from_be_bytes(v[i..i + 8].try_into().expect("checked checkpoint width"));
        let c = Self { mode, cut: n(5), bucket: n(13), seq: n(21), stop: n(29) };
        // The sentinel is reserved for the terminal state. Reject a mode-only
        // flip, the superseded comparison encoding and inconsistent progress.
        match c.mode {
            Mode::Complete if (c.bucket, c.seq, c.stop) == (u64::MAX, 0, 0) => Ok(Some(c)),
            Mode::Index if c.bucket != u64::MAX && c.seq < c.stop => Ok(Some(c)),
            _ => Err(BAD),
        }
    }
    fn save(self, s: &mut dyn StateWrite, cursor: &[u8]) -> Result<(), ExecError> {
        let mut v = record(u16::from_be_bytes(cursor.try_into().map_err(|_| BAD)?));
        v.push(match self.mode {
            Mode::Index => 1,
            Mode::Complete => 3,
        });
        for n in [self.cut, self.bucket, self.seq, self.stop] {
            v.extend(n.to_be_bytes());
        }
        s.set(cursor, v).map_err(AccessError::from)?;
        Ok(())
    }
}

fn cursor_for(r: &Rules) -> &'static [u8] {
    if r.joint_19() {
        &[0x12, 0x14]
    } else {
        CURSOR
    }
}
pub fn converting(s: &dyn StateView, r: &Rules) -> Result<bool, ExecError> {
    Ok(wire::index_hold(r) && !Cursor::load(s, cursor_for(r))?.is_some_and(|c| c.mode == Mode::Complete))
}
fn enabled(r: &Rules) -> bool {
    wire::index_enabled(r)
}
#[cfg(feature = "test-clock")]
pub fn pending(s: &dyn StateView) -> Result<bool, ExecError> {
    Ok(Cursor::load(s, CURSOR)?.is_some_and(|c| c.mode == Mode::Index))
}

/// Explicit start for the signed fixtures. A normal synthetic
/// schedule starts indexing in the first funded system turn. Until then,
/// no money can be added, even when system work has been deferred.
#[cfg(feature = "test-clock")]
pub fn begin(s: &mut dyn StateWrite, env: &Env<'_>, mode: Mode) -> Result<(), ExecError> {
    let r = &env.params.rules;
    if mode == Mode::Complete
        || !enabled(r)
        || r.joint_version() != 19
        || r.currency_asset != chain_tx::ids::asset_fake6529()
        || Cursor::load(s, cursor_for(r))?.is_some()
    {
        return Err(BAD);
    }
    let h = queue::head(s, queue::EXPIRY)?;
    Cursor { mode, cut: env.block.time_ms, bucket: h.bucket, seq: h.seq, stop: u64::MAX }.save(s, cursor_for(r))
}

pub(crate) fn funding(s: &dyn StateView, cx: &Cx<'_>) -> Result<(), Fail> {
    let r = &cx.params.rules;
    if !wire::index_hold(r) {
        return Ok(());
    }
    cx.meter.add(r.prices().read())?;
    match Cursor::load(s, cursor_for(r))? {
        Some(c) if c.mode == Mode::Complete => Ok(()),
        _ => Err(Fail::field(codes::STATUS, 0)),
    }
}

fn enroll(s: &mut dyn StateWrite, id: &B32, cur: &B32, cut: u64, original: bool) -> Result<bool, ExecError> {
    let k = keys::channel(id);
    if !records::exists(&*s, &k)? {
        return Ok(false);
    }
    let ch = typed::get::<Channel, _>(&*s, &k)?;
    if ch.opened_at >= cut || ch.asset_id != *cur {
        return Ok(false);
    }
    let left = ch.deposited.checked_sub(ch.paid).ok_or(BAD)?;
    if money::balance(&*s, H::Channel, id, cur)? != left {
        return Err(BAD);
    }
    if original {
        let prev = amount(s, keys::family::CHANNEL_COMMITMENT, cur, id)?;
        if prev > left {
            return Err(BAD);
        }
        if prev == left {
            return Ok(false);
        }
        return original_channel(s, id, &ch, Change::Index(left)).map(|_| true);
    }
    let mut x = extra(s, id, &ch)?;
    let delta = left.checked_sub(x.tracked).ok_or(BAD)?;
    if delta == 0 {
        return Ok(false);
    }
    if !x.out {
        let mut b = bond(s, &ch.provider, cur)?;
        b.exposure = b.exposure.checked_add(delta).ok_or(BAD)?;
        put_bond(s, &ch.provider, cur, &b)?;
    }
    let n = total(s, cur, &ch.payer)?.checked_add(delta).ok_or(BAD)?;
    put_total(s, &ch.payer, cur, n)?;
    x.tracked = left;
    save_extra(s, cur, id, &x)?;
    Ok(true)
}

// Capture one bucket's high-water mark on entry. New items appended
// after that point cannot prolong it. The original settlement item
// survives a shortened close. The head can advance between chunks.
fn one(s: &mut dyn StateWrite, env: &Env<'_>) -> Result<(bool, bool), ExecError> {
    let r = &env.params.rules;
    let mut c = match Cursor::load(s, cursor_for(r))? {
        Some(c) => c,
        None if r.joint_version() == 19 && r.currency_asset == chain_tx::ids::asset_fake6529() => {
            // This network has held all new money since the rule change.
            // The first eligible turn is therefore also a valid upper
            // bound on every old channel's opening time.
            let h = queue::head(s, queue::EXPIRY)?;
            Cursor { mode: Mode::Index, cut: env.block.time_ms, bucket: h.bucket, seq: h.seq, stop: u64::MAX }
        }
        None => return Ok((true, false)),
    };
    if r.joint_version() == 20 {
        // Indexed positions already belong to the retirement walk. Any
        // remaining legacy channel burns at its normal settlement.
        s.delete(cursor_for(r)).map_err(AccessError::from)?;
        return Ok((true, false));
    }
    if c.mode != Mode::Index {
        return Ok((true, false));
    }
    let h = queue::head(s, queue::EXPIRY)?;
    if h.bucket > c.bucket {
        c.bucket = h.bucket;
        c.seq = h.seq;
        c.stop = u64::MAX;
    }
    if h.bucket == c.bucket {
        c.seq = c.seq.max(h.seq);
    }
    // Rule validation caps lifetime plus grace at 365 days, inclusive.
    if h.pending == 0 || c.bucket > c.cut / DAY + 365 {
        c.mode = Mode::Complete;
        c.bucket = u64::MAX;
        c.seq = 0;
        c.stop = 0;
        c.save(s, cursor_for(r))?;
        return Ok((true, false));
    }
    if c.stop == u64::MAX {
        c.stop = queue::bucket_count(s, queue::EXPIRY, c.bucket)?;
    }
    let mut added = false;
    if c.seq < c.stop {
        let it = queue::item(s, queue::EXPIRY, c.bucket, c.seq)?;
        if it.kind == queue::AI_CHANNEL_SETTLE {
            added = enroll(s, &it.object_ref, &r.currency_asset, c.cut, wire::channel_cap(r) && !wire::extended(r))?;
        }
        c.seq += 1;
    }
    if c.seq >= c.stop {
        c.bucket += 1;
        c.seq = 0;
        c.stop = u64::MAX;
    }
    c.save(s, cursor_for(r))?;
    Ok((false, added))
}

// The ordinary profile has no bond, no pay-key rotation and no ticket issuer.
// Mutable totals count outstanding commitments, never a payer's free funds.
// The original expiry or close deletes each marker, including across a switch.
// These entries must not join the separate, preview-only retirement list.
pub(crate) enum Change {
    Index(u128),
    Pay(u128),
    End,
}

fn amount(s: &dyn StateView, family: u16, asset: &B32, id: &B32) -> Result<u128, ExecError> {
    match read(s, family, asset, id, |r| r.u128())? {
        None => Ok(0),
        Some(n) if n > 0 && n <= chain_tx::rules::SUPPLY_CAP => Ok(n),
        _ => Err(BROKEN),
    }
}
fn store(s: &mut dyn StateWrite, k: &[u8], family: u16, n: u128) -> Result<(), ExecError> {
    if n == 0 {
        s.delete(k).map_err(AccessError::from)?;
    } else {
        let mut v = record(family);
        v.extend(n.to_be_bytes());
        s.set(k, v).map_err(AccessError::from)?;
    }
    Ok(())
}
fn valid(ch: &Channel) -> Result<(), ExecError> {
    if ch.asset_id != chain_tx::ids::asset_fake6529()
        || ch.payer == ZERO
        || chain_tx::hash::word_address(&ch.payer).is_none()
    {
        return Err(BROKEN);
    }
    Ok(())
}
pub(crate) fn original_open(s: &mut dyn StateWrite, id: &B32, ch: &Channel) -> Result<(), Fail> {
    valid(ch)?;
    let n = amount(s, keys::family::WALLET_COMMITMENT, &ch.asset_id, &ch.payer)?;
    let after = n.checked_add(ch.deposited).filter(|v| *v <= FAKE_PAYER_CAP).ok_or(Fail::field(codes::PAYER_CAP, 2))?;
    if amount(s, keys::family::CHANNEL_COMMITMENT, &ch.asset_id, id)? != 0 || ch.paid != 0 {
        return Err(BROKEN.into());
    }
    persist(s, id, ch, ch.deposited, after)?;
    Ok(())
}
pub(crate) fn original_channel(
    s: &mut dyn StateWrite,
    id: &B32,
    ch: &Channel,
    change: Change,
) -> Result<(), ExecError> {
    valid(ch)?;
    let prev = amount(s, keys::family::CHANNEL_COMMITMENT, &ch.asset_id, id)?;
    let remaining = ch.deposited.checked_sub(ch.paid).ok_or(BROKEN)?;
    if prev != 0 && prev != remaining {
        return Err(BROKEN);
    }
    let next = match change {
        Change::Index(left) => left,
        Change::Pay(_) if prev == 0 => 0,
        Change::Pay(paid) => prev.checked_sub(paid).ok_or(BROKEN)?,
        Change::End => 0,
    };
    if next == prev {
        return Ok(());
    }
    let n = amount(s, keys::family::WALLET_COMMITMENT, &ch.asset_id, &ch.payer)?;
    let after = n
        .checked_sub(prev)
        .and_then(|b| b.checked_add(next))
        .filter(|v| *v <= chain_tx::rules::SUPPLY_CAP)
        .ok_or(BROKEN)?;
    persist(s, id, ch, next, after)
}
fn persist(s: &mut dyn StateWrite, id: &B32, ch: &Channel, next: u128, after: u128) -> Result<(), ExecError> {
    let a = keys::wallet_commitment(&ch.asset_id, &ch.payer);
    let b = keys::channel_commitment(&ch.asset_id, id);
    store(s, &a, keys::family::WALLET_COMMITMENT, after)?;
    store(s, &b, keys::family::CHANNEL_COMMITMENT, next)
}
struct Reads<'a> {
    s: &'a dyn StateView,
    n: Cell<u64>,
}
impl StateView for Reads<'_> {
    fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.n.set(self.n.get() + 1);
        self.s.get(k)
    }
    fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
        Err(StateError::RangeOnWitness)
    }
}

pub(crate) fn catch_up(s: &mut dyn StateWrite, id: &B32, r: &Rules, at: u64) -> Result<(), ExecError> {
    let reads = Reads { s: &*s, n: Cell::new(0) };
    let mut x = Overlay::new(&reads);
    enroll(&mut x, id, &r.currency_asset, at, false)?;
    let diff = x.into_diff();
    let bytes =
        diff.iter().map(|(k, v)| chain_tx::work::record_size(k, Some(v.as_deref().unwrap_or_default()))).sum::<u64>();
    if reads.n.get() > MIGRATION_LIMITS.reads || bytes > MIGRATION_LIMITS.bytes || diff.len() > MIGRATION_LIMITS.writes
    {
        return Err(BAD);
    }
    for (k, v) in diff {
        match v {
            Some(v) => s.set(&k, v),
            None => s.delete(&k),
        }
        .map_err(AccessError::from)?;
    }
    Ok(())
}
pub fn worst(r: &Rules) -> u64 {
    COMPUTE + MIGRATION_LIMITS.reads * r.prices().read() + MIGRATION_LIMITS.bytes * u64::from(r.state_ru_per_byte)
}

/// Runs last, never borrowing the first-item exception of the queues.
/// Meter each backing-store read including repeats, and full changed
/// records including key and leaf overhead, even for existing positions.
/// One item writes at most three sidecars (64 commitments, eight keys),
/// their retirement markers, the retirement head and the cursor.
pub fn run(s: &mut dyn StateWrite, env: &Env<'_>, remaining: u64) -> Result<Report, ExecError> {
    let r = &env.params.rules;
    let mut report = Report::default();
    if !enabled(r) {
        return Ok(report);
    }
    let bound = worst(r);
    let budget = remaining.min(LIMIT);
    while report.steps < u64::from(r.system_chunk_items) && budget.saturating_sub(report.work) >= bound {
        let reads = Reads { s: &*s, n: Cell::new(0) };
        let mut x = Overlay::new(&reads);
        let (done, added) = one(&mut x, env)?;
        let diff = x.into_diff();
        let bytes = diff
            .iter()
            .map(|(k, v)| chain_tx::work::record_size(k, Some(v.as_deref().unwrap_or_default())))
            .sum::<u64>();
        let count = reads.n.get();
        if count > MIGRATION_LIMITS.reads || bytes > MIGRATION_LIMITS.bytes || diff.len() > MIGRATION_LIMITS.writes {
            return Err(BAD);
        }
        report.writes += diff.len() as u64;
        for (k, v) in diff {
            match v {
                Some(v) => s.set(&k, v),
                None => s.delete(&k),
            }
            .map_err(AccessError::from)?;
        }
        report.reads += count;
        report.bytes += bytes;
        report.indexed += u64::from(added);
        report.steps += 1;
        report.work += COMPUTE + count * r.prices().read() + bytes * u64::from(r.state_ru_per_byte);
        if done {
            report.finished = true;
            break;
        }
    }
    Ok(report)
}
