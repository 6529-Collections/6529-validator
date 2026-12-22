//! Numbered identities for admission. See `accepted` for the selected branch.
//!
//! Preparation consumes authenticated, complete branch and writer evidence.
//! It never manufactures executor acceptance from a caller's manifest or a
//! recovered snapshot. The caller must compare the accepted parent and TX
//! ordinal, consume Verified by value and use the checked State as the sole
//! parent of the attempted debit. The full scan runs outside the transaction.
//! Only the changes to that parent are checked when a vote opens.
use super::*;
use crate::import as intake;
use chain_state::{state::StateScan, State};
use chain_tx::params::{HANDLE_FIX_FILE_HASH, IMPORT_FILE_HASH, WAVES_IMPORT_FILE_HASH};

pub(in super::super::super) mod accepted;

#[cfg(test)]
const PAGE_ROWS: u64 = 64;
#[cfg(test)]
const PAGE_LINKS: usize = 32;
const MAX_ENTRIES: usize = 1024;
const MAX_PARAMS: usize = 32768;
const MAX_PARAM_BYTES: usize = 2 * 1024 * 1024;
const KIND: u8 = numbers::kind::PRINCIPAL;
type Roots = (B32, B32);

// An executor-only capability. Its commitment is over the independently
// authorized inventory for this opening, including the complete transcript
// below. There is no non-test constructor, deserializer or fallback issuer.
#[cfg(test)]
pub(in super::super::super) struct AuthorityPin {
    issuer: B32,
    expected: B32,
}

fn nonzero(value: B32) -> Result<B32, Fail> {
    if value == ZERO32 {
        return Err(invariant());
    }
    Ok(value)
}

fn count(state: &State) -> Result<u64, Fail> {
    if state.is_witness() {
        return Err(invariant());
    }
    let key = keys::number_counter(KIND, &ZERO32);
    let single = state.range(&key, None, 2).map_err(AccessError::State)?;
    if single.len() != 1 || single[0].0 != key {
        return Err(invariant());
    }
    counter_end(state)?.checked_sub(1).ok_or_else(invariant)
}

fn assigned(state: &State, family: u16, key: &[u8]) -> Result<u64, Fail> {
    let fields = chain_state::records::read(state, key)?;
    let h = chain_state::records::uint(family, &fields, "assignedHeight").map_err(AccessError::Record)?;
    u64::try_from(h).map_err(|_| invariant())
}

// Prefix cardinality matters in both directions. Individual point lookups
// alone would miss an extra unnumbered principal or an orphan reverse row.
struct Table {
    prefix: Vec<u8>,
    #[cfg(test)]
    after: Option<Vec<u8>>,
}

impl Table {
    fn of(mut key: Vec<u8>, suffix: usize) -> Result<Self, Fail> {
        let n = key.len().checked_sub(suffix).ok_or_else(invariant)?;
        if n < 2 {
            return Err(invariant());
        }
        key.truncate(n);
        Ok(Self {
            prefix: key,
            #[cfg(test)]
            after: None,
        })
    }

    #[cfg(test)]
    fn take(&mut self, state: &State, n: usize) -> Result<(), Fail> {
        let rows = state.range(&self.prefix, self.after.as_deref(), n).map_err(AccessError::State)?;
        if rows.len() != n {
            return Err(invariant());
        }
        for (key, _) in rows {
            if !key.starts_with(&self.prefix) || self.after.as_ref().is_some_and(|p| p >= &key) {
                return Err(invariant());
            }
            self.after = Some(key);
        }
        Ok(())
    }

    #[cfg(test)]
    fn exhausted(&self, state: &State) -> Result<(), Fail> {
        let excess = state.range(&self.prefix, self.after.as_deref(), 1).map_err(AccessError::State)?;
        if !excess.is_empty() {
            return Err(invariant());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct NumberPin {
    roots: Roots,
    height: u64,
    issued: u64,
    series: B32,
}

impl NumberPin {
    fn append(self, b: &mut Vec<u8>) {
        b.extend(self.roots.0);
        b.extend(self.roots.1);
        b.extend(self.height.to_be_bytes());
        b.extend(self.issued.to_be_bytes());
        b.extend(self.series);
    }

    fn matches(self, state: &State, height: u64) -> Result<(), Fail> {
        if self.height != height || state.is_witness() || self.roots != state.roots() || self.issued != count(state)? {
            return Err(invariant());
        }
        Ok(())
    }
}

// A reusable, immutable result for an exact pair of state roots. A change
// in a prior assignment cannot be hidden by keeping the counter unchanged.
pub(in super::super::super) struct Numbered {
    pin: NumberPin,
    #[cfg(test)]
    parent: Option<NumberPin>,
}

impl Numbered {
    // The journal pins the selected parent through the entire admission.
    // Its incremental summary authenticates the maps; selection is checked
    // again here. No per-attempt rescan or caller-owned counter is allowed.
    pub(in super::super::super) fn accepted(e: &crate::ordered::Evidence<'_>) -> Result<Self, Fail> {
        let checkpoint = e.numbered.as_ref().ok_or_else(invariant)?;
        if e.parent == ZERO32 || e.branch == ZERO32 || e.generation == 0 || !checkpoint.matches(e.base, e.parent_height)
        {
            return Err(invariant());
        }
        let (issued, series) = checkpoint.summary();
        let pin = NumberPin { roots: e.base.roots(), height: e.parent_height, issued, series: nonzero(series)? };
        Ok(Self {
            pin,
            #[cfg(test)]
            parent: None,
        })
    }
}

#[cfg(test)]
pub(in super::super::super) struct Scan<'a> {
    state: &'a State,
    height: u64,
    parent: Option<NumberPin>,
    tables: [Table; 3],
    count: u64,
    seen: u64,
    last_height: u64,
    series: B32,
}

#[cfg(test)]
impl<'a> Scan<'a> {
    pub(in super::super::super) fn begin(
        state: &'a State,
        height: u64,
        previous: Option<&Numbered>,
    ) -> Result<Self, Fail> {
        let count = count(state)?;
        let parent = previous.map(|v| v.pin);
        let series = keccak256(b"6529/champion/numbered-origin/v1");
        if let Some(p) = parent {
            if p.height.checked_add(1) != Some(height) || p.issued > count || (p.issued == 0 && p.series != series) {
                return Err(invariant());
            }
        }
        Ok(Self {
            state,
            height,
            parent,
            tables: [
                Table::of(keys::number_to_id(KIND, &ZERO32, 0), 8)?,
                Table::of(keys::id_to_number(KIND, &ZERO32, &ZERO32), 32)?,
                Table::of(keys::principal(&ZERO32), 32)?,
            ],
            count,
            seen: 0,
            last_height: 0,
            series,
        })
    }

    pub(in super::super::super) fn remaining(&self) -> u64 {
        self.count - self.seen
    }

    pub(in super::super::super) fn page(mut self) -> Result<Self, Fail> {
        let take = self.remaining().min(PAGE_ROWS);
        if take == 0 {
            return Err(invariant());
        }
        for t in &mut self.tables {
            t.take(self.state, usize::try_from(take).map_err(|_| invariant())?)?;
        }
        for _ in 0..take {
            let n = self.seen.checked_add(1).ok_or_else(invariant)?;
            let id = numbers::id_of(self.state, KIND, &ZERO32, n)?;
            if id == ZERO32 || numbers::number_of(self.state, KIND, &ZERO32, &id)? != Some(n) {
                return Err(invariant());
            }
            let key = keys::number_to_id(KIND, &ZERO32, n);
            let reverse = keys::id_to_number(KIND, &ZERO32, &id);
            let h = assigned(self.state, keys::family::NUMBER_TO_ID, &key)?;
            let principal: Principal =
                typed::get_present(self.state, &keys::principal(&id), "missing numbered principal")?;
            if assigned(self.state, keys::family::ID_TO_NUMBER, &reverse)? != h
                || principal.created_height != h
                || h == 0
                || h < self.last_height
                || h > self.height
            {
                return Err(invariant());
            }
            let mut b = b"6529/champion/numbered-row/v1".to_vec();
            b.extend(self.series);
            b.extend(n.to_be_bytes());
            b.extend(id);
            b.extend(h.to_be_bytes());
            self.series = keccak256(&b);
            if let Some(p) = self.parent {
                if (n == p.issued && p.series != self.series) || (n > p.issued && h != self.height) {
                    return Err(invariant());
                }
            }
            self.last_height = h;
            self.seen = n;
        }
        Ok(self)
    }

    pub(in super::super::super) fn finish(self) -> Result<Numbered, Fail> {
        if self.remaining() != 0 {
            return Err(invariant());
        }
        for t in &self.tables {
            t.exhausted(self.state)?;
        }
        Ok(Numbered {
            pin: NumberPin {
                roots: self.state.roots(),
                height: self.height,
                issued: self.count,
                series: nonzero(self.series)?,
            },
            parent: self.parent,
        })
    }
}

// The only supported normalized issuer classes. Every class needs its own
// audited declaration, including the classes that may issue nothing. The
// alternate allowance is conservative even when the operations are exclusive.
const ORDINARY: u8 = 1;
const ALTERNATE: u8 = 2;
const OUTSIDE: u8 = 3;
const BLIND: u8 = 4;
const RESTORE: u8 = 5;
const WRITERS: [(u8, u64); 5] = [(ORDINARY, 1), (ALTERNATE, 1), (OUTSIDE, 0), (BLIND, 0), (RESTORE, 0)];

#[cfg(test)]
#[derive(Clone, Copy)]
pub(in super::super::super) struct Writer {
    pub class: u8,
    pub maximum: u64,
    pub declaration: B32,
}

#[cfg(test)]
pub(in super::super::super) struct Catalogue<'a> {
    pub program: B32,
    pub entries: &'a [Writer],
    pub route: Route,
    // An independent attestation of full framing on EVERY admitted TX path.
    // Count-only approval is explicit and never inferred from missing evidence.
    pub framing: Option<B32>,
}

#[cfg(test)]
impl Catalogue<'_> {
    fn digest(&self) -> Result<B32, Fail> {
        if self.entries.len() != WRITERS.len() {
            return Err(invariant());
        }
        let mut b = b"6529/champion/writer-catalogue/v1".to_vec();
        b.extend(nonzero(self.program)?);
        for (i, (e, expected)) in self.entries.iter().zip(WRITERS).enumerate() {
            if (e.class, e.maximum) != expected || self.entries[..i].iter().any(|p| p.declaration == e.declaration) {
                return Err(invariant());
            }
            b.push(e.class);
            b.extend(e.maximum.to_be_bytes());
            b.extend(nonzero(e.declaration)?);
        }
        match (self.route, self.framing) {
            (Route::CountOnly, None) => b.push(1),
            (Route::Full, Some(proof)) => {
                b.push(2);
                b.extend(nonzero(proof)?);
            }
            _ => return Err(invariant()),
        }
        nonzero(keccak256(&b))
    }
}

const FILE_KEYS: [u16; 3] = [IMPORT_FILE_HASH, WAVES_IMPORT_FILE_HASH, HANDLE_FIX_FILE_HASH];

#[derive(Clone, Copy)]
struct Effective {
    file: B32,
    start_ms: u64,
}

// The complete schedule includes activations in slots with no produced
// block. Inspect every entry, never just the hashes at the two endpoints.
// The approved segment begins at a trusted post-state and includes the
// opening's pre-TXS work. Its upper bound is exclusive.
fn files(entries: &[chain_tx::schedule::Entry], floor: u64, end: u64) -> Result<[Effective; 3], Fail> {
    if !(1..=MAX_ENTRIES).contains(&entries.len()) || floor >= end || entries[0].activation_slot > floor {
        return Err(invariant());
    }
    let mut active = [Effective { file: ZERO32, start_ms: 0 }; 3];
    let mut terms = 0usize;
    let mut bytes = 0usize;
    for (i, entry) in entries.iter().enumerate() {
        if i > 0 && entries[i - 1].activation_slot >= entry.activation_slot {
            return Err(invariant());
        }
        terms = terms.checked_add(entry.params.len()).filter(|n| *n <= MAX_PARAMS).ok_or_else(invariant)?;
        let mut found = [false; 3];
        for (key, value) in &entry.params {
            bytes = bytes.checked_add(value.len()).filter(|n| *n <= MAX_PARAM_BYTES).ok_or_else(invariant)?;
            let Some(j) = FILE_KEYS.iter().position(|id| id == key) else { continue };
            if found[j] {
                return Err(invariant());
            }
            found[j] = true;
            let file: B32 = value.as_slice().try_into().map_err(|_| invariant())?;
            if entry.activation_slot >= end || file == active[j].file {
                continue;
            }
            // A cleared, untraceable or newly activated cursor is unsafe.
            // Activation at entry zero is unsupported by activate_in.
            if i == 0 || file == ZERO32 || entry.activation_slot > floor {
                return Err(invariant());
            }
            active[j] = Effective { file, start_ms: entry.activation_time_ms };
        }
    }
    Ok(active)
}

fn cursors(s: &State, h: u64, effective: &[Effective; 3]) -> Result<B32, Fail> {
    let kinds = intake::kinds();
    if s.is_witness() || kinds.len() != FILE_KEYS.len() {
        return Err(invariant());
    }
    let keys = [keys::identity_import(), keys::waves_import(), keys::handle_fix_import()];
    let mut b = b"6529/champion/inactive-imports/v1".to_vec();
    for (i, k) in kinds.iter().enumerate() {
        if usize::from(k.id()) != i + 1 || k.hash_key() != FILE_KEYS[i] || k.cursor_key() != keys[i] {
            return Err(invariant());
        }
        b.push(k.id());
        b.extend(k.hash_key().to_be_bytes());
        let entries = s.range(&keys[i], None, 2).map_err(AccessError::State)?;
        let file = effective[i];
        match k.cursor(s)? {
            None if file.file == ZERO32 && entries.is_empty() => b.push(0),
            Some(c)
                if entries.len() == 1
                    && entries[0].0 == keys[i]
                    && file.file != ZERO32
                    && c.file_hash == file.file
                    && c.start_ms == file.start_ms
                    && c.count > 0
                    && c.next == c.count
                    && c.done_height > 0
                    && c.done_height <= h =>
            {
                b.push(1);
                b.extend(c.file_hash);
                for n in [c.count, c.next, c.start_ms, c.done_height] {
                    b.extend(n.to_be_bytes());
                }
            }
            _ => return Err(invariant()),
        }
    }
    nonzero(keccak256(&b))
}

struct Window {
    files: [Effective; 3],
    first: u64,
    end: u64,
    full: B32,
    profile: B32,
}

impl Window {
    fn check(schedule: &Schedule, floor: u64, approval: &Approved, network: B32) -> Result<Self, Fail> {
        Self::at(schedule, floor, approval.reservation.capacity, approval.position.at, network)
    }

    fn at(schedule: &Schedule, floor: u64, cap: Capacity, at: u64, network: B32) -> Result<Self, Fail> {
        let files = files(schedule.entries(), floor, cap.until)?;
        if !schedule.check().is_empty() {
            return Err(invariant());
        }
        let first = schedule.slot_at_ms(at).ok_or_else(invariant)?;
        let rules = schedule.rules_at(first).ok_or_else(invariant)?;
        if floor >= first
            || first >= cap.until
            || network == ZERO32
            || rules.network_id != network
            || schedule.index_at(floor) != schedule.index_at(first)
            || rules.version != cap.rules
            || schedule.slot_start_ms(first) != Some(at)
        {
            return Err(invariant());
        }
        let profile = profile(schedule, rules, first, cap.until)?;
        if profile != cap.profile {
            return Err(invariant());
        }
        Ok(Self {
            files,
            first,
            end: cap.until,
            full: nonzero(schedule_root(schedule.entries()))?,
            profile: nonzero(profile)?,
        })
    }
}

// The proposing member sees transaction zero. No item can have assigned
// new numbers yet. This projection issues no Numbered or inventory proof.
pub(in super::super) fn check_draft(current: &State, cx: &Cx<'_>, cap: Capacity) -> Result<(), Fail> {
    let pos = cx.fee.and_then(|f| f.champion_position()).ok_or_else(invariant)?;
    let timeline = pos.timeline().ok_or_else(invariant)?;
    let parent = timeline.parent();
    let schedule = timeline.schedule();
    let floor = schedule.slot_at_ms(parent.time_ms).ok_or_else(invariant)?;
    let window = Window::at(schedule, floor, cap, cx.block.time_ms, cx.params.network_id)?;
    if !(pos.is_member_draft() || pos.is_wallet_preview())
        || !pos.matches(cx)
        || pos.transaction != 0
        || pos.ordinal != 0
        || parent.height.checked_add(1) != Some(pos.height)
        || parent.root != pos.parent_root
        || schedule.slot_start_ms(floor) != Some(parent.time_ms)
    {
        return Err(invariant());
    }
    // Same two count pins and two directions of the payer's number,
    // plus both sets of three import cursors as in signed certification.
    let read = cx.params.rules.prices().read();
    cx.meter.add(read.checked_mul(18).ok_or_else(invariant)?)?;
    let base = pos.parent_state;
    let n = count(current)?;
    growth(count(base)?, n, 0, &cx.params.rules)?;
    let actor = numbers::number_of(current, KIND, &ZERO32, &cx.header.principal)?.ok_or_else(invariant)?;
    if actor == 0
        || actor > n
        || numbers::id_of(current, KIND, &ZERO32, actor)? != cx.header.principal
        || cursors(base, parent.height, &window.files)? != cursors(current, pos.height, &window.files)?
    {
        return Err(invariant());
    }
    Ok(())
}

// The accepted branch identifier and a block root have different roles.
// An anchored header's identity must come from the executor, never from
// locally guessing a parent at a given height.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(in super::super::super) struct Block<'a> {
    pub root: B32,
    pub slot: u64,
    pub height: u64,
    pub state: &'a State,
    pub numbered: &'a Numbered,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Tip {
    root: B32,
    slot: u64,
    numbers: NumberPin,
    imports: B32,
}

#[cfg(test)]
impl Tip {
    fn read(point: &Block<'_>, w: &Window) -> Result<Self, Fail> {
        if point.slot >= w.first {
            return Err(invariant());
        }
        point.numbered.pin.matches(point.state, point.height)?;
        Ok(Self {
            root: nonzero(point.root)?,
            slot: point.slot,
            numbers: point.numbered.pin,
            imports: cursors(point.state, point.height, &w.files)?,
        })
    }

    fn append(self, b: &mut Vec<u8>) {
        b.extend(self.root);
        b.extend(self.slot.to_be_bytes());
        self.numbers.append(b);
        b.extend(self.imports);
    }
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(in super::super::super) enum Origin<'a> {
    // An independently accepted post-state, never a claim about a raw dump.
    Accepted { point: Block<'a>, evidence: B32 },
    Recovered { accepted: Block<'a>, evidence: B32, reopened: Block<'a>, checkpoint: B32, replay: B32 },
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(in super::super::super) struct Skipped {
    pub first: u64,
    pub exclusive_end: u64,
    pub accepted: B32,
}

#[cfg(test)]
fn advance(b: &mut Vec<u8>, slot: u64, next: u64, gaps: Option<Skipped>) -> Result<(), Fail> {
    let first = slot.checked_add(1).ok_or_else(invariant)?;
    match gaps {
        None if first == next => b.push(0),
        Some(skip) if first < next && skip.first == first && skip.exclusive_end == next => {
            b.push(1);
            b.extend(first.to_be_bytes());
            b.extend(next.to_be_bytes());
            b.extend(nonzero(skip.accepted)?);
        }
        _ => return Err(invariant()),
    }
    Ok(())
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(in super::super::super) enum Link<'a> {
    Produced { parent: B32, prior: Roots, block: Block<'a>, txs: u64, skipped: Option<Skipped>, accepted: B32 },
    // A restart must reopen the very same independently accepted point.
    // Replaying additional heights requires a Produced link for each block.
    Reopened { point: Block<'a>, checkpoint: B32, replay: B32 },
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(in super::super::super) struct Opening<'a> {
    pub parent: B32,
    pub prior: Roots,
    pub skipped: Option<Skipped>,
    // Zero-based TXS index, not a global position across sections.
    pub ordinal: u64,
    pub state: &'a State,
    pub numbered: &'a Numbered,
    pub accepted_prefix: B32,
}

fn growth(previous: u64, issued: u64, txs: u64, rules: &Rules) -> Result<(), Fail> {
    let limit = u64::from(rules.section_cap(SECTION_TXS).max_items);
    let allowance = txs.checked_mul(1 + WRITERS[1].1).ok_or_else(invariant)?;
    if txs > limit || issued.checked_sub(previous).ok_or_else(invariant)? > allowance {
        return Err(invariant());
    }
    Ok(())
}

#[cfg(test)]
pub(in super::super::super) struct History<'a> {
    approval: &'a Approved,
    rules: &'a Rules,
    largest_txs: u64,
    network: B32,
    vote: B32,
    branch: B32,
    first_floor: u64,
    tip: Tip,
    window: Window,
    route: Route,
    digest: B32,
    links: u64,
    expected: B32,
}

#[cfg(test)]
impl<'a> History<'a> {
    pub(in super::super::super) fn begin(
        a: &'a Approved,
        d: &Domain,
        schedule: &'a Schedule,
        catalogue: &Catalogue<'_>,
        origin: Option<Origin<'_>>,
        authority: Option<&AuthorityPin>,
    ) -> Result<Self, Fail> {
        let authority = authority.ok_or_else(invariant)?;
        let expected = nonzero(authority.expected)?;
        let (floor, accepted_floor, restore) = match origin.ok_or_else(invariant)? {
            Origin::Accepted { point, evidence } => (point, evidence, None),
            Origin::Recovered { accepted, evidence, reopened, checkpoint, replay } => {
                (accepted, evidence, Some((reopened, checkpoint, replay)))
            }
        };
        let window = Window::check(schedule, floor.slot, a, d.network)?;
        let tip = Tip::read(&floor, &window)?;
        let rules = schedule.rules_at(window.first).ok_or_else(invariant)?;
        if floor.numbered.parent.is_some() || floor.height >= a.position.height {
            return Err(invariant());
        }
        let vote = nonzero(digest(d)?)?;
        let mut b = b"6529/champion/inventory-floor/v1".to_vec();
        for id in [
            nonzero(authority.issuer)?,
            catalogue.digest()?,
            nonzero(accepted_floor)?,
            nonzero(a.position.branch)?,
            nonzero(a.receipt)?,
            d.network,
            vote,
            window.full,
            window.profile,
        ] {
            b.extend(id);
        }
        b.extend(window.first.to_be_bytes());
        b.extend(window.end.to_be_bytes());
        tip.append(&mut b);
        match restore {
            None => b.push(0),
            Some((reopened, checkpoint, replay)) => {
                if Tip::read(&reopened, &window)? != tip {
                    return Err(invariant());
                }
                b.push(1);
                b.extend(nonzero(checkpoint)?);
                b.extend(nonzero(replay)?);
            }
        }
        Ok(Self {
            approval: a,
            rules,
            largest_txs: 0,
            network: d.network,
            vote,
            branch: a.position.branch,
            first_floor: floor.slot,
            tip,
            window,
            route: catalogue.route,
            digest: nonzero(keccak256(&b))?,
            links: 0,
            expected,
        })
    }

    pub(in super::super::super) fn page(mut self, input: &[Link<'_>]) -> Result<Self, Fail> {
        if !(1..=PAGE_LINKS).contains(&input.len()) {
            return Err(invariant());
        }
        for item in input {
            let mut b = b"6529/champion/inventory-link/v1".to_vec();
            b.extend(self.digest);
            self.links = self.links.checked_add(1).ok_or_else(invariant)?;
            b.extend(self.links.to_be_bytes());
            match *item {
                Link::Produced { parent, prior, block, txs, skipped, accepted } => {
                    let tip = Tip::read(&block, &self.window)?;
                    if parent != self.tip.root
                        || prior != self.tip.numbers.roots
                        || tip.root == parent
                        || tip.imports != self.tip.imports
                        || self.tip.numbers.height.checked_add(1) != Some(block.height)
                        || block.height >= self.approval.position.height
                        || block.numbered.parent != Some(self.tip.numbers)
                    {
                        return Err(invariant());
                    }
                    growth(self.tip.numbers.issued, tip.numbers.issued, txs, self.rules)?;
                    self.largest_txs = self.largest_txs.max(txs);
                    b.push(1);
                    b.extend(txs.to_be_bytes());
                    b.extend(parent);
                    b.extend(prior.0);
                    b.extend(prior.1);
                    advance(&mut b, self.tip.slot, tip.slot, skipped)?;
                    b.extend(nonzero(accepted)?);
                    self.tip = tip;
                }
                Link::Reopened { point, checkpoint, replay } => {
                    if Tip::read(&point, &self.window)? != self.tip {
                        return Err(invariant());
                    }
                    b.push(2);
                    b.extend(nonzero(checkpoint)?);
                    b.extend(nonzero(replay)?);
                }
            }
            self.tip.append(&mut b);
            self.digest = nonzero(keccak256(&b))?;
        }
        Ok(self)
    }

    fn inventory(&self, opening: &Opening<'_>) -> Result<Inventory, Fail> {
        let pos = self.approval.position;
        let n = opening.numbered.pin;
        n.matches(opening.state, pos.height)?;
        if self.tip.numbers.height.checked_add(1) != Some(pos.height)
            || opening.parent != self.tip.root
            || opening.prior != self.tip.numbers.roots
            || opening.numbered.parent != Some(self.tip.numbers)
            || cursors(opening.state, pos.height, &self.window.files)? != self.tip.imports
        {
            return Err(invariant());
        }
        let actor = numbers::number_of(opening.state, KIND, &ZERO32, &pos.principal)?.ok_or_else(invariant)?;
        if actor == 0 || actor > n.issued || numbers::id_of(opening.state, KIND, &ZERO32, actor)? != pos.principal {
            return Err(invariant());
        }
        growth(self.tip.numbers.issued, n.issued, opening.ordinal, self.rules)?;
        let mut b = b"6529/champion/inventory-opening/v1".to_vec();
        for id in [
            self.digest,
            self.branch,
            opening.parent,
            opening.prior.0,
            opening.prior.1,
            nonzero(pos.tx)?,
            nonzero(pos.principal)?,
            nonzero(opening.accepted_prefix)?,
        ] {
            b.extend(id);
        }
        advance(&mut b, self.tip.slot, self.window.first, opening.skipped)?;
        b.extend(pos.height.to_be_bytes());
        b.extend(pos.at.to_be_bytes());
        b.extend(opening.ordinal.to_be_bytes());
        n.append(&mut b);
        Ok(Inventory {
            manifest: nonzero(keccak256(&b))?,
            extra_per_tx: WRITERS[1].1,
            outside_txs: WRITERS[2].1,
            imports: Import::Inactive,
            first_slot: self.window.first,
            exclusive_end: self.window.end,
            route: self.route,
        })
    }

    pub(in super::super::super) fn finish(self, opening: Opening<'_>) -> Result<Verified, Fail> {
        let inventory = self.inventory(&opening)?;
        let numbers = opening.numbered.pin;
        let items = opening.ordinal.checked_add(1).ok_or_else(invariant)?.max(self.largest_txs);
        let observed = items.checked_mul(1 + WRITERS[1].1).ok_or_else(invariant)?;
        if observed > inventory.per_block(self.rules)? {
            return Err(invariant());
        }
        let pin = inventory.commitment(self.approval, self.network, self.window.profile, numbers.issued);
        if pin != self.expected {
            return Err(invariant());
        }
        Ok(Verified {
            inventory,
            pin,
            numbers,
            start: self.first_floor,
            position: self.approval.position,
            ordinal: opening.ordinal,
            parent: opening.parent,
            vote: self.vote,
            schedule: self.window.full,
            imports: self.tip.imports,
        })
    }
}

struct Execution<'a> {
    rules: &'a Rules,
    slot: u64,
    service: u64,
}

// One prepared opening. Parent admission consumes this value, compares its
// parent and ordinal, then runs the ordinary reservation and pricing checks.
// There is no blanket permission to use a witness, rebase or alternate route.
pub(in super::super::super) struct Verified {
    inventory: Inventory,
    pin: B32,
    numbers: NumberPin,
    start: u64,
    position: Position,
    ordinal: u64,
    parent: B32,
    vote: B32,
    schedule: B32,
    imports: B32,
}

impl Verified {
    pub(in super::super::super) fn inventory(&self) -> &Inventory {
        &self.inventory
    }

    pub(in super::super::super) fn pin(&self) -> B32 {
        self.pin
    }

    pub(in super::super::super) fn ordinal(&self) -> u64 {
        self.ordinal
    }

    pub(in super::super::super) fn parent(&self) -> B32 {
        self.parent
    }

    pub(in super::super::super) fn validates(
        &self,
        s: &State,
        cx: &Cx<'_>,
        a: &Approved,
        d: &Domain,
        sched: &Schedule,
    ) -> Result<(), Fail> {
        let (_, slot) = a.position.check(cx)?;
        let execution = Execution { rules: &cx.params.rules, slot, service: a.reservation.capacity.service(cx, d)? };
        self.matches_opening(s, a, d, sched, execution)
    }

    fn matches_opening(
        &self,
        s: &State,
        a: &Approved,
        d: &Domain,
        sched: &Schedule,
        execution: Execution<'_>,
    ) -> Result<(), Fail> {
        let window = Window::check(sched, self.start, a, d.network)?;
        self.numbers.matches(s, a.position.height)?;
        let issued = self.numbers.issued;
        let at = execution.slot;
        if self.position != a.position
            || at != window.first
            || d.network != execution.rules.network_id
            || sched.rules_at(at) != Some(execution.rules)
            || self.schedule != window.full
            || self.vote != digest(d)?
            || self.inventory.first_slot != at
            || self.inventory.exclusive_end != window.end
            || execution.service <= at
            || execution.service > window.end
            || self.imports != cursors(s, a.position.height, &window.files)?
            || self.pin != self.inventory.commitment(a, d.network, window.profile, issued)
        {
            return Err(invariant());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::schedule::Entry;

    pub(super) fn add(state: &mut State, actor: u8, height: u64) {
        let who = [actor; 32];
        let p = Principal {
            kind: Principal::PERSON,
            status: if actor == 2 { Principal::HELD } else { Principal::ACTIVE },
            anchor: [actor; 20],
            wallets: 1,
            created_height: height,
            ..Default::default()
        };
        typed::put(state, &keys::principal(&who), &p).unwrap();
        numbers::assign(state, KIND, &ZERO32, &who, height).unwrap();
    }

    pub(super) fn scan(state: &State, height: u64, previous: Option<&Numbered>) -> Result<Numbered, Fail> {
        let mut work = Scan::begin(state, height, previous)?;
        while work.remaining() > 0 {
            work = work.page()?;
        }
        work.finish()
    }

    #[test]
    fn numbered_parent_extends_only_a_complete_selected_delta_and_matches_the_full_scan() {
        use crate::ordered::Numbered as Cache;
        let mut base = State::new();
        assert!(Cache::full(&base, 1).is_err());
        for i in 1..=65 {
            add(&mut base, i, 1);
        }
        let expected = scan(&base, 1, None).unwrap();
        let parent = Cache::full(&base, 1).unwrap();
        assert_eq!(parent.summary(), (expected.pin.issued, expected.pin.series));
        let mut child = base.fork();
        add(&mut child, 66, 2);
        let diff = writes(&base, &child);
        let prepared = base.prepare(diff.clone()).unwrap();
        let accepted = parent.prepared(&base, &child, 2, &prepared).unwrap();
        assert_eq!(accepted, parent.next(&base, &child, 2, &diff).unwrap());
        assert_eq!(accepted, Cache::full(&child, 2).unwrap());
        let next = scan(&child, 2, Some(&expected)).unwrap();
        assert_eq!(accepted.summary(), (next.pin.issued, next.pin.series));
        assert!(accepted.matches(&child, 2));
        assert!(!accepted.matches(&base, 2));
        assert!(!accepted.matches(&child, 1));
        assert!(parent.next(&base, &child, 3, &diff).is_err());
        assert!(parent.next(&child, &child, 2, &Default::default()).is_err());
        assert!(parent.next(&base, &child, 2, &Default::default()).is_err());
        let stale = base.witness(&Default::default());
        assert!(!parent.matches(&stale, 1));
        assert!(Cache::full(&stale, 1).is_err());
        let mut alternate = base.fork();
        add(&mut alternate, 67, 2);
        assert!(parent.prepared(&base, &alternate, 2, &prepared).is_err());
        let peer = parent.next(&base, &alternate, 2, &writes(&base, &alternate)).unwrap();
        assert_ne!(accepted, peer);
        assert_eq!(parent, Cache::full(&base, 1).unwrap());
    }

    fn writes(before: &State, after: &State) -> chain_state::Diff {
        use chain_state::StateView;
        let mut diff = chain_state::Diff::new();
        for (key, _) in before.entries().unwrap().into_iter().chain(after.entries().unwrap()) {
            if before.get(&key).unwrap() != after.get(&key).unwrap() {
                diff.insert(key.clone(), after.get(&key).unwrap());
            }
        }
        diff
    }

    #[test]
    fn numbered_parent_allows_status_and_rejects_renumbering_holes_and_unrelated_omissions() {
        use crate::ordered::Numbered as Cache;
        let mut base = State::new();
        for i in 1..=3 {
            add(&mut base, i, 1);
        }
        let parent = Cache::full(&base, 1).unwrap();
        let no_change = parent.next(&base, &base, 2, &Default::default()).unwrap();
        assert_eq!(no_change.summary(), parent.summary());
        let key = keys::principal(&[1; 32]);
        let mut changed = base.fork();
        let mut p: Principal = typed::get_present(&base, &key, "fixture").unwrap();
        p.status = Principal::HELD;
        typed::put(&mut changed, &key, &p).unwrap();
        let status = parent.next(&base, &changed, 2, &writes(&base, &changed)).unwrap();
        assert_eq!(status.summary(), parent.summary());
        p.created_height = 2;
        typed::put(&mut changed, &key, &p).unwrap();
        assert!(parent.next(&base, &changed, 2, &writes(&base, &changed)).is_err());
        for key in [
            keys::number_counter(KIND, &ZERO32),
            keys::number_to_id(KIND, &ZERO32, 1),
            keys::id_to_number(KIND, &ZERO32, &[1; 32]),
            keys::principal(&[1; 32]),
        ] {
            let mut broken = base.fork();
            broken.delete(&key).unwrap();
            assert!(parent.next(&base, &broken, 2, &writes(&base, &broken)).is_err());
        }
        let mut bogus = base.fork();
        numbers::write_blind(&mut bogus, KIND, &ZERO32, &[4; 32], 4, 2).unwrap();
        assert!(parent.next(&base, &bogus, 2, &writes(&base, &bogus)).is_err());
        assert!(Cache::full(&bogus, 2).is_err());
        let mut wrong = base.fork();
        add(&mut wrong, 4, 1);
        assert!(parent.next(&base, &wrong, 2, &writes(&base, &wrong)).is_err());
        let mut swapped = State::new();
        for i in [2, 1, 3] {
            add(&mut swapped, i, 1);
        }
        assert!(Cache::full(&swapped, 2).is_ok());
        assert!(parent.next(&base, &swapped, 2, &writes(&base, &swapped)).is_err());
        let mut extra = base.fork();
        numbers::assign(&mut extra, numbers::kind::GRANT, &ZERO32, &[9; 32], 2).unwrap();
        assert!(parent.next(&base, &extra, 2, &Default::default()).is_err());
        assert_eq!(parent.next(&base, &extra, 2, &writes(&base, &extra)).unwrap().summary(), parent.summary());
    }

    #[test]
    fn registry_checks_dense_prefixes_across_pages_and_new_heights() {
        let mut s = State::new();
        assert!(Scan::begin(&s, 1, None).is_err());
        for actor in 1..=65 {
            add(&mut s, actor, 1);
        }
        let first = Scan::begin(&s, 1, None).unwrap().page().unwrap();
        assert_eq!(first.remaining(), 1);
        assert!(first.finish().is_err());
        let floor = scan(&s, 1, None).unwrap();
        assert_eq!(floor.pin.issued, 65);
        let mut next = s.copy_full();
        add(&mut next, 66, 2);
        let new = scan(&next, 2, Some(&floor)).unwrap();
        assert_eq!(new.pin.issued, 66);
        assert!(new.pin.matches(&next, 2).is_ok());
        assert!(new.pin.matches(&s, 2).is_err());
        assert!(new.pin.matches(&next, 3).is_err());
        assert!(scan(&next, 1, None).is_err());
        assert!(scan(&next, 3, Some(&floor)).is_err());
        let mut late = s.copy_full();
        add(&mut late, 66, 1);
        assert!(scan(&late, 2, Some(&floor)).is_err());
        assert!(scan(&s, 3, Some(&new)).is_err());
    }

    #[test]
    fn registry_detects_orphans_holes_blind_rewrites_and_changed_predecessors() {
        let mut s = State::new();
        add(&mut s, 1, 1);
        add(&mut s, 2, 1);
        let floor = scan(&s, 1, None).unwrap();
        for key in [
            keys::number_to_id(KIND, &ZERO32, 1),
            keys::id_to_number(KIND, &ZERO32, &[2; 32]),
            keys::principal(&[2; 32]),
            keys::number_counter(KIND, &ZERO32),
        ] {
            let mut broken = s.copy_full();
            broken.delete(&key).unwrap();
            assert!(scan(&broken, 1, None).is_err());
        }
        let mut excess = s.copy_full();
        numbers::write_blind(&mut excess, KIND, &ZERO32, &[3; 32], 3, 1).unwrap();
        assert!(scan(&excess, 1, None).is_err());
        let mut alias = s.copy_full();
        numbers::write_blind(&mut alias, KIND, &ZERO32, &[2; 32], 1, 1).unwrap();
        assert!(scan(&alias, 1, None).is_err());
        let mut wrong_height = s.copy_full();
        numbers::write_blind(&mut wrong_height, KIND, &ZERO32, &[1; 32], 1, 2).unwrap();
        assert!(scan(&wrong_height, 2, None).is_err());
        let mut reordered = State::new();
        add(&mut reordered, 2, 1);
        add(&mut reordered, 1, 1);
        assert!(scan(&reordered, 2, None).is_ok());
        assert!(scan(&reordered, 2, Some(&floor)).is_err());
    }

    fn writers() -> [Writer; 5] {
        WRITERS.map(|(class, maximum)| Writer { class, maximum, declaration: [class; 32] })
    }

    fn catalogue(entries: &[Writer], route: Route, framing: Option<B32>) -> Catalogue<'_> {
        Catalogue { program: [21; 32], entries, route, framing }
    }

    #[test]
    fn registry_binds_route_and_complete_writer_declarations() {
        let entries = writers();
        let a = catalogue(&entries, Route::CountOnly, None).digest().unwrap();
        let b = catalogue(&entries, Route::Full, Some([33; 32])).digest().unwrap();
        assert_ne!(a, b);
        assert!(catalogue(&entries, Route::Unknown, None).digest().is_err());
        assert!(catalogue(&entries, Route::Full, None).digest().is_err());
        assert!(catalogue(&entries, Route::Full, Some(ZERO32)).digest().is_err());
        assert!(catalogue(&entries, Route::CountOnly, Some([33; 32])).digest().is_err());
        assert!(catalogue(&entries[..4], Route::CountOnly, None).digest().is_err());
        for i in 0..entries.len() {
            let mut bad = entries;
            bad[i].class = 99;
            assert!(catalogue(&bad, Route::CountOnly, None).digest().is_err());
            bad = entries;
            bad[i].maximum += 1;
            assert!(catalogue(&bad, Route::CountOnly, None).digest().is_err());
            bad = entries;
            bad[i].declaration = ZERO32;
            assert!(catalogue(&bad, Route::CountOnly, None).digest().is_err());
        }
        let mut bad = entries;
        bad[1].declaration = bad[0].declaration;
        assert!(catalogue(&bad, Route::CountOnly, None).digest().is_err());
    }

    const EMPTY: Effective = Effective { file: ZERO32, start_ms: 0 };

    #[test]
    fn registry_checks_skipped_activations_and_exclusive_end_without_sampling() {
        let base = Entry::new(19, Vec::new(), 0, 0);
        assert!(files(&[], 2, 20).is_err());
        for key in FILE_KEYS {
            let update = |at, byte| Entry::new(19, vec![(key, vec![byte; 32])], at, at * 4);
            let a = update(1, 5);
            let rows = [base.clone(), a.clone(), update(7, 6), update(8, 5)];
            assert!(files(&rows, 2, 20).is_err());
            assert!(files(&rows, 2, 7).is_ok());
            assert!(files(&[base.clone(), a.clone(), update(3, 0)], 2, 20).is_err());
            assert!(files(&[base.clone(), a.clone(), update(3, 5)], 2, 20).is_ok());
            let invalid = Entry::new(19, vec![(key, vec![0; 31])], 4, 16);
            assert!(files(&[base.clone(), invalid], 2, 20).is_err());
            let duplicate = Entry::new(19, vec![(key, vec![2; 32]); 2], 4, 16);
            assert!(files(&[base.clone(), duplicate], 6, 20).is_err());
        }
        let skip = Skipped { first: 7, exclusive_end: 11, accepted: [45; 32] };
        let mut bytes = Vec::new();
        assert!(advance(&mut bytes, 6, 11, Some(skip)).is_ok());
        assert!(advance(&mut bytes, 6, 11, None).is_err());
        assert!(advance(&mut bytes, 6, 10, Some(skip)).is_err());
        assert!(advance(&mut bytes, 6, 7, Some(skip)).is_err());
        assert!(advance(&mut bytes, 7, 11, Some(skip)).is_err());
        assert!(advance(&mut bytes, 6, 11, Some(Skipped { accepted: ZERO32, ..skip })).is_err());
    }

    fn install(s: &mut State, index: usize, expected: Effective, next: u64, done: u64) {
        let c = typed::IdentityImport {
            file_hash: expected.file,
            count: 2,
            next,
            start_ms: expected.start_ms,
            done_height: done,
        };
        intake::kinds()[index].put_cursor(s, &c).unwrap();
    }

    #[test]
    fn registry_requires_actual_matching_completed_cursors_for_each_kind() {
        assert!(cursors(&State::new(), 3, &[EMPTY; 3]).is_ok());
        for i in 0..3 {
            let mut active = [EMPTY; 3];
            active[i] = Effective { file: [10 + i as u8; 32], start_ms: 51 };
            let mut state = State::new();
            assert!(cursors(&state, 3, &active).is_err());
            install(&mut state, i, active[i], 1, 0);
            assert!(cursors(&state, 3, &active).is_err());
            install(&mut state, i, active[i], 3, 2);
            assert!(cursors(&state, 3, &active).is_err());
            install(&mut state, i, active[i], 2, 4);
            assert!(cursors(&state, 3, &active).is_err());
            install(&mut state, i, active[i], 2, 0);
            assert!(cursors(&state, 3, &active).is_err());
            install(&mut state, i, active[i], 2, 3);
            assert!(cursors(&state, 3, &active).is_ok());
            assert!(cursors(&state, 3, &[EMPTY; 3]).is_err());
            active[i].file = [40; 32];
            assert!(cursors(&state, 3, &active).is_err());
        }
    }

    use chain_tx::{ids::NETWORK_ID_CHAIN_1 as NET, schedule::decode_schedule_file, versions};

    // The same shape as the ordered close's approved synthetic schedule.
    pub(super) fn clock() -> (Schedule, u64) {
        let mut rows = decode_schedule_file(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../chain-node/release/schedule.bin"
        )))
        .unwrap();
        rows.retain(|r| r.rule_version <= 18);
        let last = rows.last().unwrap();
        let old = Schedule::new(rows.clone(), NET);
        let step = u64::from(old.rules_at(last.activation_slot).unwrap().slot_ms);
        let first = last.activation_slot + 86_400_000 / step;
        rows.push(Entry::new(19, versions::entry_params(19).unwrap(), first, last.activation_time_ms + 86_400_000));
        (Schedule::new(rows, NET), first + 7)
    }

    const SOURCE: B32 = [41; 32];
    const BRANCH: B32 = [42; 32];
    const PARENT: B32 = [43; 32];
    const PRIOR: B32 = [44; 32];

    struct Case {
        d: Domain,
        a: Approved,
        clock: Schedule,
        slot: u64,
        floor: State,
        prior: Numbered,
        parent: State,
        tip: Numbered,
        current: State,
        pre: Numbered,
    }

    impl Case {
        fn new() -> Self {
            let (clock, slot) = clock();
            assert!(clock.check().is_empty());
            let opens = clock.slot_start_ms(slot).unwrap();
            let closes = clock.slot_start_ms(slot + 2).unwrap();
            let policy = ClosePolicy {
                terms: keccak256(b"registry test terms"),
                exclude_shared: false,
                exclude_champions: false,
            };
            let d = Domain {
                network: NET,
                action: keccak256(b"registry test action"),
                policy: policy.commitment(),
                plan: keccak256(b"registry test plan"),
                kind: 1,
                mode: 3,
                quorum_bps: 500,
                ranked: vec![keccak256(b"first"), keccak256(b"second")],
                binding: Binding {
                    champion: keccak256(b"registry test champion"),
                    version: 1,
                    source: keccak256(b"registry test source"),
                    op: lifecycle::ACT,
                    opens,
                    closes,
                    expires: closes + 86_400_000,
                },
            };
            let a = Approved {
                position: Position { branch: BRANCH, height: 3, at: opens, tx: [45; 32], principal: [1; 32] },
                // Synthetic upstream evidence only. These tests never pay,
                // reserve, authorize a vote or bypass the product checks.
                receipt: [46; 32],
                reservation: Reservation {
                    capacity: Capacity {
                        profile: schedule_root(clock.activated(slot)),
                        rules: 19,
                        until: slot + 16,
                        per_slot: 2 * u64::from(clock.rules_at(slot).unwrap().section_cap(SECTION_TXS).max_items),
                        crossing_extra: 0,
                        crossing_slack: 1,
                        other_system_ru: 1,
                        guaranteed_ru: 1,
                        opening_ru: 1,
                        opening_limit: 1,
                    },
                    policy,
                    group: [47; 32],
                    group_version: 1,
                    before_transactions: true,
                    session: [48; 32],
                    starts: opens,
                    ends: closes,
                    deadline: d.binding.expires,
                },
            };
            let window = Window::check(&clock, slot - 5, &a, NET).unwrap();
            let mut floor = State::new();
            for (i, file) in window.files.iter().enumerate() {
                if file.file != ZERO32 {
                    install(&mut floor, i, *file, 2, 1);
                }
            }
            add(&mut floor, 1, 1);
            let prior = scan(&floor, 1, None).unwrap();
            let mut parent = floor.copy_full();
            add(&mut parent, 2, 2);
            let tip = scan(&parent, 2, Some(&prior)).unwrap();
            let mut current = parent.copy_full();
            add(&mut current, 3, 3);
            let pre = scan(&current, 3, Some(&tip)).unwrap();
            Self { d, a, clock, slot, floor, prior, parent, tip, current, pre }
        }

        fn floor(&self) -> Block<'_> {
            Block { root: PRIOR, slot: self.slot - 5, height: 1, state: &self.floor, numbered: &self.prior }
        }

        fn parent(&self) -> Block<'_> {
            Block { root: PARENT, slot: self.slot - 3, height: 2, state: &self.parent, numbered: &self.tip }
        }

        fn origin(&self) -> Origin<'_> {
            Origin::Accepted { point: self.floor(), evidence: [49; 32] }
        }

        fn produced(&self) -> Link<'_> {
            Link::Produced {
                parent: PRIOR,
                prior: self.floor.roots(),
                txs: 1,
                block: self.parent(),
                skipped: Some(Skipped { first: self.slot - 4, exclusive_end: self.slot - 3, accepted: [50; 32] }),
                accepted: [51; 32],
            }
        }

        fn restart(&self) -> Link<'_> {
            Link::Reopened { point: self.parent(), checkpoint: [52; 32], replay: [53; 32] }
        }

        fn opening(&self) -> Opening<'_> {
            Opening {
                parent: PARENT,
                prior: self.parent.roots(),
                skipped: Some(Skipped { first: self.slot - 2, exclusive_end: self.slot, accepted: [54; 32] }),
                ordinal: 1,
                state: &self.current,
                numbered: &self.pre,
                accepted_prefix: [55; 32],
            }
        }

        fn begin(&self, proof: &AuthorityPin) -> Result<History<'_>, Fail> {
            History::begin(
                &self.a,
                &self.d,
                &self.clock,
                &catalogue(&writers(), Route::CountOnly, None),
                Some(self.origin()),
                Some(proof),
            )
        }

        fn complete(&self, proof: &AuthorityPin) -> Result<History<'_>, Fail> {
            self.begin(proof)?.page(&[self.produced(), self.restart()])
        }

        fn full(&self, proof: &AuthorityPin) -> Result<History<'_>, Fail> {
            let entries = writers();
            let full = catalogue(&entries, Route::Full, Some([71; 32]));
            History::begin(&self.a, &self.d, &self.clock, &full, Some(self.origin()), Some(proof))?
                .page(&[self.produced(), self.restart()])
        }

        fn pin(&self) -> AuthorityPin {
            // Test-only counterpart for a fixed, accepted branch transcript.
            let source = AuthorityPin { issuer: SOURCE, expected: [1; 32] };
            let trace = self.complete(&source).unwrap();
            let i = trace.inventory(&self.opening()).unwrap();
            AuthorityPin {
                issuer: SOURCE,
                expected: i.commitment(&self.a, NET, self.a.reservation.capacity.profile, 3),
            }
        }
    }

    #[test]
    fn registry_binds_ordered_opening_to_accepted_floor_history_and_recovery() {
        let c = Case::new();
        let host = c.pin();
        let prepared = c
            .begin(&host)
            .unwrap()
            .page(&[c.produced()])
            .unwrap()
            .page(&[c.restart()])
            .unwrap()
            .finish(c.opening())
            .unwrap();
        assert_eq!(prepared.pin(), host.expected);
        assert_eq!(prepared.parent(), PARENT);
        assert_eq!(prepared.ordinal(), 1);
        assert_eq!(prepared.inventory().first_slot, c.slot);
        assert_eq!(prepared.inventory().exclusive_end, c.slot + 16);
        assert_eq!(prepared.inventory().extra_per_tx, 1);
        assert_eq!(prepared.inventory().outside_txs, 0);
        let q = prepared.inventory().quote(c.clock.rules_at(c.slot).unwrap(), 3, c.slot, c.slot + 3, true).unwrap();
        assert_eq!(q.maximum, 3 + 2 * q.per_slot);
        assert_eq!(q.prefix, 0);
        let direct = c.complete(&host).unwrap().finish(c.opening()).unwrap();
        assert_eq!(direct.pin(), prepared.pin());
        assert!(c.begin(&host).unwrap().finish(c.opening()).is_err());
        // Omitting a real reopen preserves state roots but changes provenance.
        assert!(c.begin(&host).unwrap().page(&[c.produced()]).unwrap().finish(c.opening()).is_err());
    }

    #[test]
    fn registry_holds_on_missing_origin_unproven_restore_or_changed_branch() {
        let mut c = Case::new();
        let pin = c.pin();
        let entries = writers();
        let sources = catalogue(&entries, Route::CountOnly, None);
        assert!(History::begin(&c.a, &c.d, &c.clock, &sources, None, Some(&pin)).is_err());
        assert!(History::begin(&c.a, &c.d, &c.clock, &sources, Some(c.origin()), None).is_err());
        let restored = Origin::Recovered {
            accepted: c.floor(),
            evidence: [49; 32],
            reopened: c.floor(),
            checkpoint: [71; 32],
            replay: [72; 32],
        };
        let trace = History::begin(&c.a, &c.d, &c.clock, &sources, Some(restored), Some(&pin))
            .unwrap()
            .page(&[c.produced(), c.restart()])
            .unwrap();
        assert!(trace.finish(c.opening()).is_err());
        let restamped = AuthorityPin { issuer: [54; 32], expected: pin.expected };
        assert!(c.complete(&restamped).unwrap().finish(c.opening()).is_err());
        let mut recovered = c.restart();
        if let Link::Reopened { ref mut replay, .. } = recovered {
            *replay = ZERO32;
        }
        assert!(c.begin(&pin).unwrap().page(&[c.produced(), recovered]).is_err());
        let wrong = Link::Reopened { point: c.floor(), checkpoint: [52; 32], replay: [53; 32] };
        assert!(c.begin(&pin).unwrap().page(&[c.produced(), wrong]).is_err());
        c.a.position.branch = [62; 32];
        assert!(c.complete(&pin).unwrap().finish(c.opening()).is_err());
    }

    #[test]
    fn registry_refuses_missing_produced_blocks_bad_predecessors_and_false_prefixes() {
        let c = Case::new();
        let pin = c.pin();
        for index in 0..7 {
            let mut link = c.produced();
            if let Link::Produced { parent, prior, block, txs, skipped, accepted } = &mut link {
                match index {
                    0 => *parent = ZERO32,
                    1 => *prior = c.parent.roots(),
                    2 => block.height += 1,
                    3 => block.slot -= 1,
                    4 => *txs = 0,
                    5 => *skipped = None,
                    _ => *accepted = ZERO32,
                }
            }
            assert!(c.begin(&pin).unwrap().page(&[link]).is_err());
        }
        assert!(c.begin(&pin).unwrap().page(&[c.produced(), c.produced()]).is_err());
        for index in 0..8 {
            let mut opening = c.opening();
            match index {
                0 => opening.parent = PRIOR,
                1 => opening.prior = c.floor.roots(),
                2 => opening.skipped = None,
                3 => opening.ordinal = 0,
                4 => opening.ordinal = u64::MAX,
                5 => opening.ordinal += 1,
                6 => opening.state = &c.parent,
                _ => opening.accepted_prefix = ZERO32,
            }
            assert!(c.complete(&pin).unwrap().finish(opening).is_err());
        }
    }

    #[test]
    fn registry_validates_the_actual_opening_and_rejects_stale_versions() {
        let mut c = Case::new();
        let pin = c.pin();
        let v = c.complete(&pin).unwrap().finish(c.opening()).unwrap();
        let at = c.slot;
        let rules = c.clock.rules_at(at).unwrap();
        let execution = |slot, service| Execution { slot, service, rules };
        assert!(v.matches_opening(&c.current, &c.a, &c.d, &c.clock, execution(at, at + 3)).is_ok());
        for (slot, service) in [(at + 1, at + 3), (at, at), (at, at + 17)] {
            assert!(v.matches_opening(&c.current, &c.a, &c.d, &c.clock, execution(slot, service),).is_err());
        }
        assert!(v.matches_opening(&c.parent, &c.a, &c.d, &c.clock, execution(at, at + 3)).is_err());
        let mut other = c.d.clone();
        other.action = [21; 32];
        assert!(v.matches_opening(&c.current, &c.a, &other, &c.clock, execution(at, at + 3)).is_err());
        c.a.receipt = [96; 32];
        assert!(v.matches_opening(&c.current, &c.a, &c.d, &c.clock, execution(at, at + 3)).is_err());
        c.a.receipt = [46; 32];
        c.a.position.tx = [97; 32];
        assert!(v.matches_opening(&c.current, &c.a, &c.d, &c.clock, execution(at, at + 3)).is_err());
        c.a.position.tx = [45; 32];
        c.a.reservation.capacity.profile = [98; 32];
        assert!(v.matches_opening(&c.current, &c.a, &c.d, &c.clock, execution(at, at + 3)).is_err());
    }

    #[test]
    fn registry_never_substitutes_a_full_route_for_count_only_approval() {
        let c = Case::new();
        let old = c.pin();
        let i = c.full(&old).unwrap().inventory(&c.opening()).unwrap();
        assert!(c.full(&old).unwrap().finish(c.opening()).is_err());
        let host =
            AuthorityPin { issuer: SOURCE, expected: i.commitment(&c.a, NET, c.a.reservation.capacity.profile, 3) };
        assert_ne!(host.expected, old.expected);
        let v = c.full(&host).unwrap().finish(c.opening()).unwrap();
        let r = c.clock.rules_at(c.slot).unwrap();
        let cap = r.section_cap(SECTION_TXS);
        let attempts = u64::from(cap.max_items).min(u64::from(cap.max_bytes) / ITEM_MIN);
        assert_eq!(v.inventory().per_block(r).unwrap(), 2 * attempts);
        let mut bad = c.opening();
        bad.ordinal = attempts;
        assert!(c.full(&host).unwrap().finish(bad).is_err());
        assert!(c.complete(&host).unwrap().finish(c.opening()).is_err());
    }
}
