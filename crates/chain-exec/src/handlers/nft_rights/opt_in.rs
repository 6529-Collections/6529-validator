//! Detached opt-in composition for numbered, frozen, address-held editions.
//! The private harness owns the three scratch families. It never registers
//! a key, an operation or a signature format. Only resolved inputs enter.
//! A selected class is born atomically with its declaration. A retained
//! receipt is evidence for this exact ordered invocation, not a public proof.
use crate::{
    handlers::{
        market::{unit_bind, unit_id, work_bind},
        nft::{self, class_quantity, event_root},
        Cx,
    },
    meter::{Meter, Metered},
    typed::{self, Holding, NftClass, Owned, Unit, Work},
    work::new_state_bytes,
    Params, Signer,
};
use chain_state::{
    keys,
    proof::TreeProof,
    records,
    state::{Overlay, StateView, StateWrite},
    Entries, State, StateError,
};
use chain_tx::{
    hash::{address_word, word_address, Abi, B32, ZERO32},
    nft_ops::{self as no, binding, mutability, numbering},
    nft_rights::{self, Action, Item, DEPOSIT, EQUIP, REMOVE, WITHDRAW},
    schema::{Reader, Value},
    work,
};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
};

// Unregistered temporary names are accepted only by an isolated projection.
// They may not overlap any existing record type.
const DECL: [u8; 2] = [0xfa, 0x91];
const BAG: [u8; 2] = [0xfa, 0x92];
const MARK: [u8; 2] = [0xfa, 0x93];
const WIDTH: usize = 113;
const HEADER: usize = 17;
const MAX_DEPTH: u8 = 2;
const CEILING: usize = 36;
const VAULTED: u8 = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stop {
    Shape,
    Missing,
    Stale,
    Custody,
    Slot,
    Depth,
    Full,
    Retirement,
    Birth,
    Bound,
    Granted,
    Unready,
    Accounting,
    Budget,
    History,
    Unsupported,
}

type Check<T> = Result<T, Stop>;

fn ensure(ok: bool, error: Stop) -> Check<()> {
    if ok {
        Ok(())
    } else {
        Err(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Piece {
    work: B32,
    class: u8,
    serial: u64,
}

impl Piece {
    fn numbered(self) -> bool {
        self.work != ZERO32 && self.class > 0 && self.serial > 0
    }
    fn id(self) -> B32 {
        unit_id(&self.work, self.class, self.serial)
    }
    fn load(self, view: &dyn StateView) -> Check<Unit> {
        typed::get_present(view, &keys::unit(&self.work, self.class, self.serial), "accessory")
            .map_err(|_| Stop::Missing)
    }
    fn save(self, state: &mut dyn StateWrite, unit: &Unit) -> Check<()> {
        typed::put(state, &keys::unit(&self.work, self.class, self.serial), unit).map_err(|_| Stop::Accounting)
    }
    fn artwork(self, view: &dyn StateView) -> Check<Work> {
        typed::get_present(view, &keys::work(&self.work), "work").map_err(|_| Stop::Missing)
    }
    fn edition(self, view: &dyn StateView) -> Check<NftClass> {
        typed::get_present(view, &keys::nft_class(&self.work, self.class), "class").map_err(|_| Stop::Missing)
    }
}

impl From<Item> for Piece {
    fn from(item: Item) -> Self {
        Self { work: item.work, class: item.class, serial: item.serial }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Record {
    item: Piece,
    work: B32,
    unit: B32,
    holder: B32,
    nonce: u64,
}

impl Record {
    fn capture(view: &dyn StateView, item: Piece) -> Check<Self> {
        ensure(item.numbered(), Stop::Shape)?;
        let value = item.load(view)?;
        let work = work_bind(&item.work, &item.artwork(view)?);
        let unit = unit_bind(&work, item.class, item.serial, &value);
        Ok(Self { item, work, unit, holder: value.holder, nonce: value.nonce })
    }
    fn verify(self, view: &dyn StateView, expected: Piece) -> Check<()> {
        ensure(self.item == expected && self == Self::capture(view, expected)?, Stop::Stale)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    child: Piece,
    nested: B32,
    height: u8,
    slot: u8,
    state: u8,
    version: u32,
}

impl Entry {
    fn from_unit(child: Piece, unit: &Unit, height: u8, slot: u8) -> Self {
        Self { child, nested: unit.vault_hash, height, slot, state: unit.state_index, version: unit.content_version }
    }
    fn encode(self, out: &mut Vec<u8>) {
        out.push(2);
        out.extend(self.child.work);
        out.push(self.child.class);
        out.extend(self.child.serial.to_be_bytes());
        out.extend(1u128.to_be_bytes());
        out.extend(0u128.to_be_bytes());
        out.extend(self.nested);
        out.extend([self.height, self.slot, self.state]);
        out.extend(self.version.to_be_bytes());
    }
    fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
        if r.u8()? != 2 {
            return Err(1);
        }
        let child = Piece { work: r.b32()?, class: r.u8()?, serial: r.u64()? };
        if r.u128()? != 1 || r.u128()? != 0 {
            return Err(1);
        }
        Ok(Self { child, nested: r.b32()?, height: r.u8()?, slot: r.u8()?, state: r.u8()?, version: r.u32()? })
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Vault {
    seq: u64,
    rows: Vec<Entry>,
}

fn digest(parent: Piece, count: usize, packed: &[u8]) -> B32 {
    Abi::tagged("6529.NftVault.v1").bytes32(&parent.id()).uint(count as u128).hash_with_bytes(packed)
}

impl Vault {
    fn height(&self) -> u8 {
        self.rows.iter().map(|e| e.height + 1).max().unwrap_or(0)
    }
    fn encode(&self, parent: Piece, limit: usize) -> Check<(B32, Vec<u8>)> {
        let n = self.rows.len();
        ensure(parent.numbered() && self.seq > 0 && n > 0, Stop::Shape)?;
        ensure(n <= limit && limit <= CEILING && HEADER + n * WIDTH <= 4096, Stop::Full)?;
        let mut slots = BTreeSet::new();
        let mut prev = None;
        for e in &self.rows {
            ensure(e.child.numbered() && e.child != parent && prev.is_none_or(|p| p < e.child), Stop::Shape)?;
            ensure(e.slot == 0 || slots.insert(e.slot), Stop::Slot)?;
            ensure(e.height < MAX_DEPTH, Stop::Depth)?;
            ensure((e.height == 0) == (e.nested == ZERO32), Stop::Shape)?;
            prev = Some(e.child);
        }
        let mut bytes = vec![BAG[0], BAG[1], 0, 1, self.height()];
        bytes.extend(self.seq.to_be_bytes());
        bytes.extend((n as u32).to_be_bytes());
        for e in &self.rows {
            e.encode(&mut bytes);
        }
        Ok((digest(parent, n, &bytes[13..]), bytes))
    }
    fn decode(bytes: &[u8], parent: Piece, expected: B32, limit: usize) -> Check<Self> {
        ensure((HEADER..=4096).contains(&bytes.len()) && expected != ZERO32, Stop::Shape)?;
        let mut r = Reader::new(&bytes[5..]);
        let seq = r.u64().map_err(|_| Stop::Shape)?;
        let n = r.u32().map_err(|_| Stop::Shape)? as usize;
        ensure(n <= CEILING && bytes.len() == HEADER + n * WIDTH, Stop::Shape)?;
        let rows = (0..n).map(|_| Entry::read(&mut r)).collect::<Result<Vec<_>, _>>().map_err(|_| Stop::Shape)?;
        r.finish().map_err(|_| Stop::Shape)?;
        let result = Self { seq, rows };
        let (actual, canonical) = result.encode(parent, limit)?;
        ensure(canonical == bytes, Stop::Shape)?;
        ensure(actual == expected, Stop::Stale)?;
        Ok(result)
    }
}
type Class = (B32, u8);
type Roots = (B32, B32);

impl Piece {
    fn key(self, family: [u8; 2]) -> Vec<u8> {
        let mut key = family.to_vec();
        key.extend(self.work);
        key.push(self.class);
        if family != DECL {
            key.extend(self.serial.to_be_bytes())
        }
        key
    }
    fn vault(self, s: &dyn StateView, u: &Unit) -> Check<Vault> {
        match get(s, &self.key(BAG))? {
            None if u.vault_hash == ZERO32 => Ok(Vault::default()),
            Some(b) => Vault::decode(&b, self, u.vault_hash, 32),
            _ => Err(Stop::Missing),
        }
    }
    fn replace(self, s: &mut dyn StateWrite, u: &mut Unit, mut bag: Vault) -> Check<()> {
        bag.seq = bag.seq.checked_add(1).ok_or(Stop::Accounting)?;
        ensure(bag.seq.checked_add(bag.rows.len() as u64).is_some(), Stop::Accounting)?;
        if bag.rows.is_empty() {
            u.vault_hash = ZERO32;
            s.delete(&self.key(BAG)).map_err(|_| Stop::Accounting)
        } else {
            let (root, raw) = bag.encode(self, 32)?;
            u.vault_hash = root;
            put(s, &self.key(BAG), raw)
        }
    }
}

fn get(s: &dyn StateView, k: &[u8]) -> Check<Option<Vec<u8>>> {
    s.get(k).map_err(|_| Stop::Missing)
}
fn put(s: &mut dyn StateWrite, k: &[u8], v: Vec<u8>) -> Check<()> {
    s.set(k, v).map_err(|_| Stop::Accounting)
}
fn charge(m: &Meter, n: u64) -> Check<()> {
    m.add(n).map_err(|_| Stop::Budget)
}
fn word(r: &mut Reader<'_>) -> Check<B32> {
    r.b32().map_err(|_| Stop::Shape)
}
fn byte(r: &mut Reader<'_>) -> Check<u8> {
    r.u8().map_err(|_| Stop::Shape)
}
fn number(r: &mut Reader<'_>) -> Check<u64> {
    r.u64().map_err(|_| Stop::Shape)
}
fn ordered<T: Ord>(list: &[T]) -> bool {
    list.windows(2).all(|t| t[0] < t[1])
}

/// Only finite TIME-to-FREE and one EQUIP-to-IDENTITY are understood.
/// The index is one-based. A later step supersedes an earlier EQUIP.
/// No legacy declaration, grant mask or post-birth edit creates consent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    TimeFree(u64),
    Equip,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Declaration {
    work: B32,
    index: u8,
    cap: u64,
    container: bool,
    vaultable: bool,
    slots: Vec<(u8, Vec<Class>)>,
    parents: Vec<B32>,
    steps: Vec<Step>,
}
impl Declaration {
    fn piece(&self) -> Piece {
        Piece { work: self.work, class: self.index, serial: 1 }
    }
    fn validate(&self) -> Check<()> {
        ensure(self.piece().numbered() && self.cap != 0 && (self.container || self.vaultable), Stop::Birth)?;
        ensure(self.slots.len() <= 16 && (self.container || self.slots.is_empty()), Stop::Shape)?;
        let mut last = 0;
        for (slot, list) in &self.slots {
            ensure(
                *slot > last
                    && (1..=4).contains(&list.len())
                    && ordered(list)
                    && list.iter().all(|(w, c)| *w != ZERO32 && *c != 0),
                Stop::Slot,
            )?;
            last = *slot;
        }
        let mut time = 0;
        let mut equip = false;
        ensure(
            self.steps.len() <= 8
                && self.parents.len() <= 4
                && ordered(&self.parents)
                && !self.parents.contains(&ZERO32),
            Stop::Shape,
        )?;
        for step in &self.steps {
            match *step {
                Step::TimeFree(t) => {
                    ensure(t > time, Stop::Shape)?;
                    time = t;
                }
                Step::Equip => {
                    ensure(self.vaultable && !equip, Stop::Shape)?;
                    equip = true;
                }
            }
        }
        ensure(equip != self.parents.is_empty(), Stop::Shape)
    }
    fn bytes(&self) -> Check<Vec<u8>> {
        self.validate()?;
        let mut x = b"OptIn01".to_vec();
        x.extend(self.work);
        x.push(self.index);
        x.extend(self.cap.to_be_bytes());
        x.extend([u8::from(self.container), u8::from(self.vaultable), self.slots.len() as u8]);
        for (slot, list) in &self.slots {
            x.extend([*slot, list.len() as u8]);
            for (w, c) in list {
                x.extend(w);
                x.push(*c);
            }
        }
        x.push(self.parents.len() as u8);
        for w in &self.parents {
            x.extend(w)
        }
        x.push(self.steps.len() as u8);
        for step in &self.steps {
            match step {
                Step::TimeFree(t) => {
                    x.push(1);
                    x.extend(t.to_be_bytes())
                }
                Step::Equip => x.push(3),
            }
        }
        Ok(x)
    }
    fn read(raw: &[u8]) -> Check<Self> {
        ensure(raw.len() <= 2540 && raw.starts_with(b"OptIn01"), Stop::Shape)?;
        let mut r = Reader::new(&raw[7..]);
        let work = word(&mut r)?;
        let index = byte(&mut r)?;
        let cap = number(&mut r)?;
        let container = byte(&mut r)? == 1;
        let vaultable = byte(&mut r)? == 1;
        let count = byte(&mut r)?;
        ensure(count <= 16, Stop::Shape)?;
        let mut slots = vec![];
        for _ in 0..count {
            let slot = byte(&mut r)?;
            let n = byte(&mut r)?;
            ensure(n <= 4, Stop::Shape)?;
            let mut list = vec![];
            for _ in 0..n {
                list.push((word(&mut r)?, byte(&mut r)?))
            }
            slots.push((slot, list));
        }
        let n = byte(&mut r)?;
        ensure(n <= 4, Stop::Shape)?;
        let mut parents = vec![];
        for _ in 0..n {
            parents.push(word(&mut r)?)
        }
        let n = byte(&mut r)?;
        ensure(n <= 8, Stop::Shape)?;
        let mut steps = vec![];
        for _ in 0..n {
            steps.push(match byte(&mut r)? {
                1 => Step::TimeFree(number(&mut r)?),
                3 => Step::Equip,
                _ => return Err(Stop::Shape),
            })
        }
        r.finish().map_err(|_| Stop::Shape)?;
        let d = Self { work, index, cap, container, vaultable, slots, parents, steps };
        ensure(d.bytes()? == raw, Stop::Shape)?;
        Ok(d)
    }
    fn common(&self) -> no::ClassAdd {
        no::ClassAdd {
            work_id: self.work,
            role: no::role::EDITION,
            variation: no::variation::IDENTICAL,
            supply_rule: no::supply::FIXED,
            cap: self.cap,
            numbering: numbering::AT_MINT,
            binding: binding::FREE,
            sale_handler: no::sale::NONE,
            gift_rule: no::gift::FREE,
            ..Default::default()
        }
    }
    fn matches(&self, p: Piece, w: &Work, c: &NftClass) -> Check<()> {
        ensure(
            p.numbered()
                && p.work == self.work
                && p.class == self.index
                && p.serial <= c.minted
                && c.minted <= self.cap,
            Stop::Birth,
        )?;
        ensure(
            w.status == Work::OPEN
                && w.class_count >= self.index
                && w.mutability == mutability::FROZEN
                && w.collection_id == ZERO32,
            Stop::Birth,
        )?;
        ensure(
            c.role == no::role::EDITION
                && c.variation == no::variation::IDENTICAL
                && c.supply_rule == no::supply::FIXED
                && c.cap == self.cap
                && c.numbering == numbering::AT_MINT
                && c.binding == binding::FREE
                && c.binding_arg == 0
                && c.binding_ref == ZERO32
                && c.sale_handler == no::sale::NONE
                && c.gift_rule == no::gift::FREE
                && c.gift_fee == 0
                && c.sale_floor == 0
                && c.patron_index == 0
                && c.patron_bps == 0
                && c.resale == Default::default()
                && usize::from(c.schedule_steps) == self.steps.len(),
            Stop::Birth,
        )
    }
    fn status(&self, fired: u8, now: u64) -> Check<(u8, Option<u8>)> {
        let mut timed = 0;
        let mut equip = None;
        for (i, s) in self.steps.iter().enumerate() {
            let n = i as u8 + 1;
            match s {
                Step::TimeFree(t) if *t <= now => timed = n,
                Step::Equip => equip = Some(n),
                _ => (),
            }
        }
        ensure(fired == 0 || Some(fired) == equip, Stop::History)?;
        Ok((timed.max(fired), equip.filter(|i| *i > timed)))
    }
    fn enter(&self, p: Piece, slot: u8, fired: u8, now: u64) -> Check<Option<u8>> {
        ensure(self.vaultable, Stop::Birth)?;
        let (_, active) = self.status(fired, now)?;
        if let Some(i) = active {
            if slot == 0 {
                ensure(fired == 0, Stop::Bound)?;
            } else {
                ensure(self.parents.contains(&p.work), Stop::Slot)?;
                if fired == 0 {
                    return Ok(Some(i));
                }
            }
        }
        Ok(None)
    }
    fn accepts(&self, item: Piece, slot: u8) -> Check<()> {
        ensure(self.container, Stop::Birth)?;
        if slot != 0 {
            ensure(
                self.slots.iter().any(|(s, allowed)| *s == slot && allowed.contains(&(item.work, item.class))),
                Stop::Slot,
            )?;
        }
        Ok(())
    }
}

type Origin = (u64, u32);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct At {
    network: B32,
    rule: u32,
    parent: B32,
    height: u64,
    ordinal: u32,
    time: u64,
}
impl At {
    fn id(self) -> Origin {
        (self.height, self.ordinal)
    }
    fn match_context(self, c: &Cx<'_>) -> Check<()> {
        ensure(
            self.network == c.params.network_id
                && self.rule == c.params.version
                && c.header.rule_version == self.rule
                && self.height == c.block.height
                && self.time == c.block.time_ms
                && self.parent != ZERO32
                && *c.tx_id != ZERO32
                && c.header.max_work == c.meter.max_work()
                && c.header.max_work <= c.params.max_tx_work
                && c.params.joint_19(),
            Stop::Stale,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Position {
    at: At,
    before: Roots,
    transaction: B32,
    wallet: B32,
    principal: B32,
}
// Issued by an ordered invocation, never parsed from a supplied marker.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Change {
    Birth { terms: Vec<u8>, creator: B32 },
    Fired { source: B32, item: Piece, slot: u8, step: u8, parent: Piece },
}
#[derive(Clone)]
struct Acceptance {
    position: Position,
    after: Roots,
    change: Change,
}
#[derive(Clone)]
struct Path {
    index: Origin,
    position: Position,
    after: Roots,
    proof: TreeProof,
}

/// Independent observation supplied by the block loop. This narrow fixture
/// covers a replay that began at the trusted pre-activation boundary. A
/// partial capture, a reset, or a missing checkpoint cannot grant rights.
/// A real source supplies the retained History::checkpoint(parent, height)
/// view for sealed blocks and its own indivisible cursor for this prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Closed {
    at: At,
    root: B32,
}

/// Only these fields are independently available from History::checkpoint.
/// The historical source authenticates each sealed position on the selected
/// branch. Intra-block ordinal and effect still come from ordered execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Anchor {
    network: B32,
    rule: u32,
    height: u64,
    time: u64,
    root: B32,
}
impl Closed {
    fn anchor(self) -> Anchor {
        Anchor {
            network: self.at.network,
            rule: self.at.rule,
            height: self.at.height,
            time: self.at.time,
            root: self.root,
        }
    }
}
trait Checkpoints {
    fn selected(&self, parent: &B32, height: u64) -> Option<Anchor>;
}
impl Checkpoints for Replay {
    fn selected(&self, parent: &B32, height: u64) -> Option<Anchor> {
        self.checkpoint(parent, height).map(Closed::anchor)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Seen {
    position: Position,
    after: Roots,
    change: Change,
}
#[derive(Clone)]
struct Replay {
    // The executable rule supplies the activation boundary independently of
    // the first available record. Never infer this from the proof cache.
    activation: At,
    start: At,
    cursor: At,
    complete: bool,
    points: BTreeMap<u64, Closed>,
    writes: BTreeMap<Vec<u8>, Seen>,
    consumed: BTreeSet<B32>,
}
impl Replay {
    fn begin(activation: At, start: At) -> Check<Self> {
        ensure(
            activation == start
                && start.ordinal == 0
                && start.height != 0
                && start.parent != ZERO32
                && start.network != ZERO32,
            Stop::History,
        )?;
        Ok(Self {
            activation,
            start,
            cursor: start,
            complete: true,
            points: BTreeMap::new(),
            writes: BTreeMap::new(),
            consumed: BTreeSet::new(),
        })
    }
    fn checkpoint(&self, parent: &B32, height: u64) -> Option<Closed> {
        if self.cursor.parent != *parent || height >= self.cursor.height {
            return None;
        }
        self.points.get(&height).copied()
    }
    /// The executor supplies its own accepted block id and end ordinal.
    /// The retained path index is never the source of this information.
    fn seal(&mut self, end: At, root: B32, next: At) -> Check<()> {
        ensure(
            end == self.cursor
                && root != ZERO32
                && root != end.parent
                && root == next.parent
                && next.ordinal == 0
                && next.height == end.height.checked_add(1).ok_or(Stop::History)?
                && next.time > end.time
                && next.network == end.network
                && !self.points.contains_key(&end.height),
            Stop::History,
        )?;
        self.points.insert(end.height, Closed { at: end, root });
        self.cursor = next;
        Ok(())
    }
    /// Advance only after a committed operation in the current ordered replay.
    /// The observer receives the executed typed action and its result, never
    /// the presentation key, accepted path or marker supplied for a later read.
    fn observe(&mut self, at: At, effect: Option<(Vec<u8>, Seen)>) -> Check<()> {
        ensure(at == self.cursor, Stop::History)?;
        let next = at.ordinal.checked_add(1).ok_or(Stop::History)?;
        if let Some((key, s)) = effect {
            ensure(s.position.at == at && !self.writes.contains_key(&key), Stop::History)?;
            self.writes.insert(key, s);
        }
        self.cursor.ordinal = next;
        Ok(())
    }

    fn inspect<'a>(&'a self, meter: &'a Meter, rate: u64) -> Check<Inquiry<'a>> {
        self.inspect_through(meter, rate, self)
    }
    fn inspect_through<'a>(&'a self, meter: &'a Meter, rate: u64, points: &'a dyn Checkpoints) -> Check<Inquiry<'a>> {
        ensure(rate > 0, Stop::Budget)?;
        Ok(Inquiry { source: self, provider: points, meter, rate, lookups: Cell::new(0) })
    }
}
/// Keep historical source accesses distinct from current StateView reads.
/// Use the trial's existing read rate for sensitivity only. This does not
/// set the chain tariff or assume that archives can be rebuilt for free.
struct Inquiry<'a> {
    source: &'a Replay,
    provider: &'a dyn Checkpoints,
    meter: &'a Meter,
    rate: u64,
    lookups: Cell<u64>,
}
impl<'a> std::ops::Deref for Inquiry<'a> {
    type Target = Replay;
    fn deref(&self) -> &Self::Target {
        self.source
    }
}
impl Inquiry<'_> {
    fn lookup(&self) -> Check<()> {
        let n = self.lookups.get();
        ensure(n < EXIT_READS, Stop::Budget)?;
        charge(self.meter, self.rate)?;
        self.lookups.set(n + 1);
        Ok(())
    }
    /// Replay admission establishes the interval once, not once per read.
    /// A pruned index must invalidate this token until rebuilt. A corrupt
    /// first or last checkpoint is refused even if individual entries survive.
    fn covers(&self, sel: &Selected) -> Check<()> {
        let a = sel.first;
        ensure(
            self.complete
                && a == self.activation
                && a == self.start
                && self.cursor == sel.current
                && self.cursor.network == a.network
                && self.cursor.height >= a.height
                && sel.anchors.get(&a.height) == Some(&a.parent)
                && sel.anchors.get(&self.cursor.height) == Some(&self.cursor.parent),
            Stop::History,
        )?;
        let bound = self.cursor.height - a.height;
        ensure(
            u64::try_from(self.points.len()) == Ok(bound) && u64::try_from(sel.sealed.len()) == Ok(bound),
            Stop::History,
        )?;
        if bound > 0 {
            self.boundary(sel, a.height)?;
            self.boundary(sel, self.cursor.height - 1)?;
        }
        Ok(())
    }
    fn boundary(&self, sel: &Selected, height: u64) -> Check<Closed> {
        self.lookup()?;
        let point = self.provider.selected(&self.cursor.parent, height).ok_or(Stop::History)?;
        let c = *self.source.points.get(&height).ok_or(Stop::History)?;
        ensure(c.anchor() == point, Stop::History)?;
        let next = height.checked_add(1).ok_or(Stop::History)?;
        ensure(
            c.at.network == self.cursor.network
                && c.at.height == height
                && c.root != ZERO32
                && sel.anchors.get(&height) == Some(&c.at.parent)
                && sel.anchors.get(&next) == Some(&c.root)
                && sel.sealed.get(&height) == Some(&c),
            Stop::History,
        )?;
        Ok(c)
    }
    fn sighting(&self, sel: &Selected, key: &[u8], a: &Acceptance) -> Check<()> {
        self.covers(sel)?;
        self.lookup()?;
        let s = self.writes.get(key).ok_or(Stop::History)?;
        let at = a.position.at;
        ensure(
            a.position == s.position
                && a.after == s.after
                && a.change == s.change
                && at.height >= self.start.height
                && at.id() < self.cursor.id(),
            Stop::History,
        )?;
        let boundary = if at.height == self.cursor.height { self.cursor } else { self.boundary(sel, at.height)?.at };
        ensure(at.ordinal < boundary.ordinal && At { ordinal: at.ordinal, ..boundary } == at, Stop::History)
    }
    fn absent(&self, sel: &Selected, key: &[u8]) -> Check<()> {
        self.covers(sel)?;
        self.lookup()?;
        ensure(
            !self.writes.contains_key(key) && !sel.paths.contains_key(key) && !sel.written.contains_key(key),
            Stop::History,
        )
    }
}

struct Selected {
    first: At,
    sealed: BTreeMap<u64, Closed>,
    current: At,
    anchors: BTreeMap<u64, B32>,
    accepted: BTreeMap<Origin, Acceptance>,
    paths: BTreeMap<Vec<u8>, Path>,
    // Accepted effects survive pruning of a presentation path. Neither the
    // path nor a missing marker can substitute for this independently selected index.
    written: BTreeMap<Vec<u8>, Origin>,
    used: BTreeSet<B32>,
}
impl Selected {
    fn start(at: At) -> Check<Self> {
        ensure(at.height > 0 && at.ordinal == 0 && at.parent != ZERO32 && at.network != ZERO32, Stop::Stale)?;
        for f in [DECL, BAG, MARK] {
            ensure(records::family(u16::from_be_bytes(f)).is_err(), Stop::Unsupported)?;
        }
        Ok(Self {
            first: at,
            sealed: BTreeMap::new(),
            current: at,
            anchors: BTreeMap::from([(at.height, at.parent)]),
            accepted: BTreeMap::new(),
            paths: BTreeMap::new(),
            written: BTreeMap::new(),
            used: BTreeSet::new(),
        })
    }
    /// The caller selects the next block on this same branch after accepting
    /// the preceding result. A fork uses its own selection from the fork point.
    fn next(&mut self, previous: At, next: At) -> Check<()> {
        ensure(
            self.current == previous
                && next.network == previous.network
                && next.ordinal == 0
                && next.parent != ZERO32
                && next.height == previous.height.checked_add(1).ok_or(Stop::Accounting)?
                && next.time > previous.time
                && !self.anchors.contains_key(&next.height),
            Stop::Stale,
        )?;
        ensure(!self.sealed.contains_key(&previous.height), Stop::History)?;
        self.sealed.insert(previous.height, Closed { at: previous, root: next.parent });
        self.anchors.insert(next.height, next.parent);
        self.current = next;
        Ok(())
    }
    fn prove<'a>(
        &'a self,
        history: &Inquiry<'_>,
        key: &[u8],
        now: &[u8],
        meter: &Meter,
        rate: u64,
    ) -> Check<&'a Acceptance> {
        let path = self.paths.get(key).ok_or(Stop::History)?;
        ensure(self.written.get(key) == Some(&path.index), Stop::History)?;
        let accepted = self.accepted.get(&path.index).ok_or(Stop::History)?;
        history.sighting(self, key, accepted)?;
        let pos = accepted.position;
        ensure(
            path.position == pos
                && path.after == accepted.after
                && pos.at.id() == path.index
                && path.index < self.current.id()
                && pos.at.network == self.current.network
                && pos.at.rule == self.current.rule
                && self.anchors.get(&path.index.0) == Some(&pos.at.parent)
                && self.used.contains(&pos.transaction)
                && path.proof.state_key == key
                && path.proof.value.as_deref() == Some(now)
                && path.proof.siblings.len() <= 256,
            Stop::History,
        )?;
        // Bound sparse-proof hashing by depth, including implicit empty siblings.
        let blocks = 16 + (now.len() as u64).div_ceil(136) + 2 * 256;
        charge(meter, rate.checked_mul(blocks).ok_or(Stop::Budget)?)?;
        path.proof.verify(&accepted.after.0).map_err(|_| Stop::History)?;
        Ok(accepted)
    }
    fn original(
        &self,
        history: &Inquiry<'_>,
        s: &dyn StateView,
        p: Piece,
        w: &Work,
        c: &NftClass,
        (m, rate): (&Meter, u64),
    ) -> Check<(Declaration, B32)> {
        let key = p.key(DECL);
        let raw = get(s, &key)?.ok_or(Stop::Birth)?;
        let a = self.prove(history, &key, &raw, m, rate)?;
        let Change::Birth { terms, creator } = &a.change else { return Err(Stop::History) };
        ensure(
            raw == birth_record(a.position, creator, terms) && *creator != ZERO32 && a.position.principal == *creator,
            Stop::History,
        )?;
        let d = Declaration::read(terms)?;
        d.matches(p, w, c)?;
        ensure(get(s, &keys::class_terms(&p.work, p.class))?.is_none(), Stop::Unsupported)?;
        Ok((d, a.position.transaction))
    }
    fn marker(
        &self,
        history: &Inquiry<'_>,
        s: &dyn StateView,
        p: Piece,
        origin: B32,
        d: &Declaration,
        (m, rate): (&Meter, u64),
    ) -> Check<u8> {
        let key = p.key(MARK);
        let Some(raw) = get(s, &key)? else {
            history.absent(self, &key)?;
            return Ok(0);
        };
        let a = self.prove(history, &key, &raw, m, rate)?;
        let birth = self.written.get(&p.key(DECL)).ok_or(Stop::History)?;
        ensure(*birth < a.position.at.id(), Stop::History)?;
        let Change::Fired { source, item, slot, step, parent } = &a.change else { return Err(Stop::History) };
        ensure(
            *item == p
                && *source == origin
                && *slot != 0
                && *step > 0
                && d.parents.contains(&parent.work)
                && d.steps.get(usize::from(*step) - 1) == Some(&Step::Equip)
                && raw == mark_record(*step),
            Stop::History,
        )?;
        Ok(*step)
    }
}
fn birth_record(pos: Position, creator: &B32, terms: &[u8]) -> Vec<u8> {
    let mut b = DECL.to_vec();
    b.extend(1u16.to_be_bytes());
    b.extend(pos.at.network);
    b.extend(pos.at.rule.to_be_bytes());
    b.extend(pos.at.parent);
    b.extend(pos.at.height.to_be_bytes());
    b.extend(pos.at.ordinal.to_be_bytes());
    b.extend(pos.at.time.to_be_bytes());
    b.extend(pos.before.0);
    b.extend(pos.before.1);
    b.extend(pos.transaction);
    b.extend(pos.wallet);
    b.extend(creator);
    b.extend(terms);
    b
}
fn mark_record(step: u8) -> Vec<u8> {
    vec![MARK[0], MARK[1], 0, 1, step]
}

fn checked_wallet(c: &Cx<'_>, person: bool) -> Check<B32> {
    let who = match c.signer {
        Signer::Wallet { address } if person && c.header.principal != ZERO32 => address_word(address),
        Signer::PreIdentity { address } if !person && c.header.principal == ZERO32 => address_word(address),
        _ => return Err(Stop::Custody),
    };
    ensure(
        who != ZERO32
            && word_address(&who).is_some()
            && c.header.key_id == who
            && c.header.key_type == 1
            && c.header.auth_ref == ZERO32,
        Stop::Custody,
    )?;
    Ok(who)
}

/// The accepted input is the complete declaration, including the consent
/// to storage, time schedule and exact allowed works and slots. It is never
/// synthesized by inspecting a prior class or an ordinary ClassAdd body.
fn open_class(s: &mut dyn StateWrite, c: &Cx<'_>, pos: Position, terms: &[u8]) -> Check<(Vec<u8>, Change)> {
    let d = Declaration::read(terms)?;
    let piece = d.piece();
    let before = piece.artwork(s)?;
    ensure(
        before.status == Work::OPEN
            && before.mutability == mutability::FROZEN
            && before.collection_id == ZERO32
            && before.birth_currency == c.params.currency_asset
            && before.class_count.checked_add(1) == Some(d.index),
        Stop::Birth,
    )?;
    let kb = piece.key(DECL);
    let kc = keys::nft_class(&d.work, d.index);
    for k in [&kb, &kc, &keys::class_terms(&d.work, d.index)] {
        ensure(get(s, k)?.is_none(), Stop::Birth)?;
    }
    let body = d.common();
    no::check_class_add(&body, &c.params.rules).map_err(|_| Stop::Birth)?;
    // Use NF1's native power, currency, supply and open-work checks. The
    // underlying call and declaration are in the same rollback boundary.
    nft::class_add(s, c, &body).map_err(|_| Stop::Birth)?;
    let mut class = piece.edition(s)?;
    let after = piece.artwork(s)?;
    ensure(
        after.class_count == d.index
            && class.minted == 0
            && after.provenance_root
                == event_root(
                    &before.provenance_root,
                    nft::event::CLASS_ADDED,
                    pos.at.time,
                    &pos.transaction,
                    &ZERO32,
                    &ZERO32,
                    u64::from(d.index),
                    0,
                ),
        Stop::Accounting,
    )?;
    class.schedule_steps = d.steps.len() as u8;
    typed::put(s, &kc, &class).map_err(|_| Stop::Accounting)?;
    put(s, &kb, birth_record(pos, &c.header.principal, terms))?;
    Ok((kb, Change::Birth { creator: c.header.principal, terms: terms.to_vec() }))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Movement {
    Deposit(Piece),
    Equip(Piece, u8),
    Withdraw(Piece),
    Remove(u8),
}

fn body_items(item: Piece) -> Vec<Value> {
    vec![Value::b32(&item.work), Value::Uint(item.class.into()), Value::Uint(item.serial.into())]
}

impl Movement {
    fn parse(self, parent: Piece) -> Check<(u16, Action)> {
        let (code, mode, child) = match self {
            Self::Deposit(child) => (DEPOSIT, 2, Some(child)),
            Self::Withdraw(child) => (WITHDRAW, 2, Some(child)),
            Self::Equip(child, slot) => (EQUIP, slot, Some(child)),
            Self::Remove(slot) => (REMOVE, slot, None),
        };
        let mut fields = body_items(parent);
        fields.push(Value::Uint(mode.into()));
        if let Some(c) = child {
            fields.extend(body_items(c));
        }
        if matches!(code, DEPOSIT | WITHDRAW) {
            fields.push(Value::Uint(1));
        }
        nft_rights::parse(code, &Value::Struct(fields)).map(|op| (code, op)).map_err(|_| Stop::Shape)
    }
}

/// The review is supplied at the already-resolved intent boundary. It
/// contains the actual item behind REMOVE, even though its body names a slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Intent {
    parent: Record,
    child: Record,
    movement: Movement,
}
impl Intent {
    fn review(s: &dyn StateView, parent: Piece, movement: Movement) -> Check<Self> {
        let child = match movement {
            Movement::Deposit(x) | Movement::Equip(x, _) | Movement::Withdraw(x) => x,
            Movement::Remove(slot) => {
                let u = parent.load(s)?;
                parent.vault(s, &u)?.rows.iter().find(|e| slot != 0 && e.slot == slot).ok_or(Stop::Missing)?.child
            }
        };
        Ok(Self { parent: Record::capture(s, parent)?, child: Record::capture(s, child)?, movement })
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Events {
    parent: Piece,
    child: Piece,
    slot: u8,
    kind: u8,
    step: Option<u8>,
    cause: B32,
    wallet: B32,
    time: u64,
}
impl Events {
    fn roots(self, parent: B32, child: B32) -> (B32, B32) {
        let fields = (2u64 << 56) | (u64::from(self.child.class) << 8) | u64::from(self.slot);
        let emit =
            |prior, other| event_root(&prior, self.kind, self.time, &self.cause, &self.wallet, &other, fields, 1);
        let p = emit(parent, self.child.id());
        let mut c = emit(child, self.parent.id());
        if let Some(step) = self.step {
            c = event_root(
                &c,
                63,
                self.time,
                &self.cause,
                &self.wallet,
                &ZERO32,
                class_quantity(self.child.class, step.into()),
                0,
            );
        }
        (p, c)
    }
}
/// Single numbered items. Use the native Holding and Owned records, with
/// exact one-unit clock updates, no pooled, collection, lot or patron rows.
fn balance(s: &mut dyn StateWrite, p: Piece, wallet: B32, basis: u128, now: u64, out: bool) -> Check<()> {
    let hk = keys::holding(&p.work, p.class, &wallet);
    let ok = keys::owned(Owned::WORK, &p.work, &wallet);
    let mut h: Holding = typed::get(s, &hk).map_err(|_| Stop::Missing)?;
    let mut o: Owned = typed::get(s, &ok).map_err(|_| Stop::Missing)?;
    ensure(
        h.patron_checkpoint == 0
            && h.lots.is_empty()
            && h.lots_out == 0
            && h.quantity >= h.primary_qty.saturating_add(h.unplaced_qty),
        Stop::Accounting,
    )?;
    if out {
        ensure(
            h.quantity > h.primary_qty.saturating_add(h.unplaced_qty)
                && h.quantity > h.locked.saturating_add(h.granted)
                && o.quantity != 0,
            Stop::Accounting,
        )?;
    } else {
        let n = u128::from(h.quantity) + 1;
        h.avg_basis = if basis >= h.avg_basis {
            h.avg_basis + (basis - h.avg_basis) / n
        } else {
            h.avg_basis - (h.avg_basis - basis).div_ceil(n)
        };
    }
    fn update(q: u128, average: &mut u64, ms: &mut u128, last: &mut u64, t: u64, out: bool) -> Check<u128> {
        let delta = t.checked_sub(*last).ok_or(Stop::Accounting)?;
        let total = ms.checked_add(q.checked_mul(delta.into()).ok_or(Stop::Accounting)?).ok_or(Stop::Accounting)?;
        *last = t;
        if out {
            ensure(q != 0, Stop::Accounting)?;
            *ms = total - total / q;
            Ok(q - 1)
        } else {
            let n = q.checked_add(1).ok_or(Stop::Accounting)?;
            let age = t.checked_sub(*average).ok_or(Stop::Accounting)?;
            *average += (u128::from(age) / n) as u64;
            *ms = total;
            Ok(n)
        }
    }
    h.quantity = u64::try_from(update(
        h.quantity.into(),
        &mut h.avg_acquired_ms,
        &mut h.qty_ms,
        &mut h.last_update_ms,
        now,
        out,
    )?)
    .map_err(|_| Stop::Accounting)?;
    o.quantity = update(o.quantity, &mut o.avg_acquired_ms, &mut o.qty_ms, &mut o.last_update_ms, now, out)?;
    if h.quantity == 0 && h.open_receipts == 0 {
        s.delete(&hk).map_err(|_| Stop::Accounting)?
    } else {
        typed::put(s, &hk, &h).map_err(|_| Stop::Accounting)?;
    }
    if o.quantity == 0 && o.open_receipts == 0 {
        s.delete(&ok).map_err(|_| Stop::Accounting)?
    } else {
        typed::put(s, &ok, &o).map_err(|_| Stop::Accounting)?;
    }
    Ok(())
}

/// Storage geometry in this isolated profile. Ordinary classes retain
/// their own published calculation. This quote applies to a newly opted-in
/// declaration or a single numbered item, never to a prior signed order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Storage {
    baseline: u64,
    bytes: u64,
    work: u64,
    difference: i64,
}
impl Storage {
    fn price(c: &Cx<'_>, baseline: u64, bytes: u64) -> Check<Self> {
        let work = bytes.checked_mul(c.params.state_ru_per_byte.into()).ok_or(Stop::Budget)?;
        let difference = i64::try_from(i128::from(bytes) - i128::from(baseline)).map_err(|_| Stop::Budget)?;
        // This is checked before a single state write. The definitive total
        // also bills all later reads against the same cap on the private draft.
        ensure(
            c.meter.handler_bytes() == 0 && c.meter.ru_used().checked_add(work).is_some_and(|n| n <= c.header.max_work),
            Stop::Budget,
        )?;
        Ok(Self { baseline, bytes, work, difference })
    }
    fn opening(c: &Cx<'_>, d: &Declaration, op: &chain_tx::Op, t: &[u8]) -> Check<Self> {
        let baseline = work::handler_bound_bytes_under(op, &c.params.rules);
        let extra = work::LEAF_OVERHEAD + d.piece().key(DECL).len() as u64 + 252 + t.len() as u64;
        Self::price(c, baseline, baseline.checked_add(extra).ok_or(Stop::Budget)?)
    }
    fn entering(c: &Cx<'_>, code: u16, parent: Piece, child: Piece, first: bool, fired: bool) -> Check<Self> {
        let baseline = nft_rights::state_bytes(code).ok_or(Stop::Unsupported)?;
        let mut bytes = WIDTH as u64;
        if first {
            bytes += work::LEAF_OVERHEAD + parent.key(BAG).len() as u64 + HEADER as u64;
        }
        if fired {
            bytes += work::LEAF_OVERHEAD + child.key(MARK).len() as u64 + 5;
        }
        Self::price(c, baseline, bytes)
    }
    fn returning(s: &dyn StateView, c: &Cx<'_>, code: u16, child: Piece, owner: &B32) -> Check<Self> {
        let baseline = nft_rights::state_bytes(code).ok_or(Stop::Unsupported)?;
        let mut bytes = 0;
        if get(s, &keys::holding(&child.work, child.class, owner))?.is_none() {
            bytes += work::nft::HOLDING_BYTES;
        }
        if get(s, &keys::owned(Owned::WORK, &child.work, owner))?.is_none() {
            bytes += work::nft::OWNED_BYTES;
        }
        ensure(bytes <= baseline, Stop::Budget)?;
        Self::price(c, baseline, bytes)
    }
}

/// A preview carries no execution authority. Its base is a single cursor,
/// current state pair and exact request. Execution always recomputes it.
struct Draft {
    journal: Journal,
    prepared: chain_state::state::Prepared,
    effect: Option<(Vec<u8>, Path, Acceptance)>,
    next: u32,
}

struct Outcome {
    storage: Storage,
    record: Option<(Vec<u8>, Change)>,
    events: Option<Events>,
}

fn hold_free(s: &dyn StateView, p: Piece, u: &Unit) -> Check<()> {
    ensure(u.flags == 0 && u.seed_state != 1 && u.lock_ref == ZERO32, Stop::Unready)?;
    // A grant book can include a fixed-term right even without a unit flag.
    // No grant is removed by a vault operation.
    ensure(get(s, &keys::unit_rights(&p.work, p.class, p.serial))?.is_none(), Stop::Granted)
}
fn move_unit(
    s: &mut dyn StateWrite,
    selected: &Selected,
    history: &Inquiry<'_>,
    c: &Cx<'_>,
    pos: Position,
    req: &Intent,
    rate: u64,
) -> Check<Outcome> {
    let now = pos.at.time;
    let owner = pos.wallet;
    let parent = req.parent.item;
    let (code, Action::Vault { parent: raw, child: named, slot, quantity: 1, deposit }) = req.movement.parse(parent)?
    else {
        return Err(Stop::Shape);
    };
    ensure(Piece::from(raw) == parent, Stop::Shape)?;
    req.parent.verify(s, parent)?;
    let mut p = parent.load(s)?;
    ensure(
        p.holder == owner && p.status == Unit::HELD && p.lock_ref == ZERO32 && p.flags & Unit::LOCKS == 0,
        Stop::Custody,
    )?;
    let mut bag = parent.vault(s, &p)?;
    let name = named.map(Piece::from);
    let ix = bag.rows.iter().position(|e| name.map_or(e.slot == slot, |id| e.child == id));
    let child = if deposit {
        ensure(ix.is_none() && bag.rows.len() < 32, Stop::Full)?;
        ensure(slot == 0 || !bag.rows.iter().any(|e| e.slot == slot), Stop::Slot)?;
        name.ok_or(Stop::Shape)?
    } else {
        bag.rows[ix.ok_or(Stop::Missing)?].child
    };
    ensure(child.numbered() && child != parent, Stop::Shape)?;
    req.child.verify(s, child)?;
    let mut u = child.load(s)?;
    let mut class = child.edition(s)?;
    let mut record = None;
    let mut actual_slot = slot;
    let mut fired = None;
    let storage;
    if deposit {
        let pw = parent.artwork(s)?;
        let cw = child.artwork(s)?;
        ensure(
            pw.birth_currency == c.params.currency_asset && cw.birth_currency == c.params.currency_asset,
            Stop::Retirement,
        )?;
        ensure(u.status == Unit::HELD && u.holder == owner, Stop::Custody)?;
        hold_free(s, parent, &p)?;
        hold_free(s, child, &u)?;
        ensure(u.nonce.checked_add(2).is_some(), Stop::Accounting)?;
        let (pd, _) = selected.original(history, s, parent, &pw, &parent.edition(s)?, (c.meter, rate))?;
        pd.accepts(child, slot)?;
        let (cd, origin) = selected.original(history, s, child, &cw, &class, (c.meter, rate))?;
        let old = selected.marker(history, s, child, origin, &cd, (c.meter, rate))?;
        let depth = child.vault(s, &u)?.height();
        ensure(depth < MAX_DEPTH, Stop::Depth)?;
        fired = cd.enter(parent, slot, old, now)?;
        storage = Storage::entering(c, code, parent, child, bag.rows.is_empty(), fired.is_some())?;
        if let Some(step) = fired {
            ensure(old == 0 && step != 0, Stop::History)?;
            let key = child.key(MARK);
            put(s, &key, mark_record(step))?;
            record = Some((key, Change::Fired { source: origin, item: child, slot, step, parent }));
        }
        bag.rows.push(Entry::from_unit(child, &u, depth, slot));
        bag.rows.sort_by_key(|e| e.child);
        class.excluded_qty = class.excluded_qty.checked_add(1).ok_or(Stop::Accounting)?;
        ensure(class.excluded_qty <= class.minted, Stop::Accounting)?;
        let age = now.checked_sub(u.acquired_ms).ok_or(Stop::Accounting)?;
        u.total_held_ms = u.total_held_ms.checked_add(age).ok_or(Stop::Accounting)?;
        u.longest_tenure_ms = u.longest_tenure_ms.max(age);
        u.acquired_ms = 0;
        u.status = VAULTED;
        u.holder = ZERO32;
        u.lock_ref = parent.id();
    } else {
        // Exits do not need retained birth history. The current, exact edge,
        // custody and ancestor commitment alone establish the return target.
        let row = bag.rows.remove(ix.ok_or(Stop::Missing)?);
        ensure(u.status == VAULTED && u.flags == 0 && u.holder == ZERO32 && u.lock_ref == parent.id(), Stop::Custody)?;
        let inner = child.vault(s, &u)?;
        ensure(row == Entry::from_unit(child, &u, inner.height(), row.slot), Stop::Stale)?;
        actual_slot = row.slot;
        storage = Storage::returning(s, c, code, child, &owner)?;
        class.excluded_qty = class.excluded_qty.checked_sub(1).ok_or(Stop::Accounting)?;
        u.holder = p.holder;
        u.status = Unit::HELD;
        u.lock_ref = ZERO32;
        u.acquired_ms = now;
        u.holder_count = u.holder_count.saturating_add(1);
        u.transfer_count = u.transfer_count.saturating_add(1);
    }
    u.nonce = u.nonce.checked_add(1).ok_or(Stop::Accounting)?;
    let events = Events {
        parent,
        child,
        slot: actual_slot,
        kind: if deposit { 58 } else { 59 },
        step: fired,
        cause: pos.transaction,
        wallet: owner,
        time: now,
    };
    (p.history_root, u.history_root) = events.roots(p.history_root, u.history_root);
    parent.replace(s, &mut p, bag)?;
    balance(s, child, owner, u.basis, now, deposit)?;
    typed::put(s, &keys::nft_class(&child.work, child.class), &class).map_err(|_| Stop::Accounting)?;
    child.save(s, &u)?;
    parent.save(s, &p)?;
    Ok(Outcome { storage, record, events: Some(events) })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Request<'a> {
    New(&'a [u8]),
    Edit(&'a Intent),
}

/// This type is constructed by the detached harness after resolution. An
/// ordinary ClassAdd or old market signature is never accepted as opt-in.
struct Reviewed<'a> {
    position: Position,
    request: Request<'a>,
    intent: B32,
}
impl Request<'_> {
    /// Distinct private observation, never a replacement for a transaction ID.
    /// Signer review must cover the complete declaration or both exact unit
    /// observations, including the actual occupant of a removed slot.
    fn observation(self, pos: Position) -> Check<B32> {
        let mut data = vec![];
        match self {
            Request::New(body) => {
                Declaration::read(body)?;
                data.push(1);
                data.extend(body);
            }
            Request::Edit(i) => {
                let (code, _) = i.movement.parse(i.parent.item)?;
                data.push(2);
                data.extend(code.to_be_bytes());
                data.push(match i.movement {
                    Movement::Remove(n) | Movement::Equip(_, n) => n,
                    _ => 0,
                });
                for r in [i.parent, i.child] {
                    data.extend(r.item.work);
                    data.push(r.item.class);
                    data.extend(r.item.serial.to_be_bytes());
                    data.extend(r.work);
                    data.extend(r.unit);
                    data.extend(r.holder);
                    data.extend(r.nonce.to_be_bytes());
                }
            }
        }
        Ok(Abi::tagged("6529.Private.AccessoryObservation.v1")
            .bytes32(&pos.at.network)
            .uint(pos.at.rule.into())
            .bytes32(&pos.at.parent)
            .uint(pos.at.height.into())
            .uint(pos.at.ordinal.into())
            .uint(pos.at.time.into())
            .bytes32(&pos.before.0)
            .bytes32(&pos.before.1)
            .bytes32(&pos.wallet)
            .bytes32(&pos.principal)
            .hash_with_bytes(&data))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Journal {
    storage: Storage,
    code: Option<u16>,
    bytes: u64,
    ops: u64,
    reads: u64,
    historical: u64,
    total: u64,
    events: Option<Events>,
}

// The additional hash coefficient is supplied by the trial. It is not a
// protocol price. Bounds include full sparse paths, readback and end state.
const EXIT_READS: u64 = 64;
const EXIT_HASH_BLOCKS: u64 = 512;
// A freshly retained creation or step also produces a sparse path. Charge
// for its independent proof check separately from the operation itself.
const NEW_PATH_HASH_BLOCKS: u64 = 16 + 32 + 2 * 256;
fn return_bound(p: &Params, rate: u64) -> Check<u64> {
    ensure(rate != 0, Stop::Budget)?;
    let growth = nft_rights::state_bytes(REMOVE).ok_or(Stop::Unsupported)?;
    let quote = u128::from(work::sig_work(1).ok_or(Stop::Budget)?)
        + u128::from(work::POLICY_READ_MAX)
        + u128::from(nft_rights::op_work(REMOVE).ok_or(Stop::Unsupported)?)
        + u128::from(p.prices().read()) * u128::from(EXIT_READS)
        + u128::from(rate) * u128::from(EXIT_HASH_BLOCKS)
        + u128::from(p.state_ru_per_byte) * u128::from(work::ENVELOPE_STATE_BYTES + growth);
    u64::try_from(quote).map_err(|_| Stop::Budget)
}

struct ReadBill<'a> {
    base: &'a dyn StateView,
    m: &'a Meter,
    price: u64,
    n: Cell<u64>,
}
impl StateView for ReadBill<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        if self.n.get() >= EXIT_READS || self.m.add(self.price).is_err() {
            return Err(StateError::TooLarge);
        }
        self.n.set(self.n.get() + 1);
        self.base.get(key)
    }
    fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
        Err(StateError::TooLarge)
    }
}

fn draft(s: &State, selected: &Selected, replay: &Replay, c: &Cx<'_>, signed: Reviewed<'_>, rate: u64) -> Check<Draft> {
    let pos = signed.position;
    let m = c.meter;
    pos.at.match_context(c)?;
    ensure(
        pos.at == selected.current
            && pos.before == s.roots()
            && pos.transaction == *c.tx_id
            && pos.principal == c.header.principal
            && pos.wallet == checked_wallet(c, matches!(signed.request, Request::New(_)))?
            && !selected.used.contains(c.tx_id)
            && selected.anchors.get(&pos.at.height) == Some(&pos.at.parent),
        Stop::Stale,
    )?;
    ensure(signed.request.observation(pos)? == signed.intent, Stop::Stale)?;
    let next = pos.at.ordinal.checked_add(1).ok_or(Stop::Accounting)?;
    ensure(
        m.ru_used() == work::sig_work(1).ok_or(Stop::Budget)?
            && m.op_work() == 0
            && m.state_bytes() == 0
            && !m.out_of_work()
            && rate > 0,
        Stop::Budget,
    )?;
    m.envelope(work::ENVELOPE_STATE_BYTES).map_err(|_| Stop::Budget)?;
    charge(m, work::POLICY_READ_MAX)?;
    charge(m, rate.checked_mul(EXIT_HASH_BLOCKS).ok_or(Stop::Budget)?)?;
    let inquiry = replay.inspect(m, c.params.prices().read())?;
    let history = &inquiry;
    let billed = ReadBill { base: s, m, price: c.params.prices().read(), n: Cell::new(0) };
    let mut overlay = Overlay::new(&billed);
    let (code, out) = {
        let mut inner = Metered::new(&mut overlay, &billed, m);
        match signed.request {
            Request::New(data) => {
                history.covers(selected)?;
                let d = Declaration::read(data)?;
                let op = chain_tx::Op::ClassAdd(Box::new(d.common()));
                charge(m, work::base_op_work_in(op.code(), c.params).ok_or(Stop::Unsupported)?)?;
                let storage = Storage::opening(c, &d, &op, data)?;
                let opened = open_class(&mut inner, c, pos, data)?;
                history.absent(selected, &opened.0)?;
                (None, Outcome { storage, record: Some(opened), events: None })
            }
            Request::Edit(i) => {
                let (code, _) = i.movement.parse(i.parent.item)?;
                charge(m, nft_rights::op_work(code).ok_or(Stop::Unsupported)?)?;
                if matches!(code, DEPOSIT | EQUIP) {
                    ensure(return_bound(c.params, rate)? <= c.params.max_tx_work, Stop::Budget)?;
                }
                (Some(code), move_unit(&mut inner, selected, history, c, pos, i, rate)?)
            }
        }
    };
    if out.record.is_some() {
        charge(m, rate.checked_mul(NEW_PATH_HASH_BLOCKS).ok_or(Stop::Budget)?)?;
    }
    let diff = overlay.into_diff();
    // Independent accounting reads are billed too. A failed final check must
    // never commit the earlier custody, balance, history or step writes.
    let bytes = new_state_bytes(&billed, &diff).map_err(|_| Stop::Budget)?;
    let reads = billed.n.get();
    let historical = history.lookups.get();
    ensure(reads.checked_add(historical).is_some_and(|n| n <= EXIT_READS), Stop::Budget)?;
    ensure(
        out.storage.bytes == bytes
            && out.storage.work == bytes.checked_mul(c.params.state_ru_per_byte.into()).ok_or(Stop::Budget)?,
        Stop::Accounting,
    )?;
    ensure(!m.out_of_work() && m.handler_bytes() == bytes && m.ru_used() <= c.header.max_work, Stop::Budget)?;
    if matches!(code, Some(REMOVE | WITHDRAW)) {
        ensure(
            bytes <= nft_rights::state_bytes(REMOVE).ok_or(Stop::Unsupported)?
                && historical == 0
                && reads <= EXIT_READS
                && m.ru_used() <= return_bound(c.params, rate)?,
            Stop::Budget,
        )?;
    }
    let prepared = s.prepare(diff.clone()).map_err(|_| Stop::Accounting)?;
    let record = if let Some((key, change)) = out.record {
        ensure(
            !selected.paths.contains_key(&key)
                && !selected.written.contains_key(&key)
                && !selected.accepted.contains_key(&pos.at.id()),
            Stop::History,
        )?;
        // On earlier donors Prepared::prove is unavailable. Produce the path
        // from this same private post-state before publishing either object.
        let mut shadow = s.fork();
        let prepared_shadow = shadow.prepare(diff).map_err(|_| Stop::History)?;
        shadow.commit(prepared_shadow).map_err(|_| Stop::History)?;
        let roots = shadow.roots();
        ensure(roots == prepared.roots(), Stop::History)?;
        let proof = shadow.prove(&key).map_err(|_| Stop::History)?;
        proof.verify(&roots.0).map_err(|_| Stop::History)?;
        ensure(proof.value.is_some() && proof.state_key == key, Stop::History)?;
        Some((
            key,
            Path { index: pos.at.id(), position: pos, after: roots, proof },
            Acceptance { position: pos, after: roots, change },
        ))
    } else {
        None
    };
    let journal = Journal {
        storage: out.storage,
        code,
        bytes,
        ops: m.op_work(),
        total: m.ru_used(),
        reads,
        historical,
        events: out.events,
    };
    Ok(Draft { journal, prepared, effect: record, next })
}

fn apply(
    s: &mut State,
    selected: &mut Selected,
    replay: &Replay,
    c: &Cx<'_>,
    signed: Reviewed<'_>,
    rate: u64,
) -> Check<Journal> {
    let pos = signed.position;
    let prepared = draft(s, selected, replay, c, signed, rate)?;
    s.commit(prepared.prepared).map_err(|_| Stop::Stale)?;
    if let Some((k, path, a)) = prepared.effect {
        selected.written.insert(k.clone(), path.index);
        selected.paths.insert(k, path);
        selected.accepted.insert(pos.at.id(), a);
    }
    selected.used.insert(*c.tx_id);
    selected.current.ordinal = prepared.next;
    Ok(prepared.journal)
}

/// A public consumer needs both observed raw state and independently
/// selected terms. A successful observation does not authorize a transfer.
#[derive(Debug, PartialEq, Eq)]
struct Description {
    at: At,
    unit: Record,
    holder: Option<B32>,
    outer: Option<B32>,
    entries: usize,
    binding_step: u8,
    restricted: bool,
    history_root: B32,
}
fn describe(
    s: &dyn StateView,
    selected: &Selected,
    history: &Inquiry<'_>,
    at: At,
    p: Piece,
    m: &Meter,
    rate: u64,
) -> Check<Description> {
    ensure(at == selected.current && rate > 0, Stop::Stale)?;
    let u = p.load(s)?;
    let w = p.artwork(s)?;
    let c = p.edition(s)?;
    let (d, tx) = selected.original(history, s, p, &w, &c, (m, rate))?;
    let fired = selected.marker(history, s, p, tx, &d, (m, rate))?;
    let (binding_step, active) = d.status(fired, at.time)?;
    let (holder, outer) = match u.status {
        Unit::HELD if u.holder != ZERO32 && word_address(&u.holder).is_some() => (Some(u.holder), None),
        VAULTED if u.holder == ZERO32 && u.lock_ref != ZERO32 => (None, Some(u.lock_ref)),
        _ => return Err(Stop::Custody),
    };
    Ok(Description {
        at,
        unit: Record::capture(s, p)?,
        holder,
        outer,
        entries: p.vault(s, &u)?.rows.len(),
        binding_step,
        restricted: active == Some(fired),
        history_root: u.history_root,
    })
}

/// Required before entering an ordinary sale or any operation that could
/// remove, lock or change title to a unit in this projection. No replacement
/// of ordinary authority, work binding or order checks.
fn ordinary_guard(
    s: &dyn StateView,
    selected: &Selected,
    history: &Inquiry<'_>,
    at: At,
    p: Piece,
    m: &Meter,
    rate: u64,
) -> Check<()> {
    let u = p.load(s)?;
    ensure(u.status == Unit::HELD && u.vault_hash == ZERO32 && get(s, &p.key(BAG))?.is_none(), Stop::Custody)?;
    let declared = get(s, &p.key(DECL))?.is_some();
    if !declared {
        ensure(at == selected.current && rate > 0 && get(s, &p.key(MARK))?.is_none(), Stop::History)?;
        history.absent(selected, &p.key(DECL))?;
        history.absent(selected, &p.key(MARK))?;
        return Ok(());
    }
    let status = describe(s, selected, history, at, p, m, rate)?;
    ensure(!status.restricted && status.entries == 0 && status.outer.is_none(), Stop::Bound)
}

/// A supplied head must come from the executor's selected, accepted chain.
/// Never read the expected roots from the file being repaired. Only settled
/// block boundaries can be loaded. An active ordinal is replayed, not guessed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Boundary {
    height: u64,
    next: At,
    roots: Roots,
}

fn live_changes(before: &State, after: &State) -> Check<chain_state::Diff> {
    let left: BTreeMap<_, _> = before.entries().map_err(|_| Stop::Missing)?.into_iter().collect();
    let right: BTreeMap<_, _> = after.entries().map_err(|_| Stop::Missing)?.into_iter().collect();
    let mut changes = chain_state::Diff::new();
    for k in left.keys() {
        if !right.contains_key(k) {
            changes.insert(k.clone(), None);
        }
    }
    for (k, v) in right {
        if left.get(&k) != Some(&v) {
            changes.insert(k, Some(v));
        }
    }
    Ok(changes)
}
fn item_at(key: &[u8], family: [u8; 2]) -> Check<Piece> {
    ensure(key.starts_with(&family) && key.len() == if family == DECL { 35 } else { 43 }, Stop::Shape)?;
    let mut r = Reader::new(&key[2..]);
    let p =
        Piece { work: word(&mut r)?, class: byte(&mut r)?, serial: if family == DECL { 1 } else { number(&mut r)? } };
    r.finish().map_err(|_| Stop::Shape)?;
    ensure(p.numbered() && p.key(family) == key, Stop::Shape)?;
    Ok(p)
}
/// This runs at restart, outside transaction metering. In particular a
/// partially disclosed tree with a correct top is not a full replacement
/// for the contents of the selected store.
fn restore_state(stored: &State, height: u64, b: Boundary) -> Check<State> {
    ensure(
        height == b.height
            && height.checked_add(1) == Some(b.next.height)
            && b.next.ordinal == 0
            && b.next.network != ZERO32
            && b.next.parent != ZERO32
            && stored.roots() == b.roots,
        Stop::Stale,
    )?;
    let mut live = State::new();
    let delta = live_changes(&live, stored)?;
    live.apply(&delta).map_err(|_| Stop::Accounting)?;
    ensure(live.roots() == b.roots, Stop::Missing)?;
    let mut parents = BTreeSet::new();
    let mut children = BTreeSet::new();
    let mut opted = BTreeSet::new();
    for key in delta.keys() {
        if key.starts_with(&DECL) {
            let class = item_at(key, DECL)?;
            ensure(opted.insert((class.work, class.class)), Stop::Shape)?;
            let _ = class.edition(&live)?;
            let _ = class.artwork(&live)?;
        }
    }
    for key in delta.keys() {
        if key.starts_with(&MARK) {
            let p = item_at(key, MARK)?;
            ensure(opted.contains(&(p.work, p.class)), Stop::History)?;
            let marker = get(&live, key)?.ok_or(Stop::History)?;
            ensure(
                marker.len() == 5
                    && marker == mark_record(marker[4])
                    && marker[4] > 0
                    && marker[4] <= p.edition(&live)?.schedule_steps,
                Stop::Shape,
            )?;
            let _ = p.load(&live)?;
        } else if key.starts_with(&BAG) {
            let parent = item_at(key, BAG)?;
            ensure(opted.contains(&(parent.work, parent.class)) && parents.insert(parent), Stop::Birth)?;
            let u = parent.load(&live)?;
            ensure(
                (u.status == Unit::HELD
                    && u.holder != ZERO32
                    && word_address(&u.holder).is_some()
                    && u.lock_ref == ZERO32
                    && u.flags == 0)
                    || (u.status == VAULTED && u.holder == ZERO32 && u.lock_ref != ZERO32 && u.flags == 0),
                Stop::Custody,
            )?;
            let bag = parent.vault(&live, &u)?;
            for row in bag.rows {
                let p = row.child;
                ensure(opted.contains(&(p.work, p.class)) && children.insert(p), Stop::Custody)?;
                let v = p.load(&live)?;
                ensure(
                    v.status == VAULTED && v.holder == ZERO32 && v.lock_ref == parent.id() && v.flags == 0,
                    Stop::Custody,
                )?;
                let height = p.vault(&live, &v)?.height();
                ensure(row == Entry::from_unit(p, &v, height, row.slot), Stop::Stale)?;
            }
        }
    }
    // Legacy classes and unknown forms keep their own rules. For this
    // projection check both directions, including a child left without a bag.
    let family = keys::family::UNIT.to_be_bytes();
    for key in delta.keys().filter(|k| k.starts_with(&family)) {
        let p = item_at(key, family)?;
        if opted.contains(&(p.work, p.class)) {
            let u = p.load(&live)?;
            ensure(
                (u.status == VAULTED) == children.contains(&p) && (u.vault_hash != ZERO32) == parents.contains(&p),
                Stop::Custody,
            )?;
        }
    }
    Ok(live)
}

struct Recovered {
    state: State,
    selected: Selected,
    history: Replay,
}
impl Recovered {
    /// Unknown action history prevents new entry and market operations.
    /// The original owner can still finish a current custody obligation.
    fn unavailable(stored: &State, height: u64, b: Boundary) -> Check<Self> {
        let state = restore_state(stored, height, b)?;
        let at = b.next;
        let selected = Selected::start(at)?;
        let history = Replay {
            activation: at,
            start: at,
            cursor: at,
            complete: false,
            points: BTreeMap::new(),
            writes: BTreeMap::new(),
            consumed: BTreeSet::new(),
        };
        Ok(Self { state, selected, history })
    }
    /// The disposable path cache can be supplied from a replay. It grants
    /// nothing by itself. Verify every path against its independently observed
    /// operation, both roots, the selected checkpoint interval and stored bytes.
    fn reopen(
        stored: &State,
        height: u64,
        b: Boundary,
        history: Replay,
        points: &dyn Checkpoints,
        paths: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> Check<Self> {
        let state = restore_state(stored, height, b)?;
        ensure(
            history.cursor == b.next
                && history.activation == history.start
                && history.complete
                && history.start.height <= height
                && history.writes.len() == paths.len(),
            Stop::History,
        )?;
        let mut sel = Selected::start(history.activation)?;
        let meter = Meter::unlimited();
        // The replay pass is an offline rebuild. Unlike a transaction it walks
        // the complete supplied interval exactly once and authenticates every row.
        for (&h, block) in &history.points {
            ensure(
                h == block.at.height
                    && At { ordinal: 0, ..block.at } == sel.current
                    && Some(block.anchor()) == points.selected(&b.next.parent, h),
                Stop::History,
            )?;
            let next = if h == height {
                b.next
            } else {
                let n = history.points.get(&h.checked_add(1).ok_or(Stop::History)?).ok_or(Stop::History)?;
                At { ordinal: 0, ..n.at }
            };
            ensure(block.root == next.parent, Stop::History)?;
            sel.current = block.at;
            sel.next(block.at, next)?;
        }
        ensure(sel.current == b.next, Stop::History)?;
        sel.used = history.consumed.clone();
        for (key, seen) in &history.writes {
            let pos = seen.position;
            let index = pos.at.id();
            let encoded = paths.get(key).ok_or(Stop::History)?;
            ensure(encoded.len() <= 4096 + 32 * 256 + 1024, Stop::Shape)?;
            let proof = TreeProof::decode(encoded).ok_or(Stop::History)?;
            ensure(
                proof.encode() == *encoded
                    && proof.state_key == *key
                    && proof.value.is_some()
                    && proof.value == get(&state, key)?,
                Stop::History,
            )?;
            let raw = proof.value.as_deref().ok_or(Stop::History)?;
            match &seen.change {
                Change::Birth { terms, creator } => {
                    let d = Declaration::read(terms)?;
                    ensure(
                        d.piece() == item_at(key, DECL)?
                            && *creator == pos.principal
                            && *creator != ZERO32
                            && raw == birth_record(pos, creator, terms),
                        Stop::History,
                    )?;
                }
                Change::Fired { item, step, .. } => {
                    ensure(*item == item_at(key, MARK)? && raw == mark_record(*step), Stop::History)?
                }
            }
            ensure(sel.written.insert(key.clone(), index).is_none(), Stop::History)?;
            sel.paths.insert(key.clone(), Path { index, position: pos, after: seen.after, proof });
            ensure(
                sel.accepted
                    .insert(index, Acceptance { position: pos, after: seen.after, change: seen.change.clone() })
                    .is_none(),
                Stop::History,
            )?;
        }
        for (k, raw) in state.entries().map_err(|_| Stop::Missing)? {
            if k.starts_with(&DECL) || k.starts_with(&MARK) {
                let provider = history.inspect_through(&meter, 1, points)?;
                let accepted = sel.prove(&provider, &k, &raw, &meter, 1)?;
                if let Change::Fired { item, .. } = &accepted.change {
                    let class = item.key(DECL);
                    let opening = history.writes.get(&class).ok_or(Stop::History)?;
                    let Change::Birth { terms, .. } = &opening.change else { return Err(Stop::History) };
                    sel.marker(
                        &provider,
                        &state,
                        *item,
                        opening.position.transaction,
                        &Declaration::read(terms)?,
                        (&meter, 1),
                    )?;
                }
            }
        }
        Ok(Self { state, selected: sel, history })
    }
}

/// Private narrow adapter for a single stored, numbered sell order. The
/// existing market validates the seller lock, pays and settles. Interlocks
/// are extra denials and cannot open an otherwise forbidden sale.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReviewCost {
    item: Piece,
    maker: B32,
    bind: B32,
    nonce: u64,
    reads: u64,
    history: u64,
    work: u64,
}
struct Bid {
    order: B32,
    tx: B32,
    buyer: B32,
    at: At,
    rate: u64,
    deposit: u128,
    prior: ReviewCost,
    held: chain_state::Prepared,
}
fn interlock(state: &dyn StateView, sel: &Selected, r: &Replay, p: &Params, id: &B32, rate: u64) -> Check<ReviewCost> {
    use crate::{handlers::market, typed::Order};
    let meter = Meter::new(p.max_tx_work, 0, p.state_ru_per_byte.into());
    let bill = ReadBill { base: state, m: &meter, price: p.prices().read(), n: Cell::new(0) };
    let index = r.inspect(&meter, p.prices().read())?;
    let order: Order = typed::get_present(&bill, &keys::order(id), "numbered order").map_err(|_| Stop::Missing)?;
    let item = Piece { work: order.work_id, class: order.class_index, serial: order.serial };
    ensure(
        item.numbered() && order.side == chain_tx::market_ops::side::SELL && order.quantity == 1 && order.filled == 0,
        Stop::Unsupported,
    )?;
    let u = item.load(&bill)?;
    ensure(
        u.holder == order.maker
            && u.lock_ref == *id
            && u.status == Unit::HELD
            && u.flags & !Unit::PRIMARY_PENDING == market::LOCKED,
        Stop::Custody,
    )?;
    ensure(u.nonce < u64::MAX && u.seed_state != 1, Stop::Unready)?;
    ensure(get(&bill, &keys::unit_rights(&item.work, item.class, item.serial))?.is_none(), Stop::Granted)?;
    ordinary_guard(&bill, sel, &index, sel.current, item, &meter, rate)?;
    let current = Record::capture(&bill, item)?;
    ensure(order.bind == current.unit, Stop::Stale)?;
    ensure(bill.n.get() + index.lookups.get() <= EXIT_READS, Stop::Budget)?;
    Ok(ReviewCost {
        item,
        maker: order.maker,
        bind: current.unit,
        nonce: current.nonce,
        reads: bill.n.get(),
        history: index.lookups.get(),
        work: meter.ru_used(),
    })
}

fn reserve_bid(
    s: &State,
    sel: &Selected,
    history: &Replay,
    c: &Cx<'_>,
    o: &chain_tx::market_ops::OrderFill,
    rate: u64,
) -> Check<Bid> {
    use crate::handlers::market;
    let at = sel.current;
    at.match_context(c)?;
    let buyer = checked_wallet(c, false)?;
    ensure(
        rate > 0
            && o.quantity == 1
            && o.signed.is_empty()
            && o.co_sigs.is_empty()
            && o.serial == 0
            && get(s, &keys::fill_list())?.is_none(),
        Stop::Unsupported,
    )?;
    let prior = interlock(s, sel, history, c.params, &o.order_ref, rate)?;
    // Prepay the exact same predicate at clearing. Reject any changed
    // context. Keep the native signer's body, checks and pricing intact.
    let probe = chain_tx::Op::OrderFill(Box::new(o.clone()));
    probe.check(c.header, &c.params.rules).map_err(|_| Stop::Unsupported)?;
    charge(c.meter, work::base_op_work_in(probe.code(), c.params).ok_or(Stop::Budget)?)?;
    charge(c.meter, c.params.prices().read())?;
    charge(c.meter, prior.work.checked_mul(2).ok_or(Stop::Budget)?)?;
    let mut local = Overlay::new(s);
    market::order_fill(&mut local, c, o).map_err(|_| Stop::Unsupported)?;
    ensure(!c.meter.out_of_work(), Stop::Budget)?;
    let held = local.prepare().map_err(|_| Stop::Accounting)?;
    Ok(Bid { order: o.order_ref, tx: *c.tx_id, buyer, at, rate, deposit: o.limit, prior, held })
}
fn settle_bid(
    s: &mut State,
    sel: &Selected,
    history: &Replay,
    p: &Params,
    bid: Bid,
) -> Check<crate::handlers::market::FillOutcome> {
    use crate::handlers::market;
    ensure(
        sel.current == bid.at && p.network_id == bid.at.network && p.version == bid.at.rule && s.is_base_of(&bid.held),
        Stop::Stale,
    )?;
    let mut work = Overlay::new(&*s);
    work.absorb(bid.held.into_diff());
    let current = interlock(&work, sel, history, p, &bid.order, bid.rate)?;
    ensure(current == bid.prior, Stop::Stale)?;
    let block = crate::Block { height: bid.at.height, time_ms: bid.at.time };
    let mut fills = market::clear(&mut work, p, &block, &[99; 32]).map_err(|_| Stop::Unsupported)?;
    ensure(fills.len() == 1, Stop::Unsupported)?;
    let f = fills.pop().ok_or(Stop::Unsupported)?;
    ensure(
        f.tx_id == bid.tx
            && f.order == bid.order
            && f.buyer == bid.buyer
            && f.units == 1
            && f.price.checked_add(f.back) == Some(bid.deposit)
            && f.from == [(bid.order, current.maker, 1)],
        Stop::Accounting,
    )?;
    let received = current.item.load(&work)?;
    ensure(
        received.holder == bid.buyer
            && received.status == Unit::HELD
            && received.lock_ref == ZERO32
            && received.flags & Unit::LOCKS == 0
            && received.vault_hash == ZERO32
            && received.nonce == current.nonce + 1,
        Stop::Accounting,
    )?;
    let ready = work.prepare().map_err(|_| Stop::Accounting)?;
    s.commit(ready).map_err(|_| Stop::Stale)?;
    Ok(f)
}

#[cfg(test)]
mod tests;
