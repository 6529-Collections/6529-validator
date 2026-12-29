//! Exercise numbered accessories with the market's bindings and the typed NFT records.
//! The proposed vault bytes, class terms and step markers stay outside the state registry.
//! All holders and input records are fixtures. No test signs a message or opens a route.

use crate::handlers::market::{self, unit_bind, unit_id, work_bind};
use crate::handlers::nft::{class_quantity, event_root};
use crate::typed::{self, Holding, NftClass, Order, Owned, Unit, Work};
use chain_state::{
    keys,
    state::{Overlay, StateView, StateWrite},
    State,
};
use chain_tx::hash::{address_word, keccak256, word_address, Abi, B32, ZERO32};
use chain_tx::nft_ops::{binding, mutability, numbering};
use chain_tx::nft_rights::{self, Action, Item, DEPOSIT, EQUIP, REMOVE, WITHDRAW};
use chain_tx::schema::{Reader, Value};
use std::collections::{BTreeMap, BTreeSet};

const WIDTH: usize = 113;
const HEADER: usize = 17;
const MAX_DEPTH: u8 = 2;
const CEILING: usize = 36;
const VAULTED: u8 = 5;
const CURRENCY: B32 = [81; 32];
// Synthetic cause for comparing the two ways out. These root calculations
// exercise the draft event fields only and never register an event.
const CAUSE: B32 = [82; 32];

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
    Interrupted,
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

/// Save the original observations separately from the request. These fields
/// compare the commitments a verifier would have to authenticate. A body by
/// itself proves neither title nor the contents of an earlier order.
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
        let mut bytes = vec![0x17, 0x44, 0, 1, self.height()];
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

// Only the binding cases needed here. A release is an existing authenticated
// class observation in the fixture. It gives the caller no release power.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Binding {
    Free,
    Identity,
    Until(u64),
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Time(u64, Binding),
    Equip,
    ReleasedEquip,
}

#[derive(Clone, Copy, Debug)]
enum Release {
    Entire(u64),
    One(u8, u64),
    Folded(u8),
}

#[derive(Clone)]
struct Terms {
    vaultable: bool,
    birth: Binding,
    steps: Vec<Step>,
    parents: Vec<B32>,
    release: Option<Release>,
}

impl Terms {
    fn free() -> Self {
        Self { vaultable: true, birth: Binding::Free, steps: vec![], parents: vec![], release: None }
    }
    /// Return a step only on its first effective equip. No caller-supplied
    /// boolean determines whether a time step or release has taken effect.
    fn admission(&self, parent: B32, slot: u8, fired: u8, now: u64) -> Check<Option<u8>> {
        ensure(self.vaultable, Stop::Birth)?;
        ensure(self.steps.len() <= 8, Stop::Shape)?;
        let mut last = 0;
        let mut equip = None;
        let mut timed = 0;
        for (i, step) in self.steps.iter().enumerate() {
            let n = i as u8 + 1;
            match *step {
                Step::Time(at, _) => {
                    ensure(at > last, Stop::Shape)?;
                    last = at;
                    if now >= at {
                        timed = n;
                    }
                }
                Step::Equip | Step::ReleasedEquip => ensure(equip.replace(n).is_none(), Stop::Shape)?,
            }
        }
        ensure(equip.is_some() || self.parents.is_empty(), Stop::Shape)?;
        let former = match self.release {
            Some(Release::Folded(index)) => {
                ensure(
                    (1..=8).contains(&index)
                        && self.steps.is_empty()
                        && self.parents.is_empty()
                        && self.birth == Binding::Free,
                    Stop::Shape,
                )?;
                Some(index)
            }
            _ => equip,
        };
        ensure(fired == 0 || Some(fired) == former, Stop::Shape)?;
        let target = match self.release {
            // Only retained class history can link an old marker to a
            // schedule emptied by a previously applied class release.
            Some(Release::Folded(_)) => return Ok(None),
            Some(Release::Entire(at)) => {
                ensure(at != 0, Stop::Shape)?;
                if now >= at {
                    return Ok(None);
                }
                None
            }
            Some(Release::One(index, at)) => {
                ensure(at != 0 && index as usize <= self.steps.len(), Stop::Shape)?;
                (now >= at).then_some(index)
            }
            None => None,
        };
        let active = equip.filter(|&index| {
            matches!(self.steps[usize::from(index - 1)], Step::Equip) && timed < index && target != Some(index)
        });
        let selected = timed.max(fired);
        let effective = if Some(selected) == target {
            Binding::Free
        } else if selected == 0 {
            self.birth
        } else {
            match self.steps[usize::from(selected - 1)] {
                Step::Time(_, binding) => binding,
                Step::Equip => Binding::Identity,
                Step::ReleasedEquip => Binding::Free,
            }
        };
        let free = match effective {
            Binding::Free => true,
            Binding::Until(t) => now >= t,
            Binding::Identity => false,
        };
        let own = fired != 0 && active == Some(fired);
        ensure(free || (slot != 0 && own), Stop::Bound)?;
        if slot != 0 {
            if let Some(step) = active {
                ensure(
                    (1..=4).contains(&self.parents.len())
                        && self.parents[0] != ZERO32
                        && self.parents.windows(2).all(|p| p[0] < p[1]),
                    Stop::Shape,
                )?;
                ensure(self.parents.contains(&parent), Stop::Slot)?;
                return Ok((fired < step).then_some(step));
            }
        }
        Ok(None)
    }
}

type Class = (B32, u8);

#[derive(Clone, Default)]
struct Policy {
    classes: BTreeMap<Class, Terms>,
    slots: BTreeMap<(B32, u8), Vec<Class>>,
    grants: BTreeMap<Piece, Vec<nft_rights::Grant>>,
}

impl Policy {
    fn admit(&self, parent: Piece, child: Piece, unit: &Unit, slot: u8, fired: u8, now: u64) -> Check<Option<u8>> {
        let class = (child.work, child.class);
        let terms = self.classes.get(&class).ok_or(Stop::Birth)?;
        if let Some(grants) = self.grants.get(&child) {
            ensure(grants.len() <= 16, Stop::Shape)?;
            for g in grants {
                ensure(
                    (1..=3).contains(&g.mode)
                        && g.from > 0
                        && g.from <= now
                        && g.end > g.from
                        && g.quantity == 1
                        && (1..=unit.holder_count).contains(&g.epoch),
                    Stop::Shape,
                )?;
                ensure(now >= g.end || (g.mode != 3 && g.epoch < unit.holder_count), Stop::Granted)?;
            }
        }
        if slot != 0 {
            let accepts = self.slots.get(&(parent.work, slot)).ok_or(Stop::Slot)?;
            ensure((1..=4).contains(&accepts.len()) && accepts.contains(&class), Stop::Slot)?;
            ensure(
                accepts.iter().all(|(work, ci)| *work != ZERO32 && *ci > 0) && accepts.windows(2).all(|p| p[0] < p[1]),
                Stop::Shape,
            )?;
        }
        terms.admission(parent.work, slot, fired, now)
    }
}

/// Proposed side records never enter the validator's keyed state.
#[derive(Clone, Default, Debug, Eq, PartialEq)]
struct Extra {
    vaults: BTreeMap<Piece, Vec<u8>>,
    fired: BTreeMap<Piece, [u8; 5]>,
}

impl Extra {
    fn marker(&self, piece: Piece) -> Check<u8> {
        ensure(piece.numbered(), Stop::Shape)?;
        match self.fired.get(&piece).copied() {
            None => Ok(0),
            Some([0x17, 0x48, 0, 1, i @ 1..=8]) => Ok(i),
            Some(_) => Err(Stop::Shape),
        }
    }
    fn advance(&mut self, piece: Piece, step: u8) -> Check<()> {
        ensure(step <= 8 && step > self.marker(piece)?, Stop::Shape)?;
        self.fired.insert(piece, [0x17, 0x48, 0, 1, step]);
        Ok(())
    }
    fn load(&self, item: Piece, unit: &Unit) -> Check<Vault> {
        match self.vaults.get(&item) {
            Some(bytes) => Vault::decode(bytes, item, unit.vault_hash, 32),
            None if unit.vault_hash == ZERO32 => Ok(Vault::default()),
            None => Err(Stop::Missing),
        }
    }
    fn replace(&mut self, item: Piece, unit: &mut Unit, mut vault: Vault) -> Check<()> {
        vault.seq = vault.seq.checked_add(1).ok_or(Stop::Accounting)?;
        // The fixture must always leave one sequence increment per return.
        ensure(vault.seq.checked_add(vault.rows.len() as u64).is_some(), Stop::Accounting)?;
        if vault.rows.is_empty() {
            self.vaults.remove(&item);
            unit.vault_hash = ZERO32;
        } else {
            let (hash, b) = vault.encode(item, 32)?;
            self.vaults.insert(item, b);
            unit.vault_hash = hash;
        }
        Ok(())
    }
    fn verify_edge(&self, parent: Piece, entry: Entry, unit: &Unit) -> Check<()> {
        ensure(
            unit.status == VAULTED && unit.holder == ZERO32 && unit.flags == 0 && unit.lock_ref == parent.id(),
            Stop::Custody,
        )?;
        let nested = self.load(entry.child, unit)?;
        ensure(entry == Entry::from_unit(entry.child, unit, nested.height(), entry.slot), Stop::Stale)
    }
}

// The tests issue one numbered unit per work, without collections, lots,
// primary marks or pending receipts. Check that no other balance is consumed.
fn count(state: &mut dyn StateWrite, item: Piece, actor: B32, basis: u128, now: u64, take: bool) -> Check<()> {
    let hkey = keys::holding(&item.work, item.class, &actor);
    let okey = keys::owned(Owned::WORK, &item.work, &actor);
    let held: Holding = typed::get(&*state, &hkey).map_err(|_| Stop::Missing)?;
    let owned: Owned = typed::get(&*state, &okey).map_err(|_| Stop::Missing)?;
    ensure(
        held.open_receipts == 0
            && owned.open_receipts == 0
            && held.locked == 0
            && held.granted == 0
            && held.primary_qty == 0
            && held.unplaced_qty == 0
            && held.lots_out == 0
            && held.patron_checkpoint == 0
            && held.lots.is_empty(),
        Stop::Accounting,
    )?;
    ensure(held.quantity == u64::from(take) && owned.quantity == u128::from(take), Stop::Accounting)?;
    if take {
        ensure(held.avg_basis == basis, Stop::Accounting)?;
        state.delete(&hkey).map_err(|_| Stop::Accounting)?;
        state.delete(&okey).map_err(|_| Stop::Accounting)?;
    } else {
        let holding =
            Holding { quantity: 1, avg_acquired_ms: now, last_update_ms: now, avg_basis: basis, ..Default::default() };
        let owned = Owned { quantity: 1, avg_acquired_ms: now, last_update_ms: now, ..Default::default() };
        typed::put(state, &hkey, &holding).map_err(|_| Stop::Accounting)?;
        typed::put(state, &okey, &owned).map_err(|_| Stop::Accounting)?;
    }
    Ok(())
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
    fn parse(self, parent: Piece) -> Check<Action> {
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
        nft_rights::parse(code, &Value::Struct(fields)).map_err(|_| Stop::Shape)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Call {
    actor: B32,
    parent: Piece,
    action: Movement,
}

#[derive(Clone, Copy)]
struct Original {
    call: Call,
    parent: Record,
    child: Record,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Admission {
    FrozenOnly,
    TrackVersions,
}

struct Scene {
    admission: Admission,
    state: State,
    extra: Extra,
    policy: Policy,
    currency: B32,
}

impl Scene {
    fn prepare(&self, actor: B32, parent: Piece, action: Movement) -> Check<Original> {
        let child = match action {
            Movement::Equip(id, _) | Movement::Deposit(id) | Movement::Withdraw(id) => id,
            Movement::Remove(slot) => {
                let vault = self.extra.load(parent, &parent.load(&self.state)?)?;
                vault.rows.iter().find(|e| e.slot == slot && slot != 0).ok_or(Stop::Missing)?.child
            }
        };
        Ok(Original {
            call: Call { actor, parent, action },
            parent: Record::capture(&self.state, parent)?,
            child: Record::capture(&self.state, child)?,
        })
    }

    fn operate(&mut self, actor: B32, parent: Piece, action: Movement, now: u64) -> Check<Option<u8>> {
        let original = self.prepare(actor, parent, action)?;
        self.apply(original.call, &original, now, false)
    }

    /// Build a single diff. An interruption discards every staged write,
    /// including the proposed bytes and the per-unit step.
    fn apply(&mut self, request: Call, original: &Original, now: u64, interrupt: bool) -> Check<Option<u8>> {
        ensure(request == original.call, Stop::Stale)?;
        let who = request.actor;
        let Action::Vault { parent, child, slot, quantity: 1, deposit } = request.action.parse(request.parent)? else {
            return Err(Stop::Shape);
        };
        let parent = Piece::from(parent);
        ensure(who != ZERO32 && word_address(&who).is_some(), Stop::Custody)?;
        original.parent.verify(&self.state, parent)?;
        let mut p = parent.load(&self.state)?;
        ensure(
            p.holder == who && p.status == Unit::HELD && p.flags & Unit::LOCKS == 0 && p.lock_ref == ZERO32,
            Stop::Custody,
        )?;
        let mut vault = self.extra.load(parent, &p)?;
        let named = child.map(Piece::from);
        let index = vault.rows.iter().position(|e| named.map_or(e.slot == slot, |id| e.child == id));
        let child = if deposit {
            ensure(index.is_none() && vault.rows.len() < 32, Stop::Full)?;
            ensure(slot == 0 || !vault.rows.iter().any(|e| e.slot == slot), Stop::Slot)?;
            named.ok_or(Stop::Shape)?
        } else {
            vault.rows[index.ok_or(Stop::Missing)?].child
        };
        ensure(child.numbered() && child != parent, Stop::Shape)?;
        original.child.verify(&self.state, child)?;
        let mut u = child.load(&self.state)?;
        let mut class = child.edition(&self.state)?;
        let mut next = self.extra.clone();
        let mut fired = None;
        let mut event_slot = slot;
        if deposit {
            let pw = parent.artwork(&self.state)?;
            let work = child.artwork(&self.state)?;
            ensure(pw.status == Work::OPEN && work.status == Work::OPEN, Stop::Unready)?;
            ensure(pw.birth_currency == self.currency && work.birth_currency == self.currency, Stop::Retirement)?;
            self.eligible(&work)?;
            ensure(
                parent.edition(&self.state)?.numbering == numbering::AT_MINT && class.numbering == numbering::AT_MINT,
                Stop::Shape,
            )?;
            let birth = self.policy.classes.get(&(child.work, child.class)).ok_or(Stop::Birth)?;
            ensure(
                usize::from(class.schedule_steps) == birth.steps.len()
                    && class.binding_arg == 0
                    && class.binding_ref == ZERO32
                    && matches!(
                        (class.binding, birth.birth),
                        (binding::FREE, Binding::Free) | (binding::IDENTITY, Binding::Identity)
                    ),
                Stop::Birth,
            )?;
            ensure(p.flags & Unit::UNPLACED == 0 && p.seed_state != 1 && u.seed_state != 1, Stop::Unready)?;
            ensure(u.status == Unit::HELD && u.flags == 0 && u.holder == who && u.lock_ref == ZERO32, Stop::Custody)?;
            // Do not consume the nonce needed for withdrawal.
            ensure(u.nonce.checked_add(2).is_some(), Stop::Accounting)?;
            let depth = self.extra.load(child, &u)?.height();
            ensure(depth < MAX_DEPTH, Stop::Depth)?;
            let old = next.marker(child)?;
            fired = self.policy.admit(parent, child, &u, slot, old, now)?;
            if let Some(step) = fired {
                next.advance(child, step)?;
            }
            vault.rows.push(Entry::from_unit(child, &u, depth, slot));
            vault.rows.sort_by_key(|e| e.child);
            class.excluded_qty = class.excluded_qty.checked_add(1).ok_or(Stop::Accounting)?;
            ensure(class.excluded_qty <= class.minted, Stop::Accounting)?;
            let age = now.checked_sub(u.acquired_ms).ok_or(Stop::Accounting)?;
            u.total_held_ms = u.total_held_ms.checked_add(age).ok_or(Stop::Accounting)?;
            u.longest_tenure_ms = u.longest_tenure_ms.max(age);
            u.acquired_ms = 0;
            u.holder = ZERO32;
            u.status = VAULTED;
            u.lock_ref = parent.id();
        } else {
            // The slot owner can remove the item even after the work retires
            // or the class rules change. The current owner is the only recipient.
            let old = vault.rows.remove(index.ok_or(Stop::Missing)?);
            self.extra.verify_edge(parent, old, &u)?;
            event_slot = old.slot;
            class.excluded_qty = class.excluded_qty.checked_sub(1).ok_or(Stop::Accounting)?;
            u.holder = p.holder;
            u.status = Unit::HELD;
            u.lock_ref = ZERO32;
            u.acquired_ms = now;
            u.holder_count = u.holder_count.saturating_add(1);
            u.transfer_count = u.transfer_count.saturating_add(1);
        }
        u.nonce = u.nonce.checked_add(1).ok_or(Stop::Accounting)?;
        next.replace(parent, &mut p, vault)?;
        let event = if deposit { 58 } else { 59 };
        let fields = (2u64 << 56) | (u64::from(child.class) << 8) | u64::from(event_slot);
        p.history_root = event_root(&p.history_root, event, now, &CAUSE, &who, &child.id(), fields, 1);
        u.history_root = event_root(&u.history_root, event, now, &CAUSE, &who, &parent.id(), fields, 1);
        if let Some(step) = fired {
            u.history_root = event_root(
                &u.history_root,
                63,
                now,
                &CAUSE,
                &who,
                &ZERO32,
                class_quantity(child.class, step.into()),
                0,
            );
        }
        let mut staged = Overlay::new(&self.state);
        count(&mut staged, child, who, u.basis, now, deposit)?;
        typed::put(&mut staged, &keys::nft_class(&child.work, child.class), &class).map_err(|_| Stop::Accounting)?;
        child.save(&mut staged, &u)?;
        parent.save(&mut staged, &p)?;
        ensure(!interrupt, Stop::Interrupted)?;
        let diff = staged.into_diff();
        self.state.apply(&diff).map_err(|_| Stop::Accounting)?;
        self.extra = next;
        Ok(fired)
    }
}

// Observed field changes only. The authorization of a specific content
// or state change belongs to its actual producer.
enum Edit {
    State(u8),
    Content(B32),
}

impl Scene {
    /// The path is an explicit witness ordered from the edited unit to the
    /// held root. Each adjacent pair must match in both directions.
    fn update(&mut self, path: &[Record], edit: Edit, interrupt: bool) -> Check<()> {
        ensure((2..=usize::from(MAX_DEPTH) + 1).contains(&path.len()), Stop::Depth)?;
        let mut seen = BTreeSet::new();
        for pin in path {
            ensure(seen.insert(pin.item), Stop::Shape)?;
            pin.verify(&self.state, pin.item)?;
            let work = pin.item.artwork(&self.state)?;
            ensure(work.status == Work::OPEN && work.birth_currency == self.currency, Stop::Retirement)?;
        }
        let leaf = path[0].item;
        let work = leaf.artwork(&self.state)?;
        self.eligible(&work)?;
        ensure(self.admission == Admission::TrackVersions && work.mutability != mutability::FROZEN, Stop::Unready)?;
        let mut revised = leaf.load(&self.state)?;
        match edit {
            Edit::State(index) => {
                ensure(index != revised.state_index, Stop::Stale)?;
                revised.state_index = index;
            }
            Edit::Content(manifest) => {
                ensure(
                    manifest != ZERO32 && manifest != revised.unit_manifest && revised.seed_state == 0,
                    Stop::Shape,
                )?;
                revised.content_version = revised.content_version.checked_add(1).ok_or(Stop::Accounting)?;
                revised.unit_manifest = manifest;
            }
        }
        let mut next = self.extra.clone();
        let mut staged = Overlay::new(&self.state);
        leaf.save(&mut staged, &revised)?;
        for pair in path.windows(2) {
            let child = pair[0].item;
            let parent = pair[1].item;
            let mut p = parent.load(&self.state)?;
            ensure(p.flags & Unit::LOCKS == 0, Stop::Custody)?;
            let mut vault = self.extra.load(parent, &p)?;
            let row = vault.rows.iter_mut().find(|e| e.child == child).ok_or(Stop::Missing)?;
            self.extra.verify_edge(parent, *row, &child.load(&self.state)?)?;
            *row = Entry::from_unit(child, &revised, next.load(child, &revised)?.height(), row.slot);
            next.replace(parent, &mut p, vault)?;
            parent.save(&mut staged, &p)?;
            revised = p;
        }
        ensure(
            revised.status == Unit::HELD
                && revised.lock_ref == ZERO32
                && revised.holder != ZERO32
                && word_address(&revised.holder).is_some(),
            Stop::Custody,
        )?;
        ensure(!interrupt, Stop::Interrupted)?;
        let diff = staged.into_diff();
        self.state.apply(&diff).map_err(|_| Stop::Accounting)?;
        self.extra = next;
        Ok(())
    }
}

const fn piece(work: u8) -> Piece {
    Piece { work: [work; 32], class: 1, serial: 1 }
}
const TOP: Piece = piece(1);
const MID: Piece = piece(2);
const LEAF: Piece = piece(3);
const OTHER: Piece = piece(4);

fn wallet(n: u8) -> B32 {
    address_word(&[n; 20])
}

impl Scene {
    fn example() -> Self {
        let mut state = State::new();
        let mut policy = Policy::default();
        for item in [TOP, MID, LEAF, OTHER] {
            let w = Work {
                status: Work::OPEN,
                birth_currency: CURRENCY,
                class_count: 1,
                mutability: mutability::PROPOSE,
                content_version: 1,
                manifest_hash: [71; 32],
                state_root: [72; 32],
                ..Default::default()
            };
            typed::put(&mut state, &keys::work(&item.work), &w).unwrap();
            let c = NftClass { numbering: numbering::AT_MINT, binding: binding::FREE, minted: 1, ..Default::default() };
            typed::put(&mut state, &keys::nft_class(&item.work, item.class), &c).unwrap();
            let u = Unit {
                status: Unit::HELD,
                holder: wallet(1),
                nonce: 7,
                holder_count: 3,
                transfer_count: 2,
                acquired_ms: 10,
                basis: 119,
                state_index: 1,
                content_version: 3,
                unit_manifest: [73; 32],
                ..Default::default()
            };
            item.save(&mut state, &u).unwrap();
            count(&mut state, item, wallet(1), u.basis, 10, false).unwrap();
            policy.classes.insert((item.work, item.class), Terms::free());
            policy.slots.insert((item.work, 7), vec![(MID.work, MID.class), (LEAF.work, LEAF.class)]);
        }
        Self { state, policy, extra: Extra::default(), currency: CURRENCY, admission: Admission::TrackVersions }
    }

    fn unit(&self, id: Piece) -> Unit {
        id.load(&self.state).unwrap()
    }

    fn set(&mut self, id: Piece, f: impl FnOnce(&mut Unit)) {
        let mut unit = self.unit(id);
        f(&mut unit);
        id.save(&mut self.state, &unit).unwrap();
    }

    fn terms(&mut self, id: Piece, t: Terms) {
        let mut c = id.edition(&self.state).unwrap();
        c.schedule_steps = t.steps.len().try_into().unwrap();
        typed::put(&mut self.state, &keys::nft_class(&id.work, id.class), &c).unwrap();
        self.policy.classes.insert((id.work, id.class), t);
    }

    fn pins(&self, ids: &[Piece]) -> Vec<Record> {
        ids.iter().map(|id| Record::capture(&self.state, *id).unwrap()).collect()
    }

    fn balance(&self, id: Piece, wallet: B32, expected: u64, excluded: u64) {
        let holding: Holding = typed::get(&self.state, &keys::holding(&id.work, id.class, &wallet)).unwrap();
        let owned: Owned = typed::get(&self.state, &keys::owned(Owned::WORK, &id.work, &wallet)).unwrap();
        assert_eq!(holding.quantity, expected);
        assert_eq!(owned.quantity, u128::from(expected));
        assert_eq!(id.edition(&self.state).unwrap().excluded_qty, excluded);
        if expected != 0 {
            assert_eq!(holding.avg_basis, self.unit(id).basis);
        }
    }

    // Fixture for the state after a transfer. It performs no purchase.
    fn new_owner(&mut self, id: Piece, buyer: B32) {
        let u = self.unit(id);
        assert_eq!((u.status, u.flags, u.lock_ref), (Unit::HELD, 0, ZERO32));
        count(&mut self.state, id, u.holder, u.basis, 50, true).unwrap();
        count(&mut self.state, id, buyer, u.basis, 50, false).unwrap();
        self.set(id, |unit| {
            unit.holder = buyer;
            unit.holder_count += 1;
            unit.transfer_count += 1;
            unit.nonce += 1;
            unit.acquired_ms = 50;
        });
    }
}

use Movement::{Deposit, Equip, Remove, Withdraw};

fn timed_terms(steps: Vec<Step>, release: Option<Release>) -> Terms {
    Terms { steps, parents: vec![MID.work], release, ..Terms::free() }
}

#[test]
fn release_and_time_are_inclusive_for_new_and_returning_units() {
    for terms in [
        timed_terms(vec![Step::Equip], Some(Release::One(1, 72))),
        timed_terms(vec![Step::Equip], Some(Release::Entire(72))),
        timed_terms(vec![Step::Equip, Step::Time(72, Binding::Free)], None),
        timed_terms(vec![Step::Time(50, Binding::Free), Step::Equip, Step::Time(72, Binding::Free)], None),
    ] {
        for prior in [false, true] {
            for now in [71, 72, 73] {
                let mut s = Scene::example();
                s.terms(LEAF, terms.clone());
                let original = terms.steps.iter().position(|step| matches!(step, Step::Equip)).unwrap() as u8 + 1;
                let who = wallet(1);
                if prior {
                    assert_eq!(s.operate(who, MID, Equip(LEAF, 7), 20), Ok(Some(original)));
                    assert_eq!(s.operate(who, MID, Remove(7), 25), Ok(None));
                    assert_eq!(s.operate(who, MID, Equip(LEAF, 7), 30), Ok(None));
                    assert_eq!(s.operate(who, MID, Withdraw(LEAF), 40), Ok(None));
                }
                let fired_before = s.extra.fired.clone();
                let test = s.operate(who, TOP, Equip(LEAF, 7), now);
                if now < 72 {
                    assert_eq!(test, Err(Stop::Slot));
                    assert_eq!(
                        s.operate(who, TOP, Deposit(LEAF), now),
                        if prior { Err(Stop::Bound) } else { Ok(None) }
                    );
                } else {
                    assert_eq!(test, Ok(None));
                    assert_eq!(s.operate(who, TOP, Remove(7), now), Ok(None));
                    assert_eq!(s.operate(who, TOP, Equip(LEAF, 6), now), Err(Stop::Slot));
                    s.policy.slots.insert((TOP.work, 7), vec![(OTHER.work, 1)]);
                    assert_eq!(s.operate(who, TOP, Equip(LEAF, 7), now), Err(Stop::Slot));
                    assert_eq!(s.operate(who, TOP, Deposit(LEAF), now), Ok(None));
                }
                assert_eq!(s.extra.fired, fired_before);
            }
        }
    }
}

#[test]
fn a_different_binding_is_still_enforced() {
    let t = timed_terms(
        vec![
            Step::Time(20, Binding::Free),
            Step::Equip,
            Step::Time(40, Binding::Identity),
            Step::Time(60, Binding::Until(80)),
        ],
        Some(Release::One(2, 30)),
    );
    for step in [0, 2] {
        assert_eq!(t.admission(TOP.work, 7, step, 29), Err(Stop::Slot));
        for at in [30, 39] {
            assert_eq!(t.admission(TOP.work, 7, step, at), Ok(None));
        }
        for at in [40, 59, 60, 79] {
            assert_eq!(t.admission(TOP.work, 7, step, at), Err(Stop::Bound));
        }
        assert_eq!(t.admission(TOP.work, 7, step, 80), Ok(None));
    }
    let on_other = Terms { release: Some(Release::One(1, 25)), ..t.clone() };
    assert_eq!(on_other.admission(TOP.work, 7, 0, 35), Err(Stop::Slot));
    assert_eq!(on_other.admission(MID.work, 7, 0, 35), Ok(Some(2)));
    assert_eq!(on_other.admission(TOP.work, 7, 0, 40), Err(Stop::Bound));
    let birth = Terms { birth: Binding::Identity, ..Terms::free() };
    assert_eq!(birth.admission(MID.work, 7, 0, 35), Err(Stop::Bound));
    for invalid in [
        timed_terms(vec![Step::Equip, Step::Equip], None),
        timed_terms(vec![Step::Time(40, Binding::Free), Step::Time(30, Binding::Free)], None),
        timed_terms(vec![Step::Equip], Some(Release::One(2, 10))),
        Terms { parents: vec![TOP.work, TOP.work], ..t.clone() },
    ] {
        assert_eq!(invalid.admission(TOP.work, 7, 0, 22), Err(Stop::Shape));
    }
    assert_eq!(t.admission(TOP.work, 7, 1, 29), Err(Stop::Shape));
}

#[test]
fn withdrawal_and_removal_return_to_the_current_owner_even_after_retirement() {
    let mut final_child = None;
    for exit in [Withdraw(LEAF), Remove(7)] {
        let mut s = Scene::example();
        let (seller, buyer) = (wallet(1), wallet(2));
        s.terms(LEAF, timed_terms(vec![Step::Equip], None));
        assert_eq!(s.operate(seller, MID, Equip(LEAF, 7), 20), Ok(Some(1)));
        let sale = s.prepare(seller, MID, exit).unwrap();
        let loaded = s.unit(MID).vault_hash;
        let inside = s.unit(LEAF);
        assert_eq!((inside.status, inside.holder, inside.lock_ref, inside.nonce), (VAULTED, ZERO32, MID.id(), 8));
        assert_eq!(inside.total_held_ms, 10);
        s.balance(LEAF, seller, 0, 1);
        s.set(MID, |u| u.flags = market::LOCKED);
        assert_eq!(s.operate(seller, MID, exit, 32), Err(Stop::Custody));
        s.set(MID, |u| u.flags = 0);
        s.new_owner(MID, buyer);
        assert_eq!(s.unit(MID).vault_hash, loaded);
        s.balance(MID, seller, 0, 0);
        s.balance(MID, buyer, 1, 0);
        assert_eq!(s.apply(sale.call, &sale, 52, false), Err(Stop::Stale));
        for attempted in [seller, wallet(3), [8; 32], ZERO32] {
            assert_eq!(s.operate(attempted, MID, exit, 52), Err(Stop::Custody));
        }
        assert_eq!(s.operate(buyer, MID, Remove(5), 52), Err(Stop::Missing));
        s.currency = [99; 32];
        s.policy = Policy::default();
        let request = s.prepare(buyer, MID, exit).unwrap();
        assert_eq!(s.apply(request.call, &request, 60, false), Ok(None));
        let u = s.unit(LEAF);
        assert_eq!((u.status, u.holder, u.lock_ref, u.acquired_ms), (Unit::HELD, buyer, ZERO32, 60));
        assert_eq!((u.nonce, u.holder_count, u.transfer_count, u.basis), (9, 4, 3, 119));
        assert_eq!(s.extra.marker(LEAF), Ok(1));
        assert_eq!(s.unit(MID).vault_hash, ZERO32);
        assert!(s.extra.vaults.is_empty());
        s.balance(LEAF, seller, 0, 0);
        s.balance(LEAF, buyer, 1, 0);
        assert_eq!(s.apply(request.call, &request, 61, false), Err(Stop::Stale));
        assert_eq!(s.operate(buyer, MID, exit, 61), Err(Stop::Missing));
        assert_eq!(s.operate(buyer, MID, Equip(LEAF, 7), 61), Err(Stop::Retirement));
        let record = Record::capture(&s.state, LEAF).unwrap();
        if let Some(previous) = final_child {
            assert_eq!(previous, record);
        }
        final_child = Some(record);
    }
}

#[test]
fn an_expired_artist_rule_never_waives_custody_or_occupancy() {
    let mut s = Scene::example();
    let who = wallet(1);
    let try_equip = |s: &mut Scene| s.operate(who, TOP, Equip(LEAF, 7), 73);
    let terms = timed_terms(vec![Step::Equip], Some(Release::Entire(72)));
    s.terms(LEAF, Terms { vaultable: false, ..terms.clone() });
    assert_eq!(try_equip(&mut s), Err(Stop::Birth));
    s.terms(LEAF, terms);
    let saved = s.policy.slots[&(TOP.work, 7)].clone();
    s.policy.slots.insert((TOP.work, 7), vec![(LEAF.work, LEAF.class); 2]);
    assert_eq!(try_equip(&mut s), Err(Stop::Shape));
    s.policy.slots.insert((TOP.work, 7), saved);
    s.set(LEAF, |u| u.holder = wallet(2));
    assert_eq!(try_equip(&mut s), Err(Stop::Custody));
    s.set(LEAF, |u| u.holder = who);
    for mask in [Unit::PRIMARY_PENDING, Unit::UNPLACED, market::LOCKED, 1 << 15] {
        s.set(LEAF, |u| u.flags = mask);
        assert_eq!(try_equip(&mut s), Err(Stop::Custody));
    }
    s.set(LEAF, |u| u.flags = 0);
    for item in [LEAF, TOP] {
        s.set(item, |u| u.seed_state = 1);
        assert_eq!(try_equip(&mut s), Err(Stop::Unready));
        s.set(item, |u| u.seed_state = 0);
    }
    let grant = nft_rights::Grant {
        right: 1,
        usage: 0,
        mode: 1,
        may_end: 1,
        grantee: wallet(2),
        from: 50,
        end: 74,
        epoch: 3,
        quantity: 1,
    };
    s.policy.grants.insert(LEAF, vec![grant]);
    assert_eq!(try_equip(&mut s), Err(Stop::Granted));
    s.operate(who, TOP, Equip(MID, 7), 73).unwrap();
    assert_eq!(s.operate(who, TOP, Equip(LEAF, 7), 74), Err(Stop::Slot));
    s.operate(who, TOP, Remove(7), 74).unwrap();
    assert_eq!(s.operate(who, TOP, Equip(LEAF, 7), 74), Ok(None));
    assert!(s.extra.fired.is_empty());
    assert_eq!(s.operate(who, TOP, Deposit(TOP), 75), Err(Stop::Shape));
    assert_eq!(s.operate(who, TOP, Equip(MID, 0), 75), Err(Stop::Shape));
    assert_eq!(s.operate(who, TOP, Deposit(Piece { serial: 0, ..MID }), 75), Err(Stop::Shape));
}

#[test]
fn interrupted_writes_do_not_change_either_holding_or_the_step() {
    let mut s = Scene::example();
    s.terms(LEAF, timed_terms(vec![Step::Equip], None));
    let ids = [MID, LEAF];
    for (action, excluded) in [(Equip(LEAF, 7), 0), (Withdraw(LEAF), 1)] {
        let original = s.prepare(wallet(1), MID, action).unwrap();
        let before = s.pins(&ids);
        let extra = s.extra.clone();
        let roots = ids.map(|id| s.unit(id).history_root);
        assert_eq!(s.apply(original.call, &original, 30, true), Err(Stop::Interrupted));
        assert_eq!(s.pins(&ids), before);
        assert_eq!(s.extra, extra);
        assert_eq!(ids.map(|id| s.unit(id).history_root), roots);
        s.balance(LEAF, wallet(1), 1 - excluded, excluded);
        for changed in [
            Call { actor: wallet(2), ..original.call },
            Call { action: Deposit(OTHER), ..original.call },
            Call { parent: TOP, ..original.call },
        ] {
            assert_eq!(s.apply(changed, &original, 30, false), Err(Stop::Stale));
        }
        assert_eq!(s.apply(original.call, &original, 30, false), Ok((excluded == 0).then_some(1)));
    }
}

fn nested() -> Scene {
    let mut s = Scene::example();
    s.operate(wallet(1), MID, Equip(LEAF, 7), 20).unwrap();
    s.operate(wallet(1), TOP, Deposit(MID), 30).unwrap();
    s
}

#[test]
fn a_nested_item_requires_each_parent_and_updates_both_commitments() {
    let mut s = nested();
    let path = [LEAF, MID, TOP];
    let first = s.pins(&path);
    let old = s.extra.clone();
    assert_eq!(s.extra.load(TOP, &s.unit(TOP)).unwrap().height(), 2);
    assert_eq!(s.extra.load(MID, &s.unit(MID)).unwrap().height(), 1);
    assert_eq!(s.operate(wallet(1), OTHER, Deposit(TOP), 31), Err(Stop::Depth));
    assert_eq!(s.operate(wallet(1), MID, Remove(7), 31), Err(Stop::Custody));
    assert_eq!(s.operate(wallet(1), TOP, Remove(7), 31), Err(Stop::Missing));
    assert_eq!(s.update(&first[..2], Edit::State(2), false), Err(Stop::Custody));
    assert_eq!(s.update(&[first[0], first[2]], Edit::State(2), false), Err(Stop::Missing));
    assert_eq!(s.update(&[first[0], first[1], first[1]], Edit::State(2), false), Err(Stop::Shape));
    assert_eq!(s.update(&first, Edit::State(2), true), Err(Stop::Interrupted));
    s.set(TOP, |u| u.flags = market::LOCKED);
    assert_eq!(s.update(&first, Edit::State(2), false), Err(Stop::Custody));
    assert_eq!(s.update(&first, Edit::Content([33; 32]), false), Err(Stop::Custody));
    s.set(TOP, |u| u.flags = 0);
    assert_eq!(s.pins(&path), first);
    assert_eq!(s.extra, old);
    for edit in [Edit::State(2), Edit::Content([33; 32])] {
        let before = s.pins(&path);
        let bytes = s.extra.clone();
        s.update(&before, edit, false).unwrap();
        let after = s.pins(&path);
        for (pin, current) in before.iter().zip(after) {
            assert_eq!((pin.work, pin.nonce, pin.holder), (current.work, current.nonce, current.holder));
            assert_ne!(pin.unit, current.unit);
            assert_eq!(pin.verify(&s.state, current.item), Err(Stop::Stale));
        }
        for parent in [MID, TOP] {
            assert_ne!(s.extra.vaults[&parent], bytes.vaults[&parent]);
            let v = s.extra.load(parent, &s.unit(parent)).unwrap();
            s.extra.verify_edge(parent, v.rows[0], &s.unit(v.rows[0].child)).unwrap();
        }
    }
    assert_eq!(s.update(&first, Edit::State(4), false), Err(Stop::Stale));
    assert_eq!((s.unit(LEAF).state_index, s.unit(LEAF).content_version), (2, 4));
    let inner = s.unit(MID).vault_hash;
    s.new_owner(TOP, wallet(2));
    assert_eq!(s.operate(wallet(1), TOP, Withdraw(MID), 60), Err(Stop::Custody));
    s.operate(wallet(2), TOP, Withdraw(MID), 60).unwrap();
    assert_eq!(s.unit(MID).vault_hash, inner);
    assert_eq!(s.unit(LEAF).lock_ref, MID.id());
    assert_eq!(s.operate(wallet(1), MID, Remove(7), 61), Err(Stop::Custody));
    s.operate(wallet(2), MID, Remove(7), 61).unwrap();
    for item in path {
        assert_eq!(s.unit(item).holder, wallet(2));
        s.balance(item, wallet(2), 1, 0);
        s.balance(item, wallet(1), 0, 0);
    }
    assert!(s.extra.vaults.is_empty());
}

#[test]
fn comparing_only_the_parent_would_miss_a_change_to_child_work() {
    for field in 0..5 {
        let mut s = nested();
        let path = [LEAF, MID, TOP];
        let original = s.pins(&path);
        let row = s.extra.load(MID, &s.unit(MID)).unwrap().rows[0];
        if field < 3 {
            let mut work = LEAF.artwork(&s.state).unwrap();
            match field {
                0 => work.content_version += 1,
                1 => work.manifest_hash = [22; 32],
                _ => work.state_root = [23; 32],
            }
            typed::put(&mut s.state, &keys::work(&LEAF.work), &work).unwrap();
        } else if field == 3 {
            s.set(LEAF, |u| u.unit_manifest = [44; 32]);
        } else {
            s.set(LEAF, |u| u.nonce += 1);
        }
        let current = s.pins(&path);
        assert_eq!(original[1..], current[1..]);
        assert_eq!(row, Entry::from_unit(LEAF, &s.unit(LEAF), 0, 7));
        assert_eq!(original[0].work != current[0].work, field < 3);
        assert_eq!(original[0].unit != current[0].unit, field < 4);
        assert_eq!(s.update(&original, Edit::State(3), false), Err(Stop::Stale));
    }
}

#[test]
fn a_broken_child_link_cannot_create_an_exit() {
    for field in 0..8 {
        let mut s = nested();
        s.operate(wallet(1), TOP, Withdraw(MID), 40).unwrap();
        match field {
            0 => s.set(LEAF, |u| u.lock_ref = TOP.id()),
            1 => s.set(LEAF, |u| u.vault_hash = [5; 32]),
            2 => s.set(LEAF, |u| u.content_version += 1),
            3 => s.set(LEAF, |u| u.state_index += 1),
            4 => s.set(LEAF, |u| u.holder = wallet(3)),
            5 => s.set(LEAF, |u| u.status = Unit::BURNED),
            6 => s.set(LEAF, |u| u.flags = market::LOCKED),
            _ => {
                s.extra.vaults.remove(&MID);
            }
        }
        let before = s.pins(&[MID, LEAF]);
        let stored = s.extra.clone();
        for action in [Withdraw(LEAF), Remove(7)] {
            assert!(s.operate(wallet(1), MID, action, 41).is_err());
        }
        assert_eq!(before, s.pins(&[MID, LEAF]));
        assert_eq!(stored, s.extra);
        s.balance(LEAF, wallet(1), 0, 1);
    }
}

fn numbered(n: usize) -> Vault {
    let rows = (1..=n)
        .map(|serial| Entry {
            child: Piece { serial: serial as u64, ..LEAF },
            nested: ZERO32,
            height: 0,
            slot: if serial == 1 { 7 } else { 0 },
            state: 3,
            version: 0x1020_3040,
        })
        .collect();
    Vault { seq: 1, rows }
}

#[test]
fn canonical_bytes_are_exact_and_sequence_is_outside_the_hash() {
    for n in [1, 2, 32, 36] {
        let v = numbered(n);
        let (root, value) = v.encode(TOP, 36).unwrap();
        assert_eq!(value.len(), 17 + 113 * n);
        // Independently lay out the ABI words and the CE list, including
        // its own u32 count. The record header and sequence stay outside.
        let mut abi = keccak256(b"6529.NftVault.v1").to_vec();
        abi.extend(TOP.id());
        for word in [n, 128, 4 + 113 * n] {
            abi.extend([0u8; 24]);
            abi.extend((word as u64).to_be_bytes());
        }
        abi.extend((n as u32).to_be_bytes());
        abi.extend(&value[17..]);
        abi.resize(abi.len().next_multiple_of(32), 0);
        assert_eq!(root, keccak256(&abi));
        assert_eq!(Vault::decode(&value, TOP, root, 36), Ok(v.clone()));
        assert_eq!(Vault::decode(&value, TOP, root, 32).is_ok(), n <= 32);
        assert_eq!(&value[17 + 108..17 + 113], &[3, 0x10, 0x20, 0x30, 0x40]);
        assert_eq!(&value[13..17], &(n as u32).to_be_bytes());
        assert_eq!(value[4], 1);
        let mut later = v.clone();
        later.seq += 1;
        assert_eq!(later.encode(TOP, 36).unwrap().0, root);
        let mut changed = v.clone();
        changed.rows[0].slot = 8;
        assert_ne!(changed.encode(TOP, 36).unwrap().0, root);
        let mut earlier = value[..17].to_vec();
        for row in value[17..].chunks_exact(WIDTH) {
            earlier.extend(&row[..108]);
        }
        assert!(Vault::decode(&earlier, TOP, digest(TOP, n, &earlier[13..]), 36).is_err());
        for end in 0..value.len() {
            assert!(Vault::decode(&value[..end], TOP, root, 36).is_err());
        }
        assert!(Vault::decode(&value, MID, root, 36).is_err());
        let mut trailing = value;
        trailing.push(0);
        assert!(Vault::decode(&trailing, TOP, root, 36).is_err());
    }
    assert_eq!(numbered(36).encode(TOP, 36).unwrap().1.len(), 4085);
    assert_eq!(numbered(37).encode(TOP, 37), Err(Stop::Full));
    assert_eq!(numbered(33).encode(TOP, 32), Err(Stop::Full));
}

#[test]
fn a_matching_digest_cannot_make_malformed_entries_valid() {
    let v = numbered(2);
    let (root, bytes) = v.encode(TOP, 32).unwrap();
    for i in 13..bytes.len() {
        let mut bad = bytes.clone();
        bad[i] ^= 1;
        assert!(Vault::decode(&bad, TOP, root, 32).is_err());
    }
    let reject = |b: &[u8]| assert!(Vault::decode(b, TOP, digest(TOP, 2, &b[13..]), 32).is_err());
    for (i, x) in [
        (0, 0),
        (1, 0),
        (3, 2),
        (4, 2),
        (12, 0),
        (16, 3),
        (17, 1),
        (17, 3),
        (17 + 33, 0),
        (17 + 41, 0),
        (17 + 57, 0),
        (17 + 57, 2),
        (17 + 73, 1),
        (17 + 74, 9),
        (17 + 106, 1),
        (17 + 106, 2),
        (17 + WIDTH + 107, 7),
    ] {
        let mut bad = bytes.clone();
        bad[i] = x;
        reject(&bad);
    }
    let mut zero = bytes.clone();
    zero[18..50].fill(0);
    reject(&zero);
    let mut duplicate = bytes.clone();
    duplicate.copy_within(17..17 + WIDTH, 17 + WIDTH);
    duplicate[17 + WIDTH + 107] = 0;
    reject(&duplicate);
    let mut reversed = bytes.clone();
    reversed[17..17 + WIDTH].copy_from_slice(&bytes[17 + WIDTH..]);
    reversed[17 + WIDTH..].copy_from_slice(&bytes[17..17 + WIDTH]);
    reject(&reversed);
    let mut self_link = v;
    self_link.rows[0].child = TOP;
    assert_eq!(self_link.encode(TOP, 32), Err(Stop::Shape));
}

#[test]
fn the_same_contents_have_the_same_commitment_in_either_order() {
    let mut values = Vec::new();
    for children in [[LEAF, OTHER], [OTHER, LEAF]] {
        let mut s = Scene::example();
        for child in children {
            s.operate(wallet(1), TOP, Deposit(child), 20).unwrap();
        }
        values.push((s.unit(TOP).vault_hash, s.extra.vaults[&TOP].clone()));
        for (sequence, child) in (2..).zip(children) {
            let v = s.extra.load(TOP, &s.unit(TOP)).unwrap();
            assert_eq!(v.seq, sequence);
            s.operate(wallet(1), TOP, Withdraw(child), 30).unwrap();
        }
        assert_eq!(s.unit(TOP).vault_hash, ZERO32);
        assert!(s.extra.vaults.is_empty());
    }
    assert_eq!(values[0], values[1]);
}

#[test]
fn folding_a_whole_class_release_preserves_the_unit_marker() {
    let mut s = Scene::example();
    s.terms(LEAF, timed_terms(vec![Step::Equip], Some(Release::Entire(72))));
    assert_eq!(s.operate(wallet(1), MID, Equip(LEAF, 7), 71), Ok(Some(1)));
    assert_eq!(s.operate(wallet(1), MID, Remove(7), 72), Ok(None));
    s.terms(LEAF, Terms { release: Some(Release::Folded(1)), ..Terms::free() });
    assert_eq!(s.operate(wallet(1), TOP, Equip(LEAF, 7), 73), Ok(None));
    assert_eq!(s.extra.marker(LEAF), Ok(1));
    assert_eq!(s.operate(wallet(1), TOP, Remove(7), 74), Ok(None));
    s.terms(LEAF, Terms::free());
    assert_eq!(s.operate(wallet(1), TOP, Equip(LEAF, 7), 75), Err(Stop::Shape));
}

#[test]
fn frozen_only_and_tracked_children_are_distinct_cases() {
    let mut s = Scene::example();
    s.admission = Admission::FrozenOnly;
    for action in [Deposit(LEAF), Equip(LEAF, 7)] {
        assert_eq!(s.operate(wallet(1), TOP, action, 20), Err(Stop::Unready));
    }
    let mut work = LEAF.artwork(&s.state).unwrap();
    work.mutability = mutability::FROZEN;
    typed::put(&mut s.state, &keys::work(&LEAF.work), &work).unwrap();
    s.operate(wallet(1), TOP, Equip(LEAF, 7), 20).unwrap();
    let snapshot = s.pins(&[LEAF, TOP]);
    s.admission = Admission::TrackVersions;
    assert_eq!(s.update(&snapshot, Edit::State(2), false), Err(Stop::Unready));
    assert_eq!(s.pins(&[LEAF, TOP]), snapshot);
    s.operate(wallet(1), TOP, Remove(7), 30).unwrap();
}

#[test]
fn only_the_original_unit_and_work_are_admissible() {
    for item in [TOP, LEAF] {
        for field in 0..5 {
            let mut s = Scene::example();
            let before = s.prepare(wallet(1), TOP, Equip(LEAF, 7)).unwrap();
            match field {
                0 => {
                    let mut changed = item.artwork(&s.state).unwrap();
                    changed.manifest_hash = [49; 32];
                    typed::put(&mut s.state, &keys::work(&item.work), &changed).unwrap();
                }
                1 => s.set(item, |u| u.content_version += 1),
                2 => s.set(item, |u| u.state_index += 1),
                3 => s.set(item, |u| u.unit_manifest = [33; 32]),
                _ => s.set(item, |u| u.nonce += 1),
            }
            assert_eq!(s.apply(before.call, &before, 20, false), Err(Stop::Stale));
            assert!(s.extra.vaults.is_empty());
            s.balance(LEAF, wallet(1), 1, 0);
        }
    }
}

#[test]
fn a_later_rule_never_blocks_removal() {
    let mut s = Scene::example();
    let terms = timed_terms(vec![Step::Equip, Step::Time(55, Binding::Identity)], None);
    s.terms(LEAF, terms);
    assert_eq!(s.operate(wallet(1), MID, Equip(LEAF, 7), 35), Ok(Some(1)));
    s.new_owner(MID, wallet(2));
    assert_eq!(s.operate(wallet(2), MID, Remove(7), 60), Ok(None));
    assert_eq!(s.operate(wallet(2), MID, Equip(LEAF, 7), 61), Err(Stop::Bound));
    assert_eq!(s.operate(wallet(2), MID, Deposit(LEAF), 61), Err(Stop::Bound));
    assert_eq!(s.unit(LEAF).holder, wallet(2));
}

#[test]
fn restoring_identical_contents_does_not_restore_a_prior_exit() {
    let mut s = Scene::example();
    let who = wallet(1);
    s.operate(who, MID, Equip(LEAF, 7), 20).unwrap();
    let first = s.prepare(who, MID, Remove(7)).unwrap();
    s.apply(first.call, &first, 25, false).unwrap();
    s.operate(who, MID, Equip(LEAF, 7), 30).unwrap();
    let second = s.prepare(who, MID, Remove(7)).unwrap();
    assert_eq!(first.parent, second.parent);
    assert_eq!(first.child.unit, second.child.unit);
    assert_eq!(first.child.nonce + 2, second.child.nonce);
    assert_eq!(s.apply(first.call, &first, 35, false), Err(Stop::Stale));
    s.balance(LEAF, who, 0, 1);
    s.apply(second.call, &second, 35, false).unwrap();
    s.balance(LEAF, who, 1, 0);
}

#[test]
fn accounting_failure_preserves_the_source_and_the_vault() {
    for site in 0..4 {
        let mut s = Scene::example();
        let who = wallet(1);
        s.operate(who, MID, Equip(LEAF, 7), 20).unwrap();
        match site {
            0 => s.set(LEAF, |u| u.nonce = u64::MAX),
            1 => s.extra.vaults.get_mut(&MID).unwrap()[5..13].fill(255),
            2 => {
                let mut c = LEAF.edition(&s.state).unwrap();
                c.excluded_qty = 0;
                typed::put(&mut s.state, &keys::nft_class(&LEAF.work, LEAF.class), &c).unwrap();
            }
            _ => {
                let bad = Owned { quantity: 1, ..Default::default() };
                typed::put(&mut s.state, &keys::owned(Owned::WORK, &LEAF.work, &who), &bad).unwrap();
            }
        }
        let before = s.pins(&[MID, LEAF]);
        let stored = s.extra.clone();
        assert_eq!(s.operate(who, MID, Remove(7), 35), Err(Stop::Accounting));
        assert_eq!(before, s.pins(&[MID, LEAF]));
        assert_eq!(stored, s.extra);
        let held: Holding = typed::get(&s.state, &keys::holding(&LEAF.work, LEAF.class, &who)).unwrap();
        assert_eq!(held.quantity, 0);
    }
}

// An offline check for the complete set of observations a protected sale
// would require. The existing order has only one bind. This additional
// witness is deliberately separate and is never supplied by a buyer.
impl Scene {
    fn tree(&self, root: Piece, reservation: B32) -> Check<Vec<Record>> {
        let top = root.load(&self.state)?;
        let locks = if reservation == ZERO32 { 0 } else { market::LOCKED };
        ensure(
            top.status == Unit::HELD
                && top.holder != ZERO32
                && word_address(&top.holder).is_some()
                && top.flags & !Unit::PRIMARY_PENDING == locks
                && top.lock_ref == reservation,
            Stop::Custody,
        )?;
        let mut seen = BTreeSet::new();
        let mut pending = vec![(root, 0u8)];
        let mut records = Vec::new();
        while let Some((piece, depth)) = pending.pop() {
            ensure(seen.insert(piece), Stop::Shape)?;
            let work = piece.artwork(&self.state)?;
            ensure(work.status == Work::OPEN && work.birth_currency == self.currency, Stop::Retirement)?;
            let u = piece.load(&self.state)?;
            let v = self.extra.load(piece, &u)?;
            ensure(depth + v.height() <= MAX_DEPTH, Stop::Depth)?;
            records.push(Record::capture(&self.state, piece)?);
            for edge in v.rows.iter().rev() {
                self.eligible(&edge.child.artwork(&self.state)?)?;
                self.extra.verify_edge(piece, *edge, &edge.child.load(&self.state)?)?;
                pending.push((edge.child, depth + 1));
            }
        }
        Ok(records)
    }

    fn compare_order(&self, order: &Order, reservation: B32, original: &[Record]) -> Check<()> {
        let owner = original.first().ok_or(Stop::Stale)?;
        let id = Piece { work: order.work_id, class: order.class_index, serial: order.serial };
        ensure(
            reservation != ZERO32
                && id == owner.item
                && order.maker == owner.holder
                && order.bind == owner.unit
                && order.quantity == 1,
            Stop::Stale,
        )?;
        ensure(self.tree(id, reservation)? == original, Stop::Stale)
    }

    fn eligible(&self, work: &Work) -> Check<()> {
        ensure(
            work.mutability == mutability::FROZEN
                || (self.admission == Admission::TrackVersions
                    && matches!(work.mutability, mutability::DECLARED | mutability::PROPOSE | mutability::LIVE)),
            Stop::Unready,
        )
    }
}

#[test]
fn a_root_order_alone_cannot_protect_unrelated_branches() {
    let mut s = nested();
    s.operate(wallet(1), TOP, Deposit(OTHER), 31).unwrap();
    let original = s.tree(TOP, ZERO32).unwrap();
    assert_eq!(original, s.pins(&[TOP, MID, LEAF, OTHER]));
    let order = Order {
        maker: wallet(1),
        work_id: TOP.work,
        class_index: TOP.class,
        serial: TOP.serial,
        bind: original[0].unit,
        quantity: 1,
        ..Default::default()
    };
    let reservation = [9; 32];
    s.set(TOP, |u| {
        u.flags = market::LOCKED;
        u.lock_ref = reservation;
    });
    assert_eq!(s.compare_order(&order, reservation, &original), Ok(()));
    assert_eq!(s.compare_order(&order, [8; 32], &original), Err(Stop::Custody));
    for end in 0..original.len() {
        assert_eq!(s.compare_order(&order, reservation, &original[..end]), Err(Stop::Stale));
    }
    let mut swapped = original.clone();
    swapped.swap(2, 3);
    assert_eq!(s.compare_order(&order, reservation, &swapped), Err(Stop::Stale));
    let mut wrong = order.clone();
    wrong.bind = original[1].unit;
    assert_eq!(s.compare_order(&wrong, reservation, &original), Err(Stop::Stale));

    let stored = s.extra.clone();
    for piece in [MID, LEAF, OTHER] {
        let path = if piece == LEAF { vec![piece, MID, TOP] } else { vec![piece, TOP] };
        let before = s.pins(&path);
        assert_eq!(s.update(&before, Edit::Content([32; 32]), false), Err(Stop::Custody));
        assert_eq!(s.extra, stored);
        assert_eq!(s.pins(&path), before);
        let prior = piece.artwork(&s.state).unwrap();
        let mut changed = prior.clone();
        changed.state_root = [12; 32];
        typed::put(&mut s.state, &keys::work(&piece.work), &changed).unwrap();
        assert_eq!(s.pins(&[TOP])[0].unit, order.bind);
        assert_eq!(s.compare_order(&order, reservation, &original), Err(Stop::Stale));
        typed::put(&mut s.state, &keys::work(&piece.work), &prior).unwrap();
        assert_eq!(s.compare_order(&order, reservation, &original), Ok(()));
    }
    s.set(TOP, |u| {
        u.flags = 0;
        u.lock_ref = ZERO32;
    });
    assert_eq!(s.compare_order(&order, reservation, &original), Err(Stop::Custody));
    s.new_owner(TOP, wallet(2));
    for (parent, action) in [(TOP, Withdraw(OTHER)), (TOP, Withdraw(MID)), (MID, Remove(7))] {
        assert_eq!(s.operate(wallet(1), parent, action, 60), Err(Stop::Custody));
        s.operate(wallet(2), parent, action, 61).unwrap();
    }
    for piece in [TOP, MID, LEAF, OTHER] {
        s.balance(piece, wallet(2), 1, 0);
        s.balance(piece, wallet(1), 0, 0);
    }
}

#[test]
fn a_failure_at_the_root_cannot_commit_an_inner_change() {
    for mutation in [Edit::State(4), Edit::Content([57; 32])] {
        let mut s = nested();
        s.extra.vaults.get_mut(&TOP).unwrap()[5..13].fill(255);
        let path = s.pins(&[LEAF, MID, TOP]);
        let before = s.extra.clone();
        assert_eq!(s.update(&path, mutation, false), Err(Stop::Accounting));
        assert_eq!(s.pins(&[LEAF, MID, TOP]), path);
        assert_eq!(s.extra, before);
        assert_eq!(s.unit(LEAF).unit_manifest, [73; 32]);
    }
}

#[test]
fn a_step_is_per_unit_and_cannot_be_forged_or_repeated() {
    let mut s = Scene::example();
    s.terms(LEAF, timed_terms(vec![Step::Equip], None));
    let other = Piece { serial: 2, ..LEAF };
    assert_eq!(s.extra.marker(LEAF), Ok(0));
    assert_eq!(s.extra.advance(LEAF, 9), Err(Stop::Shape));
    s.operate(wallet(1), MID, Equip(LEAF, 7), 20).unwrap();
    assert_eq!(s.extra.marker(LEAF), Ok(1));
    assert_eq!(s.extra.marker(other), Ok(0));
    assert_eq!(s.extra.advance(LEAF, 1), Err(Stop::Shape));
    assert_eq!(s.extra.advance(LEAF, 0), Err(Stop::Shape));
    assert_eq!(s.extra.marker(Piece { serial: 0, ..other }), Err(Stop::Shape));
    let bytes = s.extra.fired[&LEAF];
    assert_eq!(bytes, [0x17, 0x48, 0, 1, 1]);
    s.operate(wallet(1), MID, Remove(7), 21).unwrap();
    for (offset, value) in [(0, 0), (1, 0x44), (2, 1), (3, 2), (4, 0), (4, 2), (4, 9)] {
        let mut changed = bytes;
        changed[offset] = value;
        s.extra.fired.insert(LEAF, changed);
        let was = s.extra.clone();
        assert_eq!(s.operate(wallet(1), MID, Equip(LEAF, 7), 22), Err(Stop::Shape));
        assert_eq!(s.extra, was);
        s.balance(LEAF, wallet(1), 1, 0);
    }
}

#[test]
fn release_never_revokes_an_outstanding_grant() {
    let who = wallet(1);
    let grant = nft_rights::Grant {
        right: 2,
        usage: 0,
        mode: 1,
        may_end: 1,
        grantee: wallet(2),
        from: 15,
        end: 81,
        epoch: 2,
        quantity: 1,
    };
    for (entry, result) in [
        (grant, Ok(None)),
        (nft_rights::Grant { mode: 3, ..grant }, Err(Stop::Granted)),
        (nft_rights::Grant { epoch: 3, ..grant }, Err(Stop::Granted)),
        (nft_rights::Grant { end: 80, epoch: 3, ..grant }, Ok(None)),
        (nft_rights::Grant { epoch: 4, ..grant }, Err(Stop::Shape)),
        (nft_rights::Grant { quantity: 0, ..grant }, Err(Stop::Shape)),
    ] {
        let mut s = Scene::example();
        s.terms(LEAF, timed_terms(vec![Step::Equip], Some(Release::One(1, 80))));
        s.policy.grants.insert(LEAF, vec![entry]);
        assert_eq!(s.operate(who, TOP, Equip(LEAF, 7), 80), result);
        assert_eq!(s.policy.grants[&LEAF], vec![entry]);
        assert_eq!(s.extra.marker(LEAF), Ok(0));
    }
}

#[test]
fn a_folded_step_release_checks_the_same_boundaries_as_an_unfolded_one() {
    let steps = vec![Step::Equip, Step::Time(100, Binding::Until(110))];
    let pending = timed_terms(steps, Some(Release::One(1, 80)));
    let folded = timed_terms(vec![Step::ReleasedEquip, Step::Time(100, Binding::Until(110))], None);
    for n in [0, 1] {
        for parent in [TOP.work, MID.work] {
            for at in [80, 81, 99, 100, 109, 110] {
                let got = folded.admission(parent, 7, n, at);
                assert_eq!(got, pending.admission(parent, 7, n, at));
                if (100..110).contains(&at) {
                    assert_eq!(got, Err(Stop::Bound));
                } else {
                    assert_eq!(got, Ok(None));
                }
            }
        }
    }
    let birth = Terms { birth: Binding::Identity, release: Some(Release::One(0, 87)), ..Terms::free() };
    assert_eq!(birth.admission(TOP.work, 7, 0, 86), Err(Stop::Bound));
    assert_eq!(birth.admission(TOP.work, 7, 0, 87), Ok(None));
}

#[test]
fn seeded_units_follow_the_markets_manifest_exception_only() {
    let mut s = nested();
    s.set(LEAF, |u| u.seed_state = 2);
    let original = s.pins(&[LEAF, MID, TOP]);
    s.set(LEAF, |u| u.unit_manifest = [46; 32]);
    assert_eq!(original, s.pins(&[LEAF, MID, TOP]));
    assert_eq!(s.update(&original, Edit::Content([22; 32]), false), Err(Stop::Shape));
    s.set(LEAF, |u| u.content_version += 1);
    assert_eq!(s.update(&original, Edit::State(2), false), Err(Stop::Stale));
}

#[test]
fn every_equip_position_obeys_the_first_later_time_step() {
    for n in 1u8..=8 {
        for k in 1..=n {
            let steps: Vec<_> = (1..=n)
                .map(|i| if i == k { Step::Equip } else { Step::Time(10 * u64::from(i), Binding::Free) })
                .collect();
            for release in [None, Some(Release::Entire(46)), Some(Release::One(k, 46)), Some(Release::One(0, 46))] {
                let terms = timed_terms(steps.clone(), release);
                for now in 1..=81 {
                    let later = k < n && now >= 10 * u64::from(k + 1);
                    let freed = now >= 46 && matches!(release, Some(Release::Entire(_) | Release::One(1..=8, _)));
                    let restricted = !later && !freed;
                    for fired in [0, k] {
                        assert_eq!(
                            terms.admission(MID.work, 7, fired, now),
                            Ok((restricted && fired == 0).then_some(k))
                        );
                        let outside = if restricted { Err(Stop::Slot) } else { Ok(None) };
                        assert_eq!(terms.admission(TOP.work, 7, fired, now), outside);
                        let plain = if restricted && fired != 0 { Err(Stop::Bound) } else { Ok(None) };
                        assert_eq!(terms.admission(TOP.work, 0, fired, now), plain);
                    }
                }
            }
        }
    }
}

#[test]
fn adding_or_rewriting_an_item_preserves_room_for_its_return() {
    let mut s = Scene::example();
    let who = wallet(1);
    s.set(LEAF, |u| u.nonce = u64::MAX - 1);
    assert_eq!(s.operate(who, MID, Deposit(LEAF), 20), Err(Stop::Accounting));
    s.balance(LEAF, who, 1, 0);
    s.set(LEAF, |u| u.nonce = u64::MAX - 2);
    s.operate(who, MID, Equip(LEAF, 7), 21).unwrap();
    let prior = u64::MAX - 1;
    s.extra.vaults.get_mut(&MID).unwrap()[5..13].copy_from_slice(&prior.to_be_bytes());
    let before = s.extra.clone();
    let pins = s.pins(&[LEAF, MID]);
    assert_eq!(s.operate(who, MID, Deposit(OTHER), 22), Err(Stop::Accounting));
    assert_eq!(s.update(&pins, Edit::State(4), false), Err(Stop::Accounting));
    assert_eq!(s.extra, before);
    assert_eq!(s.pins(&[LEAF, MID]), pins);
    s.balance(OTHER, who, 1, 0);
    s.operate(who, MID, Remove(7), 23).unwrap();
    assert_eq!(s.unit(LEAF).nonce, u64::MAX);
    assert_eq!(s.unit(LEAF).holder, who);
    s.balance(LEAF, who, 1, 0);
}

#[test]
fn both_returns_commit_the_actual_slot_and_only_one_equip_step() {
    let who = wallet(1);
    let fields = (2u64 << 56) | (1 << 8) | 7;
    for exit in [Withdraw(LEAF), Remove(7)] {
        let mut s = Scene::example();
        s.terms(LEAF, timed_terms(vec![Step::Equip], Some(Release::One(1, 40))));
        let (mut p, mut u) = (ZERO32, ZERO32);
        for now in [20, 30, 40] {
            s.operate(who, MID, Equip(LEAF, 7), now).unwrap();
            p = event_root(&p, 58, now, &CAUSE, &who, &LEAF.id(), fields, 1);
            u = event_root(&u, 58, now, &CAUSE, &who, &MID.id(), fields, 1);
            if now == 20 {
                u = event_root(&u, 63, now, &CAUSE, &who, &ZERO32, (1 << 56) | 1, 0);
            }
            assert_eq!((s.unit(MID).history_root, s.unit(LEAF).history_root), (p, u));
            s.operate(who, MID, exit, now + 1).unwrap();
            p = event_root(&p, 59, now + 1, &CAUSE, &who, &LEAF.id(), fields, 1);
            u = event_root(&u, 59, now + 1, &CAUSE, &who, &MID.id(), fields, 1);
            assert_eq!((s.unit(MID).history_root, s.unit(LEAF).history_root), (p, u));
        }
    }
}

#[test]
fn missing_or_contradictory_birth_terms_cannot_be_inferred_from_a_slot() {
    for mode in 0..5 {
        let mut s = Scene::example();
        let mut class = LEAF.edition(&s.state).unwrap();
        match mode {
            0 => {
                s.policy.classes.remove(&(LEAF.work, LEAF.class));
            }
            1 => class.binding = binding::IDENTITY,
            2 => class.schedule_steps = 1,
            3 => class.binding_arg = 8,
            _ => class.binding_ref = [66; 32],
        }
        typed::put(&mut s.state, &keys::nft_class(&LEAF.work, LEAF.class), &class).unwrap();
        let before = s.pins(&[TOP, LEAF]);
        assert_eq!(s.operate(wallet(1), TOP, Equip(LEAF, 7), 20), Err(Stop::Birth));
        assert_eq!(s.pins(&[TOP, LEAF]), before);
        assert!(s.extra.vaults.is_empty());
    }
}

// Authentication of an inherited order. Only the checkpoint and the
// intended order come from the verifier. Everything in Evidence can be
// replaced by a claimant. A real producer of Trusted is deliberately
// absent from this detached test, as is a new transaction or record type.
use chain_state::{Diff, Recorder, StateCommitment, StateProof};
use chain_tx::{ids, market_ops::side};

const NETWORK: B32 = [92; 32];
const BRANCHES: usize = 32;
const MAX_UNITS: usize = 1 + BRANCHES + BRANCHES * BRANCHES;

#[derive(Clone)]
struct Trusted {
    checkpoint: B32,
    height: u64,
    transaction: B32,
    order: Order,
}

impl Trusted {
    fn id(&self) -> B32 {
        ids::object_id(&self.transaction, 0, keys::family::ORDER)
    }
    fn root(&self) -> Piece {
        Piece { work: self.order.work_id, class: self.order.class_index, serial: self.order.serial }
    }
}

// There is no claimant-selected key list. Start with the original parent
// and derive every edge from a decoded vault with its expected digest.
type Rows = BTreeMap<Piece, Vec<u8>>;

#[derive(Clone)]
struct Evidence {
    parent_proof: Vec<u8>,
    witness: Vec<u8>,
    original_vaults: Rows,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Inherited {
    units: BTreeMap<Piece, Record>,
    containers: BTreeSet<Piece>,
}

impl Inherited {
    fn read(view: &dyn StateView, vaults: &Rows, trusted: &Trusted, listed: bool) -> Check<Self> {
        let parent = trusted.root();
        let ask = &trusted.order;
        ensure(
            parent.numbered()
                && ask.side == side::SELL
                && ask.quantity == 1
                && ask.filled == 0
                && ask.maker != ZERO32
                && word_address(&ask.maker).is_some()
                && trusted.transaction != ZERO32,
            Stop::Shape,
        )?;
        let id = trusted.id();
        if listed {
            let current: Order =
                typed::get_present(view, &keys::order(&id), "stored order").map_err(|_| Stop::Missing)?;
            ensure(current == *ask, Stop::Stale)?;
        }
        let mut units = BTreeMap::new();
        let mut containers = BTreeSet::new();
        let mut pending = vec![(parent, None::<(Piece, Entry)>, 0u8)];
        while let Some((piece, incoming, depth)) = pending.pop() {
            ensure(piece.numbered() && !units.contains_key(&piece) && units.len() < MAX_UNITS, Stop::Shape)?;
            let w = piece.artwork(view)?;
            let c = piece.edition(view)?;
            let u = piece.load(view)?;
            ensure(w.status == Work::OPEN && w.birth_currency == CURRENCY, Stop::Retirement)?;
            ensure(c.numbering == numbering::AT_MINT && u.seed_state != 1, Stop::Unready)?;
            let work = work_bind(&piece.work, &w);
            let unit = unit_bind(&work, piece.class, piece.serial, &u);
            let pin = Record { item: piece, work, unit, holder: u.holder, nonce: u.nonce };
            units.insert(piece, pin);
            let locked = if listed { market::LOCKED } else { 0 };
            if let Some((owner, _)) = incoming {
                ensure(
                    u.status == VAULTED && u.holder == ZERO32 && u.flags == 0 && u.lock_ref == owner.id(),
                    Stop::Custody,
                )?;
                ensure(
                    matches!(
                        w.mutability,
                        mutability::FROZEN | mutability::PROPOSE | mutability::DECLARED | mutability::LIVE
                    ),
                    Stop::Unready,
                )?;
            } else {
                ensure(
                    piece == parent
                        && u.status == Unit::HELD
                        && u.holder == ask.maker
                        && u.flags == locked
                        && u.lock_ref == if listed { id } else { ZERO32 },
                    Stop::Custody,
                )?;
                ensure(unit == ask.bind, Stop::Stale)?;
            }
            let vault = match (u.vault_hash, vaults.get(&piece)) {
                (ZERO32, None) => Vault::default(),
                (ZERO32, Some(_)) => return Err(Stop::Shape),
                (_, None) => return Err(Stop::Missing),
                (expected, Some(bytes)) => {
                    ensure(depth < MAX_DEPTH && containers.len() < 1 + BRANCHES, Stop::Depth)?;
                    containers.insert(piece);
                    Vault::decode(bytes, piece, expected, BRANCHES)?
                }
            };
            ensure(depth + vault.height() <= MAX_DEPTH, Stop::Depth)?;
            if let Some((_, entry)) = incoming {
                ensure(entry == Entry::from_unit(piece, &u, vault.height(), entry.slot), Stop::Stale)?;
            }
            for entry in vault.rows.into_iter().rev() {
                pending.push((entry.child, Some((piece, entry)), depth + 1));
            }
        }
        Ok(Self { units, containers })
    }
}

fn original(trust: Option<&Trusted>, supplied: &Evidence) -> Check<Inherited> {
    let trusted = trust.ok_or(Stop::Missing)?;
    ensure(trusted.checkpoint != ZERO32 && trusted.height > 0, Stop::Missing)?;
    let parent = trusted.root();
    let key = keys::unit(&parent.work, parent.class, parent.serial);
    let p = StateProof::decode(&supplied.parent_proof).map_err(|_| Stop::Shape)?;
    ensure(
        p.header_version == 1
            && p.fields.network_id == NETWORK
            && p.fields.rule_version == 19
            && p.fields.height == trusted.height
            && p.proof.state_key == key,
        Stop::Stale,
    )?;
    p.verify(&trusted.checkpoint).map_err(|_| Stop::Stale)?;
    let raw = p.proof.value.as_ref().ok_or(Stop::Missing)?;
    let before = State::decode_witness(&supplied.witness, &p.fields.app_state_root, &p.fields.registration_root)
        .map_err(|_| Stop::Stale)?;
    let recorded = Recorder::new(&before);
    ensure(recorded.get(&key).map_err(|_| Stop::Missing)?.as_ref() == Some(raw), Stop::Stale)?;
    let result = Inherited::read(&recorded, &supplied.original_vaults, trusted, false)?;
    ensure(result.containers.len() == supplied.original_vaults.len(), Stop::Shape)?;
    // Reject surplus disclosed state. Missing nodes already failed on
    // their first mandatory typed read, including a missing grandchild.
    ensure(before.witness(&recorded.keys()).encode_witness() == supplied.witness, Stop::Shape)?;
    Ok(result)
}

fn still_bound(view: &dyn StateView, live: &Rows, trust: &Trusted, packet: &Evidence) -> Check<()> {
    let then = original(Some(trust), packet)?;
    let now = Inherited::read(view, live, trust, true)?;
    ensure(then == now, Stop::Stale)
}

// Simulate only the title and quantity fields a completed sale leaves.
// This helper never calls a market handler, pays a fee, signs anything
// or obtains a recipient from the historical proof.
fn title_fixture(
    view: &dyn StateView,
    live: &Rows,
    trust: &Trusted,
    packet: &Evidence,
    interrupt: bool,
) -> Check<Diff> {
    still_bound(view, live, trust, packet)?;
    let root = trust.root();
    let mut u = root.load(view)?;
    let buyer = wallet(2);
    let mut staged = Overlay::new(view);
    staged.delete(&keys::order(&trust.id())).map_err(|_| Stop::Accounting)?;
    count(&mut staged, root, u.holder, u.basis, 50, true)?;
    count(&mut staged, root, buyer, u.basis, 50, false)?;
    u.status = Unit::HELD;
    u.flags = 0;
    u.lock_ref = ZERO32;
    u.holder = buyer;
    u.acquired_ms = 50;
    u.nonce = u.nonce.checked_add(1).ok_or(Stop::Accounting)?;
    u.holder_count = u.holder_count.saturating_add(1);
    u.transfer_count = u.transfer_count.saturating_add(1);
    root.save(&mut staged, &u)?;
    ensure(!interrupt, Stop::Interrupted)?;
    Ok(staged.into_diff())
}

fn checkpoint(state: &State, key: &[u8]) -> StateProof {
    let (app_state_root, registration_root) = state.roots();
    StateProof {
        header_version: 1,
        header_fields_hash: [94; 32],
        fields: StateCommitment {
            network_id: NETWORK,
            rule_version: 19,
            height: 700,
            native_time: 32,
            app_state_root,
            registration_root,
            ..StateCommitment::default()
        },
        proof: state.prove(key).unwrap(),
    }
}

fn historical(state: &State, vaults: &Rows, terms: &Trusted) -> (Evidence, BTreeSet<Vec<u8>>) {
    let details = Recorder::new(state);
    let set = Inherited::read(&details, vaults, terms, false).unwrap();
    let touched = details.keys();
    let root = terms.root();
    let key = keys::unit(&root.work, root.class, root.serial);
    let packet = Evidence {
        parent_proof: checkpoint(state, &key).encode(),
        witness: state.witness(&touched).encode_witness(),
        original_vaults: set.containers.into_iter().map(|p| (p, vaults[&p].clone())).collect(),
    };
    (packet, touched)
}

struct Protected {
    before: State,
    current: Scene,
    intent: Trusted,
    input: Evidence,
    required: BTreeSet<Vec<u8>>,
}

impl Protected {
    fn list(mut s: Scene) -> Self {
        let before = s.state.fork();
        let pin = Record::capture(&before, TOP).unwrap();
        let key = keys::unit(&TOP.work, TOP.class, TOP.serial);
        let head = checkpoint(&before, &key);
        // The checker's independent input is fixed before it sees a
        // supplier's capsule. The order itself has no checkpoint field.
        let intent = Trusted {
            checkpoint: head.block_root(),
            height: head.fields.height,
            transaction: [93; 32],
            order: Order {
                maker: pin.holder,
                side: side::SELL,
                work_id: TOP.work,
                class_index: TOP.class,
                serial: TOP.serial,
                quantity: 1,
                bind: pin.unit,
                unit_price: 1,
                end_unit_price: 1,
                start_ms: 34,
                expires_ms: 100,
                pay_asset: CURRENCY,
                ..Order::default()
            },
        };
        let (input, required) = historical(&before, &s.extra.vaults, &intent);
        typed::put(&mut s.state, &keys::order(&intent.id()), &intent.order).unwrap();
        s.set(TOP, |u| {
            u.flags = market::LOCKED;
            u.lock_ref = intent.id();
        });
        Self { before, current: s, intent, input, required }
    }

    fn example() -> Self {
        let mut s = nested();
        s.operate(wallet(1), TOP, Deposit(OTHER), 31).unwrap();
        Self::list(s)
    }

    fn validate(&self) -> Check<()> {
        still_bound(&self.current.state, &self.current.extra.vaults, &self.intent, &self.input)
    }

    fn plan(&self, view: &dyn StateView) -> Check<Diff> {
        title_fixture(view, &self.current.extra.vaults, &self.intent, &self.input, false)
    }
}

#[test]
fn a_verified_parent_opens_the_complete_original_record_set() {
    let example = Protected::example();
    let trusted = &example.intent;
    let input = &example.input;
    let records = original(Some(trusted), input).unwrap();
    assert_eq!(records.containers, BTreeSet::from([TOP, MID]));
    assert_eq!(records.units.len(), 4);
    let mut expected = BTreeSet::new();
    for piece in [TOP, MID, LEAF, OTHER] {
        assert_eq!(records.units[&piece], Record::capture(&example.before, piece).unwrap());
        expected.insert(keys::unit(&piece.work, piece.class, piece.serial));
        expected.insert(keys::work(&piece.work));
        expected.insert(keys::nft_class(&piece.work, piece.class));
    }
    assert_eq!(example.required, expected);
    assert_eq!(example.validate(), Ok(()));
    let current = Recorder::new(&example.current.state);
    still_bound(&current, &example.current.extra.vaults, trusted, input).unwrap();
    expected.insert(keys::order(&trusted.id()));
    assert_eq!(current.keys(), expected);
    assert_eq!(original(None, input), Err(Stop::Missing));
    for k in &example.required {
        let mut only = example.required.clone();
        only.remove(k);
        let mut short = input.clone();
        short.witness = example.before.witness(&only).encode_witness();
        assert!(original(Some(trusted), &short).is_err());
    }
    // Opportunistic extra disclosure is unnecessary even if authentic.
    let mut expanded = example.required.clone();
    expanded.insert(keys::holding(&TOP.work, TOP.class, &wallet(1)));
    let mut surplus = input.clone();
    surplus.witness = example.before.witness(&expanded).encode_witness();
    assert_eq!(original(Some(trusted), &surplus), Err(Stop::Shape));
}

#[test]
fn historical_evidence_cannot_choose_its_own_root_key_or_authority() {
    let samples = Protected::example();
    let trust = &samples.intent;
    let packet = &samples.input;
    for mut alternate in [
        Trusted { checkpoint: ZERO32, ..trust.clone() },
        Trusted { height: trust.height + 1, ..trust.clone() },
        Trusted { checkpoint: [74; 32], ..trust.clone() },
        Trusted { transaction: ZERO32, ..trust.clone() },
    ] {
        assert!(original(Some(&alternate), packet).is_err());
        alternate.order.bind = [91; 32];
        assert!(original(Some(&alternate), packet).is_err());
    }
    let mut wrong = trust.clone();
    wrong.order.bind = [22; 32];
    assert_eq!(original(Some(&wrong), packet), Err(Stop::Stale));
    wrong = trust.clone();
    wrong.order.maker = wallet(2);
    assert_eq!(original(Some(&wrong), packet), Err(Stop::Custody));
    for key in [
        keys::unit(&MID.work, MID.class, MID.serial),
        keys::unit(&TOP.work, TOP.class, 2),
        keys::work(&TOP.work),
        keys::order(&trust.id()),
    ] {
        let other = checkpoint(&samples.before, &key);
        assert_eq!(other.block_root(), trust.checkpoint);
        other.verify(&trust.checkpoint).unwrap();
        let mut foreign = packet.clone();
        foreign.parent_proof = other.encode();
        assert_eq!(original(Some(trust), &foreign), Err(Stop::Stale));
    }
    for field in 0..5 {
        let mut p = StateProof::decode(&packet.parent_proof).unwrap();
        match field {
            0 => p.fields.network_id = [19; 32],
            1 => p.fields.rule_version += 1,
            2 => p.fields.registration_root = [11; 32],
            3 => p.header_fields_hash = [12; 32],
            _ => p.proof.value.as_mut().unwrap()[5] ^= 1,
        }
        let mut foreign = packet.clone();
        foreign.parent_proof = p.encode();
        assert!(original(Some(trust), &foreign).is_err());
        if field < 2 {
            let reanchored = Trusted { checkpoint: p.block_root(), ..trust.clone() };
            assert!(original(Some(&reanchored), &foreign).is_err());
        }
    }
}

#[test]
fn historical_rows_must_be_complete_and_reconcile_with_both_units() {
    let example = Protected::example();
    let trust = &example.intent;
    let base = &example.input;
    for parent in [TOP, MID] {
        let mut bad = base.clone();
        bad.original_vaults.remove(&parent);
        assert_eq!(original(Some(trust), &bad), Err(Stop::Missing));
        for i in [0, 4, 16, 17 + 1, 17 + 41, 17 + 107, 17 + 108, 17 + 112] {
            let mut altered = base.clone();
            altered.original_vaults.get_mut(&parent).unwrap()[i] ^= 1;
            assert!(original(Some(trust), &altered).is_err());
        }
    }
    let mut added = base.clone();
    added.original_vaults.insert(piece(9), base.original_vaults[&TOP].clone());
    assert_eq!(original(Some(trust), &added), Err(Stop::Shape));
    // The commitment intentionally excludes bookkeeping sequence. That
    // field must never be used to infer custody, authorisation or freshness.
    let mut sequence = base.clone();
    sequence.original_vaults.get_mut(&MID).unwrap()[12] = 93;
    assert_eq!(original(Some(trust), &sequence), original(Some(trust), base));
    for field in 0..6 {
        let mut live = example.before.fork();
        let rows = base.original_vaults.clone();
        // Rebuild a correct proof of a malformed committed graph, without
        // disturbing the parent order bind. The child itself must agree.
        let mut u = LEAF.load(&live).unwrap();
        match field {
            0 => u.holder = wallet(9),
            1 => u.lock_ref = TOP.id(),
            2 => u.state_index += 1,
            3 => u.content_version += 1,
            4 => u.flags = market::LOCKED,
            _ => u.status = Unit::HELD,
        }
        LEAF.save(&mut live, &u).unwrap();
        let anchored = checkpoint(&live, &keys::unit(&TOP.work, TOP.class, TOP.serial));
        let more = Evidence {
            parent_proof: anchored.encode(),
            witness: live.witness(&example.required).encode_witness(),
            original_vaults: rows,
        };
        let accepted_root = Trusted { checkpoint: anchored.block_root(), ..trust.clone() };
        assert!(original(Some(&accepted_root), &more).is_err());
    }
}

#[test]
fn witness_bytes_cannot_be_truncated_extended_or_substituted() {
    let f = Protected::example();
    for root in [true, false] {
        let source = if root { &f.input.parent_proof } else { &f.input.witness };
        for i in [0, 1, source.len() / 2, source.len() - 1, source.len()] {
            let mut bad = f.input.clone();
            let selected = if root { &mut bad.parent_proof } else { &mut bad.witness };
            if i == source.len() {
                selected.push(0)
            } else {
                selected.truncate(i)
            }
            assert!(original(Some(&f.intent), &bad).is_err());
        }
    }
    let current = f.current.state.witness(&f.required).encode_witness();
    let substituted = Evidence { witness: current, ..f.input.clone() };
    assert_eq!(original(Some(&f.intent), &substituted), Err(Stop::Stale));
    let wrong_pass = Trusted { transaction: [119; 32], ..f.intent.clone() };
    assert_eq!(still_bound(&f.current.state, &f.current.extra.vaults, &wrong_pass, &f.input), Err(Stop::Missing));
}

fn change_binding(target: &mut dyn StateWrite, item: Piece, field: u8) {
    if field < 3 {
        let mut value = item.artwork(&*target).unwrap();
        match field {
            0 => value.manifest_hash = [55; 32],
            1 => value.state_root = [56; 32],
            _ => value.content_version += 1,
        }
        typed::put(target, &keys::work(&item.work), &value).unwrap();
    } else {
        let mut u = item.load(&*target).unwrap();
        match field {
            3 => u.unit_manifest = [57; 32],
            4 => u.nonce += 1,
            5 => u.state_index += 1,
            _ => u.content_version += 1,
        }
        item.save(target, &u).unwrap();
    }
}

#[test]
fn every_original_work_and_unit_is_checked_again_at_delivery() {
    let f = Protected::example();
    let live = &f.current.state;
    let snapshot = live.roots();
    for piece in [TOP, MID, LEAF, OTHER] {
        for field in 0..7 {
            let mut block = Overlay::new(live);
            change_binding(&mut block, piece, field);
            if piece != TOP {
                assert_eq!(Record::capture(&block, TOP).unwrap().unit, f.intent.order.bind);
            }
            let diff = block.diff().clone();
            assert_eq!(f.plan(&block), Err(Stop::Stale));
            assert_eq!(*block.diff(), diff);
        }
    }
    assert_eq!(live.roots(), snapshot);
    assert_eq!(f.validate(), Ok(()));
}

#[test]
fn changing_a_descendant_before_listing_cannot_substitute_a_new_checkpoint() {
    let f = Protected::example();
    for item in [MID, LEAF, OTHER] {
        for field in 0..5 {
            let mut newer = f.before.fork();
            change_binding(&mut newer, item, field);
            assert_eq!(Record::capture(&newer, TOP).unwrap().unit, f.intent.order.bind);
            let (substitute, _) = historical(&newer, &f.input.original_vaults, &f.intent);
            let foreign = StateProof::decode(&substitute.parent_proof).unwrap();
            assert_ne!(foreign.block_root(), f.intent.checkpoint);
            foreign.verify(&foreign.block_root()).unwrap();
            assert_eq!(original(Some(&f.intent), &substitute), Err(Stop::Stale));
            let mut spliced = substitute.clone();
            spliced.parent_proof = f.input.parent_proof.clone();
            assert_eq!(original(Some(&f.intent), &spliced), Err(Stop::Stale));
            // This positive control explains the trust boundary. The
            // order's single existing bind admits both histories, and
            // the verifier's independent checkpoint distinguishes them.
            let different = Trusted { checkpoint: foreign.block_root(), ..f.intent.clone() };
            let records = original(Some(&different), &substitute).unwrap();
            assert_ne!(records.units[&item], original(Some(&f.intent), &f.input).unwrap().units[&item]);
            let mut block = Overlay::new(&newer);
            typed::put(&mut block, &keys::order(&f.intent.id()), &f.intent.order).unwrap();
            let mut u = TOP.load(&block).unwrap();
            u.flags = market::LOCKED;
            u.lock_ref = f.intent.id();
            TOP.save(&mut block, &u).unwrap();
            assert_eq!(f.plan(&block), Err(Stop::Stale));
        }
    }
}

#[test]
fn a_historical_proof_never_bypasses_the_current_order_or_enters_twice() {
    let f = Protected::example();
    let initial = f.current.state.roots();
    let mut block = Overlay::new(&f.current.state);
    let first = f.plan(&block).unwrap();
    block.absorb(first);
    assert_eq!(TOP.load(&block).unwrap().holder, wallet(2));
    assert_eq!(f.plan(&block), Err(Stop::Missing));
    // A stale index presenting the consumed order again cannot restore
    // the lock, title and nonce from its historical proof.
    typed::put(&mut block, &keys::order(&f.intent.id()), &f.intent.order).unwrap();
    assert_eq!(f.plan(&block), Err(Stop::Custody));
    assert_eq!(f.current.state.roots(), initial);
    for field in 0..5 {
        let mut changed = f.intent.order.clone();
        match field {
            0 => changed.quantity = 2,
            1 => changed.filled = 1,
            2 => changed.unit_price += 1,
            3 => changed.counter += 1,
            _ => changed.maker = wallet(3),
        }
        let mut stale = Overlay::new(&f.current.state);
        typed::put(&mut stale, &keys::order(&f.intent.id()), &changed).unwrap();
        assert_eq!(f.plan(&stale), Err(Stop::Stale));
    }
}

#[test]
fn a_prior_preparation_cannot_overwrite_a_later_step_in_the_same_block() {
    let mut f = Protected::example();
    let diff = f.plan(&f.current.state).unwrap();
    let prepared = f.current.state.prepare(diff).unwrap();
    change_binding(&mut f.current.state, LEAF, 0);
    let changed = f.current.state.roots();
    assert!(!f.current.state.is_base_of(&prepared));
    assert!(f.current.state.commit(prepared).is_err());
    assert_eq!(f.current.state.roots(), changed);
    assert_eq!(f.plan(&f.current.state), Err(Stop::Stale));
    assert_eq!(f.current.unit(TOP).holder, wallet(1));
    assert_eq!(f.current.unit(TOP).lock_ref, f.intent.id());
    f.current.balance(TOP, wallet(1), 1, 0);
    f.current.balance(TOP, wallet(2), 0, 0);
}

#[test]
fn the_latest_full_and_witness_states_make_the_same_transition() {
    let mut f = Protected::example();
    let recorder = Recorder::new(&f.current.state);
    let diff = f.plan(&recorder).unwrap();
    let mut touched = recorder.keys();
    touched.extend(diff.keys().cloned());
    let (app, reg) = f.current.state.roots();
    let wire = f.current.state.witness(&touched).encode_witness();
    let mut partial = State::decode_witness(&wire, &app, &reg).unwrap();
    let replay = f.plan(&partial).unwrap();
    assert_eq!(diff, replay);
    for k in &f.required {
        let mut fewer = touched.clone();
        fewer.remove(k);
        let thin = f.current.state.witness(&fewer).encode_witness();
        let omitted = State::decode_witness(&thin, &app, &reg).unwrap();
        assert!(f.plan(&omitted).is_err());
    }
    let bytes = f.current.extra.clone();
    let first = f.current.state.prepare(diff).unwrap();
    let later = f.current.state.prepare(replay.clone()).unwrap();
    f.current.state.commit(first).unwrap();
    partial.apply(&replay).unwrap();
    assert_eq!(f.current.state.roots(), partial.roots());
    assert_eq!(f.current.extra, bytes);
    assert!(f.current.state.commit(later).is_err());
    assert_eq!(f.plan(&f.current.state), Err(Stop::Missing));
    assert_eq!(f.plan(&partial), Err(Stop::Missing));
    assert_eq!(f.current.unit(TOP).holder, wallet(2));
    // Historical eligibility plays no part in returning the new
    // holder's property. Existing obligations can complete after retirement.
    f.current.currency = [97; 32];
    f.current.policy = Policy::default();
    for (parent, exit) in [(TOP, Withdraw(MID)), (MID, Remove(7)), (TOP, Withdraw(OTHER))] {
        assert_eq!(f.current.operate(wallet(1), parent, exit, 60), Err(Stop::Custody));
        f.current.operate(wallet(2), parent, exit, 61).unwrap();
    }
    for piece in [TOP, MID, LEAF, OTHER] {
        f.current.balance(piece, wallet(2), 1, 0);
        f.current.balance(piece, wallet(1), 0, 0);
    }
    assert!(f.current.extra.vaults.is_empty());
}

#[test]
fn a_failed_update_or_return_keeps_all_ancestor_records_and_counters() {
    let mut f = Protected::example();
    let before = f.current.state.entries().unwrap();
    let roots = f.current.state.roots();
    let extra = f.current.extra.clone();
    let snapshot = f.current.pins(&[LEAF, MID, TOP]);
    assert_eq!(title_fixture(&f.current.state, &extra.vaults, &f.intent, &f.input, true), Err(Stop::Interrupted));
    assert_eq!(f.current.update(&snapshot, Edit::Content([67; 32]), false), Err(Stop::Custody));
    assert_eq!(f.current.state.entries().unwrap(), before);
    assert_eq!(f.current.state.roots(), roots);
    assert_eq!(f.current.extra, extra);
    assert_eq!(f.validate(), Ok(()));
    let diff = f.plan(&f.current.state).unwrap();
    f.current.state.apply(&diff).unwrap();
    let owned = f.current.state.entries().unwrap();
    let after = f.current.state.roots();
    let post = f.current.pins(&[LEAF, MID, TOP]);
    assert_eq!(f.current.update(&post, Edit::Content([68; 32]), true), Err(Stop::Interrupted));
    let exit = f.current.prepare(wallet(2), TOP, Withdraw(MID)).unwrap();
    assert_eq!(f.current.apply(exit.call, &exit, 61, true), Err(Stop::Interrupted));
    assert_eq!(f.current.state.entries().unwrap(), owned);
    assert_eq!(f.current.state.roots(), after);
    assert_eq!(f.current.extra, extra);
    assert_eq!(f.plan(&f.current.state), Err(Stop::Missing));
}

#[test]
fn a_missing_current_branch_never_falls_back_to_the_historical_copy() {
    for parent in [TOP, MID] {
        let mut f = Protected::example();
        f.current.extra.vaults.remove(&parent);
        let before = f.current.state.roots();
        assert_eq!(f.plan(&f.current.state), Err(Stop::Missing));
        assert_eq!(f.current.state.roots(), before);
        let mut f = Protected::example();
        f.current.extra.vaults.get_mut(&parent).unwrap()[17 + 108] ^= 1;
        assert!(f.plan(&f.current.state).is_err());
    }
    let mut f = Protected::example();
    f.current.set(MID, |u| u.lock_ref = OTHER.id());
    assert_eq!(f.validate(), Err(Stop::Custody));
    let mut f = Protected::example();
    f.current.set(TOP, |u| u.lock_ref = [73; 32]);
    assert_eq!(f.validate(), Err(Stop::Custody));
}

#[test]
fn the_market_seed_exception_does_not_mask_a_content_version_change() {
    let mut s = nested();
    s.set(LEAF, |u| u.seed_state = 2);
    let mut f = Protected::list(s);
    f.current.set(LEAF, |u| u.unit_manifest = [68; 32]);
    assert_eq!(f.validate(), Ok(()));
    f.current.set(LEAF, |u| u.content_version += 1);
    assert_eq!(f.validate(), Err(Stop::Stale));
}

fn specimen(index: usize) -> Piece {
    let mut p = piece(245);
    p.work[..2].copy_from_slice(&u16::try_from(index).unwrap().to_be_bytes());
    p
}

fn sample_branch(s: &mut Scene, parent: Piece, start: usize, nested_count: usize) -> Vault {
    let mut rows = Vec::new();
    let work = LEAF.artwork(&s.state).unwrap();
    let mut class = LEAF.edition(&s.state).unwrap();
    class.excluded_qty = 1;
    for offset in 0..BRANCHES {
        let child = specimen(start + offset);
        let mut u = s.unit(LEAF);
        u.status = VAULTED;
        u.holder = ZERO32;
        u.acquired_ms = 0;
        u.lock_ref = parent.id();
        let mut height = 0;
        if offset < nested_count {
            let inner = sample_branch(s, child, start + (1 + offset) * BRANCHES, 0);
            height = inner.height();
            s.extra.replace(child, &mut u, inner).unwrap();
        }
        typed::put(&mut s.state, &keys::work(&child.work), &work).unwrap();
        typed::put(&mut s.state, &keys::nft_class(&child.work, child.class), &class).unwrap();
        child.save(&mut s.state, &u).unwrap();
        rows.push(Entry::from_unit(child, &u, height, 0));
    }
    Vault { seq: 0, rows }
}

// Measure a synthetic graph in which every unit has a different work.
// No evidence bytes are placed in a transaction, assigned a price, or
// presented as the ceiling for a real block's state tree.
fn measure_graph(inner: usize) {
    let mut s = Scene::example();
    let vault = sample_branch(&mut s, TOP, 1, inner);
    let mut u = s.unit(TOP);
    s.extra.replace(TOP, &mut u, vault).unwrap();
    TOP.save(&mut s.state, &u).unwrap();
    let f = Protected::list(s);
    let count = BRANCHES * (1 + inner) + 1;
    let graph = original(Some(&f.intent), &f.input).unwrap();
    assert_eq!(graph.units.len(), count);
    assert_eq!(graph.containers.len(), 1 + inner);
    assert_eq!(f.required.len(), 3 * count);
    let mut changed = Overlay::new(&f.current.state);
    change_binding(&mut changed, specimen(count - 1), 0);
    assert_eq!(f.plan(&changed), Err(Stop::Stale));
    let bytes = f.input.original_vaults.values().map(Vec::len).sum::<usize>();
    assert_eq!(bytes, (1 + inner) * (HEADER + BRANCHES * WIDTH));
    println!(
        "inherited units={} reads={} state_proof={} witness={} vault_values={}",
        graph.units.len(),
        f.required.len(),
        f.input.parent_proof.len(),
        f.input.witness.len(),
        bytes
    );
}

#[test]
fn a_compact_witness_covers_a_full_outer_and_inner_vault() {
    measure_graph(1);
}

#[test]
fn the_last_grandchild_at_launch_width_and_depth_is_still_checked() {
    measure_graph(BRANCHES);
}

// Compare two hypothetical extra observations on a new version of the
// order. Neither interpretation is available to a legacy order. No bytes
// below are registered as state, accepted messages or signing domains.
mod comparison {
    use super::*;
    use crate::work::new_state_bytes;
    use chain_state::{Entries, StateError};
    use chain_tx::{
        rules::Rules,
        work::{self, market as cost},
    };
    use std::cell::{Cell, RefCell};

    // Study points, deliberately conservative and local to this fixture.
    // The catalogue's 32 entries and depth 2 remain unchanged.
    const DOUBLE_LIMIT: usize = 97;
    const SINGLE_LIMIT: usize = 193;
    const HEADER_WIDTH: usize = 4 + 32 + 4 + 4;
    const ITEM_WIDTH: usize = 32 + 1 + 8 + 32 + 32 + 32 + 8;
    const MAX_OPENED: usize = BRANCHES + 1;
    const MAX_VALUE_BYTES: usize = HEADER + WIDTH * BRANCHES;

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    enum Hold {
        Unsupported,
        Authority,
        ArchiveUnavailable,
        Branch,
        WitnessGap,
        Limit(usize),
        Rejected(Stop),
        Changed,
    }

    type Trial<T> = Result<T, Hold>;

    // These values must come from the executor's accepted branch under
    // the schedule in force there. Each observation ends at a complete
    // block. Within a later block the current view is the latest overlay.
    #[derive(Clone)]
    struct Accepted {
        root: B32,
        height: u64,
        network: B32,
        rule: u32,
        roots: (B32, B32),
    }

    impl Accepted {
        fn materialized(f: &Protected) -> Self {
            let key = keys::unit(&TOP.work, TOP.class, TOP.serial);
            let proof = checkpoint(&f.before, &key);
            proof.verify(&f.intent.checkpoint).unwrap();
            Self {
                root: proof.block_root(),
                height: proof.fields.height,
                network: proof.fields.network_id,
                rule: proof.fields.rule_version,
                roots: (proof.fields.app_state_root, proof.fields.registration_root),
            }
        }
    }

    struct Retained<'a> {
        accepted: &'a Accepted,
        post: &'a State,
        side: &'a Rows,
    }

    impl Retained<'_> {
        fn check(&self, expected: &Trusted) -> Trial<()> {
            let key = self.accepted;
            if key.root == ZERO32
                || key.height == 0
                || key.root != expected.checkpoint
                || key.height != expected.height
                || key.network != NETWORK
                || key.rule != 19
                || self.post.roots() != key.roots
            {
                return Err(Hold::Branch);
            }
            Ok(())
        }
    }

    // Count actual reads before any allocation by the next typed read.
    // Record the original gap independently of the fixture's typed error.
    struct Visits<'a> {
        inner: Recorder<'a, dyn StateView + 'a>,
        budget: usize,
        n: Cell<usize>,
        requested: Cell<usize>,
        previous: RefCell<Option<(Vec<u8>, Vec<u8>)>>,
        limit: Cell<bool>,
        gap: Cell<bool>,
    }

    impl StateView for Visits<'_> {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
            self.requested.set(self.requested.get() + 1);
            // get_present asks exists() and then get() for the same
            // record. Keep one answer within this read-only pass only.
            if let Some((prior, bytes)) = &*self.previous.borrow() {
                if prior.as_slice() == key {
                    return Ok(Some(bytes.clone()));
                }
            }
            if self.n.get() == self.budget {
                self.limit.set(true);
                return Err(StateError::TooLarge);
            }
            self.n.set(self.n.get() + 1);
            let value = self.inner.get(key);
            if let Ok(Some(bytes)) = &value {
                let _ = self.previous.replace(Some((key.to_vec(), bytes.clone())));
            }
            if let Err(error) = &value {
                if error.stops_block() {
                    self.gap.set(true);
                }
            }
            value
        }

        fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
            panic!("graph enumeration must use authenticated point reads")
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Scan {
        records: Inherited,
        visits: usize,
        requested: usize,
        keys: BTreeSet<Vec<u8>>,
        vault_bytes: usize,
    }

    impl Scan {
        fn read(state: &dyn StateView, rows: &Rows, expected: &Trusted, listed: bool, limit: usize) -> Trial<Self> {
            assert!((1..=MAX_UNITS).contains(&limit));
            let trace = Visits {
                inner: Recorder::new(state),
                budget: limit * 3 + usize::from(listed),
                n: Cell::new(0),
                requested: Cell::new(0),
                previous: RefCell::new(None),
                limit: Cell::new(false),
                gap: Cell::new(false),
            };
            let graph = Inherited::read(&trace, rows, expected, listed);
            if trace.limit.get() {
                return Err(Hold::Limit(trace.n.get()));
            }
            if trace.gap.get() {
                return Err(Hold::WitnessGap);
            }
            let records = graph.map_err(Hold::Rejected)?;
            let keys = trace.inner.keys();
            let visits = trace.n.get();
            let requested = trace.requested.get();
            assert_eq!(requested, 2 * visits);
            assert_eq!(visits, records.units.len() * 3 + usize::from(listed));
            assert!(keys.len() <= visits && records.units.len() <= limit);
            let vault_bytes = records.containers.iter().map(|v| rows[v].len()).sum();
            assert_eq!(vault_bytes, HEADER * records.containers.len() + WIDTH * (records.units.len() - 1));
            assert!(records.containers.len() <= MAX_OPENED && vault_bytes <= MAX_OPENED * MAX_VALUE_BYTES);
            Ok(Self { records, visits, requested, keys, vault_bytes })
        }

        fn metered_reads(&self) -> usize {
            // Include one side value per nonempty vault. No state family
            // has been assigned to these locally simulated side values.
            self.visits + self.records.containers.len()
        }

        fn receipt(&self) -> B32 {
            // A compact check of the trace only. This diagnostic is
            // outside both methods and does not authorize spending.
            let mut input = Vec::new();
            for k in &self.keys {
                input.extend(u16::try_from(k.len()).unwrap().to_be_bytes());
                input.extend(k);
            }
            keccak256(&input)
        }
    }

    // Constant-size observation of a complete sorted graph for an
    // explicitly new intent. Its hypothetical *outer* authorization must
    // bind the order body, network, operation version and this observation
    // together. Including a transaction id here would be circular.
    fn observed(graph: &Inherited, limit: usize) -> B32 {
        let n = graph.units.len();
        assert!(n > 0 && n <= limit && limit <= MAX_UNITS);
        let mut bytes = Vec::with_capacity(HEADER_WIDTH + n * ITEM_WIDTH);
        bytes.extend(b"TEST");
        bytes.extend(NETWORK);
        bytes.extend(19u32.to_be_bytes());
        bytes.extend(u32::try_from(n).unwrap().to_be_bytes());
        for (item, r) in &graph.units {
            assert_eq!(*item, r.item);
            bytes.extend(item.work);
            bytes.push(item.class);
            bytes.extend(item.serial.to_be_bytes());
            bytes.extend(r.work);
            bytes.extend(r.unit);
            bytes.extend(r.holder);
            bytes.extend(r.nonce.to_be_bytes());
        }
        assert_eq!(bytes.len(), HEADER_WIDTH + n * ITEM_WIDTH);
        keccak256(&bytes)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Observation {
        Legacy,
        Archive,
        Contents(B32),
    }

    // Upstream authorization is an independent fixture input. It cannot
    // be supplied or amended by a witness, and it is never signed here.
    #[derive(Clone)]
    struct Approved {
        network: B32,
        rule: u32,
        order: Trusted,
        basis: Observation,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Compared {
        now: Scan,
        prior: Option<Scan>,
    }

    impl Approved {
        fn anchored(f: &Protected) -> Self {
            Self { network: NETWORK, rule: 19, order: f.intent.clone(), basis: Observation::Archive }
        }

        fn contents(f: &Protected, archive: &Retained<'_>, limit: usize) -> Trial<Self> {
            archive.check(&f.intent)?;
            let prior = Scan::read(archive.post, archive.side, &f.intent, false, limit)?;
            let mut order = f.intent.clone();
            // This alternative never consults a hidden checkpoint during
            // validation. The client can keep its own observed evidence.
            order.checkpoint = ZERO32;
            order.height = 0;
            Ok(Self {
                network: NETWORK,
                rule: 19,
                order,
                basis: Observation::Contents(observed(&prior.records, limit)),
            })
        }

        fn check(&self, current: &dyn StateView, live: &Rows, retained: Option<&Retained<'_>>) -> Trial<Compared> {
            if self.network != NETWORK || self.rule != 19 {
                return Err(Hold::Authority);
            }
            match self.basis {
                Observation::Legacy => Err(Hold::Unsupported),
                Observation::Archive => {
                    let archive = retained.ok_or(Hold::ArchiveUnavailable)?;
                    archive.check(&self.order)?;
                    let prior = Scan::read(archive.post, archive.side, &self.order, false, DOUBLE_LIMIT)?;
                    let now = Scan::read(current, live, &self.order, true, DOUBLE_LIMIT)?;
                    if now.records != prior.records {
                        return Err(Hold::Changed);
                    }
                    Ok(Compared { now, prior: Some(prior) })
                }
                Observation::Contents(expected) => {
                    if self.order.height != 0 || self.order.checkpoint != ZERO32 || expected == ZERO32 {
                        return Err(Hold::Authority);
                    }
                    let now = Scan::read(current, live, &self.order, true, SINGLE_LIMIT)?;
                    if observed(&now.records, SINGLE_LIMIT) != expected {
                        return Err(Hold::Changed);
                    }
                    Ok(Compared { now, prior: None })
                }
            }
        }
    }

    fn inputs<'a>(f: &'a Protected, a: &'a Accepted) -> Retained<'a> {
        Retained { accepted: a, post: &f.before, side: &f.input.original_vaults }
    }

    fn with_size(inner: usize) -> Protected {
        let mut s = Scene::example();
        let rows = sample_branch(&mut s, TOP, 1, inner);
        let mut root = s.unit(TOP);
        s.extra.replace(TOP, &mut root, rows).unwrap();
        TOP.save(&mut s.state, &root).unwrap();
        Protected::list(s)
    }

    #[test]
    fn signer_preview_from_a_verified_witness_agrees_with_an_archived_fork() {
        let f = Protected::example();
        let accepted = Accepted::materialized(&f);
        let archive = inputs(&f, &accepted);
        let fork = f.before.fork();
        let retained = Retained { post: &fork, ..archive };
        let a = Approved::anchored(&f);
        let b = Approved::contents(&f, &retained, SINGLE_LIMIT).unwrap();
        let verified = original(Some(&f.intent), &f.input).unwrap();
        let (app, reg) = accepted.roots;
        let compact = State::decode_witness(&f.input.witness, &app, &reg).unwrap();
        let from_proof = Retained { post: &compact, ..retained };
        let online = Approved::contents(&f, &from_proof, SINGLE_LIMIT).unwrap();
        assert_eq!(online.basis, b.basis);
        assert_eq!(b.basis, Observation::Contents(observed(&verified, SINGLE_LIMIT)));
        assert_eq!(a.order.order.bind, b.order.order.bind);
        let state = &f.current.state;
        let side = &f.current.extra.vaults;
        let full = a.check(state, side, Some(&retained)).unwrap();
        let thin = a.check(state, side, Some(&from_proof)).unwrap();
        assert_eq!(full, thin);
        let prior = full.prior.unwrap();
        assert_eq!(prior.records, verified);
        assert_eq!(prior.keys, f.required);
        let current = b.check(state, side, None).unwrap();
        assert_eq!(current.now, full.now);
        assert!(current.prior.is_none());
        assert_eq!(current.now.records, verified);
        let mut keys = f.required.clone();
        keys.insert(keys::order(&a.order.id()));
        assert_eq!(current.now.keys, keys);
        assert_eq!(a.check(state, side, None), Err(Hold::ArchiveUnavailable));
        assert_eq!(f.validate(), Ok(()));
    }

    #[test]
    fn the_archived_origin_is_independent_of_the_requested_order_and_the_proof_provider() {
        let f = Protected::example();
        let a = Approved::anchored(&f);
        let accepted = Accepted::materialized(&f);
        let side = &f.current.extra.vaults;
        let current = &f.current.state;
        for changed in 0..6 {
            let mut other = accepted.clone();
            match changed {
                0 => other.root = [79; 32],
                1 => other.height += 1,
                2 => other.network = [80; 32],
                3 => other.rule += 1,
                4 => other.roots.0 = [76; 32],
                _ => other.roots.1 = [78; 32],
            }
            let archive = inputs(&f, &other);
            assert_eq!(a.check(current, side, Some(&archive)), Err(Hold::Branch));
            assert!(matches!(Approved::contents(&f, &archive, SINGLE_LIMIT), Err(Hold::Branch)));
        }
        let archive = inputs(&f, &accepted);
        let mut alternate = f.before.fork();
        change_binding(&mut alternate, LEAF, 0);
        let stale = Retained { post: &alternate, ..archive };
        assert_eq!(a.check(current, side, Some(&stale)), Err(Hold::Branch));
        let mut invented = f.input.clone();
        let key = keys::unit(&TOP.work, TOP.class, TOP.serial);
        invented.parent_proof = checkpoint(&alternate, &key).encode();
        invented.witness = alternate.witness(&f.required).encode_witness();
        assert!(original(Some(&f.intent), &invented).is_err());
        assert_eq!(Record::capture(&alternate, TOP).unwrap().unit, f.intent.order.bind);
        let mut wrong = Approved::contents(&f, &archive, SINGLE_LIMIT).unwrap();
        wrong.basis = Observation::Contents(observed(
            &Scan::read(&alternate, archive.side, &f.intent, false, SINGLE_LIMIT).unwrap().records,
            SINGLE_LIMIT,
        ));
        assert_eq!(wrong.check(current, side, None), Err(Hold::Changed));
    }

    #[test]
    fn missing_history_stays_unavailable_and_missing_current_data_stops_both_options() {
        let f = Protected::example();
        let accepted = Accepted::materialized(&f);
        let archive = inputs(&f, &accepted);
        let a = Approved::anchored(&f);
        let b = Approved::contents(&f, &archive, SINGLE_LIMIT).unwrap();
        let state = &f.current.state;
        let side = &f.current.extra.vaults;
        let missing = keys::work(&LEAF.work);
        let mut less = f.required.clone();
        assert!(less.remove(&missing));
        let old = f.before.witness(&less);
        assert_eq!(old.roots(), accepted.roots);
        let short = Retained { post: &old, ..archive };
        assert_eq!(a.check(state, side, Some(&short)), Err(Hold::WitnessGap));
        assert!(matches!(Approved::contents(&f, &short, SINGLE_LIMIT), Err(Hold::WitnessGap)));
        less.insert(keys::order(&f.intent.id()));
        let now = state.witness(&less);
        for mandate in [&a, &b] {
            assert_eq!(mandate.check(&now, side, Some(&archive)), Err(Hold::WitnessGap));
        }
        let mut some = side.clone();
        some.remove(&MID);
        let short = Retained { side: &some, ..archive };
        assert_eq!(a.check(state, side, Some(&short)), Err(Hold::Rejected(Stop::Missing)));
        assert!(b.check(state, side, None).is_ok());
        assert_eq!(b.check(state, &some, None), Err(Hold::Rejected(Stop::Missing)));
        assert_eq!(a.check(state, &some, Some(&archive)), Err(Hold::Rejected(Stop::Missing)));
    }

    #[test]
    fn no_request_can_silently_upgrade_or_reuse_a_legacy_authorization() {
        let f = Protected::example();
        let accepted = Accepted::materialized(&f);
        let archive = inputs(&f, &accepted);
        let state = &f.current.state;
        let side = &f.current.extra.vaults;
        let old = Approved { basis: Observation::Legacy, ..Approved::anchored(&f) };
        assert_eq!(old.check(state, side, Some(&archive)), Err(Hold::Unsupported));
        assert_eq!(f.validate(), Ok(()));
        let b = Approved::contents(&f, &archive, SINGLE_LIMIT).unwrap();
        let a = Approved::anchored(&f);
        let confused = Approved { basis: b.basis, ..a.clone() };
        assert_eq!(confused.check(state, side, None), Err(Hold::Authority));
        let confused = Approved { basis: Observation::Archive, ..b.clone() };
        assert_eq!(confused.check(state, side, Some(&archive)), Err(Hold::Branch));
        for source in [a, b] {
            for field in 0..6 {
                let mut changed = source.clone();
                match field {
                    0 => changed.rule += 1,
                    1 => changed.network = [59; 32],
                    2 => changed.order.transaction = [81; 32],
                    3 => changed.order.order.unit_price += 1,
                    4 => changed.order.order.maker = wallet(4),
                    _ => changed.order.order.taker = wallet(9),
                }
                assert!(changed.check(state, side, Some(&archive)).is_err());
            }
        }
        assert_eq!(f.validate(), Ok(()));
    }

    #[test]
    fn both_choices_recheck_every_descendant_after_earlier_writes() {
        let f = Protected::example();
        let accepted = Accepted::materialized(&f);
        let archive = inputs(&f, &accepted);
        let a = Approved::anchored(&f);
        let b = Approved::contents(&f, &archive, SINGLE_LIMIT).unwrap();
        let state = &f.current.state;
        let side = &f.current.extra.vaults;
        let roots = state.roots();
        for piece in [MID, LEAF, OTHER] {
            for field in 0..7 {
                let mut block = Overlay::new(state);
                change_binding(&mut block, piece, field);
                assert_eq!(Record::capture(&block, TOP).unwrap().unit, f.intent.order.bind);
                let before = block.diff().clone();
                for method in [&a, &b] {
                    let result = method.check(&block, side, Some(&archive));
                    if field < 5 {
                        assert_eq!(result, Err(Hold::Changed));
                    } else {
                        assert_eq!(result, Err(Hold::Rejected(Stop::Stale)));
                    }
                }
                assert_eq!(*block.diff(), before);
            }
        }
        let mut block = Overlay::new(state);
        let old = LEAF.load(&block).unwrap();
        let mut next = old.clone();
        next.unit_manifest = [75; 32];
        LEAF.save(&mut block, &next).unwrap();
        next.unit_manifest = old.unit_manifest;
        next.content_version += 1;
        LEAF.save(&mut block, &next).unwrap();
        for method in [&a, &b] {
            assert!(method.check(&block, side, Some(&archive)).is_err());
        }
        assert_eq!(state.roots(), roots);
    }

    #[test]
    fn no_checked_observation_can_be_replayed_after_title_changes() {
        let f = Protected::example();
        let accepted = Accepted::materialized(&f);
        let archive = inputs(&f, &accepted);
        let a = Approved::anchored(&f);
        let b = Approved::contents(&f, &archive, SINGLE_LIMIT).unwrap();
        let side = &f.current.extra.vaults;
        let mut block = Overlay::new(&f.current.state);
        for method in [&a, &b] {
            method.check(&block, side, Some(&archive)).unwrap();
        }
        // Consume the fixture order once. No market action is executed.
        let diff = f.plan(&block).unwrap();
        block.absorb(diff);
        for method in [&a, &b] {
            assert_eq!(method.check(&block, side, Some(&archive)), Err(Hold::Rejected(Stop::Missing)));
        }
        typed::put(&mut block, &keys::order(&f.intent.id()), &f.intent.order).unwrap();
        for method in [&a, &b] {
            assert_eq!(method.check(&block, side, Some(&archive)), Err(Hold::Rejected(Stop::Custody)));
        }
        assert_eq!(f.current.unit(TOP).holder, wallet(1));
        assert_eq!(TOP.load(&block).unwrap().holder, wallet(2));
    }

    // A guard for reasoning about a possible future multi-part read.
    // This is a necessary consistency test only. A positive result never
    // authorizes an incomplete comparison or permits a state transition.
    struct Snapshot {
        checkpoint: B32,
        ordinal: u32,
        authority: Approved,
        state: chain_state::Prepared,
        rows: Rows,
    }

    impl Snapshot {
        fn unchanged(&self, checkpoint: B32, ordinal: u32, auth: &Approved, current: &State, rows: &Rows) -> bool {
            let prior = &self.authority;
            checkpoint == self.checkpoint
                && ordinal == self.ordinal
                && auth.rule == prior.rule
                && auth.network == prior.network
                && auth.basis == prior.basis
                && auth.order.order == prior.order.order
                && auth.order.transaction == prior.order.transaction
                && auth.order.checkpoint == prior.order.checkpoint
                && auth.order.height == prior.order.height
                && current.is_base_of(&self.state)
                && *rows == self.rows
        }
    }

    #[test]
    fn a_snapshot_cannot_be_carried_across_a_change_even_if_parent_bytes_are_unchanged() {
        let f = Protected::example();
        let accepted = Accepted::materialized(&f);
        let archive = inputs(&f, &accepted);
        let b = Approved::contents(&f, &archive, SINGLE_LIMIT).unwrap();
        let mut state = f.current.state.fork();
        let side = &f.current.extra.vaults;
        let prefix = Snapshot {
            checkpoint: [60; 32],
            ordinal: 7,
            authority: b.clone(),
            state: state.prepare(Diff::new()).unwrap(),
            rows: side.clone(),
        };
        assert!(prefix.unchanged([60; 32], 7, &b, &state, side));
        assert!(!prefix.unchanged([60; 32], 8, &b, &state, side));
        assert!(!prefix.unchanged([61; 32], 7, &b, &state, side));
        let mut other = b.clone();
        other.basis = Observation::Contents([77; 32]);
        assert!(!prefix.unchanged([60; 32], 7, &other, &state, side));
        let mut rows = side.clone();
        rows.remove(&MID);
        assert!(!prefix.unchanged([60; 32], 7, &b, &state, &rows));
        let work = LEAF.artwork(&state).unwrap();
        let root = TOP.load(&state).unwrap();
        change_binding(&mut state, LEAF, 0);
        assert_eq!(TOP.load(&state).unwrap(), root);
        assert!(!prefix.unchanged([60; 32], 7, &b, &state, side));
        typed::put(&mut state, &keys::work(&LEAF.work), &work).unwrap();
        assert_eq!(state.roots(), f.current.state.roots());
        assert!(!prefix.unchanged([60; 32], 7, &b, &state, side));
    }

    fn extra_child(inner: usize) -> Protected {
        let mut s = Scene::example();
        let mut rows = sample_branch(&mut s, TOP, 1, inner);
        let leaf = specimen(MAX_UNITS + 1);
        let branch = rows.rows.last_mut().unwrap();
        let parent = branch.child;
        let mut p = s.unit(parent);
        assert_eq!(p.vault_hash, ZERO32);
        let example = specimen(BRANCHES + 1);
        let mut c = s.unit(example);
        c.lock_ref = parent.id();
        let w = example.artwork(&s.state).unwrap();
        let class = example.edition(&s.state).unwrap();
        typed::put(&mut s.state, &keys::work(&leaf.work), &w).unwrap();
        typed::put(&mut s.state, &keys::nft_class(&leaf.work, leaf.class), &class).unwrap();
        leaf.save(&mut s.state, &c).unwrap();
        let nested = Vault { seq: 0, rows: vec![Entry::from_unit(leaf, &c, 0, 0)] };
        s.extra.replace(parent, &mut p, nested).unwrap();
        parent.save(&mut s.state, &p).unwrap();
        *branch = Entry::from_unit(parent, &p, 1, 0);
        let mut root = s.unit(TOP);
        s.extra.replace(TOP, &mut root, rows).unwrap();
        TOP.save(&mut s.state, &root).unwrap();
        Protected::list(s)
    }

    #[test]
    fn one_extra_unit_stops_before_an_additional_record_is_read() {
        let f = extra_child(2);
        let accepted = Accepted::materialized(&f);
        let archive = inputs(&f, &accepted);
        let state = &f.current.state;
        let rows = &f.current.extra.vaults;
        assert_eq!(f.required.len(), 3 * (DOUBLE_LIMIT + 1));
        assert_eq!(Approved::anchored(&f).check(state, rows, Some(&archive)), Err(Hold::Limit(3 * DOUBLE_LIMIT)));
        let b = Approved::contents(&f, &archive, SINGLE_LIMIT).unwrap();
        b.check(state, rows, None).unwrap();
        let f = extra_child(5);
        let accepted = Accepted::materialized(&f);
        let archive = inputs(&f, &accepted);
        assert_eq!(f.required.len(), 3 * (SINGLE_LIMIT + 1));
        assert!(matches!(Approved::contents(&f,&archive,SINGLE_LIMIT),Err(Hold::Limit(n)) if n==3*SINGLE_LIMIT));
        let uncapped_preview = Approved::contents(&f, &archive, MAX_UNITS).unwrap();
        assert_eq!(
            uncapped_preview.check(&f.current.state, &f.current.extra.vaults, None),
            Err(Hold::Limit(3 * SINGLE_LIMIT + 1))
        );
    }

    #[test]
    fn the_budget_counts_each_unit_even_when_work_and_class_repeat() {
        let mut s = Scene::example();
        s.operate(wallet(1), TOP, Deposit(LEAF), 20).unwrap();
        let mut parent = s.unit(TOP);
        let mut rows = s.extra.load(TOP, &parent).unwrap();
        let second = Piece { serial: 2, ..LEAF };
        let mut class = LEAF.edition(&s.state).unwrap();
        class.minted = 2;
        class.excluded_qty = 2;
        typed::put(&mut s.state, &keys::nft_class(&second.work, second.class), &class).unwrap();
        let unit = s.unit(LEAF);
        second.save(&mut s.state, &unit).unwrap();
        rows.rows.push(Entry::from_unit(second, &unit, 0, 0));
        s.extra.replace(TOP, &mut parent, rows).unwrap();
        TOP.save(&mut s.state, &parent).unwrap();
        let f = Protected::list(s);
        let accepted = Accepted::materialized(&f);
        let archive = inputs(&f, &accepted);
        let b = Approved::contents(&f, &archive, SINGLE_LIMIT).unwrap();
        let side = &f.current.extra.vaults;
        let counts = b.check(&f.current.state, side, None).unwrap().now;
        assert_eq!((counts.records.units.len(), counts.keys.len()), (3, 8));
        assert_eq!((counts.requested, counts.visits, counts.metered_reads()), (20, 10, 11));
        let mut fresh = Overlay::new(&f.current.state);
        change_binding(&mut fresh, second, 4);
        assert_eq!(b.check(&fresh, side, None), Err(Hold::Changed));
    }

    // One byte to compare two hypothetical layouts. No actual wire value,
    // operation version, family or price is assigned here.
    const ARCHIVE_EXTRA: usize = 1 + 8 + 32;
    const CONTENTS_EXTRA: usize = 1 + 32;

    fn order_bytes(f: &Protected, extra: usize) -> u64 {
        let key = keys::order(&f.intent.id());
        let mut value = f.current.state.get(&key).unwrap().unwrap();
        // Size a hypothetical suffix without writing it to any state.
        let base = work::record_size(&key, Some(&value));
        let mut diff = Diff::new();
        diff.insert(key.clone(), Some(value.clone()));
        assert_eq!(new_state_bytes(&f.before, &diff).unwrap(), base);
        assert_eq!(new_state_bytes(&f.current.state, &diff).unwrap(), 0);
        value.resize(value.len() + extra, 1);
        diff.insert(key, Some(value));
        let bytes = new_state_bytes(&f.before, &diff).unwrap();
        assert_eq!(bytes, base + extra as u64);
        assert_eq!(new_state_bytes(&f.current.state, &diff).unwrap(), extra as u64);
        bytes
    }

    fn market_reference(r: &Rules, extra: usize) -> (u64, u64) {
        // Reference one secp256k1 wallet, existing market inputs and
        // maximum policy read. Other signature paths need their own quote.
        let grow = u64::from(r.state_ru_per_byte);
        let listing = work::ru_used(
            cost::CREATE + cost::EVENT + work::POLICY_READ_MAX,
            work::SECP256K1_SIG_WORK,
            cost::ORDER_BYTES
                + cost::MAKER_ORDERS_BYTES
                + cost::QUEUE_BYTES
                + work::ENVELOPE_STATE_BYTES
                + extra as u64,
            grow,
        );
        let fill = work::ru_used(
            cost::FILL
                + cost::FILL_PER_SHARE * 2 * u64::from(r.max_split_recipients)
                + r.prices().read()
                + cost::holder_prepay(r.state_ru_per_byte)
                + work::POLICY_READ_MAX,
            work::SECP256K1_SIG_WORK,
            cost::FILL_BYTES
                + cost::FILL_LIST_AT_BYTES
                + cost::FILL_LIST_BYTES
                + cost::ESCROW_BYTES
                + work::ENVELOPE_STATE_BYTES,
            grow,
        );
        (listing, fill)
    }

    // Count only application hashes. Price-table reads already account
    // for tree lookup. Include tag hashes, ABI lengths and worst padding.
    // Every full scan has a transaction ID lookup. Each unit has two
    // tagged binds, each non-root another two tagged DerivedIds, and
    // each opened vault two DerivedIds and a tagged vault digest.
    // A rejected over-limit traversal can see more queued edges than
    // units, so bound all 33 containers at full width in that case.
    fn hashes(units: usize, containers: usize, edges: usize) -> (usize, usize) {
        assert!(units <= MAX_UNITS && containers <= MAX_OPENED && edges <= BRANCHES * containers);
        let calls = 2 + 4 * units + 4 * (units - 1) + 6 * containers;
        let bytes = 160 + 480 * units + 320 * (units - 1) + 547 * containers + WIDTH * edges;
        (calls, bytes)
    }

    fn additional_work_bounds(both: bool, n: usize) -> (usize, usize, usize) {
        let per = 3 * n + MAX_OPENED;
        let (calls, bytes) = hashes(n, MAX_OPENED, MAX_OPENED * BRANCHES);
        if both {
            // One extra retained checkpoint, order and two root hashes
            // against the authenticated state, each including its tag.
            (2 * per + 2, 2 * calls + 4, 2 * bytes + 320)
        } else {
            (per + 1, calls + 1, bytes + HEADER_WIDTH + n * ITEM_WIDTH)
        }
    }

    #[test]
    fn bounded_read_work_is_distinct_from_prices_for_new_computation() {
        let r = Rules::v1(NETWORK);
        let p = r.prices().read();
        assert_eq!(p, work::COLD_PRESENT_READ);
        let f = Protected::example();
        assert_eq!(order_bytes(&f, 0), cost::ORDER_BYTES);
        for (mode, both, n, extra) in
            [("A", true, DOUBLE_LIMIT, ARCHIVE_EXTRA), ("B", false, SINGLE_LIMIT, CONTENTS_EXTRA)]
        {
            let bytes = order_bytes(&f, extra);
            let (listing, fill) = market_reference(&r, extra);
            let (reads, calls, hash_bytes) = additional_work_bounds(both, n);
            let read_ru = reads as u64 * p;
            let room = r.max_tx_work.checked_sub(listing.max(fill) + read_ru).unwrap();
            assert!(room > 0);
            assert_eq!(order_bytes(&f, extra), cost::ORDER_BYTES + extra as u64);
            println!("budget {mode} units={n} extra={extra} order={bytes} list={listing} fill={fill} reads={reads} read_ru={read_ru} hash_calls={calls} hash_bytes={hash_bytes} unallocated={room}");
        }
        let (a, _, _) = additional_work_bounds(true, MAX_UNITS);
        let (b, _, _) = additional_work_bounds(false, MAX_UNITS);
        assert!(a as u64 * p > r.max_tx_work && b as u64 * p > r.max_tx_work);
        println!(
            "reference read={p} state={} limit={} sig={} tx_bytes={} block_bytes={} split={}",
            r.state_ru_per_byte,
            r.max_tx_work,
            work::SECP256K1_SIG_WORK,
            r.max_tx_bytes,
            r.block_max_bytes,
            r.max_split_recipients
        );
    }

    // Independently verify what the client displays. The accepted root
    // comes from the client's chain view. A directory or seller may
    // provide the bytes but cannot choose the root for this check.
    fn display(auth: &Approved, accepted: &Accepted, packet: &Evidence) -> Trial<Inherited> {
        if auth.network != NETWORK
            || auth.rule != 19
            || accepted.network != auth.network
            || accepted.rule != auth.rule
            || accepted.height == 0
            || accepted.root == ZERO32
        {
            return Err(Hold::Branch);
        }
        let mut request = auth.order.clone();
        match auth.basis {
            Observation::Legacy => return Err(Hold::Unsupported),
            Observation::Archive => {
                if request.height != accepted.height || request.checkpoint != accepted.root {
                    return Err(Hold::Branch);
                }
            }
            Observation::Contents(_) => {
                if request.height != 0 || request.checkpoint != ZERO32 {
                    return Err(Hold::Authority);
                }
                request.height = accepted.height;
                request.checkpoint = accepted.root;
            }
        }
        let proof = StateProof::decode(&packet.parent_proof).map_err(|_| Hold::Branch)?;
        if (proof.fields.app_state_root, proof.fields.registration_root) != accepted.roots {
            return Err(Hold::Branch);
        }
        let graph = original(Some(&request), packet).map_err(Hold::Rejected)?;
        let limit = if auth.basis == Observation::Archive { DOUBLE_LIMIT } else { SINGLE_LIMIT };
        if graph.units.len() > limit {
            return Err(Hold::Limit(3 * limit));
        }
        if let Observation::Contents(expected) = auth.basis {
            if observed(&graph, limit) != expected {
                return Err(Hold::Changed);
            }
        }
        Ok(graph)
    }

    #[test]
    fn a_client_can_recover_the_exact_preview_without_trusting_a_directory() {
        let f = Protected::example();
        let accepted = Accepted::materialized(&f);
        let archive = inputs(&f, &accepted);
        let a = Approved::anchored(&f);
        let b = Approved::contents(&f, &archive, SINGLE_LIMIT).unwrap();
        let direct = display(&a, &accepted, &f.input).unwrap();
        assert_eq!(direct, display(&b, &accepted, &f.input).unwrap());
        assert_eq!(direct.units.len(), 4);
        let key = keys::unit(&TOP.work, TOP.class, TOP.serial);
        let mut different = f.before.fork();
        change_binding(&mut different, LEAF, 0);
        let second = checkpoint(&different, &key);
        let other = Accepted { root: second.block_root(), roots: different.roots(), ..accepted.clone() };
        let fake = Evidence {
            parent_proof: second.encode(),
            witness: different.witness(&f.required).encode_witness(),
            original_vaults: f.input.original_vaults.clone(),
        };
        // The alternative history is internally consistent and even
        // preserves the parent bind. It is not the approved inventory.
        second.verify(&other.root).unwrap();
        assert_eq!(Record::capture(&different, TOP).unwrap().unit, f.intent.order.bind);
        assert_eq!(display(&a, &other, &fake), Err(Hold::Branch));
        assert_eq!(display(&b, &other, &fake), Err(Hold::Changed));
        let mut missing = f.input.clone();
        missing.original_vaults.remove(&MID);
        for auth in [&a, &b] {
            assert_eq!(display(auth, &accepted, &fake), Err(Hold::Branch));
            assert_eq!(display(auth, &accepted, &missing), Err(Hold::Rejected(Stop::Missing)));
        }
    }

    fn sample(f: Protected) {
        let r = Rules::v1(NETWORK);
        let p = r.prices().read();
        let accepted = Accepted::materialized(&f);
        let archive = inputs(&f, &accepted);
        archive.check(&f.intent).unwrap();
        let state = &f.current.state;
        let side = &f.current.extra.vaults;
        // Measure even the oversized cases off the authorization path.
        let then = Scan::read(archive.post, archive.side, &f.intent, false, MAX_UNITS).unwrap();
        let now = Scan::read(state, side, &f.intent, true, MAX_UNITS).unwrap();
        assert_eq!(then.records, now.records);
        let n = now.records.units.len();
        let k = now.records.containers.len();
        assert_eq!(then.keys, f.required);
        let mut current = f.required.clone();
        current.insert(keys::order(&f.intent.id()));
        assert_eq!(current, now.keys);
        assert_eq!(now.vault_bytes, then.vault_bytes);
        let (app, reg) = state.roots();
        let live_witness = state.witness(&now.keys).encode_witness();
        let partial = State::decode_witness(&live_witness, &app, &reg).unwrap();
        assert_eq!(Scan::read(&partial, side, &f.intent, true, MAX_UNITS).unwrap(), now);
        let a = Approved::anchored(&f);
        let b = Approved::contents(&f, &archive, MAX_UNITS).unwrap();
        let left = a.check(state, side, Some(&archive));
        let right = b.check(state, side, None);
        if n <= DOUBLE_LIMIT {
            let ok = left.unwrap();
            assert_eq!(ok.now, now);
            assert_eq!(ok.prior.unwrap(), then);
        } else {
            assert_eq!(left, Err(Hold::Limit(DOUBLE_LIMIT * 3)));
        }
        if n <= SINGLE_LIMIT {
            let ok = right.unwrap();
            assert_eq!(ok.now, now);
            assert!(ok.prior.is_none());
        } else {
            assert_eq!(right, Err(Hold::Limit(SINGLE_LIMIT * 3 + 1)));
        }
        let reads_a = 1 + then.metered_reads() + now.metered_reads();
        let reads_b = now.metered_reads();
        let (h, byte) = hashes(n, k, n - 1);
        let total = f.input.parent_proof.len() + f.input.witness.len() + then.vault_bytes;
        let historical_keys = chain_tx::hash::hex(&then.receipt());
        let current_keys = chain_tx::hash::hex(&now.receipt());
        println!("graph units={n} vaults={k} then_keys={} now_keys={} requests_old={} requests_live={} historical_bytes={total} current_witness={} side={} A_reads={reads_a} B_reads={reads_b} A_ru={} B_ru={} A_hashes={} B_hashes={} A_bytes={} B_bytes={}",
            then.keys.len(),now.keys.len(),then.requested,now.requested,live_witness.len(),now.vault_bytes,
            reads_a as u64*p,reads_b as u64*p,2*h+4,h+1,2*byte+320,byte+HEADER_WIDTH+n*ITEM_WIDTH);
        println!("sorted units={n} old={historical_keys} current={current_keys}");
    }

    #[test]
    fn compare_archive_costs_without_promoting_the_oversized_cases() {
        sample(Protected::list(Scene::example()));
        sample(Protected::example());
        for inner in [0, 1, 2, 5, BRANCHES] {
            sample(with_size(inner));
        }
    }

    // Measure the contents option without opening a sale or changing
    // another order's meaning. A cursor is local to a single immutable
    // execution position. It cannot outlive the borrowed side records.
    mod bounded {
        use super::*;
        use std::hint::black_box;
        use std::time::Instant;

        const SLICE: usize = 32;
        const ROUNDS: usize = 5;

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct Position {
            parent: B32,
            height: u64,
            ordinal: u32,
            revision: u64,
            time: u64,
        }

        const AT: Position = Position { parent: [71; 32], height: 701, ordinal: 7, revision: 11, time: 50 };

        #[derive(Debug, Default, Clone, PartialEq, Eq)]
        struct Hashes {
            lengths: BTreeMap<usize, usize>,
        }

        impl Hashes {
            fn input(&mut self, n: usize) {
                *self.lengths.entry(n).or_default() += 1;
            }
            fn tagged(&mut self, name: &str, n: usize) {
                self.input(name.len());
                self.input(n);
            }
            fn item_id(&mut self) {
                for _ in 0..2 {
                    self.tagged("6529.DerivedId.v1", 128);
                }
            }
            fn item(&mut self, child: bool, entries: usize) {
                self.tagged("6529.NftBind.v1", 160);
                self.tagged("6529.NftUnitBind.v1", 256);
                if child {
                    self.item_id();
                }
                if entries > 0 {
                    self.item_id();
                    self.tagged("6529.NftVault.v1", 160 + (4 + entries * WIDTH).next_multiple_of(32));
                }
            }
            fn totals(&self) -> (usize, usize, usize) {
                let mut calls = 0;
                let mut bytes = 0;
                let mut blocks = 0;
                for (&n, &count) in &self.lengths {
                    calls += count;
                    bytes += n * count;
                    blocks += (n / 136 + 1) * count;
                }
                (calls, bytes, blocks)
            }
        }

        // Metrics, with no authority or state transition attached.
        #[derive(Debug, Default, PartialEq, Eq)]
        struct Cost {
            units: usize,
            steps: usize,
            source_reads: usize,
            requests: usize,
            vaults: usize,
            edges: usize,
            side_bytes: usize,
            hashes: Hashes,
            max_slice_reads: usize,
            max_slice_hash_bytes: usize,
            final_bytes: usize,
            peak_queue: usize,
        }

        type PendingPiece = (Piece, Option<(Piece, Entry)>, u8);

        struct Cursor<'a> {
            at: Position,
            auth: &'a Approved,
            side: &'a Rows,
            order_id: B32,
            expected: B32,
            base: chain_state::Prepared,
            pending: Vec<PendingPiece>,
            graph: Inherited,
            costs: Cost,
            ceiling: usize,
        }

        fn trace(state: &State, budget: usize) -> Visits<'_> {
            Visits {
                inner: Recorder::new(state),
                budget,
                n: Cell::new(0),
                requested: Cell::new(0),
                previous: RefCell::new(None),
                limit: Cell::new(false),
                gap: Cell::new(false),
            }
        }

        fn read_error(trace: &Visits<'_>, error: Stop) -> Hold {
            if trace.gap.get() {
                Hold::WitnessGap
            } else if trace.limit.get() {
                Hold::Limit(trace.n.get())
            } else {
                Hold::Rejected(error)
            }
        }

        impl<'a> Cursor<'a> {
            fn begin(state: &State, side: &'a Rows, auth: &'a Approved, at: Position, ceiling: usize) -> Trial<Self> {
                let Observation::Contents(expected) = auth.basis else { return Err(Hold::Unsupported) };
                let ask = &auth.order.order;
                if !(1..=MAX_UNITS).contains(&ceiling)
                    || expected == ZERO32
                    || at.parent == ZERO32
                    || auth.network != NETWORK
                    || auth.rule != 19
                    || auth.order.transaction == ZERO32
                    || auth.order.checkpoint != ZERO32
                    || auth.order.height != 0
                    || !auth.order.root().numbered()
                    || ask.side != side::SELL
                    || ask.quantity != 1
                    || ask.filled != 0
                    || ask.maker == ZERO32
                    || word_address(&ask.maker).is_none()
                    || at.time < ask.start_ms
                    || at.time >= ask.expires_ms
                {
                    return Err(Hold::Authority);
                }
                let mut c = Self {
                    at,
                    auth,
                    side,
                    order_id: auth.order.id(),
                    expected,
                    base: state.prepare(Diff::new()).map_err(|_| Hold::Changed)?,
                    pending: vec![(auth.order.root(), None, 0)],
                    graph: Inherited { units: BTreeMap::new(), containers: BTreeSet::new() },
                    costs: Cost { peak_queue: 1, ..Cost::default() },
                    ceiling,
                };
                c.costs.hashes.tagged("6529.ObjectId.v1", 128);
                c.order(state)?;
                Ok(c)
            }

            fn order(&mut self, state: &State) -> Trial<()> {
                let reads = trace(state, 1);
                let stored: Order = typed::get_present(&reads, &keys::order(&self.order_id), "test listing")
                    .map_err(|_| read_error(&reads, Stop::Missing))?;
                self.costs.source_reads += reads.n.get();
                self.costs.requests += reads.requested.get();
                if stored != self.auth.order.order {
                    return Err(Hold::Changed);
                }
                Ok(())
            }

            fn same(&self, state: &State, side: &Rows, auth: &Approved, at: Position) -> Trial<()> {
                // References cannot be swapped for a later map, a second
                // intent, or a newly authenticated branch during a scan.
                if at != self.at
                    || !std::ptr::eq(side, self.side)
                    || !std::ptr::eq(auth, self.auth)
                    || !state.is_base_of(&self.base)
                {
                    return Err(Hold::Changed);
                }
                Ok(())
            }

            fn visit(
                &mut self,
                view: &dyn StateView,
                item: Piece,
                incoming: Option<(Piece, Entry)>,
                depth: u8,
            ) -> Check<()> {
                ensure(item.numbered() && !self.graph.units.contains_key(&item), Stop::Shape)?;
                let w = item.artwork(view)?;
                let class = item.edition(view)?;
                let u = item.load(view)?;
                ensure(w.status == Work::OPEN && w.birth_currency == CURRENCY, Stop::Retirement)?;
                ensure(class.numbering == numbering::AT_MINT && u.seed_state != 1, Stop::Unready)?;
                let work = work_bind(&item.work, &w);
                let unit = unit_bind(&work, item.class, item.serial, &u);
                if let Some((parent, _)) = incoming {
                    ensure(
                        u.status == VAULTED && u.holder == ZERO32 && u.flags == 0 && u.lock_ref == parent.id(),
                        Stop::Custody,
                    )?;
                    ensure(
                        matches!(
                            w.mutability,
                            mutability::FROZEN | mutability::PROPOSE | mutability::DECLARED | mutability::LIVE
                        ),
                        Stop::Unready,
                    )?;
                } else {
                    let ask = &self.auth.order.order;
                    ensure(
                        item == self.auth.order.root()
                            && u.status == Unit::HELD
                            && u.holder == ask.maker
                            && u.flags == market::LOCKED
                            && u.lock_ref == self.order_id,
                        Stop::Custody,
                    )?;
                    ensure(unit == ask.bind, Stop::Stale)?;
                }
                let vault = match (u.vault_hash, self.side.get(&item)) {
                    (ZERO32, None) => Vault::default(),
                    (ZERO32, Some(_)) => return Err(Stop::Shape),
                    (_, None) => return Err(Stop::Missing),
                    (expected, Some(bytes)) => {
                        ensure(depth < MAX_DEPTH && self.graph.containers.len() < MAX_OPENED, Stop::Depth)?;
                        self.graph.containers.insert(item);
                        self.costs.vaults += 1;
                        self.costs.side_bytes += bytes.len();
                        Vault::decode(bytes, item, expected, BRANCHES)?
                    }
                };
                ensure(depth + vault.height() <= MAX_DEPTH, Stop::Depth)?;
                if let Some((_, entry)) = incoming {
                    ensure(entry == Entry::from_unit(item, &u, vault.height(), entry.slot), Stop::Stale)?;
                }
                self.graph.units.insert(item, Record { item, work, unit, holder: u.holder, nonce: u.nonce });
                self.costs.units += 1;
                self.costs.edges += vault.rows.len();
                self.costs.hashes.item(incoming.is_some(), vault.rows.len());
                for row in vault.rows.into_iter().rev() {
                    self.pending.push((row.child, Some((item, row)), depth + 1));
                }
                ensure(self.pending.len() < 2 * BRANCHES, Stop::Depth)?;
                self.costs.peak_queue = self.costs.peak_queue.max(self.pending.len());
                Ok(())
            }

            // Advance or discard the entire cursor. No partial answer is
            // transferable, and no progress is written to the state.
            fn advance(mut self, state: &State, side: &Rows, auth: &Approved, at: Position) -> Trial<Self> {
                self.same(state, side, auth, at)?;
                if self.pending.is_empty() {
                    return Err(Hold::Unsupported);
                }
                let lookups = trace(state, 3 * SLICE);
                let old = self.costs.vaults;
                let start = self.costs.hashes.totals().1;
                for _ in 0..SLICE {
                    let Some((item, edge, depth)) = self.pending.pop() else { break };
                    if self.graph.units.len() >= self.ceiling {
                        return Err(Hold::Limit(self.graph.units.len()));
                    }
                    self.visit(&lookups, item, edge, depth).map_err(|e| read_error(&lookups, e))?;
                }
                self.costs.steps += 1;
                self.costs.source_reads += lookups.n.get();
                self.costs.requests += lookups.requested.get();
                let reads = lookups.n.get() + self.costs.vaults - old;
                self.costs.max_slice_reads = self.costs.max_slice_reads.max(reads);
                self.costs.max_slice_hash_bytes =
                    self.costs.max_slice_hash_bytes.max(self.costs.hashes.totals().1 - start);
                Ok(self)
            }

            fn finish(mut self, state: &State, side: &Rows, auth: &Approved, at: Position) -> Trial<Cost> {
                self.same(state, side, auth, at)?;
                if !self.pending.is_empty() || self.costs.units == 0 || self.costs.edges + 1 != self.costs.units {
                    return Err(Hold::Unsupported);
                }
                self.order(state)?;
                self.costs.final_bytes = HEADER_WIDTH + self.costs.units * ITEM_WIDTH;
                self.costs.hashes.input(self.costs.final_bytes);
                if observed(&self.graph, self.ceiling) != self.expected {
                    return Err(Hold::Changed);
                }
                Ok(self.costs)
            }
        }

        fn complete(state: &State, side: &Rows, auth: &Approved, at: Position, ceiling: usize) -> Trial<Cost> {
            let mut c = Cursor::begin(state, side, auth, at, ceiling)?;
            while !c.pending.is_empty() {
                c = c.advance(state, side, auth, at)?;
            }
            c.finish(state, side, auth, at)
        }

        fn reviewed(f: &Protected) -> Approved {
            let head = Accepted::materialized(f);
            Approved::contents(f, &inputs(f, &head), MAX_UNITS).unwrap()
        }

        #[test]
        fn a_partially_verified_bundle_never_changes_any_title_or_produces_a_result() {
            let f = with_size(2);
            let state = &f.current.state;
            let side = &f.current.extra.vaults;
            let auth = reviewed(&f);
            let before = state.entries().unwrap();
            let original = side.clone();
            for stop in 0..4 {
                let mut partial = Cursor::begin(state, side, &auth, AT, MAX_UNITS).unwrap();
                for _ in 0..stop {
                    partial = partial.advance(state, side, &auth, AT).unwrap();
                }
                assert_eq!(partial.finish(state, side, &auth, AT), Err(Hold::Unsupported));
                assert_eq!(state.entries().unwrap(), before);
                assert_eq!(*side, original);
            }
            let measured = complete(state, side, &auth, AT, MAX_UNITS).unwrap();
            assert_eq!((measured.units, measured.steps), (97, 4));
            assert_eq!(state.entries().unwrap(), before);
            assert_eq!(*side, original);
            assert_eq!(complete(state, side, &auth, AT, 96), Err(Hold::Limit(96)));
            assert_eq!(complete(state, side, &auth, AT, 97), Ok(measured));
            assert!(auth.check(state, side, None).is_ok());
        }

        #[test]
        fn changing_the_input_or_the_order_position_invalidates_all_progress() {
            let f = with_size(1);
            let s = &f.current.state;
            let side = &f.current.extra.vaults;
            let auth = reviewed(&f);
            let first = || Cursor::begin(s, side, &auth, AT, MAX_UNITS).unwrap().advance(s, side, &auth, AT).unwrap();
            for pos in [
                Position { height: AT.height + 1, ..AT },
                Position { parent: [72; 32], ..AT },
                Position { ordinal: AT.ordinal + 1, ..AT },
                Position { revision: AT.revision + 1, ..AT },
                Position { time: AT.time + 1, ..AT },
            ] {
                assert!(matches!(first().advance(s, side, &auth, pos), Err(Hold::Changed)));
            }
            let mut replacement = auth.clone();
            replacement.basis = Observation::Contents([77; 32]);
            assert!(matches!(first().advance(s, side, &replacement, AT), Err(Hold::Changed)));
            assert!(matches!(first().advance(s, &side.clone(), &auth, AT), Err(Hold::Changed)));
            let mut change = s.fork();
            let p = specimen(33);
            let was = p.artwork(&change).unwrap();
            let before = f.current.unit(TOP);
            change_binding(&mut change, p, 0);
            assert_eq!(TOP.load(&change).unwrap(), before);
            assert!(matches!(first().advance(&change, side, &auth, AT), Err(Hold::Changed)));
            typed::put(&mut change, &keys::work(&p.work), &was).unwrap();
            assert_eq!(change.roots(), s.roots());
            assert!(matches!(first().advance(&change, side, &auth, AT), Err(Hold::Changed)));
        }

        #[test]
        fn the_final_position_and_the_last_descendant_cannot_be_skipped() {
            let f = with_size(BRANCHES);
            let s = &f.current.state;
            let side = &f.current.extra.vaults;
            let auth = reviewed(&f);
            let mut c = Cursor::begin(s, side, &auth, AT, MAX_UNITS).unwrap();
            while !c.pending.is_empty() {
                c = c.advance(s, side, &auth, AT).unwrap();
            }
            let p = specimen(MAX_UNITS - 1);
            assert_eq!(c.costs.units, MAX_UNITS);
            let mut latest = s.fork();
            change_binding(&mut latest, p, 0);
            assert_eq!(TOP.load(&latest).unwrap(), f.current.unit(TOP));
            assert_eq!(c.finish(&latest, side, &auth, AT), Err(Hold::Changed));
            assert_eq!(complete(&latest, side, &auth, AT, MAX_UNITS), Err(Hold::Changed));
            let mut short = f.required.clone();
            short.insert(keys::order(&f.intent.id()));
            assert!(short.remove(&keys::work(&p.work)));
            let incomplete = s.witness(&short);
            assert_eq!(complete(&incomplete, side, &auth, AT, MAX_UNITS), Err(Hold::WitnessGap));
            let replay = complete(s, side, &auth, AT, MAX_UNITS).unwrap();
            assert_eq!(replay.units, MAX_UNITS);
            assert_eq!(replay.peak_queue, 63);
            assert_eq!(replay.steps, 34);
        }

        #[test]
        fn competition_with_an_ordinary_order_change_cannot_transfer_ownership_twice() {
            let f = Protected::example();
            let auth = reviewed(&f);
            let s = &f.current.state;
            let side = &f.current.extra.vaults;
            let mut before = Cursor::begin(s, side, &auth, AT, MAX_UNITS).unwrap();
            before = before.advance(s, side, &auth, AT).unwrap();
            let mut other = s.fork();
            // Simulate the ordinary handler consuming this exact order.
            // This reuses the old detached fixture on an independent fork.
            other.apply(&f.plan(s).unwrap()).unwrap();
            assert_eq!(before.finish(&other, side, &auth, AT), Err(Hold::Changed));
            assert_eq!(complete(&other, side, &auth, AT, MAX_UNITS), Err(Hold::Rejected(Stop::Missing)));
            assert_eq!(TOP.load(&other).unwrap().holder, wallet(2));
            assert_eq!(f.current.unit(TOP).holder, wallet(1));
            assert!(f.validate().is_ok());
        }

        #[test]
        fn the_probe_requires_exact_new_observations_and_a_live_order() {
            let f = Protected::example();
            let auth = reviewed(&f);
            let state = &f.current.state;
            let side = &f.current.extra.vaults;
            let ask = &auth.order.order;
            for t in [ask.start_ms - 1, ask.expires_ms, ask.expires_ms + 1] {
                assert_eq!(complete(state, side, &auth, Position { time: t, ..AT }, MAX_UNITS), Err(Hold::Authority));
            }
            for basis in [Observation::Legacy, Observation::Archive] {
                let changed = Approved { basis, ..auth.clone() };
                assert_eq!(complete(state, side, &changed, AT, MAX_UNITS), Err(Hold::Unsupported));
            }
            let mut wrong = auth.clone();
            wrong.order.order.unit_price += 1;
            assert_eq!(complete(state, side, &wrong, AT, MAX_UNITS), Err(Hold::Changed));
            let mut stale = auth.clone();
            stale.basis = Observation::Contents([79; 32]);
            assert_eq!(complete(state, side, &stale, AT, MAX_UNITS), Err(Hold::Changed));
            let mut partial = side.clone();
            partial.remove(&MID);
            assert_eq!(complete(state, &partial, &auth, AT, MAX_UNITS), Err(Hold::Rejected(Stop::Missing)));
            for piece in [MID, LEAF, OTHER] {
                for field in 0..7 {
                    let mut staged = state.fork();
                    change_binding(&mut staged, piece, field);
                    assert!(complete(&staged, side, &auth, AT, MAX_UNITS).is_err());
                }
            }
            assert_eq!(f.validate(), Ok(()));
        }

        fn sparse() -> Protected {
            let mut s = Scene::example();
            let mut outer = sample_branch(&mut s, TOP, 1, 0);
            for (offset, row) in outer.rows.iter_mut().enumerate() {
                let parent = row.child;
                let mut p = s.unit(parent);
                let child = specimen(BRANCHES + 1 + offset);
                let mut x = p.clone();
                x.lock_ref = parent.id();
                let w = parent.artwork(&s.state).unwrap();
                let class = parent.edition(&s.state).unwrap();
                typed::put(&mut s.state, &keys::work(&child.work), &w).unwrap();
                typed::put(&mut s.state, &keys::nft_class(&child.work, child.class), &class).unwrap();
                child.save(&mut s.state, &x).unwrap();
                let nest = Vault { seq: 0, rows: vec![Entry::from_unit(child, &x, 0, 0)] };
                s.extra.replace(parent, &mut p, nest).unwrap();
                parent.save(&mut s.state, &p).unwrap();
                *row = Entry::from_unit(parent, &p, 1, 0);
            }
            let mut top = s.unit(TOP);
            s.extra.replace(TOP, &mut top, outer).unwrap();
            TOP.save(&mut s.state, &top).unwrap();
            Protected::list(s)
        }

        #[test]
        fn sparse_and_dense_sets_require_different_work_at_the_same_size() {
            let mut costs = Vec::new();
            for f in [with_size(1), sparse()] {
                let auth = reviewed(&f);
                let check = complete(&f.current.state, &f.current.extra.vaults, &auth, AT, MAX_UNITS).unwrap();
                assert_eq!((check.units, check.edges, check.steps), (65, 64, 3));
                costs.push(check);
            }
            assert_eq!((costs[0].vaults, costs[1].vaults), (2, 33));
            assert_eq!(costs[0].source_reads, costs[1].source_reads);
            assert_eq!(costs[1].side_bytes - costs[0].side_bytes, 31 * HEADER);
            assert_eq!(costs[1].hashes.totals().0 - costs[0].hashes.totals().0, 31 * 6);
        }

        // The ordinary price functions account for the existing market
        // operation. A synthetic empty entry selects one signature price
        // and never reaches admission, recovery, signing or execution.
        fn baseline(f: &Protected, r: &Rules) -> (u64, u64) {
            use chain_tx::{
                header::ROLE_SIGNER,
                market_ops::{OrderCreate, OrderFill},
                Op, SigEntry,
            };
            let o = &f.intent.order;
            let create = Op::OrderCreate(Box::new(OrderCreate {
                side: o.side,
                work_id: o.work_id,
                class_index: o.class_index,
                serial: o.serial,
                quantity: o.quantity,
                unit_price: o.unit_price,
                end_unit_price: o.end_unit_price,
                pay_asset: o.pay_asset,
                start_ms: o.start_ms,
                expires_ms: o.expires_ms,
                taker: o.taker,
                maker_fee: o.maker_fee,
                bind: o.bind,
                min_keep: o.min_keep,
            }));
            let order_fill = Op::OrderFill(Box::new(OrderFill {
                order_ref: f.intent.id(),
                quantity: 1,
                serial: 0,
                limit: o.unit_price,
                taker_fee: Default::default(),
                signed: Vec::new(),
                co_sigs: Vec::new(),
            }));
            let price_entry = [SigEntry { role: ROLE_SIGNER, key_type: 1, sig: Vec::new(), proof: Vec::new() }];
            let listing = work::admission_bound(&create, &price_entry, r, true).unwrap();
            let fill = work::admission_bound(&order_fill, &price_entry, r, true).unwrap();
            let extra = order_bytes(f, CONTENTS_EXTRA) - order_bytes(f, 0);
            let combined = (listing + extra * u64::from(r.state_ru_per_byte), fill);
            assert_eq!(combined, market_reference(r, CONTENTS_EXTRA));
            combined
        }

        // Reference a one-wallet path only. Existing approvals, extra
        // signers and transaction-specific constraints remain independent.
        #[test]
        fn ordinary_market_work_and_added_bytes_are_separate_from_hash_work() {
            let f = Protected::example();
            let r = Rules::v1(NETWORK);
            let (listing, fill) = baseline(&f, &r);
            let before = f.current.state.roots();
            let diff = f.plan(&f.current.state).unwrap();
            let bytes = new_state_bytes(&f.current.state, &diff).unwrap();
            assert_eq!(f.current.state.roots(), before);
            assert!(bytes > 0);
            println!("standard listing={listing} fill={fill} title_bytes={bytes} order={} extra={} read={} growth={} policy={} signature={} limit={}",
                order_bytes(&f,0),CONTENTS_EXTRA,r.prices().read(),r.state_ru_per_byte,
                work::POLICY_READ_MAX,work::SECP256K1_SIG_WORK,r.max_tx_work);
        }

        // A separate warm map is for cost measurement only. Never use a
        // cache as the authority for a production comparison.
        struct Warm(BTreeMap<Vec<u8>, Vec<u8>>);

        impl Warm {
            fn load(state: &State, keys: &BTreeSet<Vec<u8>>) -> Self {
                Self(keys.iter().map(|k| (k.clone(), state.get(k).unwrap().unwrap())).collect())
            }
        }

        impl StateView for Warm {
            fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
                Ok(Some(self.0.get(key).expect("the measurement must cover every read").clone()))
            }
            fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
                panic!("no ranges in this measurement")
            }
        }

        fn cold_or_warm(view: &dyn StateView, side: &Rows, auth: &Approved, listed: bool) -> Scan {
            let scan = Scan::read(view, side, &auth.order, listed, MAX_UNITS).unwrap();
            assert_eq!(Observation::Contents(observed(&scan.records, MAX_UNITS)), auth.basis);
            scan
        }

        fn timings(mut run: impl FnMut()) -> [u128; 3] {
            run();
            let mut values = [0u128; ROUNDS];
            for entry in &mut values {
                let start = Instant::now();
                run();
                *entry = start.elapsed().as_nanos();
            }
            values.sort_unstable();
            [values[0], values[ROUNDS / 2], values[ROUNDS - 1]]
        }

        fn print_times(label: &str, phase: &str, samples: [u128; 3]) {
            println!("timing {label} {phase} min={} median={} max={}", samples[0], samples[1], samples[2]);
        }

        fn measure(label: &str, f: Protected) {
            let state = &f.current.state;
            let prior = &f.before;
            let side = &f.current.extra.vaults;
            let roots = state.roots();
            let auth = reviewed(&f);
            let a = cold_or_warm(prior, side, &auth, false);
            let b = cold_or_warm(state, side, &auth, true);
            let earlier = Warm::load(prior, &a.keys);
            let latest = Warm::load(state, &b.keys);
            assert_eq!(a.records, b.records);
            assert_eq!(cold_or_warm(&earlier, side, &auth, false), a);
            assert_eq!(cold_or_warm(&latest, side, &auth, true), b);
            let checked = complete(state, side, &auth, AT, MAX_UNITS).unwrap();
            let n = checked.units;
            let k = checked.vaults;
            assert_eq!(n, b.records.units.len());
            assert_eq!(k, b.records.containers.len());
            assert_eq!(checked.source_reads, b.visits + 1);
            assert_eq!(checked.requests, 2 * checked.source_reads);
            assert_eq!(checked.side_bytes, b.vault_bytes);
            assert_eq!(checked.edges, n - 1);
            assert_eq!(checked.steps, n.div_ceil(SLICE));
            assert!(checked.max_slice_reads <= 4 * SLICE);
            let (calls, bytes, blocks) = checked.hashes.totals();
            let (max_calls, max_bytes) = hashes(n, k, n - 1);
            assert_eq!(calls, max_calls + 1);
            assert!(bytes <= max_bytes + HEADER_WIDTH + ITEM_WIDTH * n);
            let r = Rules::v1(NETWORK);
            let (base_listing, base_fill) = baseline(&f, &r);
            let list_reads = a.metered_reads();
            let fill_reads = checked.source_reads + k;
            let list = base_listing + list_reads as u64 * r.prices().read();
            let fill = base_fill + fill_reads as u64 * r.prices().read();
            let repeat = fill + fill_reads as u64 * r.prices().read();
            // Use a matching distribution of input lengths outside the
            // timed allocations. This isolates the hash library's work.
            let inputs: Vec<_> = checked.hashes.lengths.iter().map(|(&len, &count)| (vec![19u8; len], count)).collect();
            println!("probe {label} units={n} vaults={k} steps={} list_reads={list_reads} fill_reads={fill_reads} calls={calls} hash_bytes={bytes} permutations={blocks} side_bytes={} last_bytes={} peak_reads={} peak_bytes={} queue={} list={list} fill={fill} repeat={repeat}",
                checked.steps,checked.side_bytes,checked.final_bytes,checked.max_slice_reads,checked.max_slice_hash_bytes,checked.peak_queue);
            print_times(
                label,
                "hash",
                timings(|| {
                    for (data, count) in &inputs {
                        for _ in 0..*count {
                            let _ = black_box(keccak256(black_box(data)));
                        }
                    }
                }),
            );
            print_times(
                label,
                "list",
                timings(|| {
                    let _ = black_box(cold_or_warm(&earlier, side, &auth, false));
                }),
            );
            print_times(
                label,
                "fill",
                timings(|| {
                    let _ = black_box(cold_or_warm(&latest, side, &auth, true));
                }),
            );
            print_times(
                label,
                "current",
                timings(|| {
                    let _ = black_box(cold_or_warm(state, side, &auth, true));
                }),
            );
            print_times(
                label,
                "slices",
                timings(|| {
                    let _ = black_box(complete(state, side, &auth, AT, MAX_UNITS).unwrap());
                }),
            );
            assert_eq!(state.roots(), roots);
        }

        #[test]
        fn measure_complete_verification_and_the_final_hash_separately_from_market_work() {
            measure("single", Protected::list(Scene::example()));
            measure("small", Protected::example());
            measure("outer", with_size(0));
            measure("inner", with_size(1));
            measure("sparse", sparse());
            measure("three", with_size(2));
            measure("six", with_size(5));
            measure("twelve", with_size(11));
            measure("full", with_size(BRANCHES));
        }

        // A private handler-level exercise. Every authority and computation
        // input in this module is a synthetic test fixture, never a signature.
        mod market_flow {
            use super::*;
            use crate::{
                handlers::{self, Cx},
                held_money,
                meter::{Meter, Metered},
                money,
                typed::{MakerOrders, Resale, Split},
                Block, EntryOrdinal, Params, Signer,
            };
            use chain_state::keys::HolderKind;
            use chain_tx::{
                header::{SigEntry, TxHeader},
                market_ops::{form, OrderCancel, OrderCancelEntry, OrderCreate, OrderFill},
                nft_ops::{self as no, split},
                versions, Op,
            };

            const ASK: u128 = 200;
            const BID: u128 = 220;
            const FUNDS: u128 = 10_000;
            const START: u64 = 900_000;
            const END: u64 = START + 3_600_000;
            const MAKE: B32 = [93; 32];
            const TAKE: B32 = [94; 32];
            const SWITCH: u32 = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;

            fn profile(v: u32) -> Params {
                let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
                for n in 1..=v {
                    r.version = n;
                    r.define(versions::definition(n).unwrap());
                    if let Some(params) = versions::entry_params(n) {
                        r.apply_params(&params).unwrap();
                    }
                }
                if v == SWITCH {
                    r.currency_asset = ids::asset_6529();
                    r.issuance_start_day = 20810;
                    r.min_tx_rule_version = SWITCH;
                }
                assert!(r.joint_19() && r.direct_orders3());
                assert!(r.accepts_op(0x140c, 1) && r.accepts_op(0x140e, 1));
                for op in 0x1447..=0x144a {
                    assert!(!r.accepts_op(op, 1));
                }
                Params::new(r)
            }

            // Fixed sensitivity inputs from the prior two debug runs. They
            // have no protocol standing. Never consult clocks at execution.
            #[derive(Clone, Copy, Eq, PartialEq, Debug)]
            struct Sample {
                first: u64,
                other: u64,
                rate: u64,
            }
            const STRESS: Sample = Sample { first: 25381, other: 20020, rate: 167 };

            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            enum Wait {
                Authority,
                Profile,
                Price,
                Listing,
                FutureFill,
                Fill,
                Prepaid,
                Changed,
                History,
                Unavailable,
                Ordinary,
                Shape,
                Stale,
                Expired,
            }
            type Attempt<T> = Result<T, Wait>;

            // The envelope and the order body are independent of the old
            // contents helper. Never derive a new approval from a legacy row.
            #[derive(Clone)]
            struct Confirmed {
                network: B32,
                rule: u32,
                order: Trusted,
                observation: Observation,
            }
            impl Confirmed {
                fn check(&self, p: &Params, now: u64) -> Attempt<B32> {
                    let o = &self.order.order;
                    if !p.joint_19()
                        || self.network != p.network_id
                        || self.rule != p.version
                        || o.pay_asset != p.currency_asset
                    {
                        return Err(Wait::Profile);
                    }
                    if self.order.transaction == ZERO32
                        || self.order.height != 0
                        || self.order.checkpoint != ZERO32
                        || o.maker != wallet(1)
                        || o.side != side::SELL
                        || !self.order.root().numbered()
                        || o.quantity != 1
                        || o.filled != 0
                        || o.counter != 0
                        || o.unit_price != ASK
                        || o.end_unit_price != ASK
                        || o.taker != ZERO32
                        || o.start_ms != START
                        || o.expires_ms != END
                    {
                        return Err(Wait::Authority);
                    }
                    if now < o.start_ms || now >= o.expires_ms {
                        return Err(Wait::Expired);
                    }
                    match self.observation {
                        Observation::Contents(x) if x != ZERO32 => Ok(x),
                        _ => Err(Wait::Authority),
                    }
                }
            }
            struct SampleState {
                state: State,
                records: Rows,
                consent: Confirmed,
                pieces: Vec<Piece>,
            }

            fn currency(s: &State, p: &Params, n: u8) -> u128 {
                money::balance(s, HolderKind::Address, &wallet(n), &p.currency_asset).unwrap()
            }
            fn locked(s: &State, p: &Params) -> u128 {
                held_money::held(s, &market::fill_id(&TAKE), &p.currency_asset).unwrap()
            }

            // Widths describe the actual draft tree, first the parent and
            // then zero or more of its nested vaults. No generated data is
            // taken from a network or a real wallet.
            fn world(p: &Params, widths: &[usize]) -> SampleState {
                assert!(!widths.is_empty() && widths.len() <= 1 + widths[0]);
                assert!(widths.iter().all(|n| (1..=BRANCHES).contains(n)));
                let mut scene = Scene::example();
                let mut children = Vec::new();
                let mut items = vec![TOP];
                let mut next = 1;
                for &n in widths {
                    let group: Vec<_> = (next..next + n).map(specimen).collect();
                    items.extend_from_slice(&group);
                    children.push(group);
                    next += n;
                }
                let work = Work {
                    status: Work::OPEN,
                    birth_currency: p.currency_asset,
                    creators: vec![[65; 32]],
                    class_count: 1,
                    mutability: mutability::FROZEN,
                    content_version: 1,
                    manifest_hash: [71; 32],
                    state_root: [72; 32],
                    ..Default::default()
                };
                for &item in &items {
                    typed::put(&mut scene.state, &keys::work(&item.work), &work).unwrap();
                    let class = NftClass {
                        numbering: numbering::AT_MINT,
                        binding: binding::FREE,
                        role: no::role::EDITION,
                        variation: no::variation::IDENTICAL,
                        supply_rule: no::supply::FIXED,
                        gift_rule: no::gift::FREE,
                        sale_handler: no::sale::NONE,
                        cap: 1,
                        minted: 1,
                        excluded_qty: u64::from(item != TOP),
                        resale: Resale { base: no::resale_base::PRICE, rate_bps: 1000, ..Default::default() },
                        ..Default::default()
                    };
                    typed::put(&mut scene.state, &keys::nft_class(&item.work, item.class), &class).unwrap();
                }
                for (k, group) in children.iter().enumerate() {
                    let parent = if k == 0 { TOP } else { children[0][k - 1] };
                    for &item in group {
                        let mut unit = scene.unit(LEAF);
                        unit.status = VAULTED;
                        unit.holder = ZERO32;
                        unit.acquired_ms = 0;
                        unit.lock_ref = parent.id();
                        item.save(&mut scene.state, &unit).unwrap();
                    }
                }
                for (k, group) in children.iter().enumerate().rev() {
                    let parent = if k == 0 { TOP } else { children[0][k - 1] };
                    let rows = group
                        .iter()
                        .map(|&item| {
                            let child = scene.unit(item);
                            Entry::from_unit(item, &child, u8::from(child.vault_hash != ZERO32), 0)
                        })
                        .collect();
                    let mut unit = scene.unit(parent);
                    scene.extra.replace(parent, &mut unit, Vault { seq: 0, rows }).unwrap();
                    parent.save(&mut scene.state, &unit).unwrap();
                }
                for (kind, n) in [(split::PRIMARY, 1), (split::RESALE, 3)] {
                    let share = no::Share { recipient_kind: no::recipient::ADDRESS, recipient: wallet(n), bps: 10_000 };
                    typed::put(&mut scene.state, &keys::split(&TOP.work, kind), &Split { shares: vec![share] })
                        .unwrap();
                }
                money::credit_unbound(&mut scene.state, &[2; 20], &p.currency_asset, FUNDS, 1).unwrap();
                let inventory = Inherited {
                    units: items.iter().map(|&item| (item, Record::capture(&scene.state, item).unwrap())).collect(),
                    containers: scene.extra.vaults.keys().copied().collect(),
                };
                let order = Order {
                    maker: wallet(1),
                    side: side::SELL,
                    work_id: TOP.work,
                    class_index: TOP.class,
                    serial: TOP.serial,
                    quantity: 1,
                    bind: inventory.units[&TOP].unit,
                    unit_price: ASK,
                    end_unit_price: ASK,
                    start_ms: START,
                    expires_ms: END,
                    pay_asset: p.currency_asset,
                    ..Default::default()
                };
                let consent = Confirmed {
                    network: p.network_id,
                    rule: p.version,
                    order: Trusted { checkpoint: ZERO32, height: 0, transaction: MAKE, order },
                    observation: Observation::Contents(observed(&inventory, MAX_UNITS)),
                };
                SampleState { state: scene.state, records: scene.extra.vaults, consent, pieces: items }
            }

            fn listing(a: &Confirmed) -> Op {
                let o = &a.order.order;
                Op::OrderCreate(Box::new(OrderCreate {
                    side: o.side,
                    work_id: o.work_id,
                    class_index: o.class_index,
                    serial: o.serial,
                    quantity: o.quantity,
                    unit_price: o.unit_price,
                    end_unit_price: o.end_unit_price,
                    pay_asset: o.pay_asset,
                    start_ms: o.start_ms,
                    expires_ms: o.expires_ms,
                    taker: o.taker,
                    maker_fee: o.maker_fee,
                    bind: o.bind,
                    min_keep: o.min_keep,
                }))
            }
            fn bid(a: &Confirmed) -> Op {
                Op::OrderFill(Box::new(OrderFill {
                    order_ref: a.order.id(),
                    quantity: 1,
                    limit: BID,
                    ..Default::default()
                }))
            }
            fn header(p: &Params, n: u8, cap: u64) -> TxHeader {
                TxHeader {
                    principal: ZERO32,
                    key_type: 1,
                    key_id: wallet(n),
                    fee_mode: 3,
                    rule_version: p.version,
                    max_work: cap,
                    ..Default::default()
                }
            }
            fn ordinary(p: &Params, n: u8, op: &Op) -> Attempt<u64> {
                let h = header(p, n, p.max_tx_work);
                op.check(&h, &p.rules).map_err(|_| Wait::Ordinary)?;
                let sig = [SigEntry { key_type: 1, role: 0, sig: vec![], proof: vec![] }];
                work::admission_bound_for_header(op, &sig, p, true, &Default::default(), &h).ok_or(Wait::Ordinary)
            }

            // No handler is called until both the current action and its
            // later verification have been budgeted. Only 33 extra bytes are
            // modeled, with no change to the existing order's serialization.
            struct Budget {
                meter: Meter,
                base: u64,
                stop: Wait,
            }
            impl Budget {
                fn new(limit: u64, base: u64, stop: Wait) -> Attempt<Self> {
                    let meter = Meter::new(limit, 0, 0);
                    meter.add(base).map_err(|_| stop)?;
                    Ok(Self { meter, base, stop })
                }
                fn charge(&self, amount: u64) -> Attempt<()> {
                    self.meter.add(amount).map_err(|_| self.stop)
                }
                fn total(&self) -> u64 {
                    self.meter.ru_used()
                }
                fn extra(&self) -> u64 {
                    self.total() - self.base
                }
            }

            // During listing one graph walk prices both the listing and
            // two independent checks of the fill. At the hold we reserve
            // the second check. Clearing consumes that reservation once.
            enum Phase<'a> {
                Listing(&'a Budget, &'a Budget),
                Hold(&'a Budget),
                Clearing(&'a Budget),
            }
            impl Phase<'_> {
                fn listed(&self) -> bool {
                    !matches!(self, Self::Listing(..))
                }
                fn add(&self, ru: u64) -> Attempt<()> {
                    let twice = || ru.checked_mul(2).ok_or(Wait::Price);
                    match self {
                        Self::Listing(a, b) => {
                            a.charge(ru)?;
                            b.charge(twice()?)
                        }
                        Self::Hold(b) => b.charge(twice()?),
                        Self::Clearing(b) => b.charge(ru),
                    }
                }
                fn order_reads(&self, price: u64) -> Attempt<()> {
                    // Two order reads per pass, before and after the walk.
                    match self {
                        Self::Listing(_, b) | Self::Hold(b) => b.charge(4 * price),
                        Self::Clearing(b) => b.charge(2 * price),
                    }
                }
            }

            #[derive(Debug, Clone, Copy, Eq, PartialEq)]
            struct Bill {
                units: usize,
                vaults: usize,
                reads: usize,
                blocks: usize,
                work: u64,
            }
            fn verified_order(view: &dyn StateView, id: &B32, expected: &Order) -> Attempt<()> {
                let present: Order =
                    typed::get_present(view, &keys::order(id), "current order").map_err(|_| Wait::Unavailable)?;
                if &present != expected {
                    return Err(Wait::Changed);
                }
                Ok(())
            }

            fn verify(
                state: &State,
                rows: &Rows,
                p: &Params,
                consent: &Confirmed,
                now: u64,
                prices: Sample,
                phase: Phase<'_>,
            ) -> Attempt<Bill> {
                let expected = consent.check(p, now)?;
                if prices.first == 0 || prices.other == 0 || prices.rate == 0 {
                    return Err(Wait::Price);
                }
                let ask = &consent.order.order;
                let read = p.prices().read();
                let mut bill = Bill { units: 0, vaults: 0, reads: 0, blocks: 0, work: 0 };
                let mut pay = |reads: usize, blocks: usize, residual: u64| -> Attempt<()> {
                    let hashes = prices.rate.checked_mul(blocks as u64).ok_or(Wait::Price)?;
                    let amount = read
                        .checked_mul(reads as u64)
                        .and_then(|x| x.checked_add(hashes))
                        .and_then(|x| x.checked_add(residual))
                        .ok_or(Wait::Price)?;
                    phase.add(amount)?;
                    bill.reads += reads;
                    bill.blocks += blocks;
                    bill.work = bill.work.checked_add(amount).ok_or(Wait::Price)?;
                    Ok(())
                };
                phase.order_reads(read)?;
                pay(0, 2, 0)?;
                let id = consent.order.id();
                let listed = phase.listed();
                let view = trace(state, 3 * MAX_UNITS + 2);
                if listed {
                    verified_order(&view, &id, ask)?;
                }
                let mut stack = vec![(consent.order.root(), None::<(Piece, Entry)>, 0u8)];
                let mut graph = Inherited { units: BTreeMap::new(), containers: BTreeSet::new() };
                while let Some((piece, incoming, depth)) = stack.pop() {
                    if !piece.numbered() || graph.units.contains_key(&piece) || graph.units.len() >= MAX_UNITS {
                        return Err(Wait::Shape);
                    }
                    // Charge first. The typed presence and value query
                    // share one immediately repeated lookup per record.
                    if incoming.is_some() {
                        pay(3, 10, prices.other)?
                    } else {
                        pay(3, 6, prices.first)?
                    }
                    let work = piece.artwork(&view).map_err(|_| Wait::Unavailable)?;
                    let class = piece.edition(&view).map_err(|_| Wait::Unavailable)?;
                    let unit = piece.load(&view).map_err(|_| Wait::Unavailable)?;
                    if work.status != Work::OPEN
                        || work.birth_currency != p.currency_asset
                        || work.mutability != mutability::FROZEN
                        || class.numbering != numbering::AT_MINT
                        || class.binding != binding::FREE
                        || class.schedule_steps != 0
                        || class.binding_arg != 0
                        || class.binding_ref != ZERO32
                        || unit.seed_state != 0
                    {
                        return Err(Wait::Profile);
                    }
                    let w = work_bind(&piece.work, &work);
                    let u = unit_bind(&w, piece.class, piece.serial, &unit);
                    if let Some((parent, _)) = incoming {
                        if unit.status != VAULTED
                            || unit.holder != ZERO32
                            || unit.flags != 0
                            || unit.lock_ref != parent.id()
                        {
                            return Err(Wait::Changed);
                        }
                    } else if u != ask.bind
                        || unit.status != Unit::HELD
                        || unit.holder != ask.maker
                        || unit.flags != (if listed { market::LOCKED } else { 0 })
                        || unit.lock_ref != (if listed { id } else { ZERO32 })
                        || unit.nonce == u64::MAX
                    {
                        return Err(Wait::Changed);
                    }
                    // Even an empty vault must rule out a contradictory side row.
                    // Reserve the full present-read price before touching the map.
                    pay(1, 0, 0)?;
                    let vault = if unit.vault_hash == ZERO32 {
                        if rows.contains_key(&piece) {
                            return Err(Wait::Shape);
                        }
                        Vault::default()
                    } else {
                        if depth >= MAX_DEPTH || graph.containers.len() >= MAX_OPENED {
                            return Err(Wait::Shape);
                        }
                        let raw = rows.get(&piece).ok_or(Wait::Unavailable)?;
                        if !(HEADER + WIDTH..=MAX_VALUE_BYTES).contains(&raw.len())
                            || !(raw.len() - HEADER).is_multiple_of(WIDTH)
                        {
                            return Err(Wait::Shape);
                        }
                        let bytes = 160 + (4 + raw.len() - HEADER).next_multiple_of(32);
                        // Two derived IDs, one tag, and the final padded input.
                        pay(0, 4 + 1 + 1 + bytes / 136, 0)?;
                        graph.containers.insert(piece);
                        Vault::decode(raw, piece, unit.vault_hash, BRANCHES).map_err(|_| Wait::Stale)?
                    };
                    if depth + vault.height() > MAX_DEPTH {
                        return Err(Wait::Shape);
                    }
                    if let Some((_, edge)) = incoming {
                        if edge != Entry::from_unit(piece, &unit, vault.height(), edge.slot) {
                            return Err(Wait::Stale);
                        }
                    }
                    graph.units.insert(
                        piece,
                        Record { item: piece, work: w, unit: u, holder: unit.holder, nonce: unit.nonce },
                    );
                    for e in vault.rows.into_iter().rev() {
                        stack.push((e.child, Some((piece, e)), depth + 1));
                    }
                    if stack.len() > 2 * BRANCHES - 1 {
                        return Err(Wait::Shape);
                    }
                }
                if listed {
                    verified_order(&view, &id, ask)?;
                }
                let n = graph.units.len();
                pay(0, 1 + (HEADER_WIDTH + ITEM_WIDTH * n) / 136, 0)?;
                if observed(&graph, MAX_UNITS) != expected {
                    return Err(Wait::Stale);
                }
                if listed {
                    bill.reads += 2;
                    bill.work += 2 * read;
                }
                bill.vaults = graph.containers.len();
                bill.units = n;
                if view.limit.get()
                    || view.gap.get()
                    || view.n.get() + bill.units != bill.reads
                    || view.requested.get() != 2 * view.n.get()
                {
                    return Err(Wait::History);
                }
                Ok(bill)
            }

            #[derive(Debug, Clone, Copy, Eq, PartialEq)]
            struct Receipt {
                op: u64,
                bytes: u64,
                prepaid: u64,
                total: u64,
                reads: usize,
            }
            struct Count<'a> {
                state: &'a State,
                reads: Cell<usize>,
            }
            impl StateView for Count<'_> {
                fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
                    self.reads.set(self.reads.get() + 1);
                    self.state.get(k)
                }
                fn range_counted(&self, prefix: &[u8], n: u64) -> Result<Entries, StateError> {
                    self.state.range_counted(prefix, n)
                }
            }

            struct ActionCost {
                cap: u64,
                extra: u64,
                growth: u64,
            }
            // Run only the existing operation after its synthetic resolution
            // boundary. No fee collection, signer recovery or wire admission.
            fn invoke(
                state: &mut State,
                p: &Params,
                who: u8,
                tx: B32,
                op: &Op,
                block: &Block,
                m: ActionCost,
            ) -> Attempt<Receipt> {
                let h = header(p, who, m.cap);
                op.check(&h, &p.rules).map_err(|_| Wait::Ordinary)?;
                let signer = Signer::PreIdentity { address: [who; 20] };
                let meter = Meter::new(m.cap, work::sig_work(1).unwrap(), p.state_ru_per_byte.into());
                meter.envelope(work::ENVELOPE_STATE_BYTES).map_err(|_| Wait::Ordinary)?;
                meter.prepay(m.growth).map_err(|_| Wait::Ordinary)?;
                meter.add(work::POLICY_READ_MAX).map_err(|_| Wait::Ordinary)?;
                meter.add(m.extra).map_err(|_| Wait::Ordinary)?;
                meter.add(work::base_op_work_in(op.code(), p).ok_or(Wait::Ordinary)?).map_err(|_| Wait::Ordinary)?;
                let cx = Cx {
                    header: &h,
                    tx_id: &tx,
                    signer: &signer,
                    block,
                    params: p,
                    tdh: &crate::tdh::HeldLists::new(),
                    rosters: &crate::consensus::NoRosters,
                    meter: &meter,
                    fee: None,
                    entry_ordinal: &EntryOrdinal::new(),
                    cosigners: &[],
                    signer_key: None,
                    signed: &[],
                };
                let before = Count { state, reads: Cell::new(0) };
                let mut draft = Overlay::new(&before);
                handlers::run(&mut Metered::new(&mut draft, &before, &meter), &cx, op).map_err(|_| Wait::Ordinary)?;
                if meter.out_of_work() {
                    return Err(Wait::Ordinary);
                }
                let reads = before.reads.get();
                let changes = draft.into_diff();
                let actual = new_state_bytes(state, &changes).map_err(|_| Wait::Ordinary)?;
                if actual + m.growth != meter.handler_bytes() {
                    return Err(Wait::Ordinary);
                }
                let receipt =
                    Receipt { op: meter.op_work(), bytes: actual, prepaid: m.growth, total: meter.ru_used(), reads };
                state.apply(&changes).map_err(|_| Wait::Ordinary)?;
                Ok(receipt)
            }

            const CREATE: Block = Block { height: 700, time_ms: START };
            const FILL: Block = Block { height: 701, time_ms: START + 30_000 };

            #[derive(Debug, Clone, Copy, Eq, PartialEq)]
            struct Quote {
                now: u64,
                later: u64,
                graph: Bill,
                fill_graph: u64,
            }

            fn propose(
                state: &State,
                rows: &Rows,
                p: &Params,
                confirmation: Option<&Confirmed>,
                basis: Option<Sample>,
                cap: u64,
            ) -> Attempt<Quote> {
                let a = confirmation.ok_or(Wait::Authority)?;
                let rates = basis.ok_or(Wait::Price)?;
                a.check(p, CREATE.time_ms)?;
                if a.order.transaction != MAKE || a.order.order.start_ms != CREATE.time_ms {
                    return Err(Wait::Authority);
                }
                let make = ordinary(p, 1, &listing(a))?;
                let take = ordinary(p, 2, &bid(a))?;
                let extra = CONTENTS_EXTRA as u64 * u64::from(p.state_ru_per_byte);
                let post = Budget::new(cap.min(p.max_tx_work), make + extra, Wait::Listing)?;
                let later = Budget::new(p.max_tx_work, take, Wait::FutureFill)?;
                let graph = verify(state, rows, p, a, CREATE.time_ms, rates, Phase::Listing(&post, &later))?;
                assert_eq!(post.extra(), graph.work);
                assert_eq!(later.extra(), 2 * (graph.work + 2 * p.prices().read()));
                Ok(Quote { now: post.total(), later: later.total(), graph, fill_graph: later.extra() })
            }

            struct Listed {
                terms: Confirmed,
                rates: Sample,
                quote: Quote,
                entry: Receipt,
            }

            fn post(
                state: &mut State,
                rows: &Rows,
                p: &Params,
                confirmation: Option<&Confirmed>,
                basis: Option<Sample>,
                cap: u64,
            ) -> Attempt<Listed> {
                let quote = propose(state, rows, p, confirmation, basis, cap)?;
                let a = confirmation.ok_or(Wait::Authority)?;
                let rates = basis.ok_or(Wait::Price)?;
                let mut draft = state.fork();
                let entry = invoke(
                    &mut draft,
                    p,
                    1,
                    MAKE,
                    &listing(a),
                    &CREATE,
                    ActionCost { cap: quote.now, extra: quote.graph.work, growth: CONTENTS_EXTRA as u64 },
                )?;
                // A test invariant on the observed journal, not an alternate
                // create path. No extra contents bytes are written.
                verified_order(&draft, &a.order.id(), &a.order.order)?;
                if entry.total > quote.now {
                    return Err(Wait::Listing);
                }
                *state = draft;
                Ok(Listed { terms: a.clone(), rates, quote, entry })
            }

            #[derive(Clone)]
            struct Buyer {
                network: B32,
                rule: u32,
                wallet: B32,
                order_id: B32,
                review: Observation,
                limit: u128,
            }
            fn accepted(a: &Confirmed) -> Buyer {
                Buyer {
                    network: a.network,
                    rule: a.rule,
                    wallet: wallet(2),
                    order_id: a.order.id(),
                    review: a.observation,
                    limit: BID,
                }
            }

            // The original state remains unchanged until a complete result
            // is available. This is a synthetic, one-fill block. Its held
            // branch and its old state marker cannot be used twice.
            struct Pending {
                original: chain_state::Prepared,
                branch: State,
                order: Confirmed,
                rates: Sample,
                prior: Bill,
                receipt: Receipt,
                remaining: u64,
            }
            fn hold(
                s: &State,
                rows: &Rows,
                p: &Params,
                listed: &Listed,
                buyer: Option<&Buyer>,
                prices: Option<Sample>,
                cap: u64,
            ) -> Attempt<Pending> {
                let a = &listed.terms;
                a.check(p, FILL.time_ms)?;
                let b = buyer.ok_or(Wait::Authority)?;
                if b.network != a.network
                    || b.rule != a.rule
                    || b.wallet != wallet(2)
                    || b.order_id != a.order.id()
                    || b.review != a.observation
                    || b.limit != BID
                {
                    return Err(Wait::Authority);
                }
                let rates = prices.ok_or(Wait::Price)?;
                if rates != listed.rates {
                    return Err(Wait::Price);
                }
                let op = bid(a);
                let base = ordinary(p, 2, &op)?;
                let budget = Budget::new(cap.min(p.max_tx_work), base, Wait::Fill)?;
                let prior = verify(s, rows, p, a, FILL.time_ms, rates, Phase::Hold(&budget))?;
                if prior.work * 2 != budget.extra()
                    || listed.quote.later != budget.total()
                    || listed.quote.fill_graph != budget.extra()
                {
                    return Err(Wait::Price);
                }
                let original = s.prepare(Diff::new()).map_err(|_| Wait::Unavailable)?;
                let mut branch = s.fork();
                let receipt = invoke(
                    &mut branch,
                    p,
                    2,
                    TAKE,
                    &op,
                    &FILL,
                    ActionCost { cap: budget.total(), extra: budget.extra(), growth: 0 },
                )?;
                if receipt.total > listed.quote.later {
                    return Err(Wait::Fill);
                }
                Ok(Pending { original, branch, order: a.clone(), rates, prior, receipt, remaining: prior.work })
            }

            #[derive(Debug, Eq, PartialEq)]
            struct Delivered {
                verified: Bill,
                system_reads: usize,
                system_bytes: u64,
            }
            fn finish(s: &mut State, rows: &Rows, p: &Params, mut held: Pending) -> Attempt<Delivered> {
                if !s.is_base_of(&held.original) {
                    return Err(Wait::Changed);
                }
                let allowance = Budget::new(held.remaining, 0, Wait::Prepaid)?;
                let verified =
                    verify(&held.branch, rows, p, &held.order, FILL.time_ms, held.rates, Phase::Clearing(&allowance))?;
                if verified != held.prior || allowance.total() != held.remaining {
                    return Err(Wait::Price);
                }
                let before = Count { state: &held.branch, reads: Cell::new(0) };
                let mut draft = Overlay::new(&before);
                let outcomes = market::clear(&mut draft, p, &FILL, &[99; 32]).map_err(|_| Wait::Ordinary)?;
                let [o] = outcomes.as_slice() else { return Err(Wait::Ordinary) };
                if o.tx_id != TAKE
                    || o.order != held.order.order.id()
                    || o.buyer != wallet(2)
                    || o.units != 1
                    || o.price != ASK
                    || o.back != BID - ASK
                    || o.from != [(o.order, wallet(1), 1)]
                {
                    return Err(Wait::Ordinary);
                }
                let system_reads = before.reads.get();
                let diff = draft.into_diff();
                let system_bytes = new_state_bytes(&held.branch, &diff).map_err(|_| Wait::Ordinary)?;
                held.branch.apply(&diff).map_err(|_| Wait::Ordinary)?;
                // Only the test driver publishes its successful fork.
                *s = held.branch;
                Ok(Delivered { verified, system_reads, system_bytes })
            }

            fn returned(t: &State, p: &Params) -> (u128, u128, u128, u128, B32) {
                (currency(t, p, 1), currency(t, p, 2), currency(t, p, 3), locked(t, p), TOP.load(t).unwrap().holder)
            }

            fn execute_case(p: &Params, widths: &[usize], label: &str) {
                let SampleState { mut state, records, consent, pieces } = world(p, widths);
                let rates = Some(STRESS);
                let was = state.roots();
                let n = pieces.len();
                let original = TOP.load(&state).unwrap();
                let children: Vec<_> = pieces[1..].iter().map(|item| item.load(&state).unwrap()).collect();
                let quote = propose(&state, &records, p, Some(&consent), rates, p.max_tx_work).unwrap();
                assert_eq!(quote.graph.units, n);
                assert_eq!(quote.graph.vaults, widths.len());
                assert_eq!(quote.graph.reads, 4 * n);
                let blocks = 2
                    + 6 * n
                    + 4 * (n - 1)
                    + widths.iter().map(|&i| 6 + (160 + (4 + WIDTH * i).next_multiple_of(32)) / 136).sum::<usize>()
                    + 1
                    + (HEADER_WIDTH + n * ITEM_WIDTH) / 136;
                assert_eq!(quote.graph.blocks, blocks);
                assert!(matches!(
                    post(&mut state, &records, p, Some(&consent), rates, quote.now - 1),
                    Err(Wait::Listing)
                ));
                assert_eq!(state.roots(), was);
                let listed = post(&mut state, &records, p, Some(&consent), rates, quote.now).unwrap();
                assert_eq!(listed.quote, quote);
                assert_eq!(listed.entry.prepaid, CONTENTS_EXTRA as u64);
                assert_eq!(returned(&state, p), (0, FUNDS, 0, 0, wallet(1)));
                assert_eq!(TOP.load(&state).unwrap().flags, market::LOCKED);
                let lock = state.roots();
                let buyer = accepted(&consent);
                assert!(matches!(
                    hold(&state, &records, p, &listed, Some(&buyer), rates, quote.later - 1),
                    Err(Wait::Fill)
                ));
                assert_eq!(state.roots(), lock);
                let pending = hold(&state, &records, p, &listed, Some(&buyer), rates, quote.later).unwrap();
                assert_eq!(returned(&pending.branch, p), (0, FUNDS - BID, 0, BID, wallet(1)));
                assert_eq!(pending.prior.reads, 4 * n + 2);
                assert_eq!(pending.prior.blocks, blocks);
                assert_eq!(state.roots(), lock);
                let fill = pending.receipt;
                let done = finish(&mut state, &records, p, pending).unwrap();
                assert_eq!(returned(&state, p), (ASK - 20, FUNDS - ASK, 20, 0, wallet(2)));
                let new = TOP.load(&state).unwrap();
                assert_eq!(new.nonce, original.nonce + 1);
                assert_eq!((new.flags, new.lock_ref, new.vault_hash), (0, ZERO32, original.vault_hash));
                assert_eq!(new.basis, ASK);
                let maker: MakerOrders = typed::get(&state, &keys::maker_orders(&wallet(1))).unwrap();
                assert_eq!(maker.open, 0);
                assert!(state.get(&keys::order(&consent.order.id())).unwrap().is_none());
                for (item, prior) in pieces[1..].iter().zip(children) {
                    assert_eq!(item.load(&state).unwrap(), prior);
                }
                for (actor, want) in [(wallet(1), 0), (wallet(2), 1)] {
                    let h: Holding = typed::get(&state, &keys::holding(&TOP.work, TOP.class, &actor)).unwrap();
                    let owned: Owned = typed::get(&state, &keys::owned(Owned::WORK, &TOP.work, &actor)).unwrap();
                    assert_eq!((h.quantity, owned.quantity), (want, u128::from(want)));
                }
                let settled = state.roots();
                assert!(hold(&state, &records, p, &listed, Some(&buyer), rates, quote.later).is_err());
                assert_eq!(state.roots(), settled);
                let c = listed.entry;
                println!("flow {label} version={} units={n} vaults={} blocks={blocks} scan_reads={} fill_reads={} scan_ru={} fill_ru={} listing={} fill={} list_actual={} fill_actual={} list_op={} fill_op={} list_growth={} fill_growth={} list_gets={} fill_gets={} clear_gets={} clear_growth={}",
                    p.version,widths.len(),quote.graph.reads,done.verified.reads,quote.graph.work,done.verified.work,
                    quote.now,quote.later,c.total,fill.total,c.op,fill.op,c.bytes,fill.bytes,c.reads,fill.reads,done.system_reads,done.system_bytes);
            }

            #[test]
            fn real_listing_hold_and_clearing_match_the_exact_worst_case_quote() {
                for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                    let p = profile(version);
                    let f = world(&p, &[1]);
                    let sample = &f.consent;
                    let old = ordinary(&p, 1, &listing(sample)).unwrap();
                    let take = ordinary(&p, 2, &bid(sample)).unwrap();
                    println!("schedule version={version} listing={old} fill={take} read={} limit={} signature={} envelope={} growth={} policy={}",
                        p.prices().read(),p.max_tx_work,work::sig_work(1).unwrap(),work::ENVELOPE_STATE_BYTES,
                        p.state_ru_per_byte,work::POLICY_READ_MAX);
                    for (label, widths) in [
                        ("pair", vec![1]),
                        ("mini", vec![2, 1]),
                        ("new", vec![8, 3, 6]),
                        ("outer", vec![32]),
                        ("branch", vec![19, 29, 9, 4]),
                        ("dense", vec![32, 32]),
                        ("sparse", vec![32]),
                    ] {
                        let mut widths = widths;
                        if label == "sparse" {
                            widths.extend([1; 32]);
                        }
                        execute_case(&p, &widths, label);
                    }
                }
            }

            // This is independent quote arithmetic used by tests only.
            fn projected(p: &Params, a: &Confirmed, widths: &[usize]) -> (u64, u64) {
                let n = 1 + widths.iter().sum::<usize>();
                let mut lengths = vec![16, 128, HEADER_WIDTH + ITEM_WIDTH * n];
                for _ in 0..n {
                    lengths.extend([15, 160, 19, 256]);
                }
                for _ in 0..n - 1 + widths.len() {
                    lengths.extend([17, 128, 17, 128]);
                }
                for &q in widths {
                    lengths.extend([16, 160 + (4 + WIDTH * q).next_multiple_of(32)]);
                }
                let blocks = lengths.into_iter().map(|x| 1 + (x / 136) as u64).sum::<u64>();
                let scan = p.prices().read() * 4 * n as u64
                    + STRESS.first
                    + STRESS.other * (n - 1) as u64
                    + STRESS.rate * blocks;
                (
                    ordinary(p, 1, &listing(a)).unwrap()
                        + u64::from(p.state_ru_per_byte) * CONTENTS_EXTRA as u64
                        + scan,
                    ordinary(p, 2, &bid(a)).unwrap() + 2 * (scan + 2 * p.prices().read()),
                )
            }

            #[test]
            fn a_listing_that_fits_cannot_be_posted_when_the_later_passes_would_not_fit() {
                for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                    let p = profile(version);
                    for widths in [vec![23, 18, 26, 6], vec![32, 32, 32], vec![32; 33]] {
                        let SampleState { mut state, records, consent, pieces } = world(&p, &widths);
                        let (now, later) = projected(&p, &consent, &widths);
                        assert!(later > p.max_tx_work);
                        if widths.len() < 33 {
                            assert!(now <= p.max_tx_work);
                        }
                        let roots = state.roots();
                        assert!(matches!(
                            post(&mut state, &records, &p, Some(&consent), Some(STRESS), p.max_tx_work),
                            Err(Wait::FutureFill)
                        ));
                        assert_eq!(state.roots(), roots);
                        assert_eq!(TOP.load(&state).unwrap().flags, 0);
                        assert!(state.get(&keys::order(&consent.order.id())).unwrap().is_none());
                        assert_eq!(returned(&state, &p), (0, FUNDS, 0, 0, wallet(1)));
                        println!("held version={version} units={} listing={now} fill={later}", pieces.len());
                    }
                }
            }

            #[test]
            fn equal_unit_counts_can_fall_on_different_sides_of_the_budget() {
                let p = profile(19);
                let control = world(&p, &[1]);
                let candidate = (65..=96).find_map(|n| {
                    let mut flat = vec![32, 32];
                    if n > 65 {
                        flat.push(n - 65)
                    }
                    let mut branched = vec![32];
                    branched.extend([1; 31]);
                    branched.push(n - 64);
                    let (_, low) = projected(&p, &control.consent, &flat);
                    let (_, high) = projected(&p, &control.consent, &branched);
                    if low <= p.max_tx_work && high > p.max_tx_work {
                        Some((n, flat, branched, low, high))
                    } else {
                        None
                    }
                });
                let (n, flat, branched, low, high) =
                    candidate.expect("different costs across the sample quote boundary");
                execute_case(&p, &flat, "boundary");
                let mut s = world(&p, &branched);
                let snapshot = s.state.roots();
                assert_eq!(s.pieces.len(), n);
                assert!(matches!(
                    post(&mut s.state, &s.records, &p, Some(&s.consent), Some(STRESS), p.max_tx_work),
                    Err(Wait::FutureFill)
                ));
                assert_eq!(s.state.roots(), snapshot);
                println!("boundary units={n} low={low} high={high}");
            }

            #[test]
            fn no_missing_approval_or_quote_can_be_inferred_from_an_order() {
                let p = profile(19);
                let mut s = world(&p, &[2, 1]);
                let original = s.state.roots();
                let cap = p.max_tx_work;
                for prior in [Observation::Legacy, Observation::Archive, Observation::Contents(ZERO32)] {
                    let a = Confirmed { observation: prior, ..s.consent.clone() };
                    assert!(matches!(
                        post(&mut s.state, &s.records, &p, Some(&a), Some(STRESS), cap),
                        Err(Wait::Authority)
                    ));
                }
                assert!(matches!(post(&mut s.state, &s.records, &p, None, Some(STRESS), cap), Err(Wait::Authority)));
                assert!(matches!(post(&mut s.state, &s.records, &p, Some(&s.consent), None, cap), Err(Wait::Price)));
                for rate in [0, u64::MAX] {
                    let tariff = Sample { rate, ..STRESS };
                    assert!(matches!(
                        post(&mut s.state, &s.records, &p, Some(&s.consent), Some(tariff), cap),
                        Err(Wait::Price)
                    ));
                }
                assert!(matches!(
                    post(&mut s.state, &s.records, &profile(SWITCH), Some(&s.consent), Some(STRESS), cap),
                    Err(Wait::Profile)
                ));
                assert_eq!(s.state.roots(), original);
                let posted = post(&mut s.state, &s.records, &p, Some(&s.consent), Some(STRESS), cap).unwrap();
                let lock = s.state.roots();
                let b = accepted(&s.consent);
                assert!(matches!(
                    hold(&s.state, &s.records, &p, &posted, None, Some(STRESS), cap),
                    Err(Wait::Authority)
                ));
                assert!(matches!(hold(&s.state, &s.records, &p, &posted, Some(&b), None, cap), Err(Wait::Price)));
                for wrong in [
                    Buyer { network: ZERO32, ..b.clone() },
                    Buyer { rule: SWITCH, ..b.clone() },
                    Buyer { wallet: wallet(1), ..b.clone() },
                    Buyer { order_id: [33; 32], ..b.clone() },
                    Buyer { review: Observation::Legacy, ..b.clone() },
                    Buyer { limit: BID + 1, ..b.clone() },
                ] {
                    assert!(matches!(
                        hold(&s.state, &s.records, &p, &posted, Some(&wrong), Some(STRESS), cap),
                        Err(Wait::Authority)
                    ));
                }
                let other = Sample { other: STRESS.other + 1, ..STRESS };
                assert!(matches!(
                    hold(&s.state, &s.records, &p, &posted, Some(&b), Some(other), cap),
                    Err(Wait::Price)
                ));
                assert!(matches!(
                    hold(&s.state, &s.records, &profile(SWITCH), &posted, Some(&b), Some(STRESS), cap),
                    Err(Wait::Profile)
                ));
                assert_eq!(s.state.roots(), lock);
            }

            #[test]
            fn mutated_last_child_rejects_each_stage_without_stranding_funds() {
                let p = profile(19);
                let cap = p.max_tx_work;
                let mut s = world(&p, &[13, 4, 11, 18]);
                let last = *s.pieces.last().unwrap();
                let mut changed = s.state.fork();
                change_binding(&mut changed, last, 0);
                let original = changed.roots();
                assert!(matches!(
                    post(&mut changed, &s.records, &p, Some(&s.consent), Some(STRESS), cap),
                    Err(Wait::Stale)
                ));
                assert_eq!(changed.roots(), original);
                let listed = post(&mut s.state, &s.records, &p, Some(&s.consent), Some(STRESS), cap).unwrap();
                let b = accepted(&s.consent);
                let before = s.state.roots();
                for field in 0..7 {
                    let mut changed = s.state.fork();
                    change_binding(&mut changed, last, field);
                    assert_eq!(TOP.load(&changed).unwrap(), TOP.load(&s.state).unwrap());
                    assert!(matches!(
                        hold(&changed, &s.records, &p, &listed, Some(&b), Some(STRESS), cap),
                        Err(Wait::Stale)
                    ));
                    let mut held = hold(&s.state, &s.records, &p, &listed, Some(&b), Some(STRESS), cap).unwrap();
                    change_binding(&mut held.branch, last, field);
                    assert_eq!(finish(&mut s.state, &s.records, &p, held), Err(Wait::Stale));
                    assert_eq!(s.state.roots(), before);
                    assert_eq!(returned(&s.state, &p), (0, FUNDS, 0, 0, wallet(1)));
                }
            }

            #[test]
            fn the_prepaid_pass_is_exact_and_never_authorizes_a_partial_result() {
                let p = profile(SWITCH);
                let cap = p.max_tx_work;
                let mut s = world(&p, &[5, 4, 3, 2]);
                let listed = post(&mut s.state, &s.records, &p, Some(&s.consent), Some(STRESS), cap).unwrap();
                let b = accepted(&s.consent);
                let before = s.state.roots();
                let mut short = hold(&s.state, &s.records, &p, &listed, Some(&b), Some(STRESS), cap).unwrap();
                short.remaining -= 1;
                assert_eq!(finish(&mut s.state, &s.records, &p, short), Err(Wait::Prepaid));
                assert_eq!(s.state.roots(), before);
                for kind in 0..3 {
                    let pending = hold(&s.state, &s.records, &p, &listed, Some(&b), Some(STRESS), cap).unwrap();
                    let mut altered = s.records.clone();
                    match kind {
                        0 => {
                            altered.remove(&TOP);
                        }
                        1 => {
                            altered.get_mut(&TOP).unwrap().push(0);
                        }
                        _ => {
                            altered.insert(*s.pieces.last().unwrap(), vec![1]);
                        }
                    }
                    assert!(finish(&mut s.state, &altered, &p, pending).is_err());
                    assert_eq!(s.state.roots(), before);
                }
                let pending = hold(&s.state, &s.records, &p, &listed, Some(&b), Some(STRESS), cap).unwrap();
                let other = hold(&s.state, &s.records, &p, &listed, Some(&b), Some(STRESS), cap).unwrap();
                finish(&mut s.state, &s.records, &p, pending).unwrap();
                let delivered = s.state.roots();
                assert_eq!(finish(&mut s.state, &s.records, &p, other), Err(Wait::Changed));
                assert_eq!(s.state.roots(), delivered);
                assert_eq!(returned(&s.state, &p), (ASK - 20, FUNDS - ASK, 20, 0, wallet(2)));
            }

            #[test]
            fn the_unchanged_market_still_settles_its_own_preexisting_order() {
                for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                    let p = profile(version);
                    let mut s = world(&p, &[2, 1]);
                    let mut old = s.state.fork();
                    let mut legacy = s.consent.clone();
                    legacy.observation = Observation::Legacy;
                    let plain = || ActionCost { cap: p.max_tx_work, extra: 0, growth: 0 };
                    let original = invoke(&mut old, &p, 1, MAKE, &listing(&legacy), &CREATE, plain()).unwrap();
                    let listed =
                        post(&mut s.state, &s.records, &p, Some(&s.consent), Some(STRESS), p.max_tx_work).unwrap();
                    assert_eq!(old.entries().unwrap(), s.state.entries().unwrap());
                    assert_eq!(original.bytes, listed.entry.bytes);
                    assert_eq!(
                        listed.entry.total - original.total,
                        listed.quote.graph.work + CONTENTS_EXTRA as u64 * u64::from(p.state_ru_per_byte)
                    );
                    let original = invoke(&mut old, &p, 2, TAKE, &bid(&legacy), &FILL, plain()).unwrap();
                    let b = accepted(&s.consent);
                    let held = hold(&s.state, &s.records, &p, &listed, Some(&b), Some(STRESS), p.max_tx_work).unwrap();
                    assert_eq!(held.receipt.total - original.total, listed.quote.fill_graph);
                    assert_eq!(old.entries().unwrap(), held.branch.entries().unwrap());
                    assert_eq!(market::clear(&mut old, &p, &FILL, &[99; 32]).unwrap()[0].units, 1);
                    finish(&mut s.state, &s.records, &p, held).unwrap();
                    assert_eq!(old.entries().unwrap(), s.state.entries().unwrap());
                }
            }

            #[test]
            fn the_ordinary_cancel_or_expiry_still_returns_the_held_bid_in_full() {
                for at_end in [false, true] {
                    let p = profile(19);
                    let mut s = world(&p, &[7, 3]);
                    let posted =
                        post(&mut s.state, &s.records, &p, Some(&s.consent), Some(STRESS), p.max_tx_work).unwrap();
                    let b = accepted(&s.consent);
                    let mut pending =
                        hold(&s.state, &s.records, &p, &posted, Some(&b), Some(STRESS), p.max_tx_work).unwrap();
                    let original = s.state.roots();
                    let id = s.consent.order.id();
                    if at_end {
                        assert_eq!(posted.terms.check(&p, END), Err(Wait::Expired));
                        market::order_end(&mut pending.branch, &market::order_end_item(&id, END), END).unwrap();
                    } else {
                        let cancel = Op::OrderCancel(OrderCancel {
                            orders: vec![OrderCancelEntry { form: form::STORED, reference: id, ..Default::default() }],
                        });
                        invoke(
                            &mut pending.branch,
                            &p,
                            1,
                            [95; 32],
                            &cancel,
                            &FILL,
                            ActionCost { cap: p.max_tx_work, extra: 0, growth: 0 },
                        )
                        .unwrap();
                    }
                    let mut cancelled = pending.branch.fork();
                    assert_eq!(finish(&mut s.state, &s.records, &p, pending), Err(Wait::Unavailable));
                    assert_eq!(s.state.roots(), original);
                    let block = if at_end { Block { time_ms: END, ..FILL } } else { FILL };
                    let result = market::clear(&mut cancelled, &p, &block, &[99; 32]).unwrap();
                    assert_eq!((result[0].units, result[0].back), (0, BID));
                    assert_eq!(returned(&cancelled, &p), (0, FUNDS, 0, 0, wallet(1)));
                    assert_eq!(TOP.load(&cancelled).unwrap().flags, 0);
                }
            }

            #[test]
            fn owner_and_ordinary_funds_checks_cannot_be_replaced_by_the_graph_quote() {
                let p = profile(SWITCH);
                let mut s = world(&p, &[4, 6]);
                for field in 0..5 {
                    let mut alt = s.state.fork();
                    let mut root = TOP.load(&alt).unwrap();
                    match field {
                        0 => root.holder = wallet(3),
                        1 => root.flags = Unit::PRIMARY_PENDING,
                        2 => root.lock_ref = [1; 32],
                        3 => root.nonce = u64::MAX,
                        _ => root.flags = Unit::UNPLACED,
                    }
                    TOP.save(&mut alt, &root).unwrap();
                    let prior = alt.roots();
                    assert!(matches!(
                        post(&mut alt, &s.records, &p, Some(&s.consent), Some(STRESS), p.max_tx_work),
                        Err(Wait::Changed)
                    ));
                    assert_eq!(alt.roots(), prior);
                }
                let posted = post(&mut s.state, &s.records, &p, Some(&s.consent), Some(STRESS), p.max_tx_work).unwrap();
                let b = accepted(&s.consent);
                money::debit(&mut s.state, HolderKind::Address, &wallet(2), &p.currency_asset, FUNDS).unwrap();
                let roots = s.state.roots();
                assert!(matches!(
                    hold(&s.state, &s.records, &p, &posted, Some(&b), Some(STRESS), p.max_tx_work),
                    Err(Wait::Ordinary)
                ));
                assert_eq!(s.state.roots(), roots);
                assert_eq!(locked(&s.state, &p), 0);
            }

            #[test]
            fn a_changed_maker_counter_or_price_cannot_reuse_the_old_confirmation() {
                let p = profile(19);
                let mut s = world(&p, &[3, 4]);
                let mut changed = s.consent.clone();
                changed.order.order.unit_price += 1;
                let roots = s.state.roots();
                assert!(matches!(
                    post(&mut s.state, &s.records, &p, Some(&changed), Some(STRESS), p.max_tx_work),
                    Err(Wait::Authority)
                ));
                assert_eq!(s.state.roots(), roots);
                let posted = post(&mut s.state, &s.records, &p, Some(&s.consent), Some(STRESS), p.max_tx_work).unwrap();
                let buyer = accepted(&s.consent);
                let k = keys::maker_orders(&wallet(1));
                let mut row: MakerOrders = typed::get(&s.state, &k).unwrap();
                row.counter += 1;
                typed::put(&mut s.state, &k, &row).unwrap();
                let changed = s.state.roots();
                assert!(matches!(
                    hold(&s.state, &s.records, &p, &posted, Some(&buyer), Some(STRESS), p.max_tx_work),
                    Err(Wait::Ordinary)
                ));
                assert_eq!(s.state.roots(), changed);
                assert_eq!(locked(&s.state, &p), 0);
            }

            #[test]
            fn early_release_and_expiry_do_not_grant_custody_or_compatibility() {
                let who = wallet(1);
                for release in [None, Some(Release::One(1, 90)), Some(Release::Entire(90))] {
                    for now in [89, 90, 91, 99, 100, 101] {
                        let allowed = now >= 100 || release.is_some() && now >= 90;
                        let terms = timed_terms(vec![Step::Equip, Step::Time(100, Binding::Free)], release);
                        let mut scene = Scene::example();
                        scene.terms(LEAF, Terms { vaultable: false, ..terms.clone() });
                        let original = scene.state.entries().unwrap();
                        let side = scene.extra.clone();
                        for action in [Deposit(LEAF), Equip(LEAF, 7)] {
                            assert_eq!(scene.operate(who, TOP, action, now), Err(Stop::Birth));
                        }
                        scene.terms(LEAF, terms);
                        assert_eq!(scene.operate(who, TOP, Equip(LEAF, 6), now), Err(Stop::Slot));
                        let correct =
                            scene.policy.slots.insert((TOP.work, 7), vec![(OTHER.work, OTHER.class)]).unwrap();
                        assert_eq!(scene.operate(who, TOP, Equip(LEAF, 7), now), Err(Stop::Slot));
                        scene.policy.slots.insert((TOP.work, 7), correct);
                        assert_eq!(scene.state.entries().unwrap(), original);
                        assert_eq!(scene.extra, side);
                        let requested = scene.prepare(who, TOP, Equip(LEAF, 7)).unwrap();
                        let result = scene.apply(requested.call, &requested, now, false);
                        if !allowed {
                            assert_eq!(result, Err(Stop::Slot));
                            assert_eq!(scene.state.entries().unwrap(), original);
                            assert_eq!(scene.extra, side);
                            continue;
                        }
                        assert_eq!(result, Ok(None));
                        assert_eq!(scene.operate(who, TOP, Remove(7), now), Ok(None));
                        assert_eq!(scene.operate(who, TOP, Deposit(LEAF), now), Ok(None));
                        assert_eq!(scene.operate(who, TOP, Withdraw(LEAF), now), Ok(None));
                        scene.balance(LEAF, who, 1, 0);
                        assert!(scene.extra.fired.is_empty());
                        let mut changed = Scene::example();
                        changed.terms(LEAF, timed_terms(vec![Step::Equip, Step::Time(100, Binding::Free)], release));
                        let before = changed.prepare(who, TOP, Equip(LEAF, 7)).unwrap();
                        changed.new_owner(TOP, wallet(2));
                        let post = changed.state.entries().unwrap();
                        let extra = changed.extra.clone();
                        assert_eq!(changed.apply(before.call, &before, now, false), Err(Stop::Stale));
                        assert_eq!(changed.operate(who, TOP, Equip(LEAF, 7), now), Err(Stop::Custody));
                        assert_eq!(changed.state.entries().unwrap(), post);
                        assert_eq!(changed.extra, extra);
                        assert_eq!(changed.operate(wallet(2), TOP, Equip(LEAF, 7), now), Err(Stop::Custody));
                        changed.new_owner(LEAF, wallet(2));
                        assert_eq!(changed.operate(wallet(2), TOP, Equip(LEAF, 7), now), Ok(None));
                        assert_eq!(changed.operate(wallet(2), TOP, Remove(7), now), Ok(None));
                        changed.balance(LEAF, wallet(2), 1, 0);
                        changed.balance(LEAF, who, 0, 0);
                    }
                }
            }

            #[test]
            fn restoring_a_parent_value_does_not_make_an_old_held_branch_current() {
                let p = profile(19);
                let mut s = world(&p, &[4, 6]);
                let posted = post(&mut s.state, &s.records, &p, Some(&s.consent), Some(STRESS), p.max_tx_work).unwrap();
                let buyer = accepted(&s.consent);
                let held = hold(&s.state, &s.records, &p, &posted, Some(&buyer), Some(STRESS), p.max_tx_work).unwrap();
                let ancestor = s.pieces[1];
                let original = ancestor.artwork(&s.state).unwrap();
                let before = s.state.roots();
                let vaults = s.records.clone();
                change_binding(&mut s.state, ancestor, 0);
                assert!(matches!(
                    hold(&s.state, &s.records, &p, &posted, Some(&buyer), Some(STRESS), p.max_tx_work),
                    Err(Wait::Stale)
                ));
                typed::put(&mut s.state, &keys::work(&ancestor.work), &original).unwrap();
                assert_eq!(s.state.roots(), before);
                assert_eq!(finish(&mut s.state, &s.records, &p, held), Err(Wait::Changed));
                assert_eq!(s.state.roots(), before);
                assert_eq!(s.records, vaults);
                assert_eq!(returned(&s.state, &p), (0, FUNDS, 0, 0, wallet(1)));
                let fresh = hold(&s.state, &s.records, &p, &posted, Some(&buyer), Some(STRESS), p.max_tx_work).unwrap();
                finish(&mut s.state, &s.records, &p, fresh).unwrap();
                assert_eq!(returned(&s.state, &p), (ASK - 20, FUNDS - ASK, 20, 0, wallet(2)));
            }

            #[test]
            fn the_sale_buyer_can_recover_both_generations_after_an_interrupted_return() {
                for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                    let p = profile(version);
                    let SampleState { state, records, consent, pieces } = world(&p, &[2, 1]);
                    let (parent, other, child) = (pieces[1], pieces[2], pieces[3]);
                    let mut scene = Scene {
                        state,
                        extra: Extra { vaults: records, ..Default::default() },
                        admission: Admission::FrozenOnly,
                        currency: p.currency_asset,
                        policy: Policy::default(),
                    };
                    let seller = wallet(1);
                    let buyer = wallet(2);
                    let pre_sale = scene.prepare(seller, TOP, Withdraw(parent)).unwrap();
                    let listed =
                        post(&mut scene.state, &scene.extra.vaults, &p, Some(&consent), Some(STRESS), p.max_tx_work)
                            .unwrap();
                    assert_eq!(scene.operate(seller, TOP, Withdraw(parent), START), Err(Stop::Custody));
                    let approval = accepted(&consent);
                    let pending = hold(
                        &scene.state,
                        &scene.extra.vaults,
                        &p,
                        &listed,
                        Some(&approval),
                        Some(STRESS),
                        p.max_tx_work,
                    )
                    .unwrap();
                    finish(&mut scene.state, &scene.extra.vaults, &p, pending).unwrap();
                    let paid = (ASK - 20, FUNDS - ASK, 20, 0, buyer);
                    assert_eq!(returned(&scene.state, &p), paid);

                    // An exit still settles to the current owner after the
                    // birth currency has retired. No new rights are inferred.
                    scene.currency = [97; 32];
                    assert_ne!(scene.currency, p.currency_asset);
                    let now = FILL.time_ms + 1;
                    let before = scene.state.entries().unwrap();
                    let side = scene.extra.clone();
                    assert_eq!(scene.apply(pre_sale.call, &pre_sale, now, false), Err(Stop::Stale));
                    assert_eq!(scene.operate(seller, TOP, Withdraw(parent), now), Err(Stop::Custody));
                    assert_eq!(scene.operate(buyer, parent, Withdraw(child), now), Err(Stop::Custody));
                    let request = scene.prepare(buyer, TOP, Withdraw(parent)).unwrap();
                    assert_eq!(scene.apply(request.call, &request, now, true), Err(Stop::Interrupted));
                    assert_eq!(scene.state.entries().unwrap(), before);
                    assert_eq!(scene.extra, side);
                    assert_eq!(scene.apply(request.call, &request, now, false), Ok(None));
                    assert_eq!(scene.apply(request.call, &request, now, false), Err(Stop::Stale));
                    assert_eq!(scene.operate(seller, parent, Withdraw(child), now), Err(Stop::Custody));
                    assert_eq!(scene.operate(buyer, parent, Withdraw(child), now), Ok(None));
                    assert_eq!(scene.operate(buyer, TOP, Withdraw(other), now), Ok(None));
                    for item in [parent, child, other] {
                        let unit = scene.unit(item);
                        assert_eq!(
                            (unit.holder, unit.status, unit.lock_ref, unit.vault_hash),
                            (buyer, Unit::HELD, ZERO32, ZERO32)
                        );
                        scene.balance(item, buyer, 1, 0);
                        scene.balance(item, seller, 0, 0);
                    }
                    assert_eq!(scene.unit(TOP).vault_hash, ZERO32);
                    assert!(scene.extra.vaults.is_empty());
                    assert_eq!(returned(&scene.state, &p), paid);
                    assert_eq!(scene.operate(buyer, TOP, Deposit(parent), now), Err(Stop::Retirement));
                }
            }

            #[test]
            fn a_folded_release_keeps_the_birth_class_and_requires_the_retained_step() {
                let owner = wallet(1);
                let class_key = (LEAF.work, LEAF.class);
                let raw_key = keys::nft_class(&LEAF.work, LEAF.class);
                for fired_before in [false, true] {
                    let mut scene = Scene::example();
                    scene.admission = Admission::FrozenOnly;
                    let mut artwork = LEAF.artwork(&scene.state).unwrap();
                    artwork.mutability = mutability::FROZEN;
                    typed::put(&mut scene.state, &keys::work(&LEAF.work), &artwork).unwrap();

                    // Only initialization writes the declaration. Its TIME,
                    // EQUIP, TIME schedule has a single allowed parent work.
                    let retained = Terms {
                        birth: Binding::Identity,
                        ..timed_terms(
                            vec![Step::Time(50, Binding::Free), Step::Equip, Step::Time(100, Binding::Free)],
                            Some(Release::Entire(90)),
                        )
                    };
                    let mut original = LEAF.edition(&scene.state).unwrap();
                    original.binding = binding::IDENTITY;
                    original.schedule_steps = 3;
                    typed::put(&mut scene.state, &raw_key, &original).unwrap();
                    scene.policy.classes.insert(class_key, retained.clone());
                    let born = scene.state.get(&raw_key).unwrap().unwrap();
                    assert_eq!(scene.operate(owner, MID, Equip(LEAF, 7), 49), Err(Stop::Bound));
                    if fired_before {
                        assert_eq!(scene.operate(owner, MID, Equip(LEAF, 7), 50), Ok(Some(2)));
                        assert_eq!(scene.operate(owner, MID, Remove(7), 51), Ok(None));
                    }
                    assert_eq!(scene.operate(owner, TOP, Equip(LEAF, 7), 89), Err(Stop::Slot));
                    let marker = if fired_before { 2 } else { 0 };
                    assert_eq!(scene.extra.marker(LEAF), Ok(marker));
                    let snapshot = scene.state.entries().unwrap();
                    let side = scene.extra.clone();

                    // A missing or emptied schedule cannot identify the
                    // original EQUIP position in an immutable declaration.
                    scene.policy.classes.remove(&class_key);
                    assert_eq!(scene.operate(owner, TOP, Equip(LEAF, 7), 90), Err(Stop::Birth));
                    scene
                        .policy
                        .classes
                        .insert(class_key, Terms { release: Some(Release::Folded(2)), ..Terms::free() });
                    assert_eq!(scene.operate(owner, TOP, Equip(LEAF, 7), 90), Err(Stop::Birth));
                    if fired_before {
                        // A same-length declaration cannot relocate a fired step.
                        let wrong_position = Terms {
                            steps: vec![Step::Time(50, Binding::Free), Step::Time(65, Binding::Free), Step::Equip],
                            ..retained.clone()
                        };
                        scene.policy.classes.insert(class_key, wrong_position);
                        assert_eq!(scene.operate(owner, TOP, Equip(LEAF, 7), 90), Err(Stop::Shape));
                    }
                    // Freeing just the birth binding does not release EQUIP.
                    scene
                        .policy
                        .classes
                        .insert(class_key, Terms { release: Some(Release::One(0, 90)), ..retained.clone() });
                    assert_eq!(scene.operate(owner, TOP, Equip(LEAF, 7), 90), Err(Stop::Slot));
                    assert_eq!(scene.state.entries().unwrap(), snapshot);
                    assert_eq!(scene.extra, side);

                    // At the fixture's authenticated observation boundary,
                    // retain the complete pre-fold terms and effective time.
                    scene.policy.classes.insert(class_key, retained);
                    for now in [90, 91, 100, 101] {
                        assert_eq!(scene.operate(owner, TOP, Equip(LEAF, 7), now), Ok(None));
                        assert_eq!(scene.operate(owner, TOP, Remove(7), now), Ok(None));
                        assert_eq!(scene.operate(owner, TOP, Deposit(LEAF), now), Ok(None));
                        assert_eq!(scene.operate(owner, TOP, Withdraw(LEAF), now), Ok(None));
                        assert_eq!(scene.extra.marker(LEAF), Ok(marker));
                        assert_eq!(scene.extra, side);
                        assert_eq!(scene.state.get(&raw_key).unwrap().unwrap(), born);
                        scene.balance(LEAF, owner, 1, 0);
                    }
                }
            }

            // A retained declaration is checked against the executor's own
            // selected post-state. A request supplies bytes, never a root
            // or a clock. The result describes terms and grants no rights.
            use chain_state::records as class_records;

            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            struct SelectedClass {
                key: Class,
                root: B32,
                network: B32,
                rule: u32,
                height: u64,
                time: u64,
            }

            #[derive(Clone)]
            struct ClassCapsule {
                anchor: Vec<u8>,
                witness: Vec<u8>,
            }

            type HistoricalClass<'a> = (&'a SelectedClass, &'a ClassCapsule);

            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            enum Declared {
                Equip,
                FreeAt(u64),
            }

            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            struct IssuedRelease {
                origin: B32,
                by: B32,
                wallet: B32,
                step: u8,
                due: u64,
            }

            #[derive(Clone, Debug, Eq, PartialEq)]
            struct OriginalTerms {
                birth: u8,
                cap: u64,
                mask: u8,
                vaultable: bool,
                steps: Vec<Declared>,
                parents: Vec<B32>,
            }

            #[derive(Clone, Debug, Eq, PartialEq)]
            struct ClassObservation {
                original: OriginalTerms,
                release: Option<IssuedRelease>,
            }

            // The older schema can represent a schedule. Being able to
            // decode it does not establish a writer under the active rules.
            fn decode_record(raw: &[u8], p: &Params) -> Attempt<Vec<Value>> {
                let id = keys::family::CLASS_TERMS;
                let malformed = |_| Wait::Shape;
                match class_records::schema_version_of(raw) {
                    Some(1) => {
                        let f = class_records::decode_value(id, raw).map_err(malformed)?;
                        if f.len() != 16 || class_records::encode_value(id, f.clone()).map_err(malformed)? != raw {
                            return Err(Wait::Shape);
                        }
                        Ok(f)
                    }
                    Some(2) if p.joint_19() && p.accepts_op(0x1446, 1) => {
                        let (v, f) = class_records::decode_value_in(id, raw).map_err(malformed)?;
                        if v != 2
                            || f.len() != 17
                            || class_records::encode_value_in(id, v, f.clone()).map_err(malformed)? != raw
                        {
                            return Err(Wait::Shape);
                        }
                        Ok(f)
                    }
                    _ => Err(Wait::Profile),
                }
            }

            fn interpret_terms(raw: Option<&[u8]>, class: &NftClass, p: &Params) -> Attempt<ClassObservation> {
                if class.numbering != numbering::AT_MINT
                    || class.binding_arg != 0
                    || class.binding_ref != ZERO32
                    || !matches!(class.binding, binding::FREE | binding::IDENTITY)
                    || class.role != no::role::EDITION
                    || class.variation != no::variation::IDENTICAL
                    || class.supply_rule != no::supply::FIXED
                    || class.sale_handler != no::sale::NONE
                    || class.gift_rule != no::gift::FREE
                    || class.gift_fee != 0
                    || class.sale_floor != 0
                {
                    return Err(Wait::Profile);
                }
                let mut original = OriginalTerms {
                    birth: class.binding,
                    cap: class.cap,
                    mask: 0,
                    vaultable: false,
                    parents: vec![],
                    steps: vec![],
                };
                let Some(raw) = raw else {
                    if class.schedule_steps != 0 {
                        return Err(Wait::Unavailable);
                    }
                    return Ok(ClassObservation { original, release: None });
                };
                let f = decode_record(raw, p)?;
                let byte = |v: &Value| v.as_uint().and_then(|n| u8::try_from(n).ok()).ok_or(Wait::Shape);
                original.mask = byte(&f[1])?;
                if original.mask & !0x3e != 0 {
                    return Err(Wait::Shape);
                }
                if f[3].as_uint() != Some(0)
                    || f[4].as_uint() != Some(0)
                    || f[5].as_uint() != Some(0)
                    || f[6].as_b32() != Some(ZERO32)
                    || f[14].as_uint() != Some(0)
                    || f[15].as_uint() != Some(0)
                {
                    // A folded record needs the retained pre-fold terms and
                    // an authorized transition, never a guessed birth row.
                    return Err(Wait::Profile);
                }
                original.vaultable = match f[0].as_uint() {
                    Some(0) => false,
                    Some(1) => true,
                    _ => return Err(Wait::Profile),
                };
                let steps = f[2].as_list().ok_or(Wait::Shape)?;
                if steps.len() != usize::from(class.schedule_steps) || steps.len() > 8 {
                    return Err(Wait::Changed);
                }
                let mut last = 0;
                let mut has_equip = false;
                for step in steps {
                    let a = step.as_struct().ok_or(Wait::Shape)?;
                    if a.len() != 5 || a[3].as_uint() != Some(0) || a[4].as_b32() != Some(ZERO32) {
                        return Err(Wait::Shape);
                    }
                    let at = a[1].as_uint().and_then(|n| u64::try_from(n).ok()).ok_or(Wait::Shape)?;
                    original.steps.push(match (byte(&a[0])?, at, byte(&a[2])?) {
                        (1, t, binding::FREE) if t > last => {
                            last = t;
                            Declared::FreeAt(t)
                        }
                        (3, 0, binding::IDENTITY) if !has_equip && original.vaultable => {
                            has_equip = true;
                            Declared::Equip
                        }
                        _ => return Err(Wait::Profile),
                    });
                }
                for value in f[13].as_list().ok_or(Wait::Shape)? {
                    let parent = value.as_b32().ok_or(Wait::Shape)?;
                    if parent == ZERO32 || original.parents.last().is_some_and(|prev| *prev >= parent) {
                        return Err(Wait::Shape);
                    }
                    original.parents.push(parent);
                }
                if has_equip == original.parents.is_empty() || original.parents.len() > 4 {
                    return Err(Wait::Shape);
                }
                let release = if f.len() == 17 {
                    // Only the caller's active later schema can decode this
                    // record. Its step is the birth or the entire static class.
                    let due = f[10].as_uint().and_then(|n| u64::try_from(n).ok()).ok_or(Wait::Shape)?;
                    let by = f[11].as_b32().ok_or(Wait::Shape)?;
                    let wallet = f[12].as_b32().ok_or(Wait::Shape)?;
                    let origin = f[16].as_b32().ok_or(Wait::Shape)?;
                    let step = byte(&f[7])?;
                    if raw.len() != 196
                        || original.vaultable
                        || !original.steps.is_empty()
                        || class.binding != binding::IDENTITY
                        || !matches!(step, 0 | 255)
                        || f[8].as_uint() != Some(1)
                        || f[9].as_uint() != Some(0)
                        || due == 0
                        || by == ZERO32
                        || wallet == ZERO32
                        || word_address(&wallet).is_none()
                        || origin == ZERO32
                    {
                        return Err(Wait::Profile);
                    }
                    Some(IssuedRelease { origin, by, wallet, step, due })
                } else {
                    if (7usize..=10).any(|i| f[i].as_uint() != Some(0))
                        || f[11].as_b32() != Some(ZERO32)
                        || f[12].as_b32() != Some(ZERO32)
                    {
                        return Err(Wait::Authority);
                    }
                    if !original.vaultable && original.steps.is_empty() && original.mask == 0 {
                        return Err(Wait::Shape);
                    }
                    None
                };
                Ok(ClassObservation { original, release })
            }

            fn class_keys((work, ci): Class) -> [Vec<u8>; 3] {
                [keys::work(&work), keys::nft_class(&work, ci), keys::class_terms(&work, ci)]
            }

            fn current_class(view: &dyn StateView, p: &Params, key: Class) -> Attempt<ClassObservation> {
                if key.0 == ZERO32 || key.1 == 0 {
                    return Err(Wait::Shape);
                }
                let [work, class, terms] = class_keys(key);
                let read = |k: &[u8]| view.get(k).map_err(|_| Wait::Unavailable);
                let w: Work = typed::from_value(&read(&work)?.ok_or(Wait::Unavailable)?).map_err(|_| Wait::Shape)?;
                if w.status != Work::OPEN || w.collection_id != ZERO32 || w.birth_currency != p.currency_asset {
                    return Err(Wait::Profile);
                }
                let c: NftClass =
                    typed::from_value(&read(&class)?.ok_or(Wait::Unavailable)?).map_err(|_| Wait::Shape)?;
                interpret_terms(read(&terms)?.as_deref(), &c, p)
            }

            fn retained_class(
                p: &Params,
                block: &Block,
                key: Class,
                (chosen, packet): HistoricalClass<'_>,
            ) -> Attempt<ClassObservation> {
                if chosen.key != key
                    || chosen.network != p.network_id
                    || chosen.root == ZERO32
                    || chosen.rule != p.version
                    || !p.joint_19()
                    || chosen.height == 0
                    || chosen.height >= block.height
                    || chosen.time >= block.time_ms
                {
                    return Err(Wait::History);
                }
                let proof = StateProof::decode(&packet.anchor).map_err(|_| Wait::Shape)?;
                let expected = keys::nft_class(&key.0, key.1);
                if proof.header_version != 1
                    || proof.fields.network_id != chosen.network
                    || proof.fields.rule_version != chosen.rule
                    || proof.fields.height != chosen.height
                    || proof.fields.native_time != chosen.time
                    || proof.proof.state_key != expected
                {
                    return Err(Wait::History);
                }
                proof.verify(&chosen.root).map_err(|_| Wait::History)?;
                let stored = proof.proof.value.as_ref().ok_or(Wait::Unavailable)?;
                let witness = State::decode_witness(
                    &packet.witness,
                    &proof.fields.app_state_root,
                    &proof.fields.registration_root,
                )
                .map_err(|_| Wait::History)?;
                let touched = Recorder::new(&witness);
                let seen = current_class(&touched, p, key)?;
                if witness.get(&expected).map_err(|_| Wait::Unavailable)?.as_ref() != Some(stored)
                    || touched.keys() != class_keys(key).into_iter().collect::<BTreeSet<_>>()
                    || witness.witness(&touched.keys()).encode_witness() != packet.witness
                {
                    return Err(Wait::History);
                }
                Ok(seen)
            }

            // Selection of both accepted ancestor roots and the opening
            // transaction comes from the executor, outside these proofs.
            // Only observations at complete historical blocks are supported.
            // Each call reads the latest overlay, even within one block.
            fn class_report(
                view: &dyn StateView,
                p: &Params,
                block: &Block,
                key: Class,
                birth: Option<HistoricalClass<'_>>,
                action: Option<(B32, HistoricalClass<'_>)>,
            ) -> Attempt<ClassObservation> {
                by_selection(view, p, key, birth, action, |at, packet| retained_class(p, block, key, (at, packet)))
            }

            // The witness and point-proof readers differ only in how
            // they load the selected observations. Never let a backend
            // override the current overlay or the exact opening.
            fn by_selection<T>(
                view: &dyn StateView,
                p: &Params,
                key: Class,
                birth: Option<(&SelectedClass, T)>,
                action: Option<(B32, (&SelectedClass, T))>,
                read: impl Fn(&SelectedClass, T) -> Attempt<ClassObservation>,
            ) -> Attempt<ClassObservation> {
                let birth = birth.ok_or(Wait::History)?;
                let original = read(birth.0, birth.1)?;
                if original.release.is_some() {
                    return Err(Wait::Authority);
                }
                let now = current_class(view, p, key)?;
                if now.original != original.original {
                    return Err(Wait::Changed);
                }
                match (action, now.release) {
                    (None, None) => (),
                    (None, Some(_)) => return Err(Wait::Authority),
                    (Some(_), None) => return Err(Wait::Stale),
                    (Some((id, at)), Some(issued)) => {
                        if id == ZERO32 || id != issued.origin {
                            return Err(Wait::Authority);
                        }
                        if at.0.height <= birth.0.height || at.0.time <= birth.0.time || issued.due < at.0.time {
                            return Err(Wait::History);
                        }
                        let then = read(at.0, at.1)?;
                        if then != now {
                            return Err(Wait::Stale);
                        }
                    }
                }
                Ok(now)
            }

            impl ClassObservation {
                // This is a read-only preview of the artist restriction.
                // It cannot establish title, unlock a slot or create terms.
                fn preview(&self, parent: B32, marker: u8, block: &Block) -> Check<Option<u8>> {
                    let birth = match self.original.birth {
                        binding::FREE => Binding::Free,
                        binding::IDENTITY => Binding::Identity,
                        _ => return Err(Stop::Birth),
                    };
                    let terms = Terms {
                        vaultable: self.original.vaultable,
                        birth,
                        parents: self.original.parents.clone(),
                        steps: self
                            .original
                            .steps
                            .iter()
                            .map(|x| match x {
                                Declared::Equip => Step::Equip,
                                Declared::FreeAt(at) => Step::Time(*at, Binding::Free),
                            })
                            .collect(),
                        release: self.release.map(|x| {
                            if x.step == 255 {
                                Release::Entire(x.due)
                            } else {
                                Release::One(0, x.due)
                            }
                        }),
                    };
                    terms.admission(parent, 7, marker, block.time_ms)
                }
            }

            // Test-only simulation of an independently selected class
            // checkpoint. The same capsule cannot choose another root.
            fn selected_class(state: &State, p: &Params, key: Class, at: Block) -> (SelectedClass, ClassCapsule) {
                let mut proof = checkpoint(state, &keys::nft_class(&key.0, key.1));
                proof.fields.network_id = p.network_id;
                proof.fields.rule_version = p.version;
                proof.fields.height = at.height;
                proof.fields.native_time = at.time_ms;
                let chosen = SelectedClass {
                    key,
                    network: p.network_id,
                    rule: p.version,
                    root: proof.block_root(),
                    height: at.height,
                    time: at.time_ms,
                };
                let keys = class_keys(key).into_iter().collect::<BTreeSet<_>>();
                let packet = ClassCapsule { anchor: proof.encode(), witness: state.witness(&keys).encode_witness() };
                (chosen, packet)
            }

            fn class_fixture(p: &Params, mask: u8, with_schedule: bool) -> State {
                let mut s = world(p, &[1]).state;
                let mut c = TOP.edition(&s).unwrap();
                c.binding = binding::IDENTITY;
                c.schedule_steps = if with_schedule { 3 } else { 0 };
                typed::put(&mut s, &keys::nft_class(&TOP.work, TOP.class), &c).unwrap();
                if with_schedule || mask != 0 {
                    let raw = birth_bytes(mask, with_schedule);
                    s.set(&keys::class_terms(&TOP.work, TOP.class), raw).unwrap();
                }
                s
            }

            fn birth_bytes(mask: u8, with_schedule: bool) -> Vec<u8> {
                let step = |trigger: u128, at: u64, mode: u8| {
                    Value::Struct(vec![
                        Value::Uint(trigger),
                        Value::Uint(at.into()),
                        Value::Uint(mode.into()),
                        Value::Uint(0),
                        Value::b32(&ZERO32),
                    ])
                };
                let steps = if with_schedule {
                    vec![
                        step(1, START + 10, binding::FREE),
                        step(3, 0, binding::IDENTITY),
                        step(1, START + 20, binding::FREE),
                    ]
                } else {
                    vec![]
                };
                let parents = if with_schedule { vec![Value::b32(&MID.work)] } else { vec![] };
                let zero = || Value::Uint(0);
                let blank = || Value::b32(&ZERO32);
                class_records::encode_value(
                    keys::family::CLASS_TERMS,
                    vec![
                        Value::Uint(if with_schedule { 1 } else { 0 }),
                        Value::Uint(mask.into()),
                        Value::List(steps),
                        zero(),
                        zero(),
                        zero(),
                        blank(),
                        zero(),
                        zero(),
                        zero(),
                        zero(),
                        blank(),
                        blank(),
                        Value::List(parents),
                        zero(),
                        zero(),
                    ],
                )
                .unwrap()
            }

            #[test]
            fn class_history_requires_the_exact_selected_height_key_and_complete_witness() {
                let p = profile(19);
                let key = (TOP.work, TOP.class);
                let s = class_fixture(&p, 2, false);
                let (selected, packet) = selected_class(&s, &p, key, CREATE);
                let query = |chosen: &SelectedClass, req: &ClassCapsule| {
                    class_report(&s, &p, &FILL, key, Some((chosen, req)), None)
                };
                let old = s.entries().unwrap();
                assert_eq!(class_report(&s, &p, &FILL, key, None, None), Err(Wait::History));
                assert!(query(&selected, &packet).is_ok());
                for other in [
                    SelectedClass { root: [4; 32], ..selected },
                    SelectedClass { network: [5; 32], ..selected },
                    SelectedClass { rule: SWITCH, ..selected },
                    SelectedClass { height: CREATE.height - 1, ..selected },
                    SelectedClass { time: CREATE.time_ms - 1, ..selected },
                    SelectedClass { key: (LEAF.work, 1), ..selected },
                    SelectedClass { key: (TOP.work, 2), ..selected },
                ] {
                    assert_eq!(query(&other, &packet), Err(Wait::History));
                }
                let prior = Some((&selected, &packet));
                assert_eq!(class_report(&s, &p, &CREATE, key, prior, None), Err(Wait::History));
                let mut alt = packet.clone();
                let mut tree = StateProof::decode(&alt.anchor).unwrap();
                tree.proof = s.prove(&keys::class_terms(&TOP.work, TOP.class)).unwrap();
                tree.verify(&selected.root).unwrap();
                alt.anchor = tree.encode();
                assert_eq!(query(&selected, &alt), Err(Wait::History));
                let (_, foreign) = selected_class(&class_fixture(&p, 4, false), &p, key, CREATE);
                let wrong = ClassCapsule { witness: foreign.witness, ..packet.clone() };
                assert_eq!(query(&selected, &wrong), Err(Wait::History));
                let mut truncated = packet.clone();
                truncated.anchor.pop();
                assert_eq!(query(&selected, &truncated), Err(Wait::Shape));
                let mut keys = class_keys(key).into_iter().collect::<BTreeSet<_>>();
                keys.remove(&keys::class_terms(&key.0, key.1));
                let incomplete = s.witness(&keys);
                let missing = ClassCapsule { witness: incomplete.encode_witness(), ..packet.clone() };
                assert_eq!(query(&selected, &missing), Err(Wait::Unavailable));
                assert_eq!(class_report(&incomplete, &p, &FILL, key, prior, None), Err(Wait::Unavailable));
                let mut keys = class_keys(key).into_iter().collect::<BTreeSet<_>>();
                keys.insert(keys::unit(&TOP.work, TOP.class, TOP.serial));
                let surplus = ClassCapsule { witness: s.witness(&keys).encode_witness(), ..packet.clone() };
                assert_eq!(query(&selected, &surplus), Err(Wait::History));
                assert_eq!(s.entries().unwrap(), old);
            }

            #[test]
            fn retained_grant_masks_and_proven_absence_never_authorize_placement() {
                let key = (TOP.work, TOP.class);
                for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                    let p = profile(version);
                    for mask in [0, 2, 0x3e] {
                        let s = class_fixture(&p, mask, false);
                        let (picked, packet) = selected_class(&s, &p, key, CREATE);
                        let prior = Some((&picked, &packet));
                        let recorder = Recorder::new(&s);
                        let r = class_report(&recorder, &p, &FILL, key, prior, None).unwrap();
                        let requested = class_keys(key).into_iter().collect::<BTreeSet<_>>();
                        assert_eq!(recorder.keys(), requested);
                        let live = s.witness(&requested);
                        assert_eq!(class_report(&live, &p, &FILL, key, prior, None), Ok(r.clone()));
                        let ordinary = handlers::nft_rights::identity::no_grant(&s, &p.rules, &key.0, key.1).unwrap();
                        assert_eq!((ordinary, r.original.mask, r.release), (mask, mask, None));
                        assert_eq!(r.preview(TOP.work, 0, &FILL), Err(Stop::Birth));
                        let late = Some(([88; 32], (&picked, &packet)));
                        assert_eq!(class_report(&s, &p, &FILL, key, prior, late), Err(Wait::Stale));
                        println!(
                            "retained version={version} mask={mask} anchor={} witness={} keys={}",
                            packet.anchor.len(),
                            packet.witness.len(),
                            requested.len()
                        );
                    }
                }
            }

            #[test]
            fn current_terms_are_reread_at_the_same_ordinal_and_roll_back_with_the_overlay() {
                let p = profile(19);
                let key = (TOP.work, TOP.class);
                let s = class_fixture(&p, 2, false);
                let prior = s.entries().unwrap();
                let (pick, packet) = selected_class(&s, &p, key, CREATE);
                let observe = |state: &dyn StateView| class_report(state, &p, &FILL, key, Some((&pick, &packet)), None);
                let valid = observe(&s).unwrap();
                let mut next = Overlay::new(&s);
                let k = keys::class_terms(&TOP.work, TOP.class);
                next.set(&k, birth_bytes(4, false)).unwrap();
                assert_eq!(observe(&next), Err(Wait::Changed));
                next.delete(&k).unwrap();
                assert_eq!(observe(&next), Err(Wait::Changed));
                next.set(&k, birth_bytes(2, false)).unwrap();
                let mut c = TOP.edition(&s).unwrap();
                c.excluded_qty += 1;
                typed::put(&mut next, &keys::nft_class(&TOP.work, TOP.class), &c).unwrap();
                assert_eq!(observe(&next), Ok(valid.clone()));
                c.cap += 1;
                typed::put(&mut next, &keys::nft_class(&TOP.work, TOP.class), &c).unwrap();
                assert_eq!(observe(&next), Err(Wait::Changed));
                drop(next);
                assert_eq!(observe(&s), Ok(valid));
                assert_eq!(s.entries().unwrap(), prior);
            }

            #[test]
            fn a_decodable_schedule_is_a_preview_and_cannot_supply_a_release() {
                for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                    let p = profile(version);
                    let key = (TOP.work, TOP.class);
                    let s = class_fixture(&p, 2, true);
                    let (selected, packet) = selected_class(&s, &p, key, CREATE);
                    let prior = Some((&selected, &packet));
                    let old = s.entries().unwrap();
                    // A valid generic record is outside the static identity
                    // writer. It gives neither an origin nor an active route.
                    assert!(handlers::nft_rights::identity::no_grant(&s, &p.rules, &key.0, key.1).is_err());
                    for elapsed in [9, 10, 19, 20, 21] {
                        let now = Block { time_ms: START + elapsed, ..FILL };
                        let seen = class_report(&s, &p, &now, key, prior, None).unwrap();
                        let target = if elapsed < 10 {
                            Err(Stop::Bound)
                        } else if elapsed < 20 {
                            Err(Stop::Slot)
                        } else {
                            Ok(None)
                        };
                        assert_eq!(seen.preview(OTHER.work, 0, &now), target);
                        if elapsed >= 10 {
                            assert_eq!(seen.preview(MID.work, 0, &now), Ok((elapsed < 20).then_some(2)));
                            assert_eq!(seen.preview(MID.work, 2, &now), Ok(None));
                        }
                    }
                    let mut next = Overlay::new(&s);
                    let k = keys::class_terms(&key.0, key.1);
                    let id = keys::family::CLASS_TERMS;
                    let raw = birth_bytes(2, true);
                    for failure in 0..5 {
                        let mut fields = class_records::decode_value(id, &raw).unwrap();
                        let why = match failure {
                            0 => {
                                fields[13] = Value::List(vec![Value::b32(&OTHER.work)]);
                                Wait::Changed
                            }
                            1 => {
                                fields[13] = Value::List(vec![]);
                                Wait::Shape
                            }
                            2 => {
                                fields[2] = Value::List(vec![]);
                                Wait::Changed
                            }
                            3 => {
                                fields[3] = Value::Uint(1);
                                fields[4] = Value::Uint(1);
                                Wait::Profile
                            }
                            _ => {
                                // An old record cannot supply an opening transaction.
                                fields[7] = Value::Uint(255);
                                fields[8] = Value::Uint(1);
                                fields[10] = Value::Uint((START + 15).into());
                                fields[11] = Value::b32(&[71; 32]);
                                fields[12] = Value::b32(&wallet(1));
                                Wait::Authority
                            }
                        };
                        next.set(&k, class_records::encode_value(id, fields).unwrap()).unwrap();
                        assert_eq!(class_report(&next, &p, &FILL, key, prior, None), Err(why));
                    }
                    next.delete(&k).unwrap();
                    assert_eq!(class_report(&next, &p, &FILL, key, prior, None), Err(Wait::Unavailable));
                    assert_eq!(s.entries().unwrap(), old);
                }
            }

            #[test]
            fn class_records_cannot_reinterpret_the_other_schema_or_unset_flags() {
                let p = profile(19);
                let key = (TOP.work, TOP.class);
                let s = class_fixture(&p, 2, false);
                let (selected, packet) = selected_class(&s, &p, key, CREATE);
                let prior = Some((&selected, &packet));
                let original = birth_bytes(2, false);
                assert_eq!(original.len(), 164);
                for malformed in 0..6 {
                    let mut raw = original.clone();
                    let expected = match malformed {
                        0 => {
                            raw.pop();
                            Wait::Shape
                        }
                        1 => {
                            raw.push(0);
                            Wait::Shape
                        }
                        2 => {
                            raw[6] = 1;
                            Wait::Shape
                        }
                        3 => {
                            raw[6] = 0;
                            Wait::Shape
                        }
                        4 => {
                            raw[3] = 3;
                            Wait::Profile
                        }
                        _ => {
                            raw[3] = 2;
                            if p.accepts_op(0x1446, 1) {
                                Wait::Shape
                            } else {
                                Wait::Profile
                            }
                        }
                    };
                    let mut view = Overlay::new(&s);
                    view.set(&keys::class_terms(&key.0, key.1), raw).unwrap();
                    assert_eq!(class_report(&view, &p, &FILL, key, prior, None), Err(expected));
                }
            }

            // A request for exactly three keys at one accepted point.
            // "No proof" is never converted to "key absent". In particular
            // class_terms must be covered even when there is no grant mask.
            struct ClassPaths(BTreeMap<Vec<u8>, Option<Vec<u8>>>);

            impl StateView for ClassPaths {
                fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
                    self.0.get(k).cloned().ok_or(StateError::RangeOnWitness)
                }
                fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
                    Err(StateError::RangeOnWitness)
                }
            }

            // The parent-root pin and two heights come from trusted
            // execution. Neither the returned proof nor the order body
            // identifies the birth or release transaction.
            fn point_observation(
                p: &Params,
                block: &Block,
                key: Class,
                at: &SelectedClass,
                fetch: &impl Fn(&SelectedClass, &[u8]) -> Option<StateProof>,
            ) -> Attempt<ClassObservation> {
                if at.key != key
                    || at.network != p.network_id
                    || at.root == ZERO32
                    || at.rule != p.version
                    || !p.joint_19()
                    || at.height == 0
                    || at.height >= block.height
                    || at.time >= block.time_ms
                {
                    return Err(Wait::History);
                }
                let mut rows = BTreeMap::new();
                for requested in class_keys(key) {
                    let path = fetch(at, &requested).ok_or(Wait::Unavailable)?;
                    if path.header_version != 1
                        || path.fields.network_id != at.network
                        || path.fields.rule_version != at.rule
                        || path.fields.height != at.height
                        || path.fields.native_time != at.time
                        || path.proof.state_key != requested
                    {
                        return Err(Wait::History);
                    }
                    // Match the existing serialized StateProof limits even
                    // if the provider supplies objects directly.
                    if path.proof.value.as_ref().is_some_and(|b| b.len() > chain_state::proof::MAX_VALUE as usize)
                        || path.proof.siblings.len() > chain_state::proof::MAX_SIBLINGS as usize
                    {
                        return Err(Wait::Shape);
                    }
                    path.verify(&at.root).map_err(|_| Wait::History)?;
                    if rows.insert(requested, path.proof.value).is_some() {
                        return Err(Wait::Shape);
                    }
                }
                let docs = ClassPaths(rows);
                let access = Recorder::new(&docs);
                let seen = current_class(&access, p, key)?;
                if access.keys() != class_keys(key).into_iter().collect::<BTreeSet<_>>() {
                    return Err(Wait::History);
                }
                Ok(seen)
            }

            fn point_report(
                view: &dyn StateView,
                p: &Params,
                block: &Block,
                key: Class,
                birth: Option<&SelectedClass>,
                action: Option<(B32, &SelectedClass)>,
                fetch: impl Fn(&SelectedClass, &[u8]) -> Option<StateProof>,
            ) -> Attempt<ClassObservation> {
                by_selection(view, p, key, birth.map(|at| (at, ())), action.map(|(id, at)| (id, (at, ()))), |at, ()| {
                    point_observation(p, block, key, at, &fetch)
                })
            }

            fn path_packet(s: &State, point: &SelectedClass, k: &[u8]) -> StateProof {
                let mut proof = checkpoint(s, k);
                proof.fields.network_id = point.network;
                proof.fields.rule_version = point.rule;
                proof.fields.height = point.height;
                proof.fields.native_time = point.time;
                proof
            }

            // Scope each read to one executor position. Even the same
            // height on a different branch requires a fresh observation.
            #[derive(Clone, Debug, Eq, PartialEq)]
            struct OnBranch {
                parent: B32,
                height: u64,
                time: u64,
                birth: SelectedClass,
                opening: Option<(B32, SelectedClass)>,
                terms: ClassObservation,
            }

            // One immutable branch for both accepted observations. The
            // caller's execution parent must be the selected tip and not
            // just any block at the right height.
            fn on_branch(
                (view, p, block): (&dyn StateView, &Params, &Block),
                key: Class,
                parent: B32,
                birth: Option<&SelectedClass>,
                action: Option<(B32, &SelectedClass)>,
                selected: impl Fn(&B32, u64) -> Option<SelectedClass>,
                paths: impl Fn(&SelectedClass, &[u8]) -> Option<StateProof>,
            ) -> Attempt<OnBranch> {
                if parent == ZERO32 {
                    return Err(Wait::History);
                }
                let prior = block.height.checked_sub(1).ok_or(Wait::History)?;
                let tip = selected(&parent, prior).ok_or(Wait::History)?;
                if tip.root != parent
                    || tip.key != key
                    || tip.height != prior
                    || tip.time >= block.time_ms
                    || tip.network != p.network_id
                    || tip.rule != p.version
                {
                    return Err(Wait::History);
                }
                for requested in birth.into_iter().chain(action.map(|pair| pair.1)) {
                    let active = selected(&parent, requested.height).ok_or(Wait::History)?;
                    if active != *requested
                        || active.height > tip.height
                        || (active.height == tip.height && active != tip)
                        || (active.height < tip.height && active.time >= tip.time)
                    {
                        return Err(Wait::History);
                    }
                }
                let terms = point_report(view, p, block, key, birth, action, paths)?;
                Ok(OnBranch {
                    parent,
                    height: block.height,
                    time: block.time_ms,
                    birth: *birth.ok_or(Wait::History)?,
                    opening: action.map(|(id, point)| (id, *point)),
                    terms,
                })
            }

            #[test]
            fn three_record_paths_match_the_compact_read_at_one_selection() {
                let key = (TOP.work, TOP.class);
                for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                    let p = profile(version);
                    for mask in [0, 2, 62] {
                        for scheduled in [false, true] {
                            let s = class_fixture(&p, mask, scheduled);
                            let (at, packet) = selected_class(&s, &p, key, CREATE);
                            let expected = class_report(&s, &p, &FILL, key, Some((&at, &packet)), None).unwrap();
                            let reads = std::cell::RefCell::new(Vec::new());
                            let get = |point: &SelectedClass, k: &[u8]| {
                                assert_eq!(point.root, at.root);
                                let proof = path_packet(&s, point, k);
                                let raw = proof.encode();
                                assert_eq!(StateProof::decode(&raw).unwrap(), proof);
                                reads.borrow_mut().push((
                                    k.to_vec(),
                                    raw.len(),
                                    usize::from(proof.proof.depth),
                                    proof.proof.siblings.len(),
                                    usize::from(proof.proof.value.is_none()),
                                ));
                                Some(proof)
                            };
                            assert_eq!(point_report(&s, &p, &FILL, key, Some(&at), None, get), Ok(expected));
                            let calls = reads.into_inner();
                            assert_eq!(calls.len(), 3);
                            let mut totals = [0; 4];
                            for ((actual, len, depth, siblings, absent), wanted) in
                                calls.into_iter().zip(class_keys(key))
                            {
                                assert_eq!(wanted, actual);
                                totals[0] += len;
                                totals[1] += depth;
                                totals[2] += siblings;
                                totals[3] += absent;
                            }
                            assert_eq!(totals[3], usize::from(mask == 0 && !scheduled));
                            println!("paths version={version} mask={mask} schedule={} keys=3 bytes={} depth={} siblings={} absent={} grouped={}",
                                u8::from(scheduled),totals[0],totals[1],totals[2],totals[3],packet.anchor.len()+packet.witness.len());
                        }
                    }
                }
            }

            #[test]
            fn every_path_must_be_for_the_exact_height_key_and_branch() {
                let p = profile(19);
                let key = (TOP.work, TOP.class);
                let s = class_fixture(&p, 2, false);
                let (at, _) = selected_class(&s, &p, key, CREATE);
                let alternate = class_fixture(&p, 4, false);
                let bound = class_keys(key);
                let old = s.entries().unwrap();
                for (index, expected) in bound.iter().enumerate() {
                    for mutation in 0..14 {
                        let altered = |point: &SelectedClass, k: &[u8]| {
                            let mut r = path_packet(&s, point, k);
                            if k == expected.as_slice() {
                                match mutation {
                                    0 => return None,
                                    1 => r.proof = s.prove(&bound[(index + 1) % 3]).unwrap(),
                                    2 => r.fields.height += 1,
                                    3 => r.fields.native_time += 1,
                                    4 => r.fields.network_id[0] ^= 1,
                                    5 => r.fields.rule_version += 1,
                                    6 => r.header_version += 1,
                                    7 => r.header_fields_hash[0] ^= 1,
                                    8 => r.fields.registration_root[31] ^= 1,
                                    9 => r = path_packet(&alternate, point, k),
                                    10 => r.proof.value = None,
                                    11 => r.proof.top[0] ^= 1,
                                    12 => r.proof.value = Some(vec![0; 4097]),
                                    _ => r.proof.siblings.resize(257, [9; 32]),
                                }
                            }
                            Some(r)
                        };
                        let reason = match mutation {
                            0 => Wait::Unavailable,
                            12 | 13 => Wait::Shape,
                            _ => Wait::History,
                        };
                        assert_eq!(point_report(&s, &p, &FILL, key, Some(&at), None, altered), Err(reason));
                    }
                }
                assert_eq!(s.entries().unwrap(), old);
            }

            #[test]
            fn missing_and_proved_empty_paths_are_distinct_at_every_key() {
                let p = profile(19);
                let key = (TOP.work, TOP.class);
                let keys = class_keys(key);
                for (index, item_key) in keys.iter().enumerate() {
                    let mut s = class_fixture(&p, 2, false);
                    s.delete(item_key).unwrap();
                    let (at, _) = selected_class(&s, &p, key, CREATE);
                    let read = |pin: &SelectedClass, k: &[u8]| Some(path_packet(&s, pin, k));
                    let missing =
                        |pin: &SelectedClass, k: &[u8]| if k == item_key.as_slice() { None } else { read(pin, k) };
                    assert_eq!(point_report(&s, &p, &FILL, key, Some(&at), None, missing), Err(Wait::Unavailable));
                    let result = point_report(&s, &p, &FILL, key, Some(&at), None, read);
                    if index == 2 {
                        let terms = result.unwrap();
                        assert_eq!(terms.original.mask, 0);
                        assert_eq!(terms.preview(MID.work, 0, &FILL), Err(Stop::Birth));
                    } else {
                        assert_eq!(result, Err(Wait::Unavailable));
                    }
                }
                let blank = ClassPaths(BTreeMap::new());
                assert!(blank.get(&keys[2]).is_err());
                assert!(blank.range_counted(&keys[0], 0).is_err());
            }

            #[test]
            fn no_historical_paths_substitute_for_a_current_read() {
                let p = profile(19);
                let key = (TOP.work, TOP.class);
                let s = class_fixture(&p, 2, false);
                let old = s.entries().unwrap();
                let (at, _) = selected_class(&s, &p, key, CREATE);
                let paths = |pin: &SelectedClass, k: &[u8]| Some(path_packet(&s, pin, k));
                let prior = point_report(&s, &p, &FILL, key, Some(&at), None, paths).unwrap();
                let no_paths = |_: &SelectedClass, _: &[u8]| -> Option<StateProof> {
                    panic!("invalid selection requested a proof")
                };
                for bad in [
                    SelectedClass { root: ZERO32, ..at },
                    SelectedClass { network: ZERO32, ..at },
                    SelectedClass { rule: SWITCH, ..at },
                    SelectedClass { key: (MID.work, 1), ..at },
                    SelectedClass { height: 0, ..at },
                    SelectedClass { height: FILL.height, ..at },
                    SelectedClass { time: FILL.time_ms, ..at },
                ] {
                    assert_eq!(point_report(&s, &p, &FILL, key, Some(&bad), None, no_paths), Err(Wait::History));
                }
                assert_eq!(point_report(&s, &p, &FILL, key, None, None, no_paths), Err(Wait::History));
                assert_eq!(point_report(&s, &p, &FILL, key, Some(&at), Some(([71; 32], &at)), paths), Err(Wait::Stale));
                let keys = class_keys(key);
                let all = keys.clone().into_iter().collect::<BTreeSet<_>>();
                for k in &keys {
                    let mut remaining = all.clone();
                    remaining.remove(k);
                    let partial = s.witness(&remaining);
                    assert_eq!(point_report(&partial, &p, &FILL, key, Some(&at), None, paths), Err(Wait::Unavailable));
                }
                let mut overlay = Overlay::new(&s);
                overlay.set(&keys[2], birth_bytes(4, false)).unwrap();
                assert_eq!(point_report(&overlay, &p, &FILL, key, Some(&at), None, paths), Err(Wait::Changed));
                drop(overlay);
                assert_eq!(point_report(&s, &p, &FILL, key, Some(&at), None, paths), Ok(prior));
                assert_eq!(s.entries().unwrap(), old);
            }

            #[test]
            fn an_unselected_birth_or_release_cannot_share_a_branch() {
                let p = profile(19);
                let key = (TOP.work, TOP.class);
                let s = class_fixture(&p, 2, false);
                let (born, _) = selected_class(&s, &p, key, CREATE);
                let next = Block { height: FILL.height + 1, time_ms: FILL.time_ms + 30_000 };
                let (parent, _) = selected_class(&s, &p, key, FILL);
                let changed = class_fixture(&p, 4, false);
                let (sibling, _) = selected_class(&changed, &p, key, CREATE);
                let (other, _) = selected_class(&changed, &p, key, FILL);
                let branch = |root: &B32, h: u64| {
                    if *root == parent.root {
                        [born, parent].into_iter().find(|at| at.height == h)
                    } else {
                        None
                    }
                };
                let query = |pin: &SelectedClass, k: &[u8]| Some(path_packet(&s, pin, k));
                let impossible =
                    |_: &SelectedClass, _: &[u8]| -> Option<StateProof> { panic!("unexpected key lookup") };
                let snapshot = on_branch((&s, &p, &next), key, parent.root, Some(&born), None, branch, query).unwrap();
                assert_eq!((snapshot.parent, snapshot.height, snapshot.time), (parent.root, next.height, next.time_ms));
                assert_eq!(snapshot.birth, born);
                assert!(snapshot.opening.is_none() && snapshot.terms.original.mask == 2);
                for (current, first, second) in [
                    (other.root, born, None),
                    (ZERO32, born, None),
                    (parent.root, sibling, None),
                    (parent.root, born, Some(([88; 32], &other))),
                ] {
                    assert_eq!(
                        on_branch((&s, &p, &next), key, current, Some(&first), second, branch, impossible),
                        Err(Wait::History)
                    );
                }
                let cross = |_: &B32, h: u64| if h == born.height { Some(born) } else { Some(other) };
                assert_eq!(
                    on_branch((&s, &p, &next), key, parent.root, Some(&born), None, cross, impossible),
                    Err(Wait::History)
                );
                let future = Block { height: next.height + 1, ..next };
                assert_eq!(
                    on_branch((&s, &p, &future), key, parent.root, Some(&born), None, branch, impossible),
                    Err(Wait::History)
                );
            }

            // This companion runs only with the staged release producer and
            // private readers. It uses their existing synthetic signer fixture.
            fn prepare_static_class(p: &Params, mask: u8) -> State {
                use handlers::testkit as t;
                let mut s = t::state();
                let power = typed::Power {
                    power: no::power::BIND_RELEASE,
                    holder: no::holder::CREATOR,
                    rule: no::rule::PRIMARY,
                    ..Default::default()
                };
                let w = Work {
                    status: Work::OPEN,
                    birth_currency: p.currency_asset,
                    controller: t::P,
                    creators: vec![t::P],
                    ..Default::default()
                };
                let c = NftClass {
                    numbering: numbering::AT_MINT,
                    binding: binding::IDENTITY,
                    role: no::role::EDITION,
                    variation: no::variation::IDENTICAL,
                    supply_rule: no::supply::FIXED,
                    sale_handler: no::sale::NONE,
                    gift_rule: no::gift::FREE,
                    cap: 10,
                    ..Default::default()
                };
                typed::put(&mut s, &keys::work(&TOP.work), &w).unwrap();
                typed::put(&mut s, &keys::nft_class(&TOP.work, TOP.class), &c).unwrap();
                typed::put(&mut s, &keys::covenant(&TOP.work), &typed::Covenant { delay_days: 1, powers: vec![power] })
                    .unwrap();
                if mask != 0 {
                    s.set(&keys::class_terms(&TOP.work, TOP.class), birth_bytes(mask, false)).unwrap();
                }
                s
            }

            fn change_static_class(
                s: &mut State,
                p: &Params,
                block: Block,
                tx: B32,
                step: u8,
                cancel: Option<B32>,
            ) -> u16 {
                use chain_tx::{binding_release as release, devnet::Body};
                use handlers::testkit as t;
                let address = if cancel.is_some() { [173; 20] } else { t::ADDR };
                let header = TxHeader {
                    rule_version: p.version,
                    key_id: address_word(&address),
                    fee_mode: 3,
                    ..t::wallet_header()
                };
                let signer = Signer::Wallet { address };
                let work = Value::b32(&TOP.work);
                let class = Value::Uint(TOP.class.into());
                let (code, version, fields) = match cancel {
                    None => {
                        (release::OPEN, 1, vec![work, class, Value::Uint(step.into()), Value::Uint(1), Value::Uint(0)])
                    }
                    Some(origin) => (
                        release::CANCEL,
                        2,
                        vec![Value::Uint(1), work, Value::Uint(7), class, Value::Uint(255), Value::b32(&origin)],
                    ),
                };
                let body = Body::binding(code, version, &Value::Struct(fields)).unwrap();
                let meter = Meter::unlimited();
                let cx = Cx { meter: &meter, block: &block, tx_id: &tx, ..t::cx(&header, &signer, p) };
                let mut draft = Overlay::new(&*s);
                let result = handlers::devnet::run(&mut draft, &cx, &body);
                let diff = draft.into_diff();
                if result.is_err() {
                    assert!(diff.is_empty());
                    return t::code_of(result);
                }
                assert_eq!(meter.op_work(), p.prices().read());
                s.apply(&diff).unwrap();
                0
            }

            // Only a retained static class can reach the existing readers.
            // A schedule that happens to decode is outside this operation.
            fn effective_at(
                s: &dyn StateView,
                p: &Params,
                block: &Block,
                birth: HistoricalClass<'_>,
                issued: Option<(B32, HistoricalClass<'_>)>,
            ) -> Attempt<(u8, u8)> {
                use handlers::{nft_rights as rights, testkit as t};
                let key = (TOP.work, TOP.class);
                let checked = class_report(s, p, block, key, Some(birth), issued)?;
                if !rights::release_enabled(&p.rules)
                    || checked.original.birth != binding::IDENTITY
                    || checked.original.vaultable
                    || !checked.original.steps.is_empty()
                {
                    return Err(Wait::Profile);
                }
                let header = TxHeader { rule_version: p.version, fee_mode: 3, ..t::wallet_header() };
                let signer = t::wallet();
                let meter = Meter::unlimited();
                let cx = Cx { block, meter: &meter, ..t::cx(&header, &signer, p) };
                let class = TOP.edition(s).map_err(|_| Wait::Unavailable)?;
                let binding =
                    rights::effective_binding(s, &cx, &key.0, key.1, &class).map_err(|_| Wait::Unavailable)?;
                let pair = rights::binding_and_mask(s, &cx, &key.0, key.1, &class).map_err(|_| Wait::Unavailable)?;
                let expected = if checked.release.is_some_and(|r| block.time_ms >= r.due) {
                    binding::FREE
                } else {
                    binding::IDENTITY
                };
                if pair != (binding, checked.original.mask)
                    || binding != expected
                    || meter.op_work() != p.prices().read()
                {
                    return Err(Wait::Changed);
                }
                assert_eq!(checked.preview(MID.work, 0, block), Err(Stop::Birth));
                Ok(pair)
            }

            #[test]
            fn produced_release_records_are_rechecked_after_cancellation_and_replacement() {
                use handlers::testkit as t;
                let key = (TOP.work, TOP.class);
                let open = [102; 32];
                let cancel = [103; 32];
                let replace = [104; 32];
                let born = Block { height: 8, time_ms: t::BLOCK.time_ms - 60_000 };
                let announced = Block { height: 9, time_ms: t::BLOCK.time_ms - 30_000 };
                let next = t::BLOCK;
                for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                    let p = profile(version);
                    for mask in [0, 2, 62] {
                        let mut s = prepare_static_class(&p, mask);
                        let (at, birth) = selected_class(&s, &p, key, born);
                        let start = (&at, &birth);
                        let raw = s.get(&keys::nft_class(&key.0, key.1)).unwrap();
                        assert_eq!(change_static_class(&mut s, &p, announced, open, 255, None), 0);
                        let (pos, proof) = selected_class(&s, &p, key, announced);
                        let first = Some((open, (&pos, &proof)));
                        assert_eq!(effective_at(&s, &p, &next, start, None), Err(Wait::Authority));
                        assert_eq!(effective_at(&s, &p, &next, start, first), Ok((binding::IDENTITY, mask)));
                        let terms_key = keys::class_terms(&key.0, key.1);
                        let raw_terms = s.get(&terms_key).unwrap().unwrap();
                        assert_eq!(raw_terms.len(), 196);
                        for index in [5usize, 53, 78, 164] {
                            let mut wrong = raw_terms.clone();
                            wrong[index] ^= 1;
                            let mut earlier = Overlay::new(&s);
                            earlier.set(&terms_key, wrong).unwrap();
                            let why = match index {
                                5 | 53 => Wait::Shape,
                                78 => Wait::Stale,
                                _ => Wait::Authority,
                            };
                            assert_eq!(effective_at(&earlier, &p, &next, start, first), Err(why));
                        }
                        assert_eq!(change_static_class(&mut s, &p, next, cancel, 255, Some(open)), 0);
                        assert_eq!(effective_at(&s, &p, &next, start, first), Err(Wait::Stale));
                        assert_eq!(effective_at(&s, &p, &next, start, None), Ok((binding::IDENTITY, mask)));
                        assert_eq!(change_static_class(&mut s, &p, next, replace, 0, None), 0);
                        assert_eq!(effective_at(&s, &p, &next, start, first), Err(Wait::Authority));
                        assert_eq!(
                            effective_at(&s, &p, &next, start, Some((replace, (&pos, &proof)))),
                            Err(Wait::Stale)
                        );
                        let (second, packet) = selected_class(&s, &p, key, next);
                        let current = Some((replace, (&second, &packet)));
                        assert_eq!(effective_at(&s, &p, &next, start, current), Err(Wait::History));
                        let due = next.time_ms + 86_400_000;
                        let root = s.roots();
                        let witness = s.witness(&class_keys(key).into_iter().collect());
                        for time_ms in [due - 1, due, due + 1] {
                            let block = Block { height: 11, time_ms };
                            let result = Ok((if time_ms >= due { binding::FREE } else { binding::IDENTITY }, mask));
                            assert_eq!(effective_at(&s, &p, &block, start, current), result);
                            assert_eq!(effective_at(&witness, &p, &block, start, current), result);
                        }
                        assert_eq!(s.roots(), root);
                        assert_eq!(s.get(&keys::nft_class(&key.0, key.1)).unwrap(), raw);
                    }
                }
            }

            #[test]
            fn the_static_release_producer_cannot_issue_an_accessory_schedule() {
                let key = (TOP.work, TOP.class);
                for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                    let p = profile(version);
                    let mut s = prepare_static_class(&p, 2);
                    let mut c = TOP.edition(&s).unwrap();
                    c.schedule_steps = 3;
                    typed::put(&mut s, &keys::nft_class(&key.0, key.1), &c).unwrap();
                    s.set(&keys::class_terms(&key.0, key.1), birth_bytes(2, true)).unwrap();
                    let (pos, proof) = selected_class(&s, &p, key, CREATE);
                    let previous = s.entries().unwrap();
                    assert_eq!(effective_at(&s, &p, &FILL, (&pos, &proof), None), Err(Wait::Profile));
                    for step in [0, 2, 255] {
                        assert_eq!(
                            change_static_class(&mut s, &p, FILL, [105; 32], step, None),
                            chain_tx::codes::UNKNOWN_VERSION
                        );
                        assert_eq!(s.entries().unwrap(), previous);
                    }
                }
            }

            use handlers::standing::follow::{
                retained::{Archive as ClassArchive, View as ClassView},
                Checkpoint as AcceptedClassPoint, History as AcceptedClassHistory,
            };

            fn choose_class(at: AcceptedClassPoint, key: Class) -> SelectedClass {
                SelectedClass {
                    key,
                    root: at.root,
                    network: at.network,
                    rule: at.rule_version,
                    height: at.height,
                    time: at.time_ms,
                }
            }

            // The borrowed view cannot move to another tip during these
            // reads. Resolving both points through that one tip is required
            // even if another branch has valid proofs at identical heights.
            fn archived_class(
                view: &ClassView<'_>,
                (current, p, block): (&dyn StateView, &Params, &Block),
                key: Class,
                tip: B32,
                birth: &SelectedClass,
                opening: Option<(B32, &SelectedClass)>,
            ) -> Attempt<OnBranch> {
                let selected =
                    |parent: &B32, height: u64| view.checkpoint(parent, height).map(|x| choose_class(x, key));
                let proof = |pin: &SelectedClass, k: &[u8]| {
                    let at = view.checkpoint(&tip, pin.height)?;
                    if choose_class(at, key) != *pin {
                        return None;
                    }
                    view.proof(&at, k)
                };
                on_branch((current, p, block), key, tip, Some(birth), opening, selected, proof)
            }

            // This is an in-memory rehearsal using the existing first-chain
            // definitions. Nothing writes the carried schedule, registers
            // actions, admits a block or fabricates a signed transaction.
            fn class_schedule() -> chain_tx::schedule::Schedule {
                use chain_tx::schedule::{decode_schedule_file, Entry, Schedule};
                let mut rows =
                    decode_schedule_file(include_bytes!("../../../../../chain-node/release/schedule.bin")).unwrap();
                rows.retain(|e| e.rule_version <= 18);
                let last = rows.last().unwrap();
                assert_eq!(last.rule_version, 18);
                let old = Schedule::new(rows.clone(), ids::NETWORK_ID_CHAIN_1);
                let step = u64::from(old.rules_at(last.activation_slot).unwrap().slot_ms);
                let day = 86_400_000;
                assert_eq!(day % step, 0);
                rows.push(Entry::new(
                    19,
                    versions::entry_params(19).unwrap(),
                    last.activation_slot + day / step,
                    last.activation_time_ms + day,
                ));
                let selected = Schedule::new(rows, ids::NETWORK_ID_CHAIN_1);
                assert!(selected.check().is_empty(), "{:?}", selected.check());
                selected
            }

            // Include exactly the requested paths. A missing class_terms
            // proof stays unavailable even if its actual value is absent.
            fn append_class_point(
                db: &mut ClassArchive<'_>,
                schedule: &chain_tx::schedule::Schedule,
                s: &State,
                slot: u64,
                previous: Option<AcceptedClassPoint>,
                tag: u8,
                all: bool,
            ) -> AcceptedClassPoint {
                use chain_tx::{block::SignedBlockHeader, schedule::schedule_root};
                let (app_state_root, registration_root) = s.roots();
                let rule = schedule.rules_at(slot).unwrap();
                let height = previous.map_or(800, |at| at.height + 1);
                let fields = StateCommitment {
                    network_id: rule.network_id,
                    rule_version: rule.version,
                    native_time: schedule.slot_start_ms(slot).unwrap(),
                    height,
                    epoch: schedule.epoch(slot).unwrap(),
                    app_state_root,
                    registration_root,
                    rule_schedule_root: schedule_root(schedule.activated(slot)),
                    ..StateCommitment::default()
                };
                let header = SignedBlockHeader {
                    network_id: rule.network_id,
                    rule_version: rule.version,
                    slot,
                    height,
                    parent_root: previous.map_or([90; 32], |point| point.root),
                    proposer_key_id: [91; 32],
                    randao_reveal: [0; 96],
                    state_commitment: fields.hash(),
                    body_root: [tag; 32],
                    results_root: [92; 32],
                    body_bytes: 2048,
                    body_encoding: 1,
                    resources: vec![],
                    signature: [0; 96],
                };
                let point = db.append(&header, &fields).unwrap();
                for k in class_keys((TOP.work, TOP.class)).iter().take(if all { 3 } else { 2 }) {
                    let proof = ClassArchive::witness(&header, &fields, s, k).unwrap();
                    db.retain(proof).unwrap();
                }
                point
            }

            #[test]
            fn one_selected_archive_serves_the_class_and_the_actual_release() {
                let sc = class_schedule();
                let slot = sc.entries().last().unwrap().activation_slot;
                let p = Params::new(sc.rules_at(slot).unwrap().clone());
                assert!(p.joint_19() && p.accepts_op(0x1446, 1));
                let key = (TOP.work, TOP.class);
                for mask in [0, 2, 62] {
                    let mut s = prepare_static_class(&p, mask);
                    let mut db = ClassArchive::new(&sc).unwrap();
                    let born = append_class_point(&mut db, &sc, &s, slot, None, 101, true);
                    let birth = choose_class(born, key);
                    let mut sibling = ClassArchive::new(&sc).unwrap();
                    let peer = append_class_point(&mut sibling, &sc, &s, slot, None, 102, true);
                    let foreign = choose_class(peer, key);
                    assert_eq!((born.height, born.time_ms), (peer.height, peer.time_ms));
                    assert_ne!(born.root, peer.root);
                    let mut partial = ClassArchive::new(&sc).unwrap();
                    let gap = append_class_point(&mut partial, &sc, &s, slot, None, 101, false);
                    assert_eq!(gap, born);
                    let issue = Block { height: born.height + 1, time_ms: sc.slot_start_ms(slot + 1).unwrap() };
                    let known = archived_class(&db.view(born).unwrap(), (&s, &p, &issue), key, born.root, &birth, None)
                        .unwrap();
                    assert_eq!((known.terms.original.mask, known.terms.release), (mask, None));
                    assert_eq!(
                        archived_class(&partial.view(gap).unwrap(), (&s, &p, &issue), key, gap.root, &birth, None),
                        Err(Wait::Unavailable)
                    );
                    assert_eq!(
                        archived_class(&sibling.view(peer).unwrap(), (&s, &p, &issue), key, peer.root, &birth, None),
                        Err(Wait::History)
                    );

                    let tx = [121; 32];
                    assert_eq!(change_static_class(&mut s, &p, issue, tx, 255, None), 0);
                    let issued = append_class_point(&mut db, &sc, &s, slot + 1, Some(born), 103, true);
                    let opening = choose_class(issued, key);
                    // The same birth can lead to sibling release blocks,
                    // even with identical post-state and transaction ID.
                    let forked = append_class_point(&mut partial, &sc, &s, slot + 1, Some(gap), 105, true);
                    assert_eq!((issued.height, issued.time_ms), (forked.height, forked.time_ms));
                    assert_ne!(issued.root, forked.root);
                    let sibling_opening = choose_class(forked, key);
                    let now = Block { height: issued.height + 1, time_ms: sc.slot_start_ms(slot + 2).unwrap() };
                    let report = |view: &ClassView<'_>, state: &dyn StateView, at: &SelectedClass, origin: B32| {
                        archived_class(view, (state, &p, &now), key, issued.root, at, Some((origin, &opening)))
                    };
                    {
                        let view = db.view(issued).unwrap();
                        let receipt = report(&view, &s, &birth, tx).unwrap();
                        assert_eq!(receipt.terms.original, known.terms.original);
                        assert_eq!(receipt.parent, issued.root);
                        assert_eq!(receipt.opening, Some((tx, opening)));
                        assert_eq!(receipt.terms.release.unwrap().origin, tx);
                        assert_eq!(report(&view, &s, &foreign, tx), Err(Wait::History));
                        assert_eq!(
                            archived_class(
                                &view,
                                (&s, &p, &now),
                                key,
                                issued.root,
                                &birth,
                                Some((tx, &sibling_opening))
                            ),
                            Err(Wait::History)
                        );
                        assert_eq!(report(&view, &s, &birth, [122; 32]), Err(Wait::Authority));
                        assert_eq!(
                            archived_class(&view, (&s, &p, &now), key, issued.root, &birth, None),
                            Err(Wait::Authority)
                        );
                        assert_eq!(change_static_class(&mut s, &p, now, [123; 32], 255, Some(tx)), 0);
                        assert_eq!(report(&view, &s, &birth, tx), Err(Wait::Stale));
                        let after = archived_class(&view, (&s, &p, &now), key, issued.root, &birth, None).unwrap();
                        assert_eq!(after.terms, known.terms);
                    }
                    let cancelled = append_class_point(&mut db, &sc, &s, slot + 2, Some(issued), 104, true);
                    assert!(db.view(issued).is_err());
                    let latest = db.view(cancelled).unwrap();
                    assert_eq!(report(&latest, &s, &birth, tx), Err(Wait::History));
                    let after = Block { height: cancelled.height + 1, time_ms: sc.slot_start_ms(slot + 3).unwrap() };
                    let rechecked =
                        archived_class(&latest, (&s, &p, &after), key, cancelled.root, &birth, None).unwrap();
                    assert_eq!(rechecked.terms, known.terms);
                    assert_eq!(rechecked.parent, cancelled.root);
                }
            }
        }
    }
}
