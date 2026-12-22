//! CURATION_CREATE (0x0505), CURATION_REPLACE (0x0506), CURATION_CLOSE
//! (0x0507) and CURATION_ENTRY_SET (0x0508): P61 "Curation" (proposed),
//! from the rule version `chain_tx::curation::RULE_VERSION` names. A bound
//! wallet of p signs each; step 6 has checked the bodies
//! (`chain_tx::curation`). Each check names field 1 unless the table says
//! otherwise.
//!
//! | Operation | # | Check, in order | On failure |
//! | --- | ---: | --- | --- |
//! | CURATION_CREATE | 1, 2 | `Wave[waveId]` present; OPEN | 0x1002, 0x2501 |
//! | CURATION_CREATE | 3 | `isManager(W, p)` | 0x1004 |
//! | CURATION_CREATE | 4 | `Wave.version` is field 2 | 0x1001, field 2 |
//! | CURATION_CREATE | 5 | `curators` resolves: version 0 by its Group, a pinned one by its GroupDef | 0x2401, field 3 |
//! | CURATION_REPLACE | 1, 2 | `Curation[curationId]` present; OPEN | 0x1002, 0x2508 |
//! | CURATION_REPLACE | 3, 4 | its wave OPEN; `isManager` of its wave | 0x2501, 0x1004 |
//! | CURATION_REPLACE | 5 | `Curation.version` is field 2 | 0x1001, field 2 |
//! | CURATION_REPLACE | 6 | `curators` resolves | 0x2401, field 3 |
//! | CURATION_REPLACE | 7 | `curators`, `metadataCid` or `orderKey` changes | 0x100C, 0 |
//! | CURATION_CLOSE | 1-5 | CURATION_REPLACE's 1 to 5 | as there |
//! | CURATION_ENTRY_SET | 1-3 | the curation present and OPEN; its wave OPEN | 0x1002, 0x2508, 0x2501 |
//! | CURATION_ENTRY_SET | 4 | `isCurator(c, p)` | 0x1004 |
//! | CURATION_ENTRY_SET | 5 | `Curation.version` is field 2 | 0x1001, field 2 |
//! | CURATION_ENTRY_SET | 6 | REMOVE: the item held; its `version` field 5 | 0x1002, field 3; 0x1001, field 5 |
//! | CURATION_ENTRY_SET | 7 | an add: `Entry[itemId]` present; its decision's wave the curation's; ACTIVE or WINNER | 0x1002, 0x2504, 0x2609, field 3 |
//! | CURATION_ENTRY_SET | 8 | SET: the item's `version`, 0 when not held, is field 5 | 0x1001, field 5 |
//! | CURATION_ENTRY_SET | 9 | a move: a new `orderKey` | 0x100C, 0 |
//!
//! A `version` or an item's `version` at 2^32 - 1 fails 0x1008 naming the
//! field that carried it (2 or 5), and an `entryCount` at 2^32 - 1 fails
//! 0x1008, 0, on an add, each after its operation's other checks (P61
//! "Curation", the draft rules). No
//! curation reaches either bound.
//!
//! **isCurator** (P61 "Curation"): `isMember(c.curators, p)` (1.15), then
//! a live CURATOR grant of the curation's wave, `RoleGrant[(waveId, 3, p)]`,
//! read in that order and stopping at the first that holds.
//!
//! **Work** (P61 5.4, "Curation"): beyond each base, 3,700 RU a read for
//! the membership reads, as they are made: `isManager`'s, `isMember`'s and
//! the CURATOR grant. The base counts the rest: the Wave, the Curation, the
//! curators' Group or GroupDef, the CurationEntry and an add's Entry and
//! Decision. So this module resolves `curators` with uncharged reads, where
//! the waves' operations charge theirs (`waves::resolve`).

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes;
use chain_tx::curation::{self as cu, act, status, CurationClose, CurationCreate, CurationEntrySet, CurationReplace};
use chain_tx::hash::B32;
use chain_tx::wave_ops::{entry, role, wave, GroupRef};

use super::groups::open_wave;
use super::Cx;
use crate::error::{ExecError, Fail};
use crate::typed::{self, Curation, CurationEntry, CurationPost, Decision, Entry, RoleGrant, Wave};
use crate::waves::Reader;

/// `curators` resolves (1.15's GroupRef rule): version 0 by its Group, a
/// pinned version by its GroupDef; else 0x2401 naming field 3. One read,
/// in the base.
fn resolve<V: StateView + ?Sized>(view: &V, g: &GroupRef) -> Result<(), Fail> {
    let key = match g.version {
        0 => keys::group(&g.group_id),
        v => keys::group_def(&g.group_id, v),
    };
    match records::exists(view, &key)? {
        true => Ok(()),
        false => Err(Fail::field(codes::GROUP_NOT_FOUND, 3)),
    }
}

/// Checks 1 and 2 of the three operations that name a curation: present,
/// else 0x1002; OPEN, else 0x2508; both field 1.
fn open_curation<V: StateView + ?Sized>(view: &V, id: &B32) -> Result<Curation, Fail> {
    let k = keys::curation(id);
    if !records::exists(view, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let c: Curation = typed::get(view, &k)?;
    if c.status != status::OPEN {
        return Err(Fail::field(codes::CURATION_CLOSED, 1));
    }
    Ok(c)
}

/// Check 3: the curation's wave OPEN, else 0x2501 field 1. A curation
/// exists only in a wave that did, and nothing deletes a wave.
fn its_wave<V: StateView + ?Sized>(view: &V, c: &Curation) -> Result<Wave, Fail> {
    let w: Wave = typed::get_present(view, &keys::wave(&c.wave_id), "a Curation naming no Wave")?;
    if w.status != wave::OPEN {
        return Err(Fail::field(codes::WAVE_CLOSED, 1));
    }
    Ok(w)
}

/// `isManager(W, p)` of wave `id`, else 0x1004 field 1.
fn manager<V: StateView + ?Sized>(r: &mut Reader<'_>, view: &V, id: &B32, w: &Wave) -> Result<(), Fail> {
    match r.is_manager(view, id, w)? {
        Some(_) => Ok(()),
        None => Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1)),
    }
}

/// `isCurator(c, p)`: `isMember(c.curators, p)`, else a live CURATOR grant
/// of the curation's wave.
pub fn is_curator<V: StateView + ?Sized>(r: &mut Reader<'_>, view: &V, c: &Curation) -> Result<bool, Fail> {
    if r.is_member(view, &c.curators, false)? {
        return Ok(true);
    }
    let p = *r.principal();
    let g = r.read::<RoleGrant, V>(view, keys::role_grant(&c.wave_id, role::CURATOR, &p))?;
    Ok(g.is_some_and(|g| r.live(&g)))
}

/// `version` + 1, else 0x1008 naming `field`, the field that carried it.
fn next(version: u32, field: u32) -> Result<u32, Fail> {
    version.checked_add(1).ok_or(Fail::field(codes::ARITHMETIC, field))
}

/// CURATION_CREATE: `Curation[ObjectId(txId, 0, 0x0504)]`, version 1, OPEN.
pub fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &CurationCreate) -> Result<(), Fail> {
    create_by(&mut Reader::new(cx), s, cx.tx_id, o)
}

/// `create` for transaction `tx_id`, its membership reads through `r`, so a
/// caller sees them.
pub fn create_by(r: &mut Reader<'_>, s: &mut dyn StateWrite, tx_id: &B32, o: &CurationCreate) -> Result<(), Fail> {
    let w = open_wave(&*s, &o.wave_id, 1)?;
    manager(r, &*s, &o.wave_id, &w)?;
    if w.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    resolve(&*s, &o.curators)?;
    let c = Curation {
        wave_id: o.wave_id,
        version: 1,
        curators: o.curators,
        metadata_cid: o.metadata_cid.clone(),
        order_key: o.order_key,
        status: status::OPEN,
        entry_count: 0,
        origin: cu::NATIVE,
    };
    typed::put(s, &keys::curation(&cu::curation_id(tx_id)), &c)?;
    Ok(())
}

/// CURATION_REPLACE: new curators, document and place, and `version` + 1.
/// The items stay.
pub fn replace(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &CurationReplace) -> Result<(), Fail> {
    replace_by(&mut Reader::new(cx), s, o)
}

/// `replace`, its membership reads through `r`.
pub fn replace_by(r: &mut Reader<'_>, s: &mut dyn StateWrite, o: &CurationReplace) -> Result<(), Fail> {
    let c = open_curation(&*s, &o.curation_id)?;
    let w = its_wave(&*s, &c)?;
    manager(r, &*s, &c.wave_id, &w)?;
    if c.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    resolve(&*s, &o.curators)?;
    let new =
        Curation { curators: o.curators, metadata_cid: o.metadata_cid.clone(), order_key: o.order_key, ..c.clone() };
    if new == c {
        return Err(Fail::field(codes::NO_CHANGE, 0));
    }
    let version = next(c.version, 2)?;
    typed::put(s, &keys::curation(&o.curation_id), &Curation { version, ..new })?;
    Ok(())
}

/// CURATION_CLOSE: `status` CLOSED, `version` + 1. The items stay.
pub fn close(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &CurationClose) -> Result<(), Fail> {
    close_by(&mut Reader::new(cx), s, o)
}

/// `close`, its membership reads through `r`.
pub fn close_by(r: &mut Reader<'_>, s: &mut dyn StateWrite, o: &CurationClose) -> Result<(), Fail> {
    let c = open_curation(&*s, &o.curation_id)?;
    let w = its_wave(&*s, &c)?;
    manager(r, &*s, &c.wave_id, &w)?;
    if c.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    let version = next(c.version, 2)?;
    typed::put(s, &keys::curation(&o.curation_id), &Curation { status: status::CLOSED, version, ..c })?;
    Ok(())
}

/// What a CURATION_ENTRY_SET did, as the spec's reference returns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Did {
    Added,
    Moved,
    Removed,
}

/// CURATION_ENTRY_SET: an add, a move or a removal of one item.
pub fn entry_set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &CurationEntrySet) -> Result<(), Fail> {
    entry_set_by(&mut Reader::new(cx), s, o).map(|_| ())
}

/// `entry_set`, its membership reads through `r`, saying what it did.
pub fn entry_set_by(r: &mut Reader<'_>, s: &mut dyn StateWrite, o: &CurationEntrySet) -> Result<Did, Fail> {
    let c = open_curation(&*s, &o.curation_id)?;
    its_wave(&*s, &c)?;
    if !is_curator(r, &*s, &c)? {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if c.version != o.expected_curation_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    let ck = keys::curation(&o.curation_id);
    let k = keys::curation_entry(&o.curation_id, &o.item_id);
    let cur: Option<CurationEntry> = match records::exists(&*s, &k)? {
        true => Some(typed::get(&*s, &k)?),
        false => None,
    };
    if o.act == act::REMOVE {
        let Some(cur) = cur else {
            return Err(Fail::field(codes::NOT_FOUND, 3));
        };
        if cur.version != o.expected_version {
            return Err(Fail::field(codes::STALE_VERSION, 5));
        }
        let entry_count = c.entry_count.checked_sub(1).ok_or(ExecError::Invariant("a held item no count holds"))?;
        records::remove(s, &k)?;
        typed::put(s, &ck, &Curation { entry_count, ..c })?;
        return Ok(Did::Removed);
    }
    if cur.is_none() {
        let ek = keys::entry(&o.item_id);
        if !records::exists(&*s, &ek)? {
            return Err(Fail::field(codes::NOT_FOUND, 3));
        }
        let e: Entry = typed::get(&*s, &ek)?;
        let d: Decision = typed::get_present(&*s, &keys::decision(&e.decision_id), "an Entry naming no Decision")?;
        if d.wave_id != c.wave_id {
            return Err(Fail::field(codes::SUBJECT_NOT_IN_WAVE, 3));
        }
        if !matches!(e.status, entry::ACTIVE | entry::WINNER) {
            return Err(Fail::field(codes::ENTRY_NOT_ACTIVE, 3));
        }
    }
    if cur.as_ref().map_or(0, |x| x.version) != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 5));
    }
    let Some(cur) = cur else {
        let entry_count = c.entry_count.checked_add(1).ok_or(Fail::field(codes::ARITHMETIC, 0))?;
        typed::put(s, &k, &CurationEntry { order_key: o.order_key, version: 1 })?;
        typed::put(s, &ck, &Curation { entry_count, ..c })?;
        return Ok(Did::Added);
    };
    if cur.order_key == o.order_key {
        return Err(Fail::field(codes::NO_CHANGE, 0));
    }
    let version = next(cur.version, 5)?;
    typed::put(s, &k, &CurationEntry { order_key: o.order_key, version })?;
    Ok(Did::Moved)
}

/// A curator attests to a reference. Readers check the signed post
/// independently. Removal remains possible if the wave restricts reads.
pub fn post_set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &cu::CurationPostSet) -> Result<(), Fail> {
    let c = open_curation(&*s, &o.curation_id)?;
    let w = its_wave(&*s, &c)?;
    if !is_curator(&mut Reader::new(cx), &*s, &c)? {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if c.version != o.expected_curation_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if o.act == act::SET && !w.read_group.is_none() {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    let k = keys::curation_post(&o.curation_id, &o.post_id);
    let cur: Option<CurationPost> = if records::exists(&*s, &k)? { Some(typed::get(&*s, &k)?) } else { None };
    if o.act == act::REMOVE && cur.is_none() {
        return Err(Fail::field(codes::NOT_FOUND, 3));
    }
    if cur.as_ref().map_or(0, |p| p.version) != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 5));
    }
    if o.act == act::REMOVE {
        records::remove(s, &k)?;
        return Ok(());
    }
    if cur.is_some_and(|p| p.order_key == o.order_key) {
        return Err(Fail::field(codes::NO_CHANGE, 0));
    }
    let version = next(o.expected_version, 5)?;
    typed::put(s, &k, &CurationPost { order_key: o.order_key, version })?;
    Ok(())
}
