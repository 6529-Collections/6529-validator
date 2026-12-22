//! ST.4 separates facts captured on entry from facts read at settlement.
use super::*;
use crate::typed::{self, AccountKeys, BindingScan, Entry, MergeWork, Meta, Principal, RatingScan, ResultRecord};
use chain_state::{keys, records};

pub(super) type Node = (u8, u16, Vec<u8>);

fn allow(arg: &[u8], data: &[u8], who: &B32) -> Exec<bool> {
    let mut spec = Cursor(arg);
    let root: B32 = spec.next()?;
    let n = spec.u32()?;
    spec.end()?;
    if data.len() < 8 || n == 0 {
        return Ok(false);
    }
    let mut r = Cursor(data);
    let mut index = r.u32()?;
    let depth = r.u32()?;
    if index >= n || depth != 32 - (n - 1).leading_zeros() || data.len() != 8 + depth as usize * 32 {
        return Ok(false);
    }
    let mut cur = op::sha(&[&[0][..], who].concat());
    for level in 0..depth {
        let other: B32 = r.next()?;
        if (u64::from(index ^ 1) << level) >= u64::from(n) && other != ZERO32 {
            return Ok(false);
        }
        let (left, right) = if index & 1 == 0 { (cur, other) } else { (other, cur) };
        cur = op::sha(&[&[1][..], &left, &right].concat());
        index >>= 1;
    }
    Ok(op::sha(&[&[2][..], &n.to_be_bytes(), &cur].concat()) == root)
}
fn decision(s: &dyn StateView, who: &B32, arg: &[u8], data: &[u8]) -> Exec<bool> {
    let mut r = Cursor(arg);
    let id = r.next()?;
    let at = r.u64()?;
    let test = r.byte()?;
    let rank = r.byte()?;
    let entry = r.next::<32>()?;
    r.end()?;
    let result = typed::get::<ResultRecord, _>(s, &keys::result(&id, at))?;
    if result.status != 2 || result.settled_height == 0 {
        return Ok(false);
    }
    if test == 2 {
        return Ok(result.winners.iter().any(|w| w.entry_id == entry));
    }
    let Ok(entry) = <&B32>::try_from(data) else { return Ok(false) };
    if !result.winners.iter().any(|w| &w.entry_id == entry && w.rank <= rank) {
        return Ok(false);
    }
    let e = typed::get::<Entry, _>(s, &keys::entry(entry))?;
    Ok(e.decision_id == id
        && e.author != ZERO32
        && matches!(e.status, 1 | 2 | 5)
        && crate::bindings::merge::credit_holder(s, &e.author)? == *who)
}
fn did(s: &dyn StateView, who: &B32, arg: &[u8]) -> Exec<bool> {
    let mut r = Cursor(arg);
    let kind = r.byte()?;
    let x = r.next()?;
    r.u64()?;
    r.end()?;
    match kind {
        1 => Ok(!typed::get::<Principal, _>(s, &keys::principal(who))?.handle.is_empty()),
        2 => Ok(!typed::get::<AccountKeys, _>(s, &keys::account_keys(who))?.keys.is_empty()),
        3 => {
            let Some(record) = crate::policy::record(s, &x)? else { return Ok(false) };
            let members = crate::policy::members(&record.policy);
            Ok(crate::bindings::bound_wallets(s, who)?.iter().any(|a| members.contains(a)))
        }
        _ => Err(CORRUPT),
    }
}
impl Pay {
    pub(super) fn dynamic(&self) -> bool {
        self.nodes.iter().any(|n| matches!(n.0, 33..=36) || n.0 == 39 && n.2.get(46) == Some(&1))
    }
    pub(super) fn settled(&self, s: &dyn StateView, who: &B32, watcher_read: bool) -> Exec<Option<u32>> {
        if !watcher_read && !self.nodes.iter().any(|n| matches!(n.0, 33..=36)) {
            return Ok(Some(0));
        }
        let t = typed::get::<Meta, _>(s, &keys::meta())?.tdh_cycle_current;
        if typed::get::<BindingScan, _>(s, &keys::binding_scan())?.finished_day != t
            || records::exists(s, &keys::rating_scan())?
                && typed::get::<RatingScan, _>(s, &keys::rating_scan())?.finished_day != t
            || typed::get::<MergeWork, _>(s, &keys::merge_work())?.into == *who
            || records::exists(s, &keys::merge_work_of(who))?
        {
            return Ok(None);
        }
        Ok(Some(t))
    }
    pub(super) fn join_bits(&self, s: &dyn StateView, cx: &Cx<'_>, id: &B32, who: &B32, bytes: &[u8]) -> ResultOf<u16> {
        let check = watch::Check { s, cx, id, pay: self, who: *who, first: cx.block.cycle_day().ok_or(CORRUPT)? };
        let items = op::evidence(bytes)?;
        let mut bits = 0;
        for (i, (op, _, arg)) in self.nodes.iter().enumerate() {
            let data = items.iter().find(|e| e.0 as usize == i).map_or(&[][..], |e| e.1);
            let ok = match op {
                37 => did(s, who, arg)?,
                38 => allow(arg, data, who)?,
                39 if arg.get(46) == Some(&1) => true,
                39 => {
                    let Some(pos) = items.iter().position(|e| e.0 as usize == i) else { continue };
                    if !watch::encoded(arg, data)? {
                        continue;
                    }
                    if check.cover(arg, data)?.is_none() {
                        return Err(Reject::field(0x2b1e, 8, pos as u32).into());
                    }
                    true
                }
                40 => decision(s, who, arg, data)?,
                _ => false,
            };
            if ok {
                bits |= 1 << i
            }
        }
        Ok(bits)
    }
    pub(super) fn qualifies(&self, s: &dyn StateView, cx: &Cx<'_>, m: &Member, storage: bool) -> Exec<bool> {
        let cap = if self.nodes.iter().any(|n| n.0 == 33) { crate::ratings::cap::cap(s, cx.tdh, &m.who)? } else { 0 };
        self.evaluate(s, m, storage, cap)
    }
    fn evaluate(&self, s: &dyn StateView, m: &Member, storage: bool, cap: u128) -> Exec<bool> {
        let mut bits = 0u16;
        for (i, (op, mask, arg)) in self.nodes.iter().enumerate() {
            let mut r = Cursor(arg);
            let matches = match op {
                2 => bits & mask == *mask,
                3 => bits & mask != 0,
                4 => (bits & mask).count_ones() >= r.byte()? as u32,
                32 => storage,
                33 => cap >= r.u64()? as u128,
                35 | 36 => {
                    let category = if *op == 35 { r.next()? } else { ZERO32 };
                    let ((sum, raters), _) = crate::bindings::merge::total(s, 1, &m.who, *op - 34, &category)?;
                    sum >= i128::from(r.u64()?) && raters >= u64::from(r.u32()?)
                }
                37..=40 => m.bits & (1 << i) != 0,
                _ => return Err(CORRUPT),
            };
            if matches {
                bits |= 1 << i
            }
        }
        Ok(bits >> (self.nodes.len() - 1) == 1)
    }
}

impl Pay {
    pub(super) fn has_tdh(&self) -> bool {
        self.nodes.iter().any(|n| n.0 == 33)
    }

    /// A wallet counts only after its binding. A merged wallet waits until a new read.
    /// The eligible set changes at most once per bound wallet.
    pub(super) fn first_held(&self, s: &dyn StateView, cx: &Cx<'_>, m: &Member, from: u32, top: u32) -> Exec<u32> {
        if from > top || !self.has_tdh() {
            return Ok(from);
        }
        let moved = m.merges != merges(s, &m.who)?;
        let mut candidates = vec![from];
        let mut wallets = vec![];
        for wallet in crate::bindings::bound_wallets(s, &m.who)? {
            let binding = typed::get::<typed::AddressBinding, _>(s, &keys::address_binding(&wallet))?;
            if binding.via == typed::AddressBinding::MERGED && moved {
                continue;
            }
            if binding.bound_cycle >= top {
                continue;
            }
            let since = binding.bound_cycle + 1;
            if since > from {
                candidates.push(since)
            }
            wallets.push((since, wallet));
        }
        candidates.sort_unstable();
        candidates.dedup();
        for day in candidates {
            let eligible = wallets.iter().filter_map(|(since, w)| (*since <= day).then_some(*w)).collect::<Vec<_>>();
            let cap = crate::ratings::cap::cap_wallets(s, cx.tdh, &eligible)?;
            if self.evaluate(s, m, true, cap)? {
                return Ok(day);
            }
        }
        Ok(top.saturating_add(1))
    }
}
pub(super) fn merges(s: &dyn StateView, who: &B32) -> Exec<u8> {
    typed::get::<Principal, _>(s, &keys::principal(who))?.merged_from.len().try_into().map_err(|_| CORRUPT)
}
