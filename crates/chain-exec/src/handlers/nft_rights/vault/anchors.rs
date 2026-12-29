//! A vault keeps a count and an authenticated, bounded list of
//! same-work descendants. A stop on a child requires no ancestor write.
//! An anchor may expire, so test its class again when using a candidate.
//! None can arise after the work opens without a custody change.
use super::*;
use crate::handlers::beyond::{authority, court};
use std::collections::BTreeSet;

const DESCENDANTS: u16 = 0x1c02;
const LIMIT: usize = 32;

fn decode(i: Item, n: u8, bytes: &[u8]) -> Result<Vec<Item>, u16> {
    let mut r = read(bytes, DESCENDANTS)?;
    if r.u8()? != n || !(1..=LIMIT).contains(&usize::from(n)) {
        return Err(1);
    }
    let mut rows = Vec::with_capacity(n.into());
    let mut previous = (0, 0);
    for _ in 0..n {
        let class = r.u8()?;
        let serial = r.u64()?;
        if class == 0 || serial == 0 || (class, serial) <= previous || (class, serial) == (i.class, i.serial) {
            return Err(1);
        }
        rows.push(Item { work: i.work, class, serial });
        previous = (class, serial);
    }
    r.finish()?;
    Ok(rows)
}

pub(super) fn load(s: &dyn StateView, i: Item, hash: B32) -> Result<(Vault, Vec<Item>), Fail> {
    if hash == ZERO32 {
        return Ok((Vault::load_v1(s, i, hash, VAULT)?, vec![]));
    }
    let bytes = get(s, &vault_key(VAULT, i))?.ok_or_else(corrupt)?;
    if bytes.get(2..4) == Some(&[0, 1]) {
        // Older clocks could not declare a reach, term or limit. Do not
        // assume a missing count means zero on an extended work.
        require(!authority::declared(s, &i.work)?, 0x3848, 1)?;
        return Ok((Vault::load_v1(s, i, hash, VAULT)?, vec![]));
    }
    let mut r = Reader::new(&bytes);
    if r.u16().map_err(|_| corrupt())? != VAULT || r.u16().map_err(|_| corrupt())? != 2 {
        return Err(corrupt().into());
    }
    let count = r.u8().map_err(|_| corrupt())?;
    let v = Vault::entries_from(r).map_err(|_| corrupt())?;
    if v.digest(i) != hash {
        return Err(corrupt().into());
    }
    let raw = get(s, &key(DESCENDANTS, &id(i)))?;
    let anchors = match (count, raw) {
        (0, None) => vec![],
        (0, Some(_)) | (_, None) => return Err(corrupt().into()),
        (n, Some(b)) => decode(i, n, &b).map_err(|_| corrupt())?,
    };
    Ok((v, anchors))
}

pub(in crate::handlers) fn candidates(s: &dyn StateView, i: Item) -> Result<Vec<Item>, Fail> {
    if i.serial == 0 {
        return Ok(vec![]);
    }
    let u: Unit = typed::get(s, &keys::unit(&i.work, i.class, i.serial))?;
    if u.vault_hash == ZERO32 {
        return Ok(vec![]);
    }
    Ok(load(s, i, u.vault_hash)?.1)
}

pub(super) fn store(s: &mut dyn StateWrite, i: Item, v: Vault, now: u64) -> Result<(), Fail> {
    let k = key(DESCENDANTS, &id(i));
    if v.entries.is_empty() {
        save(s, &k, None)?;
        return save(s, &vault_key(VAULT, i), None);
    }
    let mut rows = BTreeSet::new();
    for entry in &v.entries {
        let child = entry.child;
        if child.serial == 0 || child.work != i.work {
            continue;
        }
        let below = if entry.hash == ZERO32 { vec![] } else { load(s, child, entry.hash)?.1 };
        for candidate in std::iter::once(child).chain(below) {
            if !court::anchored(s, &i.work, candidate.class, now)? {
                continue;
            }
            if candidate == i || !rows.insert((candidate.class, candidate.serial)) || rows.len() > LIMIT {
                return Err(corrupt().into());
            }
        }
    }
    let count = rows.len() as u8;
    let packed = if count != 0 {
        let mut b = header(DESCENDANTS);
        b.push(count);
        for (c, serial) in rows {
            b.push(c);
            b.extend(serial.to_be_bytes());
        }
        Some(b)
    } else {
        None
    };
    save(s, &k, packed)?;
    let mut b = [VAULT.to_be_bytes(), 2u16.to_be_bytes()].concat();
    b.push(count);
    b.push(v.height());
    b.extend(v.seq.to_be_bytes());
    b.extend(v.packed());
    save(s, &vault_key(VAULT, i), Some(b))
}
