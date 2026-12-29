use super::*;
pub mod follow;
use chain_tx::standing::{Opening, Proof};
#[derive(Clone)]
struct VersionAt {
    v: Version,
    day: u32,
}
struct Store {
    controller: B32,
    audit: u8,
    public: bool,
    seq: u32,
    versions: Vec<VersionAt>,
    openings: u32,
    opened: u32,
    refs: u32,
    holds: u32,
    // A following store always follows its own controller.
    following: Option<(B32, u64)>,
}
fn missing() -> Fail {
    field(0x1002, 1)
}
impl Store {
    fn new(controller: B32, audit: u8, public: bool, v: Version, day: u32) -> Self {
        Self {
            controller,
            audit,
            public,
            seq: 1,
            versions: vec![VersionAt { v, day }],
            openings: 0,
            opened: day,
            refs: 0,
            holds: 0,
            following: None,
        }
    }
    fn load(s: &dyn StateView, id: &B32) -> Exec<Option<Self>> {
        let Some(b) = read(s, &key(3, id, &[]))? else { return Ok(None) };
        let mut r = Cursor(&b);
        let controller = r.next()?;
        let audit = r.byte()?;
        let flag = r.byte()?;
        let follows = r.next::<32>()?;
        if flag > 1 || !(1..=14).contains(&audit) {
            return Err(CORRUPT);
        }
        let seq = r.u32()?;
        if seq == 0 {
            return Err(CORRUPT);
        }
        let mut versions = Vec::new();
        for i in 0..3 {
            if i >= seq {
                if r.next::<48>()? != [0; 48] {
                    return Err(CORRUPT);
                }
            } else {
                if r.u32()? != 36 {
                    return Err(CORRUPT);
                }
                let v = Version { cid: r.next()?, root: r.next()?, size: r.u64()? };
                if !(1 << 20..=1 << 41).contains(&v.size) || v.root == ZERO32 {
                    return Err(CORRUPT);
                }
                versions.push(VersionAt { v, day: r.u32()? });
            }
        }
        let mut st = Self {
            controller,
            audit,
            public: flag == 1,
            seq,
            versions,
            openings: r.u32()?,
            opened: r.u32()?,
            refs: r.u32()?,
            holds: r.u32()?,
            following: None,
        };
        let leaf = r.next::<32>()?;
        let wake = r.u64()?;
        if follows != ZERO32 {
            st.following = Some((leaf, wake));
        }
        if st.link()? != (follows, leaf, wake) {
            return Err(CORRUPT);
        }
        r.end()?;
        Ok(Some(st))
    }
    fn link(&self) -> Exec<(B32, B32, u64)> {
        match self.following {
            None => Ok((ZERO32, ZERO32, 0)),
            Some((leaf, wake)) if self.controller != ZERO32 && self.audit == 1 && leaf != ZERO32 => {
                Ok((self.controller, leaf, wake))
            }
            Some(_) => Err(CORRUPT),
        }
    }

    fn manual_edit(&self, controller: &B32) -> ResultOf<()> {
        if self.controller != *controller {
            return Err(fail(0x1004));
        }
        if self.following.is_some() {
            return Err(fail(0x2b23));
        }
        Ok(())
    }

    fn save(&self, s: &mut dyn StateWrite, id: &B32) -> Exec<()> {
        let (follows, leaf, wake) = self.link()?;
        let mut data =
            [&self.controller[..], &[self.audit, self.public as u8], &follows, &self.seq.to_be_bytes()].concat();
        for v in &self.versions {
            data.extend(36u32.to_be_bytes());
            data.extend(v.v.cid);
            data.extend(v.v.root);
            data.extend(v.v.size.to_be_bytes());
            data.extend(v.day.to_be_bytes());
        }
        for _ in self.versions.len()..3 {
            data.extend([0u8; 48]);
        }
        for x in [self.openings, self.opened, self.refs, self.holds] {
            data.extend(x.to_be_bytes());
        }
        data.extend(leaf);
        data.extend(wake.to_be_bytes());
        put(s, &key(3, id, &[]), &data)
    }
    fn advance(&mut self, v: Version, day: u32) -> ResultOf<()> {
        self.seq = self.seq.checked_add(1).ok_or(fail(0x2b13))?;
        self.versions.insert(0, VersionAt { v, day });
        self.versions.truncate(3);
        self.openings = 0;
        self.opened = day;
        Ok(())
    }
    fn version(&self, day: u32) -> Option<(u32, &Version)> {
        self.versions.iter().enumerate().find(|(_, x)| x.day < day).map(|(i, x)| (self.seq - i as u32, &x.v))
    }
    fn count(&mut self, s: &mut dyn StateWrite, proof: &Proof, today: u32) -> ResultOf<()> {
        if self.controller != ZERO32 && self.seq == proof.seq {
            if today.saturating_sub(self.opened) >= 365 {
                self.opened = today;
                self.openings = 0;
            }
            self.openings = self.openings.checked_add(proof.openings.len() as u32).ok_or(CORRUPT)?;
            if matches!(proof.kind, 1 | 4) && u64::from(self.openings) > self.versions[0].v.size.div_ceil(64) / 10 {
                return Err(fail(0x2b2c));
            }
        }
        let k = key(7, &proof.store, &[(proof.day % 8) as u8]);
        let mut count = 0u32;
        if let Some(d) = read(s, &k)? {
            let mut r = Cursor(&d);
            if r.u32()? == proof.day {
                count = r.u32()?;
            }
        }
        put(s, &k, &[proof.day.to_be_bytes(), count.checked_add(1).ok_or(CORRUPT)?.to_be_bytes()].concat())?;
        Ok(())
    }
}
pub(super) fn attach_store(s: &mut dyn StateWrite, a: &Actor, f: &Fields<'_>) -> ResultOf<B32> {
    let mut id = f.id(5)?;
    let fresh = f.bytes(6)?;
    let mut st = if fresh.is_empty() {
        if id == ZERO32 {
            return Ok(id);
        }
        Store::load(s, &id)?.ok_or(field(0x1002, 6))?
    } else {
        let v = op::frozen(fresh)?;
        id = Abi::tagged("6529.StoreId.v1").bytes32(&keccak256(&v.cid)).bytes32(&v.root).uint(v.size.into()).hash();
        if let Some(st) = Store::load(s, &id)? {
            st
        } else {
            crate::numbers::assign(s, NUMBER_STORE, &ZERO32, &id, a.height)?;
            Store::new(ZERO32, 14, false, v, a.today)
        }
    };
    st.refs = st.refs.checked_add(1).ok_or(fail(0x2b13))?;
    st.save(s, &id)?;
    Ok(id)
}
pub(super) fn largest_store(s: &dyn StateView, id: &B32) -> Exec<u64> {
    if *id == ZERO32 {
        return Ok(0);
    }
    Store::load(s, id)?.ok_or(CORRUPT)?.versions.iter().map(|x| x.v.size).max().ok_or(CORRUPT)
}
pub(super) fn detach(s: &mut dyn StateWrite, id: &B32) -> Exec<()> {
    if *id == ZERO32 {
        return Ok(());
    }
    let mut st = Store::load(s, id)?.ok_or(CORRUPT)?;
    st.refs = st.refs.checked_sub(1).ok_or(CORRUPT)?;
    st.save(s, id)
}
pub(super) fn edit(s: &mut dyn StateWrite, cx: &Cx<'_>, a: &Actor, code: u16, f: &Fields<'_>) -> ResultOf<()> {
    let version = |i| -> Exec<Version> {
        Ok(Version { cid: f.bytes(i)?.try_into().map_err(|_| CORRUPT)?, root: f.id(i + 1)?, size: f.n(i + 2)? as u64 })
    };
    if code == op::CREATE {
        let id = object_id(cx.tx_id, 0, 0x0b13);
        if Store::load(s, &id)?.is_some() {
            return Err(fail(0x2b14));
        }
        Store::new(a.who, f.n(3)? as u8, f.n(4)? == 1, version(0)?, a.today).save(s, &id)?;
        crate::numbers::assign(s, NUMBER_STORE, &ZERO32, &id, a.height)?;
    } else {
        let id = f.id(0)?;
        let mut st = Store::load(s, &id)?.ok_or_else(missing)?;
        st.manual_edit(&a.who)?;
        if f.n(3)? == 0 {
            if st.refs != 0 || st.holds != 0 {
                return Err(fail(0x2b2d));
            }
            drop_key(s, &key(3, &id, &[]))?;
            for i in 0..8 {
                drop_key(s, &key(7, &id, &[i]))?
            }
        } else {
            if a.today <= st.versions[0].day {
                return Err(fail(0x2b1d));
            }
            st.advance(version(1)?, a.today)?;
            st.save(s, &id)?;
        }
    }
    Ok(())
}

pub(super) fn modulo(hash: B32, n: u64) -> u64 {
    hash.into_iter().fold(0, |a, b| (a * 256 + u64::from(b)) % n)
}
fn index(draw: B32, p: &Proof, who: &B32, i: usize, n: u64) -> u64 {
    modulo(
        Abi::tagged("6529.StoreIndex.v1")
            .bytes32(&draw)
            .bytes32(&p.store)
            .bytes32(who)
            .uint(p.seq.into())
            .uint(p.kind.into())
            .uint(i as u128)
            .hash(),
        n,
    )
}
fn root(opening: &Opening, mut i: u64, size: u64) -> Option<B32> {
    let mut h = op::sha(&[&[0], &opening.segment[..]].concat());
    for (level, node) in opening.path.iter().enumerate() {
        if ((i ^ 1) << level) >= size.div_ceil(64) && *node != ZERO32 {
            return None;
        }
        let (l, r) = if i & 1 == 0 { (h, *node) } else { (*node, h) };
        h = op::sha(&[&[1][..], &l, &r].concat());
        i >>= 1;
    }
    Some(op::sha(&[&[2][..], &size.to_be_bytes(), &h].concat()))
}
fn verify(s: &dyn StateView, p: &Proof, who: &B32, v: &Version) -> ResultOf<()> {
    let n = v.size.div_ceil(64);
    let draw = seed(s, p.day)?;
    for (i, o) in p.openings.iter().enumerate() {
        if o.path.len() != n.next_power_of_two().ilog2() as usize
            || root(o, index(draw, p, who, i, n), v.size) != Some(v.root)
        {
            return Err(fail(0x2b18));
        }
    }
    Ok(())
}

struct Holding {
    since: u32,
    seq: u32,
    last: u32,
    vol: u32,
    through: u32,
    lapsed: u32,
    uses: u16,
    serves: u8,
    doc: B32,
}
impl Holding {
    fn load(s: &dyn StateView, id: &B32, p: &B32) -> Exec<Option<Self>> {
        let Some(b) = read(s, &key(4, id, p))? else { return Ok(None) };
        let mut r = Cursor(&b);
        let h = Self {
            since: r.u32()?,
            seq: r.u32()?,
            last: r.u32()?,
            vol: r.u32()?,
            through: r.u32()?,
            lapsed: r.u32()?,
            uses: r.u16()?,
            serves: r.byte()?,
            doc: r.next()?,
        };
        r.end()?;
        Ok(Some(h))
    }
    fn save(&self, s: &mut dyn StateWrite, id: &B32, p: &B32) -> Exec<()> {
        put(
            s,
            &key(4, id, p),
            &[
                &self.since.to_be_bytes()[..],
                &self.seq.to_be_bytes(),
                &self.last.to_be_bytes(),
                &self.vol.to_be_bytes(),
                &self.through.to_be_bytes(),
                &self.lapsed.to_be_bytes(),
                &self.uses.to_be_bytes(),
                &[self.serves],
                &self.doc,
            ]
            .concat(),
        )
    }
    fn kind(&self, s: &dyn StateView, st: &Store, id: &B32, p: &B32, d: u32) -> Exec<u8> {
        if st.version(d).map_or_else(|| self.seq.saturating_add(3) < st.seq, |(n, _)| self.seq < n) {
            return Ok(2);
        }
        let h = Abi::tagged("6529.StoreAudit.v1").bytes32(&seed(s, d)?).bytes32(id).bytes32(p).hash();
        Ok(if d.saturating_sub(self.last) >= 2 * u32::from(st.audit) || modulo(h, st.audit.into()) == 0 {
            3
        } else {
            4
        })
    }
    fn missed(&self, s: &dyn StateView, st: &Store, id: &B32, p: &B32, end: u32, today: u32) -> Exec<bool> {
        let since = resume(s, today)?;
        if self.lapsed != 0 || end >= since && end.saturating_sub(self.last) >= u32::from(st.audit) * 2 {
            return Ok(true);
        }
        for d in self.through.saturating_add(1).max(since)..=end {
            if self.kind(s, st, id, p, d)? != 4 {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
pub(super) fn status(s: &mut dyn StateWrite, store: &B32, p: &B32, today: u32) -> Exec<(bool, u32)> {
    if *store == ZERO32 {
        return Ok((true, u32::MAX));
    }
    let Some(mut h) = Holding::load(s, store, p)? else { return Ok((false, 0)) };
    let st = Store::load(s, store)?.ok_or(CORRUPT)?;
    let missed = h.missed(s, &st, store, p, today.saturating_sub(2), today)?;
    // A second seat may survive the first deletion, including through a chain halt.
    if missed && h.lapsed == 0 {
        h.lapsed = today;
        h.save(s, store, p)?;
    }
    Ok((!missed, h.through))
}
pub(super) fn proven_through(s: &dyn StateView, store: &B32, p: &B32) -> Exec<u32> {
    if *store == ZERO32 {
        return Ok(u32::MAX);
    }
    Ok(Holding::load(s, store, p)?.map_or(0, |h| h.through))
}
pub(super) fn release(s: &mut dyn StateWrite, id: &B32, p: &B32) -> Exec<()> {
    if *id == ZERO32 {
        return Ok(());
    }
    let Some(mut h) = Holding::load(s, id, p)? else { return Ok(()) };
    h.uses = h.uses.checked_sub(1).ok_or(CORRUPT)?;
    if h.uses != 0 {
        return h.save(s, id, p);
    }
    let mut st = Store::load(s, id)?.ok_or(CORRUPT)?;
    st.holds = st.holds.checked_sub(1).ok_or(CORRUPT)?;
    st.save(s, id)?;
    drop_key(s, &key(4, id, p))
}
pub(super) fn reserve(s: &mut dyn StateWrite, pay: &Pay, a: &Actor, f: &Fields<'_>) -> ResultOf<()> {
    let id = &pay.store;
    let who = &a.who;
    let proof = f.bytes(6)?;
    let serves = f.n(4)? as u8;
    if *id == ZERO32 {
        if serves != 0 || !proof.is_empty() {
            return Err(field(0x2b10, if serves != 0 { 5 } else { 7 }));
        }
        return Ok(());
    }
    let mut st = Store::load(s, id)?.ok_or(CORRUPT)?;
    let mut h = if let Some(h) = Holding::load(s, id, who)? {
        if h.missed(s, &st, id, who, a.today.saturating_sub(2), a.today)? {
            return Err(fail(0x2b1a));
        }
        if !proof.is_empty() {
            return Err(field(0x2b10, 7));
        }
        h
    } else {
        if proof.is_empty() {
            return Err(field(0x2b18, 7));
        }
        if st.controller != ZERO32 && !st.public && pay.funder != st.controller {
            return Err(fail(0x2b28));
        }
        let pr = &op::proofs(proof, true)?[0];
        if pr.store != *id {
            return Err(field(0x2b18, 7));
        }
        if pr.day != a.today {
            return Err(field(0x2b19, 7));
        }
        if pr.seq != st.seq {
            return Err(field(0x2b20, 7));
        }
        verify(s, pr, who, &st.versions[0].v).map_err(|_| field(0x2b18, 7))?;
        st.count(s, pr, a.today)?;
        st.holds = st.holds.checked_add(1).ok_or(fail(0x2b13))?;
        st.save(s, id)?;
        Holding {
            since: a.today,
            seq: st.seq,
            last: a.today,
            vol: 0,
            through: a.today,
            lapsed: 0,
            uses: 0,
            serves,
            doc: f.id(5)?,
        }
    };
    if pay.flags & 1 != 0 && h.serves == 0 {
        return Err(field(0x2b21, 5));
    }
    h.uses = h.uses.checked_add(1).ok_or(fail(0x2b13))?;
    h.save(s, id, who)?;
    Ok(())
}
pub(super) fn prove(s: &mut dyn StateWrite, a: &Actor, proof: &Proof) -> ResultOf<()> {
    let id = &proof.store;
    let p = &a.who;
    let day = proof.day;
    let mut h = Holding::load(s, id, p)?.ok_or_else(missing)?;
    let mut st = Store::load(s, id)?.ok_or(CORRUPT)?;
    if h.missed(s, &st, id, p, a.today.saturating_sub(2), a.today)? {
        return Err(fail(0x2b1a));
    }
    if day > a.today
        || day <= h.through
        || a.today - day > 1
        || h.missed(s, &st, id, p, day.saturating_sub(1), a.today)?
    {
        return Err(fail(0x2b19));
    }
    if day < resume(s, a.today)?
        || proof.kind != h.kind(s, &st, id, p, day)?
        || proof.kind == 4 && (day != a.today || h.vol != 0 && day - h.vol < u32::from(st.audit))
    {
        return Err(fail(0x2b19));
    }
    let (seq, v) = st.version(day).ok_or(CORRUPT)?;
    if proof.seq != seq {
        return Err(fail(0x2b20));
    }
    verify(s, proof, p, v)?;
    st.count(s, proof, a.today)?;
    h.seq = seq;
    h.through = day;
    if proof.kind == 4 {
        h.vol = day
    } else {
        h.last = day
    }
    h.save(s, id, p)?;
    st.save(s, id)?;
    Ok(())
}

#[cfg(test)]
#[test]
fn absent_subtrees_must_be_zero_on_the_boundary() {
    let mut opening = Opening { segment: [7; 64], path: vec![ZERO32; 15] };
    let n = 1u64 << 14;
    let size = 64 * n + 1;
    opening.path[14] = [4; 32];
    assert!(root(&opening, n, size).is_some());
    for level in 0..14 {
        opening.path[level] = [9; 32];
        assert_eq!(root(&opening, n, size), None);
        opening.path[level] = ZERO32;
    }
}
