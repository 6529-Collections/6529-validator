//! Version 1's bytes and the frame: public and stable, the node's logs are
//! written and read with them.

use chain_econ::daily::{AwardSplit, Splits};
use chain_tx::hash::{keccak256_parts, B32};

use super::{
    kind, Bad, DayRecord, Decoded, Draw, FinalRoots, Group, GroupVote, Head, KeyRow, Proposer, Record, RosterCopy,
    RosterRow, Slots, Verdict, Votes, Wide, HEAD_LEN, MAX_LIST, MAX_RECORD, VERSION,
};

/// A frame's length prefix and checksum, in bytes.
const LEN: usize = 4;
const CHECK: usize = 8;

/// A record's bytes, version 1. A record whose lists or size pass the
/// format's limits still encodes, and `decode` refuses it: `of_block`
/// never builds one (`fits`).
pub fn encode(r: &Record) -> Vec<u8> {
    let mut w = Wr::default();
    put(&mut w, r);
    w.out
}

/// Whether `r` is within the format's limits: every list at most
/// `MAX_LIST` items and the record at most `MAX_RECORD` bytes.
pub(super) fn fits(r: &Record) -> bool {
    let mut w = Wr::default();
    put(&mut w, r);
    !w.over && w.out.len() <= MAX_RECORD
}

fn put(w: &mut Wr, r: &Record) {
    let h = r.head();
    w.u8(r.kind());
    w.u8(VERSION);
    w.u32(h.day);
    w.b32(&h.root);
    w.u64(h.height);
    match r {
        Record::Slots(_, s) => {
            w.u64(s.slot);
            w.opt(s.proposer.as_ref(), |w, p| {
                w.b32(&p.key_id);
                w.bool(p.credited);
            });
            w.list(&s.weights, |w, (slot, ws)| {
                w.u64(*slot);
                w.u64(*ws);
            });
            w.list(&s.whole, |w, (e, ww)| {
                w.u64(*e);
                w.u64(*ww);
            });
            w.list(&s.draws, |w, d| {
                w.u64(d.epoch);
                w.u64(d.first_slot);
                w.u16(d.slots_per_epoch);
                w.u16(d.n);
                w.u16(d.k);
                w.b32(&d.seed);
            });
            w.opt(s.done.as_ref(), |w, d| w.u32(*d));
            w.opt(s.switch.as_ref(), |w, x| w.u64(*x));
            w.list(&s.unpaid, |w, (day, key)| {
                w.u32(*day);
                w.b32(key);
            });
            w.list(&s.others, |w, (k, day)| {
                w.u8(*k);
                w.u32(*day);
            });
        }
        Record::Votes(_, v) => {
            w.list(&v.groups, |w, g| {
                w.u64(g.slot);
                w.list(&g.votes, |w, x| {
                    w.u16(x.index);
                    w.u8(x.flags);
                });
            });
            w.list(&v.wide, |w, x| {
                w.u64(x.slot);
                w.u16(x.index);
                w.u64(x.w);
                w.bool(x.earned);
            });
        }
        Record::Roster(_, r) => {
            w.b32(&r.roster_root);
            w.u64(r.w);
            w.u32(r.accounts);
            w.list(&r.entries, |w, e| {
                w.b32(&e.key_id);
                w.b32(&e.account);
                w.u64(e.weight);
                w.bytes(&e.code);
                w.u8(e.flags);
            });
        }
        Record::Start(_, d) => {
            w.u32(d.walk_first);
            w.u32(d.walk_last);
            w.b32(&d.currency);
            for x in [
                d.issuance,
                d.returned,
                d.slots,
                d.vote_total,
                d.issued_before,
                d.pool_before,
                d.paid_issue,
                d.paid_return,
            ] {
                w.u128(x);
            }
            let sp = &d.splits;
            for s in [&sp.proposer_issue, &sp.voter_issue, &sp.proposer_return, &sp.voter_return] {
                w.u128(s.amount);
                w.u128(s.total);
                w.u128(s.cut_remainder);
                w.b32(&s.cut_key);
            }
            w.list(&d.keys, |w, k| {
                w.b32(&k.key_id);
                w.b32(&k.account);
                w.u32(k.index);
                w.u32(k.blocks);
                w.u128(k.votes);
                w.u8(k.incident);
            });
        }
        Record::Final(_, f) => {
            w.list(&f.roots, |w, (h, root)| {
                w.u64(*h);
                w.b32(root);
            });
            w.u64(f.contiguous_to);
        }
        Record::Checked(_, v) => {
            w.u64(v.seq);
            w.u8(v.passed);
            w.u8(v.na);
            w.u8(v.walk);
            w.u8(v.by);
        }
    }
}

/// A record from its bytes: one this build knows, `Unknown` for a kind or
/// version it doesn't (the reader skips it, never cuts it), or why the
/// bytes are not a record of version 1.
pub fn decode(bytes: &[u8]) -> Result<Decoded, Bad> {
    let (&k, &version) = match bytes {
        [k, v, ..] => (k, v),
        _ => return Err(Bad("a record shorter than its kind and version")),
    };
    if version != VERSION || !(kind::SLOTS..=kind::CHECKED).contains(&k) {
        return Ok(Decoded::Unknown { kind: k, version });
    }
    if bytes.len() > MAX_RECORD {
        return Err(Bad("a record past the format's size"));
    }
    if bytes.len() < HEAD_LEN {
        return Err(Bad("a record shorter than its header"));
    }
    let mut r = Rd { b: bytes, at: 2 };
    let head = Head { day: r.u32()?, root: r.b32()?, height: r.u64()? };
    let rec = match k {
        kind::SLOTS => Record::Slots(head, slots(&mut r)?),
        kind::VOTES => Record::Votes(head, votes(&mut r)?),
        kind::ROSTER => Record::Roster(head, roster(&mut r)?),
        kind::START => Record::Start(head, start(&mut r)?),
        kind::FINAL => {
            let roots = r.list(40, |r| Ok((r.u64()?, r.b32()?)))?;
            Record::Final(head, FinalRoots { roots, contiguous_to: r.u64()? })
        }
        _ => Record::Checked(head, verdict(&mut r)?),
    };
    if r.at != bytes.len() {
        return Err(Bad("bytes after the record's body"));
    }
    Ok(Decoded::Record(rec))
}

fn slots(r: &mut Rd<'_>) -> Result<Slots, Bad> {
    let slot = r.u64()?;
    let proposer = r.opt(|r| Ok(Proposer { key_id: r.b32()?, credited: r.bool()? }))?;
    let weights = r.list(16, |r| Ok((r.u64()?, r.u64()?)))?;
    let whole = r.list(16, |r| Ok((r.u64()?, r.u64()?)))?;
    let draws = r.list(54, |r| {
        Ok(Draw {
            epoch: r.u64()?,
            first_slot: r.u64()?,
            slots_per_epoch: r.u16()?,
            n: r.u16()?,
            k: r.u16()?,
            seed: r.b32()?,
        })
    })?;
    let done = r.opt(|r| r.u32())?;
    let switch = r.opt(|r| r.u64())?;
    let unpaid = r.list(36, |r| Ok((r.u32()?, r.b32()?)))?;
    if unpaid.windows(2).any(|p| p[0] >= p[1]) {
        return Err(Bad("an unpaid list out of order or with a repeat"));
    }
    // The block's other records: SLOTS, VOTES, ROSTER or START.
    let others = r.list(5, |r| {
        let k = r.u8()?;
        if !(kind::SLOTS..=kind::START).contains(&k) {
            return Err(Bad("an other record's kind out of range"));
        }
        Ok((k, r.u32()?))
    })?;
    Ok(Slots { slot, proposer, weights, whole, draws, done, switch, unpaid, others })
}

fn votes(r: &mut Rd<'_>) -> Result<Votes, Bad> {
    let groups = r.list(12, |r| {
        let slot = r.u64()?;
        let votes = r.list(3, |r| {
            let index = r.u16()?;
            let flags = r.u8()?;
            // 0 (w is 0), counted, or counted and earned: earned needs
            // counted.
            if !matches!(flags, 0 | GroupVote::COUNTED | 0x03) {
                return Err(Bad("a vote's flags out of range"));
            }
            Ok(GroupVote { index, flags })
        })?;
        Ok(Group { slot, votes })
    })?;
    let wide = r.list(19, |r| Ok(Wide { slot: r.u64()?, index: r.u16()?, w: r.u64()?, earned: r.bool()? }))?;
    Ok(Votes { groups, wide })
}

fn roster(r: &mut Rd<'_>) -> Result<RosterCopy, Bad> {
    let (roster_root, w, accounts) = (r.b32()?, r.u64()?, r.u32()?);
    let entries = r.list(77, |r| {
        let (key_id, account, weight) = (r.b32()?, r.b32()?, r.u64()?);
        let code: [u8; 4] = r.arr()?;
        let flags = r.u8()?;
        if flags & !(RosterRow::FIRST | RosterRow::ACTIVE) != 0 {
            return Err(Bad("a roster entry's flags out of range"));
        }
        Ok(RosterRow { key_id, account, weight, code, flags })
    })?;
    Ok(RosterCopy { roster_root, w, accounts, entries })
}

fn start(r: &mut Rd<'_>) -> Result<DayRecord, Bad> {
    let (walk_first, walk_last, currency) = (r.u32()?, r.u32()?, r.b32()?);
    let mut v = [0u128; 8];
    for x in &mut v {
        *x = r.u128()?;
    }
    let [issuance, returned, slots, vote_total, issued_before, pool_before, paid_issue, paid_return] = v;
    let mut split = || -> Result<AwardSplit, Bad> {
        Ok(AwardSplit { amount: r.u128()?, total: r.u128()?, cut_remainder: r.u128()?, cut_key: r.b32()? })
    };
    let splits =
        Splits { proposer_issue: split()?, voter_issue: split()?, proposer_return: split()?, voter_return: split()? };
    let keys = r.list(89, |r| {
        let k = KeyRow {
            key_id: r.b32()?,
            account: r.b32()?,
            index: r.u32()?,
            blocks: r.u32()?,
            votes: r.u128()?,
            incident: r.u8()?,
        };
        // 7.2's steps are 0 to 3 (`daily::incident_step`).
        if k.incident > 3 {
            return Err(Bad("a key's incident step out of range"));
        }
        Ok(k)
    })?;
    Ok(DayRecord {
        walk_first,
        walk_last,
        currency,
        issuance,
        returned,
        slots,
        vote_total,
        issued_before,
        pool_before,
        paid_issue,
        paid_return,
        splits,
        keys,
    })
}

fn verdict(r: &mut Rd<'_>) -> Result<Verdict, Bad> {
    let v = Verdict { seq: r.u64()?, passed: r.u8()?, na: r.u8()?, walk: r.u8()?, by: r.u8()? };
    if (v.passed | v.na) & !Verdict::ALL != 0 {
        return Err(Bad("a verdict's checks out of range"));
    }
    if v.passed & v.na != 0 {
        return Err(Bad("a verdict's check both passed and not applicable"));
    }
    if v.walk > Verdict::WALK_NA {
        return Err(Bad("a verdict's walk out of range"));
    }
    if !matches!(v.by, Verdict::BY_LIVE | Verdict::BY_BACKFILL) {
        return Err(Bad("a verdict's checker out of range"));
    }
    Ok(v)
}

/// `record` framed for a log: its length (4 bytes, big-endian), the
/// record, then the first 8 bytes of keccak256 over the length and the
/// record. A record past `MAX_RECORD`, which `of_block` never builds,
/// frames as one `read_frame` refuses.
pub fn frame(record: &[u8]) -> Vec<u8> {
    let len = u32::try_from(record.len()).unwrap_or(u32::MAX).to_be_bytes();
    let check = keccak256_parts(&[&len, record]);
    let mut out = Vec::with_capacity(LEN + record.len() + CHECK);
    out.extend_from_slice(&len);
    out.extend_from_slice(record);
    out.extend_from_slice(&check[..CHECK]);
    out
}

/// The frame at `at`: `Ok(Some((record, next)))`, `next` the offset after
/// it; `Ok(None)` when the bytes end at `at`; or why the frame there is
/// bad. A frame is good by its length and checksum alone. A bad frame with
/// no good frame after it (`resync`) is a torn tail; with one, damage.
pub fn read_frame(bytes: &[u8], at: usize) -> Result<Option<(&[u8], usize)>, Bad> {
    if at == bytes.len() {
        return Ok(None);
    }
    let len_b = bytes.get(at..).and_then(|b| b.get(..LEN)).ok_or(Bad("a frame's length cut short"))?;
    let n = u32::from_be_bytes([len_b[0], len_b[1], len_b[2], len_b[3]]) as usize;
    if n > MAX_RECORD {
        return Err(Bad("a frame longer than any record"));
    }
    let rec_at = at + LEN;
    let record = bytes.get(rec_at..rec_at + n).ok_or(Bad("a frame cut short"))?;
    let check = bytes.get(rec_at + n..rec_at + n + CHECK).ok_or(Bad("a frame's checksum cut short"))?;
    if check != &keccak256_parts(&[len_b, record])[..CHECK] {
        return Err(Bad("a frame that fails its checksum"));
    }
    Ok(Some((record, rec_at + n + CHECK)))
}

/// After a bad frame at `at`, the next offset where a good frame starts,
/// if any: the reader goes on there, and the bad frame is damage, not a
/// torn tail.
pub fn resync(bytes: &[u8], at: usize) -> Option<usize> {
    (at.checked_add(1)?..bytes.len()).find(|&x| matches!(read_frame(bytes, x), Ok(Some(_))))
}

#[derive(Default)]
struct Wr {
    out: Vec<u8>,
    /// A list passed `MAX_LIST`.
    over: bool,
}

impl Wr {
    fn bytes(&mut self, b: &[u8]) {
        self.out.extend_from_slice(b);
    }
    fn u8(&mut self, x: u8) {
        self.out.push(x);
    }
    fn bool(&mut self, x: bool) {
        self.u8(u8::from(x));
    }
    fn u16(&mut self, x: u16) {
        self.bytes(&x.to_be_bytes());
    }
    fn u32(&mut self, x: u32) {
        self.bytes(&x.to_be_bytes());
    }
    fn u64(&mut self, x: u64) {
        self.bytes(&x.to_be_bytes());
    }
    fn u128(&mut self, x: u128) {
        self.bytes(&x.to_be_bytes());
    }
    fn b32(&mut self, x: &B32) {
        self.bytes(x);
    }
    fn opt<T>(&mut self, x: Option<&T>, f: impl FnOnce(&mut Wr, &T)) {
        self.bool(x.is_some());
        if let Some(x) = x {
            f(self, x);
        }
    }
    fn list<T>(&mut self, xs: &[T], mut f: impl FnMut(&mut Wr, &T)) {
        self.over |= xs.len() > MAX_LIST;
        self.u32(u32::try_from(xs.len()).unwrap_or(u32::MAX));
        for x in xs {
            f(self, x);
        }
    }
}

struct Rd<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Bad> {
        let s = self.b.get(self.at..).and_then(|b| b.get(..n)).ok_or(Bad("a record cut short"))?;
        self.at += n;
        Ok(s)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], Bad> {
        self.take(N)?.try_into().map_err(|_| Bad("a record cut short"))
    }
    fn u8(&mut self) -> Result<u8, Bad> {
        Ok(self.arr::<1>()?[0])
    }
    fn bool(&mut self) -> Result<bool, Bad> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Bad("a bool out of range")),
        }
    }
    fn u16(&mut self) -> Result<u16, Bad> {
        Ok(u16::from_be_bytes(self.arr()?))
    }
    fn u32(&mut self) -> Result<u32, Bad> {
        Ok(u32::from_be_bytes(self.arr()?))
    }
    fn u64(&mut self) -> Result<u64, Bad> {
        Ok(u64::from_be_bytes(self.arr()?))
    }
    fn u128(&mut self) -> Result<u128, Bad> {
        Ok(u128::from_be_bytes(self.arr()?))
    }
    fn b32(&mut self) -> Result<B32, Bad> {
        self.arr()
    }
    fn opt<T>(&mut self, f: impl FnOnce(&mut Rd<'a>) -> Result<T, Bad>) -> Result<Option<T>, Bad> {
        match self.bool() {
            Ok(true) => f(self).map(Some),
            Ok(false) => Ok(None),
            Err(_) => Err(Bad("an option's tag out of range")),
        }
    }
    /// A list of items of at least `min` bytes each: its count is at most
    /// `MAX_LIST`, and its items fit the bytes left, so a bad count never
    /// asks for memory.
    fn list<T>(&mut self, min: usize, mut f: impl FnMut(&mut Rd<'a>) -> Result<T, Bad>) -> Result<Vec<T>, Bad> {
        let n = self.u32()? as usize;
        if n > MAX_LIST {
            return Err(Bad("a list past 2^20 items"));
        }
        if n.saturating_mul(min) > self.b.len() - self.at {
            return Err(Bad("a list longer than its record"));
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(f(self)?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fits_holds_a_record_to_the_formats_limits() {
        let head = Head::default();
        let others = |n: usize| Record::Slots(head, Slots { others: vec![(kind::VOTES, 1); n], ..Slots::default() });
        assert!(fits(&others(MAX_LIST)));
        assert!(!fits(&others(MAX_LIST + 1)));
        // VOTES of `g` groups of 2^20 votes, 3 bytes a vote and 12 a group:
        // 21 groups fit in 64 MiB, 22 don't.
        let votes = |g: usize| {
            let group = Group { slot: 1, votes: vec![GroupVote::default(); MAX_LIST] };
            Record::Votes(head, Votes { groups: vec![group; g], wide: Vec::new() })
        };
        assert!(fits(&votes(21)));
        assert!(!fits(&votes(22)));
    }
}
