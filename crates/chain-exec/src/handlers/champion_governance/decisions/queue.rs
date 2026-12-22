//! Exact close time then order of admission. A second index holds at
//! most one timer per paused Champion. The largest position is u32::MAX,
//! so bubbling a single item travels at most 31 levels.
use super::*;
use chain_tx::schema::Reader;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Ready {
    // A normal entry carries a decision digest. A timer names a Champion.
    pub(super) digest: B32,
    pub(super) due: u64,
    pub(super) seq: u64,
    pub(super) work: u64,
}

#[cfg(test)]
impl Ready {
    fn order(&self) -> (u64, u64) {
        (self.due, self.seq)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Heap {
    #[cfg(test)]
    Decisions,
    Timers,
}
#[cfg(test)]
pub(super) const ACTIONS: Heap = Heap::Decisions;
pub(super) const TIMERS: Heap = Heap::Timers;

fn position(id: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING).u8(8).b32(id).build()
}

impl Heap {
    #[cfg(test)]
    fn root(self) -> Vec<u8> {
        KeyBuilder::new(PENDING)
            .u8(match self {
                Self::Decisions => 0,
                Self::Timers => 6,
            })
            .build()
    }
    fn item(self, pos: u32) -> Vec<u8> {
        KeyBuilder::new(PENDING)
            .u8(match self {
                #[cfg(test)]
                Self::Decisions => 1,
                Self::Timers => 7,
            })
            .u32(pos)
            .build()
    }

    #[cfg(test)]
    fn store(self, s: &mut dyn StateWrite, pos: u32, row: Ready) -> Result<(), Fail> {
        let mut bytes = Vec::with_capacity(56);
        bytes.extend(row.digest);
        bytes.extend(row.due.to_be_bytes());
        bytes.extend(row.seq.to_be_bytes());
        bytes.extend(row.work.to_be_bytes());
        write(s, &self.item(pos), &bytes)?;
        if matches!(self, Self::Timers) {
            write(s, &position(&row.digest), &pos.to_be_bytes())?;
        }
        Ok(())
    }

    fn get(self, s: &dyn StateWrite, pos: u32) -> Result<Ready, Fail> {
        let bytes = read_word::<56>(s, &self.item(pos))?.ok_or_else(invariant)?;
        let mut r = Reader::new(&bytes);
        let value = Ready {
            digest: r.b32().map_err(|_| invariant())?,
            due: r.u64().map_err(|_| invariant())?,
            seq: r.u64().map_err(|_| invariant())?,
            work: r.u64().map_err(|_| invariant())?,
        };
        if value.digest == ZERO32 || value.seq == 0 || value.work == 0 {
            return Err(invariant());
        }
        Ok(value)
    }

    #[cfg(test)]
    fn count(self, s: &dyn StateWrite) -> Result<(u32, u64), Fail> {
        let Some(bytes) = read_word::<12>(s, &self.root())? else { return Ok((0, 0)) };
        let mut r = Reader::new(&bytes);
        let n = r.u32().map_err(|_| invariant())?;
        let seq = r.u64().map_err(|_| invariant())?;
        if u64::from(n) > seq {
            return Err(invariant());
        }
        Ok((n, seq))
    }

    #[cfg(test)]
    fn save(self, s: &mut dyn StateWrite, n: u32, seq: u64) -> Result<(), Fail> {
        let mut b = n.to_be_bytes().to_vec();
        b.extend(seq.to_be_bytes());
        write(s, &self.root(), &b)
    }

    #[cfg(test)]
    fn place(self, s: &mut dyn StateWrite, n: u32, mut pos: u32, value: Ready) -> Result<(), Fail> {
        if pos == 0 || pos > n {
            return Err(invariant());
        }
        let start = pos;
        while pos > 1 {
            let parent = self.get(s, pos / 2)?;
            if parent.order() <= value.order() {
                break;
            }
            self.store(s, pos, parent)?;
            pos /= 2;
        }
        // Only a replacement can move down, and only if it did not
        // move up. Test membership before doubling a u32 position.
        if pos == start {
            while pos <= n / 2 {
                let mut child = pos * 2;
                let mut best = self.get(s, child)?;
                if child < n {
                    let right = self.get(s, child + 1)?;
                    if right.order() < best.order() {
                        child += 1;
                        best = right;
                    }
                }
                if value.order() <= best.order() {
                    break;
                }
                self.store(s, pos, best)?;
                pos = child;
            }
        }
        self.store(s, pos, value)
    }

    #[cfg(test)]
    pub(super) fn push(self, s: &mut dyn StateWrite, digest: B32, due: u64, work: u64) -> Result<(), Fail> {
        require(digest != ZERO32 && work > 0, codes::FIELD_RULE)?;
        if matches!(self, Self::Timers) && read(s, &position(&digest))?.is_some() {
            return Err(invariant());
        }
        let (n, last) = self.count(s)?;
        let n = n.checked_add(1).ok_or_else(|| Fail::field(codes::LIMIT, 0))?;
        let seq = last.checked_add(1).ok_or_else(|| Fail::field(codes::LIMIT, 0))?;
        if read(s, &self.item(n))?.is_some() {
            return Err(invariant());
        }
        self.place(s, n, n, Ready { digest, due, seq, work })?;
        self.save(s, n, seq)
    }

    #[cfg(test)]
    pub(super) fn front(self, s: &dyn StateWrite) -> Result<Option<Ready>, Fail> {
        if self.count(s)?.0 == 0 {
            return Ok(None);
        }
        self.get(s, 1).map(Some)
    }

    #[cfg(test)]
    fn erase(self, s: &mut dyn StateWrite, pos: u32) -> Result<Ready, Fail> {
        let (n, seq) = self.count(s)?;
        if pos == 0 || pos > n {
            return Err(invariant());
        }
        let removed = self.get(s, pos)?;
        if pos < n {
            let last = self.get(s, n)?;
            self.place(s, n - 1, pos, last)?;
        }
        if matches!(self, Self::Timers) {
            remove(s, &position(&removed.digest))?;
        }
        remove(s, &self.item(n))?;
        self.save(s, n - 1, seq)?;
        Ok(removed)
    }
}

#[cfg(test)]
pub(super) fn pop(s: &mut dyn StateWrite) -> Result<Ready, Fail> {
    ACTIONS.erase(s, 1)
}

#[cfg(test)]
fn locate(s: &dyn StateWrite, id: &B32) -> Result<(u32, Ready), Fail> {
    let pos = u32::from_be_bytes(read_word(s, &position(id))?.ok_or_else(invariant)?);
    if pos == 0 || pos > TIMERS.count(s)?.0 {
        return Err(invariant());
    }
    let value = TIMERS.get(s, pos)?;
    if value.digest != *id {
        return Err(invariant());
    }
    Ok((pos, value))
}

#[cfg(test)]
pub(super) fn timer(s: &dyn StateWrite, id: &B32) -> Result<Ready, Fail> {
    Ok(locate(s, id)?.1)
}

#[cfg(test)]
pub(super) fn reset(s: &mut dyn StateWrite, id: &B32, next: Option<(u64, u64)>) -> Result<(), Fail> {
    let (pos, row) = locate(s, id)?;
    if let Some((due, work)) = next {
        if work == 0 {
            return Err(invariant());
        }
        let (n, seq) = TIMERS.count(s)?;
        let seq = seq.checked_add(1).ok_or_else(invariant)?;
        TIMERS.place(s, n, pos, Ready { due, work, seq, ..row })?;
        TIMERS.save(s, n, seq)
    } else {
        TIMERS.erase(s, pos)?;
        Ok(())
    }
}
/// Read the named slot directly. The system scheduler also checks its
/// root count before any removal, replacement or attempted payment.
pub(super) fn addressed(s: &dyn StateWrite, id: &B32) -> Result<Ready, Fail> {
    let pos = u32::from_be_bytes(read_word(s, &position(id))?.ok_or_else(invariant)?);
    if pos == 0 {
        return Err(invariant());
    }
    let row = TIMERS.get(s, pos)?;
    if row.digest != *id {
        return Err(invariant());
    }
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;

    #[test]
    fn the_due_index_is_stable_across_minutes_and_ties() {
        let mut s = State::new();
        let before = s.roots();
        assert_eq!(ACTIONS.front(&s).unwrap(), None);
        assert!(ACTIONS.push(&mut s, ZERO32, 1, 1).is_err());
        assert!(ACTIONS.push(&mut s, [1; 32], 1, 0).is_err());
        assert_eq!(s.roots(), before);
        let mut ordered = Vec::new();
        for i in 1..=128u8 {
            let due = [60_001, 59_999, 120_000, 120_001, 60_000][usize::from(i) % 5];
            let work = u64::from(i) + 5000;
            ACTIONS.push(&mut s, [i; 32], due, work).unwrap();
            ordered.push((due, i, work));
        }
        ordered.sort();
        for (due, i, work) in ordered {
            let next = Ready { digest: [i; 32], due, work, seq: u64::from(i) };
            assert_eq!(ACTIONS.front(&s).unwrap(), Some(next));
            assert_eq!(pop(&mut s).unwrap(), next);
        }
        assert_eq!(ACTIONS.front(&s).unwrap(), None);
        ACTIONS.push(&mut s, [182; 32], 9, 7).unwrap();
        assert_eq!(pop(&mut s).unwrap().seq, 129);
        assert!(pop(&mut s).is_err());
    }

    #[test]
    fn no_wrap_at_either_queue_counter() {
        for (n, seq) in [(u32::MAX, u64::from(u32::MAX)), (0, u64::MAX)] {
            let mut s = State::new();
            ACTIONS.save(&mut s, n, seq).unwrap();
            let before = s.roots();
            assert!(ACTIONS.push(&mut s, [1; 32], 1, 1).is_err());
            assert_eq!(s.roots(), before);
        }
    }

    #[test]
    fn a_timer_always_has_one_valid_pointer_even_after_arbitrary_repairs() {
        let mut s = State::new();
        let mut expected = std::collections::BTreeMap::new();
        for i in 1..=128u8 {
            let due = u64::from(i) * 71 % 113;
            TIMERS.push(&mut s, [i; 32], due, 99).unwrap();
            expected.insert(i, due);
        }
        for j in 1..=128u8 {
            let i = (u16::from(j) * 101 % 128 + 1) as u8;
            if i % 3 == 1 {
                reset(&mut s, &[i; 32], None).unwrap();
                expected.remove(&i);
            } else {
                let due = if i.is_multiple_of(2) { 1000 + u64::from(i) } else { 0 };
                reset(&mut s, &[i; 32], Some((due, 101))).unwrap();
                expected.insert(i, due);
            }
            assert_eq!(TIMERS.front(&s).unwrap().unwrap().due, *expected.values().min().unwrap());
            for (key, time) in &expected {
                assert_eq!(timer(&s, &[*key; 32]).unwrap().due, *time);
            }
        }
        let mut prior = (0, 0);
        while let Some(entry) = TIMERS.front(&s).unwrap() {
            assert!(entry.order() >= prior);
            prior = entry.order();
            reset(&mut s, &entry.digest, None).unwrap();
        }
        assert_eq!(ACTIONS.front(&s).unwrap(), None);
    }
}

#[cfg(test)]
mod limits;
