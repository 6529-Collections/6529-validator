//! NF6 state values. The caller chooses the representation from the active
//! rules before reading any transaction state. Existing private histories
//! keep their original layout.
use super::*;

#[derive(Clone, Copy)]
pub(super) struct Book {
    registered: bool,
}

pub(super) const NF6: Book = Book { registered: true };
#[cfg(any(test, feature = "test-clock"))]
pub(super) const PREVIEW: Book = Book { registered: false };

pub(super) trait Row: Fixed {
    const FAMILY: u16;
    const PREVIEW_FAMILY: u16;

    fn read(src: &mut &[u8]) -> Result<Self, ExecError>;
    fn write(&self, dst: &mut Vec<u8>);
}

impl Book {
    pub(super) fn for_rules(r: &Rules) -> Option<Self> {
        if r.nft_bridge_settings() {
            return Some(NF6);
        }
        #[cfg(any(test, feature = "test-clock"))]
        if r.network_id != chain_tx::ids::NETWORK_ID_CHAIN_1
            && matches!(r.joint_version(), 19 | 20)
            && r.runs(tx::RETURN, 1)
            && r.runs(tx::RECLAIM, 1)
        {
            return Some(PREVIEW);
        }
        None
    }
    pub(super) fn registered(self) -> bool {
        self.registered
    }
    pub(super) fn contract(self) -> u16 {
        if self.registered {
            0x1761
        } else {
            CONTRACT
        }
    }
    pub(super) fn family<T: Row>(self) -> u16 {
        if self.registered {
            T::FAMILY
        } else {
            T::PREVIEW_FAMILY
        }
    }
    pub(super) fn read<T: Row>(self, s: &dyn StateView, k: &[u8]) -> Result<Option<T>, ExecError> {
        let Some(raw) = load(s, self.family::<T>(), k)? else { return Ok(None) };
        let mut src = raw.as_slice();
        let row = if self.registered { T::read(&mut src)? } else { T::decode(&mut src)? };
        if !src.is_empty() {
            return Err(BAD);
        }
        Ok(Some(row))
    }
    pub(super) fn need<T: Row>(self, s: &dyn StateView, k: &[u8], field: u32) -> Result<T, Fail> {
        self.read(s, k)?.ok_or_else(|| Fail::field(0x1002, field))
    }
    pub(super) fn store<T: Row>(self, s: &mut dyn StateWrite, k: &[u8], v: &T) -> Result<(), ExecError> {
        let mut raw = Vec::new();
        if self.registered {
            v.write(&mut raw);
        } else {
            v.encode(&mut raw);
        }
        write(s, self.family::<T>(), k, &raw)
    }
    pub(super) fn sent_key(self, u: &Units, wallet: &B32, principal: B32) -> Vec<u8> {
        if self.registered {
            [&[u.bridge][..], &principal, &u.work, &[u.class]].concat()
        } else {
            sent(&pair(u.bridge, &asset(u)), wallet, principal)
        }
    }
    pub(super) fn save_count(self, s: &mut dyn StateWrite, k: &[u8], c: &Sent) -> Result<(), ExecError> {
        if c.home == 0 && c.open == 0 {
            remove(s, self.family::<Sent>(), k)
        } else {
            self.store(s, k, c)
        }
    }
    pub(super) fn abroad(self, s: &dyn StateView, u: &Units) -> Result<Option<Abroad>, ExecError> {
        let key = pair(u.bridge, &asset(u));
        if !self.registered {
            return get(s, ABROAD, &key);
        }
        let Some(raw) = load(s, 0x1763, &key)? else { return Ok(None) };
        let mut src = raw.as_slice();
        if B32::decode(&mut src)? != u.work || u8::decode(&mut src)? != u.class || u64::decode(&mut src)? != u.serial {
            return Err(BAD);
        }
        let a = Abroad {
            outbound: u64::decode(&mut src)?,
            minted: u64::decode(&mut src)?,
            basis: Basis::decode(&mut src)?,
            on_base: u8::decode(&mut src)?,
            plain_qty: u64::decode(&mut src)?,
            plain_high: u128::decode(&mut src)?,
            last_identity: B32::decode(&mut src)?,
            ..Default::default()
        };
        if !src.is_empty() || a.on_base > 1 || (u.serial == 0) != (a.last_identity == ZERO32) {
            return Err(BAD);
        }
        Ok(Some(a))
    }
    pub(super) fn save_abroad(self, s: &mut dyn StateWrite, u: &Units, a: &Abroad) -> Result<(), ExecError> {
        let key = pair(u.bridge, &asset(u));
        if a.outbound == 0 && a.minted == 0 {
            return remove(s, if self.registered { 0x1763 } else { ABROAD }, &key);
        }
        if !self.registered {
            return put(s, ABROAD, &key, a);
        }
        let mut raw = Vec::new();
        u.work.encode(&mut raw);
        u.class.encode(&mut raw);
        u.serial.encode(&mut raw);
        a.outbound.encode(&mut raw);
        a.minted.encode(&mut raw);
        a.basis.encode(&mut raw);
        a.on_base.encode(&mut raw);
        a.plain_qty.encode(&mut raw);
        a.plain_high.encode(&mut raw);
        a.last_identity.encode(&mut raw);
        write(s, 0x1763, &key, &raw)
    }
}

fn pair_of<T: Fixed>(src: &mut &[u8]) -> Result<[T; 2], ExecError> {
    if u32::decode(src)? != 2 {
        return Err(BAD);
    }
    Ok([T::decode(src)?, T::decode(src)?])
}
fn put_pair<T: Fixed>(to: &mut Vec<u8>, a: T, b: T) {
    2u32.encode(to);
    a.encode(to);
    b.encode(to);
}

impl Row for Bridge {
    const FAMILY: u16 = 0x1760;
    const PREVIEW_FAMILY: u16 = BRIDGE;

    fn read(src: &mut &[u8]) -> Result<Self, ExecError> {
        let currency = B32::decode(src)?;
        let register = u16::decode(src)?;
        let lines = pair_of::<u16>(src)?;
        let contracts = pair_of::<B32>(src)?;
        let seen = pair_of::<u64>(src)?;
        let live = pair_of::<u64>(src)?;
        let slot = |i: usize| -> Result<Slot, ExecError> {
            let account = word_address(&contracts[i]).filter(|a| *a != [0; 20]).ok_or(BAD)?;
            Ok(Slot { line: lines[i], account, seen: seen[i], live: live[i] })
        };
        if lines[0] == lines[1] || lines.contains(&0) || contracts[0] == contracts[1] {
            return Err(BAD);
        }
        Ok(Self {
            currency,
            register,
            individual: slot(0)?,
            pooled: slot(1)?,
            count: u64::decode(src)?,
            sent: u64::decode(src)?,
            executed: u64::decode(src)?,
            expired: u64::decode(src)?,
            burned: u64::decode(src)?,
            taken: u64::decode(src)?,
            faults: u32::decode(src)?,
        })
    }
    fn write(&self, to: &mut Vec<u8>) {
        let (a, b) = (&self.individual, &self.pooled);
        self.currency.encode(to);
        self.register.encode(to);
        put_pair(to, a.line, b.line);
        put_pair(to, address_word(&a.account), address_word(&b.account));
        put_pair(to, a.seen, b.seen);
        put_pair(to, a.live, b.live);
        self.count.encode(to);
        self.sent.encode(to);
        self.executed.encode(to);
        self.expired.encode(to);
        self.burned.encode(to);
        self.taken.encode(to);
        self.faults.encode(to);
    }
}

// Work and collection counters use uint256 here. The native Owned counter
// fits in a u128. Reject a larger stored value instead of narrowing it.
impl Age {
    fn read_owned(src: &mut &[u8]) -> Result<Self, ExecError> {
        let avg = u64::decode(src)?;
        if u128::decode(src)? != 0 {
            return Err(BAD);
        }
        Ok(Self { avg, held: u128::decode(src)? })
    }
    fn write_owned(&self, to: &mut Vec<u8>) {
        self.avg.encode(to);
        0u128.encode(to);
        self.held.encode(to);
    }
}

impl Row for Transit {
    const FAMILY: u16 = 0x1762;
    const PREVIEW_FAMILY: u16 = TRANSIT;

    fn read(src: &mut &[u8]) -> Result<Self, ExecError> {
        let mut t = Self {
            status: u8::decode(src)?,
            id: B32::decode(src)?,
            work: B32::decode(src)?,
            class: u8::decode(src)?,
            serial: u64::decode(src)?,
            q: u64::decode(src)?,
            principal: B32::decode(src)?,
            basis: Basis::decode(src)?,
            primary: u64::decode(src)?,
            index: u64::decode(src)?,
            expiry: u64::decode(src)?,
            recipient: B32::decode(src)?,
            rate: u16::decode(src)?,
            sent: u64::decode(src)?,
            acquired: u64::decode(src)?,
            holding: Age::decode(src)?,
            owned: Age::read_owned(src)?,
            collection: Age::read_owned(src)?,
            lots: Lots::read_counted(src)?,
            ..Default::default()
        };
        if !matches!(t.status, 1 | 2)
            || t.principal == ZERO32
            || t.q == 0
            || t.id != asset_id(&t.work, t.class, t.serial)
        {
            return Err(BAD);
        }
        t.sender = t.principal;
        Ok(t)
    }
    fn write(&self, to: &mut Vec<u8>) {
        self.status.encode(to);
        self.id.encode(to);
        self.work.encode(to);
        self.class.encode(to);
        self.serial.encode(to);
        self.q.encode(to);
        self.principal.encode(to);
        self.basis.encode(to);
        self.primary.encode(to);
        self.index.encode(to);
        self.expiry.encode(to);
        self.recipient.encode(to);
        self.rate.encode(to);
        self.sent.encode(to);
        self.acquired.encode(to);
        self.holding.encode(to);
        self.owned.write_owned(to);
        self.collection.write_owned(to);
        self.lots.write_counted(to);
    }
}

impl Row for Sent {
    const FAMILY: u16 = 0x176a;
    const PREVIEW_FAMILY: u16 = SENT;
    fn read(src: &mut &[u8]) -> Result<Self, ExecError> {
        Ok(Self { open: u64::decode(src)?, home: u64::decode(src)?, lots: Lots::read_counted(src)? })
    }
    fn write(&self, to: &mut Vec<u8>) {
        self.open.encode(to);
        self.home.encode(to);
        self.lots.write_counted(to);
    }
}

impl Row for Arrival {
    const FAMILY: u16 = 0x1764;
    const PREVIEW_FAMILY: u16 = ARRIVAL;
    fn read(src: &mut &[u8]) -> Result<Self, ExecError> {
        Self::decode(src)
    }
    fn write(&self, to: &mut Vec<u8>) {
        self.encode(to);
    }
}
