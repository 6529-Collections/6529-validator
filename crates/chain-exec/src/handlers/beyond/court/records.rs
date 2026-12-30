use super::*;
use chain_state::{keys::KeyBuilder, records::AccessError};
use chain_tx::schema::Reader;

pub const REACH: u16 = 0x1b20;
pub const UNIT_STOP: u16 = 0x1b21;
pub const HOLDING_STOP: u16 = 0x1b22;
pub const FINDING: u16 = 0x1b24;
pub const DAY_MARK: u16 = 0x1b26;
pub const NARROWING: u16 = 0x1b27;

pub fn key(f: u16, w: &B32) -> KeyBuilder {
    KeyBuilder::new(f).b32(w)
}
pub fn term_key(w: &B32, target: u8, index: u8) -> Vec<u8> {
    key(NARROWING, w).u8(target).u8(index).build()
}
pub fn subject_key(f: u16, w: &B32, c: u8, serial: u64) -> Vec<u8> {
    key(f, w).u8(c).u64(serial).build()
}
pub fn mark_key(w: &B32, c: u8, day: u32) -> Vec<u8> {
    key(DAY_MARK, w).u8(c).u32(day).build()
}

pub fn remove(s: &mut dyn StateWrite, k: &[u8]) -> Result<(), Fail> {
    s.delete(k).map_err(AccessError::State)?;
    Ok(())
}

trait Ce: Sized {
    fn read(r: &mut Reader<'_>) -> Result<Self, u16>;
    fn write(&self, b: &mut Vec<u8>);
}
macro_rules! uint {
    ($($n:ident),+) => {$(impl Ce for $n{
        fn read(r:&mut Reader<'_>)->Result<Self,u16>{ r.$n() }
        fn write(&self,b:&mut Vec<u8>){b.extend(self.to_be_bytes());}
    })+};
}
uint!(u8, u16, u32, u64, u128);
impl Ce for B32 {
    fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
        r.b32()
    }
    fn write(&self, b: &mut Vec<u8>) {
        b.extend(self);
    }
}
macro_rules! fixed {
    ($name:ident{$($f:ident:$t:ty),+$(,)?})=>{
        #[derive(Default,Clone,Debug,PartialEq,Eq)]
        pub struct $name {$(pub $f:$t),+}
        impl Ce for $name {
            fn read(r:&mut Reader<'_>)->Result<Self,u16> {
                Ok(Self{$($f:<$t>::read(r)?),+})
            }
            fn write(&self,b:&mut Vec<u8>){$(self.$f.write(b);)+}
        }
    };
}
fixed!(Scope {
    power: u8,
    class: u8,
    off: u8,
    needs_hold: u8,
    refund: u8,
    amount: u128,
    account: u8,
    min_bps: u16,
    window: u64,
    length: u64,
    gap: u64,
    take: u64,
    next: u8
});
impl Ce for Vec<Scope> {
    fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
        (0..r.len_prefix(32)?).map(|_| Scope::read(r)).collect()
    }
    fn write(&self, b: &mut Vec<u8>) {
        (self.len() as u32).write(b);
        for scope in self {
            scope.write(b);
        }
    }
}
fixed!(Reach{
    party:u8,may:u16,stops_use:u8,
    stop:u64,stop_budget:u64,stop_gap:u64,
    pause:u64,pause_budget:u64,pause_gap:u64,
    paused_until:u64,pause_used:u64,pause_again:u64,
    court_next:u8,scopes:Vec<Scope>
});
fixed!(Narrowing { field: u8, value: u128, ms: u64, by: B32, wallet: B32 });
fixed!(Finding { status: u8, claim: B32, reference: B32, act: B32, at: u64, count: u32 });
fixed!(DayMark { before: u64, after: u64, revoked: u64 });

/// Stop keys distinguish a unit from a pooled holding. Quantities are
/// omitted for a unit. The take hash stays zero for a pooled holding.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct Stop {
    pub f_until: u64,
    pub f_again: u64,
    pub f_ref: B32,
    pub f_qty: u64,
    pub c_until: u64,
    pub c_again: u64,
    pub c_used: u64,
    pub c_since: u64,
    pub c_ref: B32,
    pub c_qty: u64,
    pub recipient: B32,
    pub take_from: u64,
    pub take_until: u64,
    pub take_hash: B32,
    pub take_qty: u64,
}

fn load<T>(
    s: &dyn StateView,
    k: &[u8],
    decode: impl FnOnce(&mut Reader<'_>) -> Result<T, u16>,
) -> Result<Option<T>, Fail> {
    let Some(b) = s.get(k).map_err(AccessError::State)? else { return Ok(None) };
    let mut r = Reader::new(&b);
    if r.take(2).ok() != k.get(..2) || r.u16() != Ok(1) {
        return Err(corrupt());
    }
    let value = decode(&mut r).map_err(|_| corrupt())?;
    r.finish().map_err(|_| corrupt())?;
    Ok(Some(value))
}

fn save(s: &mut dyn StateWrite, k: &[u8], encode: impl FnOnce(&mut Vec<u8>)) -> Result<(), Fail> {
    let mut b = k[..2].to_vec();
    1u16.write(&mut b);
    encode(&mut b);
    s.set(k, b).map_err(AccessError::State)?;
    Ok(())
}

macro_rules! stored {
    ($($t:ident),+) => {$(
        impl $t {
            pub fn load(s:&dyn StateView,k:&[u8])->Result<Option<Self>,Fail>{ load(s,k,Self::read) }
            pub(super) fn save(&self,s:&mut dyn StateWrite,k:&[u8])->Result<(),Fail>{ save(s,k,|b|self.write(b)) }
        }
    )+};
}
stored!(Reach, Narrowing, Finding, DayMark);
impl Reach {
    pub fn get(s: &dyn StateView, w: &B32) -> Result<Option<Self>, Fail> {
        Self::load(s, &key(REACH, w).build())
    }
    pub(super) fn scope_index(&self, power: u8, c: u8) -> Option<usize> {
        let exact = |class| self.scopes.iter().position(|t| t.power == power && t.class == class);
        exact(c).or_else(|| exact(0))
    }
    pub(super) fn scope(&self, power: u8, c: u8) -> Option<&Scope> {
        self.scope_index(power, c).map(|i| &self.scopes[i]).filter(|t| t.off == 0)
    }
}
impl Stop {
    pub fn load(s: &dyn StateView, k: &[u8]) -> Result<Option<Self>, Fail> {
        let pooled = k[..2] == HOLDING_STOP.to_be_bytes();
        let quantity = |r: &mut Reader<'_>| if pooled { r.u64() } else { Ok(0) };
        let row = load(s, k, |r| {
            Ok(Self {
                f_until: r.u64()?,
                f_again: r.u64()?,
                f_ref: r.b32()?,
                f_qty: quantity(r)?,
                c_until: r.u64()?,
                c_again: r.u64()?,
                c_used: r.u64()?,
                c_since: r.u64()?,
                c_ref: r.b32()?,
                c_qty: quantity(r)?,
                recipient: r.b32()?,
                take_from: r.u64()?,
                take_until: r.u64()?,
                take_hash: r.b32()?,
                take_qty: quantity(r)?,
            })
        })?;
        if row.as_ref().is_some_and(|v| {
            v.c_until > v.c_again
                || v.f_until > v.f_again
                || (v.recipient != ZERO32 && (v.take_until > v.c_until || v.take_from > v.take_until))
                || (pooled && (v.take_hash != ZERO32 || v.take_qty > v.c_qty))
        }) {
            return Err(corrupt());
        }
        Ok(row)
    }
    pub fn open(&self, now: u64) -> bool {
        self.recipient != ZERO32 && now < self.take_until
    }
    pub fn deletable(&self, now: u64) -> bool {
        now >= self.f_again && now >= self.c_again && !self.open(now)
    }
    pub fn end(&self, now: u64) -> u64 {
        now.max(self.f_until).max(self.c_until)
    }
    pub fn floor(&self, now: u64) -> u64 {
        let f = if now < self.f_until { self.f_qty } else { 0 };
        let c = if now < self.c_until { self.c_qty } else { 0 };
        c.max(f)
    }
    pub(super) fn store(&self, s: &mut dyn StateWrite, k: &[u8], now: u64) -> Result<(), Fail> {
        if self.deletable(now) {
            return remove(s, k);
        }
        let pooled = k[..2] == HOLDING_STOP.to_be_bytes();
        save(s, k, |b| {
            self.f_until.write(b);
            self.f_again.write(b);
            self.f_ref.write(b);
            if pooled {
                self.f_qty.write(b);
            }
            self.c_until.write(b);
            self.c_again.write(b);
            self.c_used.write(b);
            self.c_since.write(b);
            self.c_ref.write(b);
            if pooled {
                self.c_qty.write(b);
            }
            self.recipient.write(b);
            self.take_from.write(b);
            self.take_until.write(b);
            self.take_hash.write(b);
            if pooled {
                self.take_qty.write(b);
            }
        })
    }
}
