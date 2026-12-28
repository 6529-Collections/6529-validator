//! Canonical version-one state for NF9. An absent record and a corrupt
//! record must stay distinct, including during compact witness replay.
use super::*;
use chain_state::records::AccessError;
use chain_tx::schema::Reader;

pub(super) type Key = Vec<u8>;

pub(super) fn key(kind: u16, w: &B32, i: u8) -> Key {
    keys::KeyBuilder::new(kind).b32(w).u8(i).build()
}
pub(super) fn limits_key(w: &B32, c: u8) -> Key {
    keys::KeyBuilder::new(0x1b44).b32(&market::class_id(w, c)).build()
}
pub(super) fn stake_key(w: &B32, i: u8, c: u8, p: &B32) -> Key {
    keys::KeyBuilder::new(0x1b42).b32(w).u8(i).u8(c).b32(p).build()
}
pub(super) fn mask_key(w: &B32) -> Key {
    keys::KeyBuilder::new(0x1b4b).b32(w).build()
}

pub(super) trait Wire: Sized {
    fn put(&self, out: &mut Vec<u8>);
    fn read(r: &mut Reader<'_>) -> Result<Self, u16>;
}
macro_rules! num {
    ($ty:ty,$reader:ident) => {
        impl Wire for $ty {
            fn put(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_be_bytes())
            }
            fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
                r.$reader()
            }
        }
    };
}
num!(u8, u8);
num!(u16, u16);
num!(u32, u32);
num!(u64, u64);
num!(u128, u128);
impl Wire for B32 {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self)
    }
    fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
        r.b32()
    }
}
macro_rules! rows {
    ($ty:ty,$cap:expr) => {
        impl Wire for Vec<$ty> {
            fn put(&self, out: &mut Vec<u8>) {
                (self.len() as u32).put(out);
                for v in self {
                    v.put(out)
                }
            }
            fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
                (0..r.len_prefix($cap)?).map(|_| <$ty>::read(r)).collect()
            }
        }
    };
}
macro_rules! row{
 ($name:ident{$($f:ident:$t:ty),+ $(,)?})=>{
 #[derive(Debug,Default,Clone)]
 pub(super) struct $name{$(pub $f:$t),+}
 impl Wire for $name{
 fn put(&self,out:&mut Vec<u8>){$(self.$f.put(out);)+}
 fn read(r:&mut Reader<'_>)->Result<Self,u16>{Ok(Self{$($f:<$t>::read(r)?),+})}
 }
 };
}

row!(Account {
    class: u8,
    kind: u8,
    asset: B32,
    opener: B32,
    opened: u64,
    out: u16,
    paid_in: u128,
    paid_out: u128,
    reserved: u128,
    required: u128,
    required_by: u64,
    drawer: B32,
    drawer_party: u8,
    draw_after: u8,
    delay: u64,
    draw_cap: u128,
    drawn: u128,
    pending: u128,
    draw_at: u64,
    face: u128,
    redeem_from: u64,
    mask: u32,
    pause: u64,
    budget: u64,
    gap: u64,
    until: u64,
    used: u64,
    again: u64,
    reach: u8,
    court_cap: u128,
    court_paid: u128,
    terms: B32
});
row!(Condition { kind: u8, uses: u8, arg: u64, reference: B32 });
rows!(Condition, 8);
row!(Cover { class: u8, weight: u128, staked: u64, index: u128, refunded: u64 });
rows!(Cover, 8);
row!(Escrow{
 mode:u8,status:u8,status_ms:u64,deadline:u64,conditions:Vec<Condition>,met:u8,
 release:u8,to:B32,draw_to:B32,advance:u16,bond:u128,bond_by:B32,drawn:u128,
 raised:u128,min:u128,max:u128,end:u64,keeps:u8,edge:u8,on_settled:u8,on_refunding:u8,covers:Vec<Cover>,
 staked_face:u128,outstanding:u128,pool:u128
});
row!(Stake { qty: u64, amount: u128, made: u64 });
row!(Step {
    kind: u8,
    group: u8,
    flags: u8,
    mask: u32,
    payee_kind: u8,
    payee: B32,
    amount: u128,
    bps: u16,
    first: u64,
    every: u64,
    lead: u64,
    cap: u128,
    paid: u128,
    take: u128,
    kept: u128
});
rows!(Step, 16);
row!(Order{
 runs:u32,cursor:u8,rem:u128,start:u64,state:u8,
 grace:u64,on_late:u8,on_default:u8,on_cure:u8,
 late_since:u64,stage:u8,fired:u8,late_runs:u32,steps:Vec<Step>
});
row!(Category { tag: u8, max: u32, count: u32 });
rows!(Category, 4);
rows!(u16, 3);
row!(Limits{max_holders:u32,holders:u32,per:u64,lot:u64,max_buyers:u32,buyers:u32,
 control:Vec<u16>,moved_limit:u64,moved:u64,consenter:B32,proceeds:u8,feeder:u8,notice:u64,categories:Vec<Category>});
row!(Minted { count: u64, open: u64 });
row!(Crossing { max: u64, over: u8, tag: u8, until: u64, by: B32 });
row!(Date { record: u64, amount: u128 });
rows!(Date, 4);
row!(Dates{rows:Vec<Date>,folded:u32});
rows!(B32, 4);
row!(Stack{ranks:Vec<B32>,auction:B32});
row!(ListEntry { work: B32, index: u8 });
row!(Sale { work: B32, class: u8, serial: u64, hold: B32, opener: B32, opened: u64, pay_to: B32 });

pub(super) fn read<T: Wire>(s: &dyn StateView, k: &[u8]) -> Result<Option<T>, Fail> {
    stored(s, k).map_err(Fail::Stop)
}
pub(super) fn stored<T: Wire>(s: &dyn StateView, k: &[u8]) -> Result<Option<T>, ExecError> {
    let Some(v) = s.get(k).map_err(AccessError::State)? else { return Ok(None) };
    let mut r = Reader::new(&v);
    let result = (|| -> Result<T, u16> {
        if r.u16()? != u16::from_be_bytes([k[0], k[1]]) || r.u16()? != 1 {
            return Err(0);
        }
        let row = T::read(&mut r)?;
        r.finish()?;
        Ok(row)
    })()
    .map_err(|_| ExecError::Invariant("malformed NFT account record"))?;
    Ok(Some(result))
}
pub(super) fn load<T: Wire>(s: &dyn StateView, k: &[u8], field: u32) -> Result<T, Fail> {
    read(s, k)?.ok_or(Fail::field(0x1002, field))
}
pub(super) fn write<T: Wire>(s: &mut dyn StateWrite, k: &[u8], v: &T) -> Result<(), Fail> {
    let mut b = Vec::new();
    b.extend_from_slice(&k[..2]);
    1u16.put(&mut b);
    v.put(&mut b);
    s.set(k, b).map_err(AccessError::State)?;
    Ok(())
}
pub(super) fn remove(s: &mut dyn StateWrite, k: &[u8]) -> Result<(), Fail> {
    s.delete(k).map_err(AccessError::State)?;
    Ok(())
}
row!(LoanHold {
    kind: u8,
    owner: B32,
    work: B32,
    class: u8,
    serial: u64,
    quantity: u64,
    party: B32,
    votes: u8,
    reference: B32,
    until: u64,
    made: u64
});
row!(Loan {
    status: u8,
    asset: B32,
    principal: u128,
    repay: u128,
    cap: u128,
    term: u64,
    offer_end: u64,
    due: u64,
    window: u64,
    bps: u16,
    call: u64,
    call_end: u64,
    bind: B32,
    only: u8,
    round: u32
});
// A separate clock keeps existing NF5 loan terms and claim receipts
// in their original wire format and length.
row!(LoanClock { held: u64, unsold: u64, carried: B32, prior: B32 });
