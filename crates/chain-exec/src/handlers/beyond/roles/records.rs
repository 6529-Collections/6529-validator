//! Canonical records for parties, machine state and votes. Fixed arrays do
//! not carry a count. A malformed stored value stops the block.
use crate::error::{ExecError, Fail};
use chain_state::{
    keys::{self, KeyBuilder},
    records::AccessError,
    state::{StateView, StateWrite},
};
pub use chain_tx::beyond::roles::Spec;
use chain_tx::{hash::B32, schema::Reader};

pub trait Wire: Sized {
    fn read(r: &mut Reader<'_>) -> Result<Self, u16>;
    fn emit(&self, b: &mut Vec<u8>);
}

macro_rules! number {
    ($($t:ident),*)=>{$(
        impl Wire for $t {
            fn read(r:&mut Reader<'_>)->Result<Self,u16>{r.$t()}
            fn emit(&self,b:&mut Vec<u8>){b.extend(self.to_be_bytes())}
        }
    )*}
}
number!(u8, u16, u32, u64, u128);
impl Wire for i128 {
    fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
        Ok(r.u128()? as i128)
    }
    fn emit(&self, b: &mut Vec<u8>) {
        b.extend(self.to_be_bytes())
    }
}

impl<T: Wire + Default, const N: usize> Wire for [T; N] {
    fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
        let mut a = std::array::from_fn(|_| T::default());
        for t in &mut a {
            *t = T::read(r)?;
        }
        Ok(a)
    }
    fn emit(&self, b: &mut Vec<u8>) {
        for t in self {
            t.emit(b);
        }
    }
}
macro_rules! list {
    ($t:ty,$n:expr) => {
        impl Wire for Vec<$t> {
            fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
                let n = r.u32()?;
                if n > $n {
                    return Err(1);
                }
                (0..n).map(|_| <$t>::read(r)).collect()
            }
            fn emit(&self, b: &mut Vec<u8>) {
                (self.len() as u32).emit(b);
                for t in self {
                    t.emit(b)
                }
            }
        }
    };
}
macro_rules! wire {
    ($name:ident{$($f:ident),+})=>{
        impl Wire for $name {
            fn read(r:&mut Reader<'_>)->Result<Self,u16>{Ok(Self{$($f:Wire::read(r)?),+})}
            fn emit(&self,b:&mut Vec<u8>){$(self.$f.emit(b);)+}
        }
    }
}
macro_rules! record {
    ($name:ident{$($f:ident:$ty:ty),+$(,)?})=>{
        #[derive(Clone,Debug,Default,PartialEq,Eq)]
        pub struct $name {$(pub $f:$ty),+}
        wire!($name{$($f),+});
    }
}

record!(Derive { work_state: u8, unit_state: u8, shows: u8 });
record!(Freeze { edge: u8, firer_kind: u8, firer: u8, state: u8, out_kind: u8 });
record!(State { manifest: B32, content: B32, flags: u8 });
record!(Transition { from: u8, to: u8, trigger: u8, arg: u64, reference: B32 });
record!(Machine{scope:u8,work_state:u8,machine_hash:B32,states:Vec<State>,transitions:Vec<Transition>,maker:B32});
record!(MachineTerms{
    work_states:u8,work_since_ms:u64,content_state:u8,bind_count:u64,blockable:u8,
    self_block_mask:u32,reach_facts:u8,terminal_mask:u32,lazy_fields:u8,
    from_masks:Vec<u32>,while_masks:Vec<u32>,edge_flags:Vec<u8>,derive:Vec<Derive>,freezing:Vec<Freeze>
});
record!(Bucket { end_ms: u64, count: u64 });
record!(ClassLife {
    term_ms: u64,
    term_end_ms: u64,
    grid_ms: u64,
    grid_anchor_ms: u64,
    grace_ms: u64,
    renew_price: u128,
    renew_by: u8,
    renew_to: u8,
    max_renewals: u32,
    term_on_state: u8,
    expired_flags: u8,
    life_flags: u8,
    seats: u64,
    period_ms: u64,
    period_anchor_ms: u64,
    max_per_period: u64,
    next_which: u8,
    next_value: u64,
    next_ms: u64,
    act_by: B32,
    act_wallet: B32,
    period_index: u64,
    period_minted: u64,
    live_open: u64,
    out_live: u64,
    buckets: [Bucket; 8],
    earn_kind: u8,
    earn_ref: B32,
    earn_arg: u64,
    earn_class: u8,
    earn_state: u8,
    earn_party: u8
});
record!(UnitTerm {
    term_start_ms: u64,
    term_end_ms: u64,
    since_ms: u64,
    renewals: u32,
    bind_count: u32,
    flags: u8,
    content_state: u8
});
wire!(Spec {
    scope,
    kind,
    flags,
    min,
    max,
    start,
    max_step,
    min_gap_ms,
    stale_ms,
    writer,
    fallback,
    reset_by,
    mark_count,
    marks,
    name_hash
});
record!(WorkFields{fields_hash:B32,fields:Vec<Spec>});
record!(FieldValue { value: i128, hash: B32, written_ms: u64, count: u64, written_by: B32, mark_ms: [u64; 4] });
record!(Ballot {
    work_id: B32,
    class_index: u8,
    party: u8,
    act_hash: B32,
    opened_by: B32,
    open_ms: u64,
    end_ms: u64,
    use_end_ms: u64,
    yes: u64,
    no: u64,
    base_max: u64,
    pass_bps: u16,
    quorum_bps: u16,
    used_ms: u64
});
record!(BallotVote { side: u8, quantity: u64, voted_ms: u64 });
record!(EarnedMark { serial: u64 });
record!(VoteBook{hold_id:B32,quantity:u64,voter:B32,carried:u64,until_ms:u64,ballots:Vec<B32>});
record!(UnitHold {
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
list!(State, 20);
list!(Transition, 40);
list!(u32, 40);
list!(u8, 40);
list!(Derive, 64);
list!(Freeze, 42);
list!(Spec, 16);
list!(B32, 16);

pub fn machine_terms(w: &B32) -> Vec<u8> {
    KeyBuilder::new(0x1b02).b32(w).build()
}
pub fn class_life(w: &B32, c: u8) -> Vec<u8> {
    KeyBuilder::new(0x1b03).b32(w).u8(c).build()
}
pub fn unit_term(w: &B32, c: u8, q: u64) -> Vec<u8> {
    KeyBuilder::new(0x1b04).b32(w).u8(c).u64(q).build()
}
pub fn work_fields(w: &B32) -> Vec<u8> {
    KeyBuilder::new(0x1b05).b32(w).build()
}
pub fn field_value(w: &B32, i: u8, c: u8, q: u64) -> Vec<u8> {
    KeyBuilder::new(0x1b06).b32(w).u8(i).u8(c).u64(q).build()
}
pub fn ballot(id: &B32) -> Vec<u8> {
    KeyBuilder::new(0x1b07).b32(id).build()
}
pub fn ballot_vote(id: &B32, p: &B32) -> Vec<u8> {
    KeyBuilder::new(0x1b08).b32(id).b32(p).build()
}
pub fn earned_mark(w: &B32, c: u8, p: &B32) -> Vec<u8> {
    KeyBuilder::new(0x1b0a).b32(w).u8(c).b32(p).build()
}
pub fn vote_book(w: &B32, c: u8, p: &B32) -> Vec<u8> {
    KeyBuilder::new(0x1b0b).b32(w).u8(c).b32(p).build()
}

fn decode<T: Wire>(key: &[u8], v: &[u8]) -> Result<T, u16> {
    let mut r = Reader::new(v);
    if Some(r.u16()?) != keys::family_of(key) || r.u16()? != 1 {
        return Err(1);
    }
    let t = T::read(&mut r)?;
    r.finish()?;
    Ok(t)
}

pub fn load<T: Wire>(s: &dyn StateView, k: &[u8]) -> Result<Option<T>, Fail> {
    s.get(k)
        .map_err(AccessError::State)?
        .as_deref()
        .map(|v| decode(k, v))
        .transpose()
        .map_err(|_| ExecError::Invariant("invalid field, term or vote record").into())
}
pub fn save<T: Wire>(s: &mut dyn StateWrite, k: &[u8], t: &T) -> Result<(), Fail> {
    let mut b = Vec::new();
    keys::family_of(k).ok_or(ExecError::Invariant("missing record family"))?.emit(&mut b);
    1u16.emit(&mut b);
    t.emit(&mut b);
    s.set(k, b).map_err(AccessError::State)?;
    Ok(())
}
pub fn remove(s: &mut dyn StateWrite, k: &[u8]) -> Result<(), Fail> {
    s.delete(k).map_err(AccessError::State)?;
    Ok(())
}
