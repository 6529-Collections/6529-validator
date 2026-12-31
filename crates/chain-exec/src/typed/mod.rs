//! The records execution reads and writes, as structs.
//!
//! chain-state's `records::read` and `records::write` carry a record as
//! the list of its value fields in schema order; each struct here converts
//! to and from that list. The tests check every struct's field names
//! against chain-state's family table, so a layout change there fails here
//! instead of reading a field as another.
//!
//! An absent record reads as its all-zero struct (CHAIN-SPEC §4.1), and
//! writing an all-zero struct deletes the record. A rule that asks whether
//! a record exists uses `chain_state::records::exists`. The presence
//! families (PrincipalAddress, Receivable, RatingByTarget) have no struct:
//! their record is written with no fields.
//!
//! - `accounts`: principals, bindings, profiles, handles, legacy IDs,
//!   session keys, nonces, grants and balances;
//! - `ratings`: ratings, their totals and budgets, categories, and the
//!   index lists and cursors of the daily reduction;
//! - `days`: Meta, the applied TDH days and the binding step's cursor;
//! - `money`: pending credits, their counts, and payout routes;
//! - `shared`: an account's policy, and a shared account's proposals and
//!   approvers;
//! - `identities`: rule version 6's LeftAt, IdentityImport, MembershipLog,
//!   MembershipDay and Delegation (P61 1.14);
//! - `waves`: rule version 7's groups, roles, waves, moderation, the waves
//!   import's cursor, RaterCount, and the decisions half's records (P61
//!   1.15, 1.16);
//! - `ptdh`: the pTDH row's grants, scopes, out and in totals, holder
//!   summaries, day lists, the grant scan and its reduction, and the
//!   lent-cut queue (P65 section 3);
//! - `statements`: the profile statements' Statement record (D192);
//! - `ai`: the AI row's Provider, ServingKey and ServingKeyOwner (P61
//!   1.17);
//! - `ai_models`: the model list's ModelEntry (6529 AI's part A);
//! - `ai_channels`: 6529 AI's paid channels' Channel (rule version 15);
//! - `champions`: founder-run champions' Champion and ChampionStore (rule
//!   version 17);
//! - `devices`: messaging devices' MlsDevice (rule version 18, proposed);
//! - `escrow`: an escrow's terms and state (P61 "Escrow: rule version 11").
//! - `sponsor`: a fee allowance and its beneficiaries' use (P61 "Fee
//!   sponsors: rule version 11");
//! - `assets`: rule version 12's AssetMeta (catalogue F.1);
//! - `nft`: rule version 12's 6529 NFT records (catalogue NF1.2);
//! - `eth`: rule version 13's Ethereum records, the heads, the facts and
//!   steps of reading by proof, the head attestations', rule version 18's
//!   proven approvals of contract wallets, and rule version 19's delegates
//!   of contract wallets;
//! - `market`: rule version 14's market records (catalogue NF2.2 and the
//!   held fill);
//! - `groups`: private groups' PrivateGroup, KeyEpoch,
//!   ProposalEntry, WaveGroup and GroupMark;
//! - `listed`: rule version 18's listed contracts' records (P61 1.24),
//!   which row 18 opens;
//! - `bridge`: rule version 18's outbox and bridge records (P61 1.25,
//!   1.26), which row 18 opens.
//! - `pools`: rule version 19's Pool, PoolPair, Swap, SwapList and
//!   SwapListAt (P61 "Pools"), which no row opens yet.

use chain_state::keys::family_of;
use chain_state::records::{self, AccessError};
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;
use chain_tx::schema::Value;

use crate::error::ExecError;

mod accounts;
mod ai;
mod ai_channels;
mod ai_models;
mod assets;
mod awards;
mod bridge;
mod champions;
mod consensus;
mod content;
mod curation;
mod days;
mod delivery;
mod devices;
mod escrow;
mod eth;
mod fees;
mod groups;
mod holds;
mod identities;
mod listed;
mod market;
mod money;
mod nft;
mod pools;
mod ptdh;
mod ratings;
mod shared;
mod sponsor;
mod staged;
mod statements;
mod waves;

pub use accounts::*;
pub use ai::*;
pub use ai_channels::*;
pub use ai_models::*;
pub use assets::*;
pub use awards::*;
pub use bridge::*;
pub use champions::*;
pub use consensus::*;
pub use content::*;
pub use curation::*;
pub use days::*;
pub use delivery::*;
pub use devices::*;
pub use escrow::*;
pub use eth::*;
pub use fees::*;
pub use groups::*;
pub use holds::*;
pub use identities::*;
pub use listed::*;
pub use market::*;
pub use money::*;
pub use nft::*;
pub use pools::*;
pub use ptdh::*;
pub use ratings::*;
pub use shared::*;
pub use sponsor::*;
pub use staged::*;
pub use statements::*;
pub use waves::*;

/// A family's value fields as a struct.
pub trait Record: Sized {
    /// The family whose value this is.
    const FAMILY: u16;
    /// The value fields' names, in schema order.
    const FIELDS: &'static [&'static str];
    /// The struct from decoded fields; `None` when they don't fit.
    fn from_fields(f: &[Value]) -> Option<Self>;
    /// The fields in schema order.
    fn to_fields(&self) -> Vec<Value>;
    /// Whether some value of the family is written at a later schema
    /// version (chain-state's `LATER_SCHEMAS`), so `get` and `put` read
    /// and write the version a value has.
    const LATER: bool = false;
    /// A value written at a later schema version: that version and its
    /// fields; `None` for a value at version 1 (`to_fields`).
    fn later(&self) -> Option<(u16, Vec<Value>)> {
        None
    }
    /// The struct from a later schema version's fields; `None` when they
    /// don't fit.
    fn from_later(_version: u16, _f: &[Value]) -> Option<Self> {
        None
    }
}

/// A record an invariant says is there, such as a list entry below its
/// count or the TdhDay of an applied day: `get`, with its absence a broken
/// invariant that stops the block (`what`), never read as zero.
pub fn get_present<R: Record, V: StateView + ?Sized>(view: &V, key: &[u8], what: &'static str) -> Result<R, ExecError> {
    if !records::exists(view, key)? {
        return Err(ExecError::Invariant(what));
    }
    get(view, key)
}

/// The record at `key`, all zero when absent.
pub fn get<R: Record, V: StateView + ?Sized>(view: &V, key: &[u8]) -> Result<R, ExecError> {
    if family_of(key) != Some(R::FAMILY) {
        return Err(ExecError::Invariant("a typed read of a key of another family"));
    }
    let misfit = || ExecError::Invariant("a record that doesn't fit its typed form");
    if R::LATER {
        // One read, decoded at the version its header names.
        let Some(v) = view.get(key).map_err(AccessError::State)? else {
            return R::from_fields(&records::zero_value(R::FAMILY).map_err(AccessError::Record)?).ok_or_else(misfit);
        };
        return from_value(&v);
    }
    R::from_fields(&records::read(view, key)?).ok_or_else(misfit)
}

/// A stored value of `R`'s family as `R`, at the schema version its header
/// names: version 1 by `from_fields`, a later one (chain-state's
/// `LATER_SCHEMAS`) by `from_later`. What `get` does with the value it
/// reads, for a reader that has the value's bytes already, such as one
/// that walks a family's records.
pub fn from_value<R: Record>(v: &[u8]) -> Result<R, ExecError> {
    let misfit = || ExecError::Invariant("a record that doesn't fit its typed form");
    if !R::LATER || records::schema_version_of(v) == Some(1) {
        return R::from_fields(&records::decode_value(R::FAMILY, v).map_err(AccessError::Record)?).ok_or_else(misfit);
    }
    let (version, f) = records::decode_value_in(R::FAMILY, v).map_err(AccessError::Record)?;
    R::from_later(version, &f).ok_or_else(misfit)
}

/// Writes the record at `key`; an all-zero record is deleted.
pub fn put<R: Record>(s: &mut dyn StateWrite, key: &[u8], r: &R) -> Result<(), ExecError> {
    if family_of(key) != Some(R::FAMILY) {
        return Err(ExecError::Invariant("a typed write of a key of another family"));
    }
    if let Some((version, f)) = r.later() {
        return Ok(records::write_in(s, key, version, f)?);
    }
    Ok(records::write(s, key, r.to_fields())?)
}

/// A field's Rust type and its CE value.
pub trait FieldValue: Sized {
    fn from_value(v: &Value) -> Option<Self>;
    fn to_value(&self) -> Value;
}

macro_rules! uint_field {
    ($($t:ty),*) => {$(
        impl FieldValue for $t {
            fn from_value(v: &Value) -> Option<$t> {
                <$t>::try_from(v.as_uint()?).ok()
            }
            fn to_value(&self) -> Value {
                Value::Uint((*self).into())
            }
        }
    )*};
}
uint_field!(u8, u16, u32, u64, u128);

macro_rules! int_field {
    ($($t:ty),*) => {$(
        impl FieldValue for $t {
            fn from_value(v: &Value) -> Option<$t> {
                <$t>::try_from(v.as_int()?).ok()
            }
            fn to_value(&self) -> Value {
                Value::Int((*self).into())
            }
        }
    )*};
}
int_field!(i64, i128);

impl FieldValue for B32 {
    fn from_value(v: &Value) -> Option<B32> {
        v.as_b32()
    }
    fn to_value(&self) -> Value {
        Value::Bytes(self.to_vec())
    }
}

impl FieldValue for [u8; 20] {
    fn from_value(v: &Value) -> Option<[u8; 20]> {
        v.as_bytes()?.try_into().ok()
    }
    fn to_value(&self) -> Value {
        Value::Bytes(self.to_vec())
    }
}

/// A `bytes16`, such as a curation's or an item's `orderKey`.
impl FieldValue for [u8; 16] {
    fn from_value(v: &Value) -> Option<[u8; 16]> {
        v.as_bytes()?.try_into().ok()
    }
    fn to_value(&self) -> Value {
        Value::Bytes(self.to_vec())
    }
}

/// A BLS12-381 public key, a 48-byte compressed G1 point (1.2, 8.1), as a
/// record holds it; zero when absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlsKey(pub [u8; 48]);

impl Default for BlsKey {
    fn default() -> BlsKey {
        BlsKey([0; 48])
    }
}

impl FieldValue for BlsKey {
    fn from_value(v: &Value) -> Option<BlsKey> {
        Some(BlsKey(v.as_bytes()?.try_into().ok()?))
    }
    fn to_value(&self) -> Value {
        Value::Bytes(self.0.to_vec())
    }
}

impl FieldValue for Vec<u8> {
    fn from_value(v: &Value) -> Option<Vec<u8>> {
        Some(v.as_bytes()?.to_vec())
    }
    fn to_value(&self) -> Value {
        Value::Bytes(self.clone())
    }
}

/// A `list<bytes32>`, such as `Principal.mergedFrom`.
impl FieldValue for Vec<B32> {
    fn from_value(v: &Value) -> Option<Vec<B32>> {
        v.as_list()?.iter().map(B32::from_value).collect()
    }
    fn to_value(&self) -> Value {
        Value::List(self.iter().map(FieldValue::to_value).collect())
    }
}

/// A `list<address>`, such as `Hold.seniors`.
impl FieldValue for Vec<[u8; 20]> {
    fn from_value(v: &Value) -> Option<Vec<[u8; 20]>> {
        v.as_list()?.iter().map(<[u8; 20]>::from_value).collect()
    }
    fn to_value(&self) -> Value {
        Value::List(self.iter().map(FieldValue::to_value).collect())
    }
}

/// A `list<uint64>`, such as `TdhClean.pairs`.
impl FieldValue for Vec<u64> {
    fn from_value(v: &Value) -> Option<Vec<u64>> {
        v.as_list()?.iter().map(u64::from_value).collect()
    }
    fn to_value(&self) -> Value {
        Value::List(self.iter().map(FieldValue::to_value).collect())
    }
}

impl FieldValue for String {
    fn from_value(v: &Value) -> Option<String> {
        Some(v.as_str()?.to_string())
    }
    fn to_value(&self) -> Value {
        Value::Str(self.clone())
    }
}

/// Reads decoded fields in order, each as the type the caller expects.
pub(crate) struct Fields<'a>(core::slice::Iter<'a, Value>);

impl<'a> Fields<'a> {
    pub(crate) fn new(f: &'a [Value]) -> Fields<'a> {
        Fields(f.iter())
    }

    pub(crate) fn next<T: FieldValue>(&mut self) -> Option<T> {
        T::from_value(self.0.next()?)
    }

    pub(crate) fn raw(&mut self) -> Option<&'a Value> {
        self.0.next()
    }

    /// Every field was read.
    pub(crate) fn done(mut self) -> Option<()> {
        self.0.next().is_none().then_some(())
    }
}

/// A struct for a family whose fields are all scalars, and its `Record`.
macro_rules! record {
    (
        $(#[$doc:meta])*
        $name:ident = $family:expr;
        $($(#[$fdoc:meta])* $field:ident: $ty:ty = $schema:literal,)+
        $(; schema2($tail:ident: $tail_ty:ty))?
    ) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name {
            $($(#[$fdoc])* pub $field: $ty,)+
            $(
                /// Absent on historical values. A later write keeps their original schema.
                pub $tail: Option<$tail_ty>,
            )?
        }

        impl $crate::typed::Record for $name {
            const FAMILY: u16 = $family;
            const FIELDS: &'static [&'static str] = &[$($schema),+];

            fn from_fields(f: &[chain_tx::schema::Value]) -> Option<$name> {
                let mut r = $crate::typed::Fields::new(f);
                let v = $name {
                    $($field: r.next()?,)+
                    $($tail: None,)?
                };
                r.done().map(|_| v)
            }

            fn to_fields(&self) -> Vec<chain_tx::schema::Value> {
                use $crate::typed::FieldValue;
                vec![$(self.$field.to_value()),+]
            }
            $(
                const LATER: bool = true;

                fn later(&self) -> Option<(u16, Vec<chain_tx::schema::Value>)> {
                    let tail = self.$tail?;
                    let mut fields = self.to_fields();
                    fields.push($crate::typed::FieldValue::to_value(&tail));
                    Some((2, fields))
                }

                fn from_later(version: u16, f: &[chain_tx::schema::Value]) -> Option<Self> {
                    if version != 2 {
                        return None;
                    }
                    let (tail, base) = f.split_last()?;
                    let mut record = Self::from_fields(base)?;
                    record.$tail = Some(<$tail_ty as $crate::typed::FieldValue>::from_value(tail)?);
                    Some(record)
                }
            )?
        }
    };
}
pub(crate) use record;

#[cfg(test)]
pub(crate) mod check {
    //! The check every struct passes against its family.

    use super::*;

    fn names(id: u16) -> Vec<&'static str> {
        records::family(id).unwrap().value_fields().iter().map(|(n, _)| *n).collect()
    }

    /// The struct's names are the family's, its zero is the family's zero,
    /// and `sample` fits the schema and comes back from its fields.
    pub fn check<R: Record + Default + PartialEq + core::fmt::Debug>(sample: R) {
        assert_eq!(R::FIELDS, names(R::FAMILY).as_slice(), "0x{:04X}", R::FAMILY);
        assert_eq!(R::default().to_fields(), records::zero_value(R::FAMILY).unwrap(), "0x{:04X}", R::FAMILY);
        let f = sample.to_fields();
        assert!(records::encode_value(R::FAMILY, f.clone()).is_ok(), "0x{:04X} fits its schema", R::FAMILY);
        assert_eq!(R::from_fields(&f), Some(sample));
        assert_eq!(R::from_fields(&f[..f.len() - 1]), None, "a field short");
        let mut long = f.clone();
        long.push(Value::Uint(0));
        assert_eq!(R::from_fields(&long), None, "a field over");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::keys;
    use chain_state::State;

    #[test]
    fn a_record_an_invariant_needs_is_never_read_as_zero() {
        let mut s = chain_state::State::new();
        let k = chain_state::keys::meta();
        assert!(matches!(get_present::<Meta, _>(&s, &k, "no Meta"), Err(ExecError::Invariant("no Meta"))));
        put(&mut s, &k, &Meta { tdh_cycle_current: 4 }).unwrap();
        assert_eq!(get_present::<Meta, _>(&s, &k, "no Meta"), Ok(Meta { tdh_cycle_current: 4 }));
    }

    #[test]
    fn absent_reads_zero_and_zero_deletes() {
        let mut s = State::new();
        let k = keys::profile(&[1; 32]);
        assert_eq!(get::<Profile, _>(&s, &k), Ok(Profile::default()));
        let p = Profile { version: 1, doc_cid: vec![], updated_height: 3 };
        put(&mut s, &k, &p).unwrap();
        assert_eq!(get::<Profile, _>(&s, &k), Ok(p));
        put(&mut s, &k, &Profile::default()).unwrap();
        assert!(!records::exists(&s, &k).unwrap());
    }

    #[test]
    fn a_key_of_another_family_is_refused() {
        let mut s = State::new();
        let k = keys::principal(&[1; 32]);
        assert!(matches!(get::<Profile, _>(&s, &k), Err(ExecError::Invariant(_))));
        assert!(matches!(put(&mut s, &k, &Profile::default()), Err(ExecError::Invariant(_))));
    }

    #[test]
    fn field_values_refuse_what_does_not_fit() {
        assert_eq!(u8::from_value(&Value::Uint(256)), None);
        assert_eq!(i64::from_value(&Value::Int(i128::from(i64::MAX) + 1)), None);
        assert_eq!(i64::from_value(&Value::Uint(1)), None);
        assert_eq!(<[u8; 20]>::from_value(&Value::Bytes(vec![0; 21])), None);
        assert_eq!(String::from_value(&Value::Bytes(vec![])), None);
    }
}
