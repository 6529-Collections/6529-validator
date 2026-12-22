//! Principals, bindings, profiles, handles, legacy IDs, session keys,
//! nonces, grants and balances.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;
use chain_tx::ops::Scope;
use chain_tx::schema::Value;

use super::{record, FieldValue, Fields, Record};

/// `Principal[principalId]` (0x0101). From rule version 17 (founder-run
/// champions, proposed) a champion's and a founder's are written at
/// schemaVersion 2, version 1's fields and `flags`
/// (`chain_tx::champions::PRINCIPAL_CHAMPION`, `PRINCIPAL_FOUNDER`); every
/// other at version 1, its `flags` 0. Every writer reads the record,
/// changes its fields and writes it back whole, so `flags`, and with it the
/// version, goes back as it was read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Principal {
    pub kind: u8,
    pub status: u8,
    pub created_height: u64,
    pub anchor: [u8; 20],
    pub handle: String,
    /// Where a new namespace of the principal starts (P31 §3.5).
    pub nonce_floor: u64,
    pub session_keys: u16,
    pub grants: u16,
    /// Wallets bound to it: `BoundAt[(p, 0)]` to `BoundAt[(p, wallets - 1)]`
    /// (CHAIN-SPEC 5.7).
    pub wallets: u8,
    /// The day of the binding pass that marked it; 0 when unmarked
    /// (CHAIN-SPEC 5.7).
    pub reconcile_day: u32,
    /// The principal it merged into; zero when absent.
    pub merged_into: B32,
    /// The principals merged into it, one level deep (at most 8).
    pub merged_from: Vec<B32>,
    /// Version 2's `flags`, 0 at version 1: bit 0 a champion
    /// (`is_champion`), bit 1 a founder (`is_founder`). Only
    /// CHAMPION_CREATE sets them.
    pub flags: u8,
}

impl Record for Principal {
    const FAMILY: u16 = fam::PRINCIPAL;
    const FIELDS: &'static [&'static str] = &[
        "kind",
        "status",
        "createdHeight",
        "anchor",
        "handle",
        "nonceFloor",
        "sessionKeys",
        "grants",
        "wallets",
        "reconcileDay",
        "mergedInto",
        "mergedFrom",
    ];
    const LATER: bool = true;

    fn from_fields(f: &[Value]) -> Option<Principal> {
        let mut r = Fields::new(f);
        let v = Principal {
            kind: r.next()?,
            status: r.next()?,
            created_height: r.next()?,
            anchor: r.next()?,
            handle: r.next()?,
            nonce_floor: r.next()?,
            session_keys: r.next()?,
            grants: r.next()?,
            wallets: r.next()?,
            reconcile_day: r.next()?,
            merged_into: r.next()?,
            merged_from: r.next()?,
            flags: 0,
        };
        r.done().map(|_| v)
    }

    fn to_fields(&self) -> Vec<Value> {
        vec![
            self.kind.to_value(),
            self.status.to_value(),
            self.created_height.to_value(),
            self.anchor.to_value(),
            self.handle.to_value(),
            self.nonce_floor.to_value(),
            self.session_keys.to_value(),
            self.grants.to_value(),
            self.wallets.to_value(),
            self.reconcile_day.to_value(),
            self.merged_into.to_value(),
            self.merged_from.to_value(),
        ]
    }

    /// Version 2 only for `flags` that aren't 0.
    fn later(&self) -> Option<(u16, Vec<Value>)> {
        (self.flags != 0).then(|| {
            let mut f = self.to_fields();
            f.push(self.flags.to_value());
            (chain_tx::champions::PRINCIPAL_SCHEMA_VERSION, f)
        })
    }

    /// Version 2 carries `flags` that aren't 0; one with 0 is written at
    /// version 1, so a version 2 with 0 doesn't fit, nor one that sets a
    /// bit no rule defines (`PRINCIPAL_FLAGS`): each is malformed.
    fn from_later(version: u16, f: &[Value]) -> Option<Principal> {
        let (last, head) = f.split_last().filter(|_| version == chain_tx::champions::PRINCIPAL_SCHEMA_VERSION)?;
        let mut v = Principal::from_fields(head)?;
        v.flags = u8::from_value(last)?;
        (v.flags != 0 && v.flags & !chain_tx::champions::PRINCIPAL_FLAGS == 0).then_some(v)
    }
}

impl Principal {
    /// Whether the principal is a champion (founder-run champions, rule
    /// version 17): its `flags` bit 0, which only its version 2 record
    /// carries.
    pub fn is_champion(&self) -> bool {
        self.flags & chain_tx::champions::PRINCIPAL_CHAMPION != 0
    }

    /// Whether the principal has founded a champion (rule version 17): its
    /// `flags` bit 1, FOUNDER, which CHAMPION_CREATE sets on its founder
    /// and nothing clears.
    pub fn is_founder(&self) -> bool {
        self.flags & chain_tx::champions::PRINCIPAL_FOUNDER != 0
    }

    /// Kind 1, an identity. Kind 2, a shared account, is CHAIN-SPEC 1.9's.
    pub const PERSON: u8 = 1;
    pub const SHARED: u8 = 2;
    pub const ACTIVE: u8 = 1;
    /// CHAIN-SPEC 5.7: an identity whose wallets split with no clear side.
    pub const HELD: u8 = 2;
    /// CHAIN-SPEC 5.7: a merge into another principal is under way.
    pub const MERGING: u8 = 3;
    /// CHAIN-SPEC 5.7: merged into `merged_into`.
    pub const MERGED: u8 = 4;

    /// ACTIVE, or HELD, which counts as ACTIVE wherever a recipient or a
    /// signer's principal must be (CHAIN-SPEC 5.7).
    pub fn counts_as_active(&self) -> bool {
        self.status == Principal::ACTIVE || self.status == Principal::HELD
    }
}

record! {
    /// `AddressBinding[address]` (0x0102): the principal a wallet signs for.
    AddressBinding = fam::ADDRESS_BINDING;
    principal_id: B32 = "principalId",
    via: u8 = "via",
    /// The TDH identity (consolidation) it was bound through.
    cid: B32 = "cid",
    bound_cycle: u32 = "boundCycle",
    /// Its entry in the principal's BoundAt list (CHAIN-SPEC 5.7).
    index: u8 = "index",
}

impl AddressBinding {
    pub const ANCHOR: u8 = 1;
    pub const CLUSTER: u8 = 2;
    /// CHAIN-SPEC 5.7: moved to the principal by a merge.
    pub const MERGED: u8 = 5;
}

record! {
    /// `BoundAt[(principalId, i)]` (0x010A): entry i of a principal's bound
    /// wallets (CHAIN-SPEC 5.7).
    BoundAt = fam::BOUND_AT;
    address: [u8; 20] = "address",
}

record! {
    /// `Hold[principalId]` (0x0110): a HELD identity (CHAIN-SPEC 5.7). Its
    /// KEEP senders are `Keep[(p, address)]`, a presence family.
    Hold = fam::HOLD;
    held_day: u32 = "heldDay",
    /// How many senior wallets it had when held: the length of `seniors`.
    senior_at_hold: u16 = "seniorAtHold",
    /// When the KEEP round under way ends; 0 when none runs.
    keep_ends_ms: u64 = "keepEndsMs",
    /// 1 once two clusters both qualified at a KEEP_DUE.
    contested: u8 = "contested",
    /// The senior wallets of `heldDay`, ascending, bound or since left.
    seniors: Vec<[u8; 20]> = "seniors",
}

record! {
    /// `Left[(principalId, address)]` (0x0112): a wallet that left a HELD
    /// identity, and the day it left (CHAIN-SPEC 5.7).
    Left = fam::LEFT;
    day: u32 = "day",
}

record! {
    /// `MergeWork`, the singleton (0x0113): the merge under way (CHAIN-SPEC
    /// 5.7).
    MergeWork = fam::MERGE_WORK;
    /// q, the principal merging.
    from: B32 = "from",
    /// p, the one it merges into.
    into: B32 = "into",
    day: u32 = "day",
    /// The step under way, 2 to 8.
    stage: u8 = "stage",
    /// Steps 4 and 5: 1 REP, 2 NIC.
    matter: u8 = "matter",
    next: u64 = "next",
}

record! {
    /// `MergeWork[into]` (0x0113, its keyed form; P61, "Identity merges:
    /// rule version 10"): the merge into `into` under native membership,
    /// 5.7's six fields and the reserve's. chain-state reads and writes it
    /// under the family's second form (`records::second_forms_of`), which
    /// its key, `keys::merge_work_of(into)`, selects.
    MergeWorkKeyed = fam::MERGE_WORK;
    from: B32 = "from",
    into: B32 = "into",
    day: u32 = "day",
    /// The stage under way, 2 to 8.
    stage: u8 = "stage",
    /// Stage 4: 1 REP, 2 NIC, 3 WAVE_REP; stage 5: 1 and 2.
    matter: u8 = "matter",
    next: u64 = "next",
    /// 0, or the merge's place in the chain's queue plus one
    /// (`MergeDueAt`, `MergeDueQueue`).
    due_place: u64 = "duePlace",
    /// `ObjectId(txId, 0, 0x0113)` of the IDENTITY_MERGE: the reserve's
    /// holder at holder kind 5.
    merge_id: B32 = "mergeId",
    /// What one unit of the reserve is worth, fixed at the start.
    unit_fee: u128 = "unitFee",
    /// The units the reserve still covers.
    units_paid: u64 = "unitsPaid",
    /// The address that put the reserve down, entry 0's wallet: every
    /// return goes back to it.
    reserve_payer: [u8; 20] = "reservePayer",
    /// The asset the reserve was put down in, the currency in force at the
    /// start: after the switch to $6529 a unit first burns a reserve still
    /// held in the retired asset (`held_money::drop_retired`).
    reserve_asset: B32 = "reserveAsset",
}

impl MergeWorkKeyed {
    /// 5.7's six fields, which the units read and write.
    pub fn work(&self) -> MergeWork {
        MergeWork {
            from: self.from,
            into: self.into,
            day: self.day,
            stage: self.stage,
            matter: self.matter,
            next: self.next,
        }
    }

    /// This record with 5.7's six fields `w`'s, the reserve's kept.
    pub fn with(&self, w: &MergeWork) -> MergeWorkKeyed {
        MergeWorkKeyed {
            from: w.from,
            into: w.into,
            day: w.day,
            stage: w.stage,
            matter: w.matter,
            next: w.next,
            ..self.clone()
        }
    }
}

record! {
    /// `MergeDueAt[i]` (0x011B; P61, "Merges the chain finishes"): place `i`
    /// of the chain's queue of merges, naming the merge by its key, the
    /// identity merged into. The rating scan writes it; the MERGE_WORK step
    /// deletes it.
    MergeDueAt = fam::MERGE_DUE_AT;
    into: B32 = "into",
}

record! {
    /// `MergeDueQueue`, the singleton (0x011C): the queue's `head`, its
    /// next place to take, and `tail`, the place the next merge met gets.
    MergeDueQueue = fam::MERGE_DUE_QUEUE;
    head: u64 = "head",
    tail: u64 = "tail",
}

record! {
    /// `Profile[principalId]` (0x0104).
    Profile = fam::PROFILE;
    version: u32 = "version",
    /// The profile document's CID; empty once erased.
    doc_cid: Vec<u8> = "docCid",
    updated_height: u64 = "updatedHeight",
}

record! {
    /// `Handle[handle]` (0x0105).
    Handle = fam::HANDLE;
    /// The holder; zero while RESERVED.
    principal_id: B32 = "principalId",
    status: u8 = "status",
    since: u64 = "since",
    /// When a RESERVED handle may be claimed again; 0 while CLAIMED.
    reserved_until: u64 = "reservedUntil",
}

impl Handle {
    pub const CLAIMED: u8 = 1;
    pub const RESERVED: u8 = 2;
}

record! {
    /// `SessionKey[principalId, keyId]` (0x0201).
    SessionKey = fam::SESSION_KEY;
    key_type: u8 = "keyType",
    /// 32 bytes for keyType 2; empty for keyType 1, whose keyId is its
    /// address.
    public_key: Vec<u8> = "publicKey",
    grant_id: B32 = "grantId",
    status: u8 = "status",
    added_height: u64 = "addedHeight",
    revoked_height: u64 = "revokedHeight",
    /// Bit `lane` is set while the key's namespace of that lane has a
    /// Nonce record, so NAMESPACE_CLEANUP can name every one of them.
    lanes_used: u16 = "lanesUsed",
}

impl SessionKey {
    pub const ACTIVE: u8 = 1;
    pub const REVOKED: u8 = 2;
}

record! {
    /// `Nonce[principalId, keyId, lane]` (0x0202): the namespace's next
    /// nonce.
    Nonce = fam::NONCE;
    next: u64 = "next",
}

record! {
    /// `Balance[holderKind, holder, assetId]` (0x0901).
    Balance = fam::BALANCE;
    amount: u128 = "amount",
}

/// A 6529.io profile's reservation (P39 §3.5), held in LegacyId until
/// adopted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reservation {
    pub handle: String,
    /// The profile's wallets at export, ascending.
    pub wallets: Vec<[u8; 20]>,
    pub cid: B32,
    pub reserved_until: u64,
}

/// `LegacyId[kind, uuid]` (0x0108).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyId {
    /// The principal that adopted the profile; zero before.
    pub object_id: B32,
    /// The reservation, until adopted.
    pub reservation: Option<Reservation>,
}

impl LegacyId {
    /// LegacyId's kind for a 6529.io profile.
    pub const PROFILE: u8 = 1;
}

impl Record for LegacyId {
    const FAMILY: u16 = fam::LEGACY_ID;
    const FIELDS: &'static [&'static str] = &["objectId", "reservation"];

    fn from_fields(f: &[Value]) -> Option<LegacyId> {
        let mut r = Fields::new(f);
        let object_id = r.next()?;
        let mut s = Fields::new(r.raw()?.as_struct()?);
        let res = Reservation {
            handle: s.next()?,
            wallets: s.raw()?.as_list()?.iter().map(<[u8; 20]>::from_value).collect::<Option<_>>()?,
            cid: s.next()?,
            reserved_until: s.next()?,
        };
        s.done()?;
        r.done()?;
        // An absent optional holds its zero (P28 §7.6).
        let reservation = (res != Reservation::default()).then_some(res);
        Some(LegacyId { object_id, reservation })
    }

    fn to_fields(&self) -> Vec<Value> {
        let r = self.reservation.clone().unwrap_or_default();
        vec![
            self.object_id.to_value(),
            Value::Struct(vec![
                r.handle.to_value(),
                Value::List(r.wallets.iter().map(FieldValue::to_value).collect()),
                r.cid.to_value(),
                r.reserved_until.to_value(),
            ]),
        ]
    }
}

/// One budget of a grant (P40 §5.1) with what it has spent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantBudget {
    pub kind: u8,
    pub asset_id: B32,
    pub limit: u128,
    pub spent: u128,
}

/// `Capability[grantId]` (0x0301): a grant.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Capability {
    pub version: u32,
    pub grantor: B32,
    pub grantee_kind: u8,
    pub grantee: B32,
    /// Ascending, as CE holds a set.
    pub ops: Vec<u16>,
    pub flags: u16,
    pub scopes: Vec<Scope>,
    pub budgets: Vec<GrantBudget>,
    pub not_before: u64,
    pub expires_at: u64,
    pub accept_mode: u8,
    pub status: u8,
    /// Zero when absent.
    pub predecessor: B32,
    pub created_height: u64,
}

impl Capability {
    pub const OFFERED: u8 = 1;
    pub const ACTIVE: u8 = 2;
    pub const REJECTED: u8 = 3;
    pub const REVOKED: u8 = 4;
    pub const EXPIRED: u8 = 5;

    /// Whether the grant can authorize at `time_ms`: ACTIVE and within
    /// `notBefore <= time < expiresAt`.
    pub fn live_at(&self, time_ms: u64) -> bool {
        self.status == Capability::ACTIVE && self.not_before <= time_ms && time_ms < self.expires_at
    }
}

impl Record for Capability {
    const FAMILY: u16 = fam::CAPABILITY;
    const FIELDS: &'static [&'static str] = &[
        "version",
        "grantor",
        "granteeKind",
        "grantee",
        "ops",
        "flags",
        "scopes",
        "budgets",
        "notBefore",
        "expiresAt",
        "acceptMode",
        "status",
        "predecessor",
        "createdHeight",
    ];

    fn from_fields(f: &[Value]) -> Option<Capability> {
        let mut r = Fields::new(f);
        let c = Capability {
            version: r.next()?,
            grantor: r.next()?,
            grantee_kind: r.next()?,
            grantee: r.next()?,
            ops: r.raw()?.as_list()?.iter().map(u16::from_value).collect::<Option<_>>()?,
            flags: r.next()?,
            scopes: r
                .raw()?
                .as_list()?
                .iter()
                .map(|v| {
                    let mut s = Fields::new(v.as_struct()?);
                    let scope = Scope { object_kind: s.next()?, object_id: s.next()? };
                    s.done().map(|_| scope)
                })
                .collect::<Option<_>>()?,
            budgets: r
                .raw()?
                .as_list()?
                .iter()
                .map(|v| {
                    let mut b = Fields::new(v.as_struct()?);
                    let budget =
                        GrantBudget { kind: b.next()?, asset_id: b.next()?, limit: b.next()?, spent: b.next()? };
                    b.done().map(|_| budget)
                })
                .collect::<Option<_>>()?,
            not_before: r.next()?,
            expires_at: r.next()?,
            accept_mode: r.next()?,
            status: r.next()?,
            predecessor: r.next()?,
            created_height: r.next()?,
        };
        r.done().map(|_| c)
    }

    fn to_fields(&self) -> Vec<Value> {
        vec![
            self.version.to_value(),
            self.grantor.to_value(),
            self.grantee_kind.to_value(),
            self.grantee.to_value(),
            Value::List(self.ops.iter().map(FieldValue::to_value).collect()),
            self.flags.to_value(),
            Value::List(
                self.scopes
                    .iter()
                    .map(|s| Value::Struct(vec![s.object_kind.to_value(), s.object_id.to_value()]))
                    .collect(),
            ),
            Value::List(
                self.budgets
                    .iter()
                    .map(|b| {
                        Value::Struct(vec![
                            b.kind.to_value(),
                            b.asset_id.to_value(),
                            b.limit.to_value(),
                            b.spent.to_value(),
                        ])
                    })
                    .collect(),
            ),
            self.not_before.to_value(),
            self.expires_at.to_value(),
            self.accept_mode.to_value(),
            self.status.to_value(),
            self.predecessor.to_value(),
            self.created_height.to_value(),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn every_struct_matches_its_family() {
        check(Principal {
            kind: 1,
            status: 1,
            created_height: 9,
            anchor: [7; 20],
            handle: "abc".into(),
            nonce_floor: 4,
            session_keys: 2,
            grants: 3,
            wallets: 1,
            reconcile_day: 20_769,
            merged_into: [5; 32],
            merged_from: vec![[6; 32], [7; 32]],
            flags: 0,
        });
        check(AddressBinding { principal_id: [1; 32], via: 2, cid: [3; 32], bound_cycle: 4, index: 5 });
        check(BoundAt { address: [8; 20] });
        check(Hold { held_day: 1, senior_at_hold: 2, keep_ends_ms: 3, contested: 1, seniors: vec![[1; 20], [2; 20]] });
        check(Left { day: 9 });
        check(MergeWork { from: [1; 32], into: [2; 32], day: 3, stage: 4, matter: 1, next: 6 });
        check(Profile { version: 2, doc_cid: vec![1; 36], updated_height: 5 });
        check(Handle { principal_id: [0; 32], status: 2, since: 1, reserved_until: 2 });
        check(SessionKey {
            key_type: 2,
            public_key: vec![9; 32],
            grant_id: [4; 32],
            status: 2,
            added_height: 1,
            revoked_height: 2,
            lanes_used: 0b101,
        });
        check(Nonce { next: 77 });
        check(Balance { amount: 10u128.pow(27) });
        check(Capability {
            version: 1,
            grantor: [1; 32],
            grantee_kind: 1,
            grantee: [2; 32],
            ops: vec![0x0102, 0x0701],
            flags: 0,
            scopes: vec![Scope { object_kind: 0x0101, object_id: [3; 32] }],
            budgets: vec![GrantBudget { kind: 4, asset_id: [5; 32], limit: 10, spent: 1 }],
            not_before: 1,
            expires_at: 2,
            accept_mode: 1,
            status: 2,
            predecessor: [0; 32],
            created_height: 3,
        });
    }

    #[test]
    fn a_legacy_id_with_and_without_its_reservation() {
        let reserved = LegacyId {
            object_id: [0; 32],
            reservation: Some(Reservation {
                handle: "erin_5".into(),
                wallets: vec![[1; 20], [2; 20]],
                cid: [3; 32],
                reserved_until: 9,
            }),
        };
        let f = reserved.to_fields();
        assert!(chain_state::records::encode_value(fam::LEGACY_ID, f.clone()).is_ok());
        assert_eq!(LegacyId::from_fields(&f), Some(reserved));
        let adopted = LegacyId { object_id: [7; 32], reservation: None };
        assert_eq!(LegacyId::from_fields(&adopted.to_fields()), Some(adopted));
        assert_eq!(LegacyId::default().to_fields(), chain_state::records::zero_value(fam::LEGACY_ID).unwrap());
        let names: Vec<_> =
            chain_state::records::family(fam::LEGACY_ID).unwrap().value_fields().iter().map(|(n, _)| *n).collect();
        assert_eq!(LegacyId::FIELDS, names.as_slice());
    }

    /// P61, identity merges: the keyed MergeWork against the family's
    /// second form, its six fields shared with the singleton's.
    #[test]
    fn the_keyed_merge_work_is_the_familys_second_form() {
        use chain_state::{keys, records, State};
        let form = records::second_forms_of().iter().find(|d| d.id == fam::MERGE_WORK).unwrap();
        let names: Vec<_> = form.value_fields().iter().map(|(n, _)| *n).collect();
        assert_eq!(MergeWorkKeyed::FIELDS, names.as_slice());
        assert_eq!(&MergeWorkKeyed::FIELDS[..6], MergeWork::FIELDS);
        let k = MergeWorkKeyed {
            from: [1; 32],
            into: [2; 32],
            day: 3,
            stage: 4,
            matter: 3,
            next: 6,
            due_place: 0,
            merge_id: [7; 32],
            unit_fee: 400_000_000_000_000,
            units_paid: 102,
            reserve_payer: [9; 20],
            reserve_asset: [6; 32],
        };
        let mut s = State::new();
        let key = keys::merge_work_of(&k.into);
        super::super::put(&mut s, &key, &k).unwrap();
        assert_eq!(super::super::get::<MergeWorkKeyed, _>(&s, &key), Ok(k.clone()));
        assert!(!records::exists(&s, &keys::merge_work()).unwrap(), "the singleton is another key");
        let w = MergeWork { stage: 5, matter: 1, next: 9, ..k.work() };
        assert_eq!(k.with(&w).work(), w);
        assert_eq!((k.with(&w).merge_id, k.with(&w).units_paid), (k.merge_id, k.units_paid));
        assert_eq!(MergeWorkKeyed::from_fields(&k.to_fields()), Some(k));
    }

    /// The chain's queue of merges against its two families.
    #[test]
    fn the_merge_queue_records_are_their_families() {
        use chain_state::{keys, records, State};
        for (id, fields) in [(fam::MERGE_DUE_AT, MergeDueAt::FIELDS), (fam::MERGE_DUE_QUEUE, MergeDueQueue::FIELDS)] {
            let names: Vec<_> = records::family(id).unwrap().value_fields().iter().map(|(n, _)| *n).collect();
            assert_eq!(fields, names.as_slice(), "0x{id:04X}");
        }
        let mut s = State::new();
        let (at, q) = (MergeDueAt { into: [3; 32] }, MergeDueQueue { head: 4, tail: 9 });
        super::super::put(&mut s, &keys::merge_due_at(4), &at).unwrap();
        super::super::put(&mut s, &keys::merge_due_queue(), &q).unwrap();
        assert_eq!(super::super::get::<MergeDueAt, _>(&s, &keys::merge_due_at(4)), Ok(at));
        assert_eq!(super::super::get::<MergeDueQueue, _>(&s, &keys::merge_due_queue()), Ok(q));
        assert_eq!(super::super::get::<MergeDueAt, _>(&s, &keys::merge_due_at(5)), Ok(MergeDueAt::default()));
    }

    /// Founder-run champions (rule version 17): a champion's Principal is
    /// written at schemaVersion 2 and read back with its flags; a writer's
    /// struct update keeps them; every other Principal's bytes are version
    /// 1's as before, and one with flags cleared goes back to version 1.
    #[test]
    fn a_champions_principal_round_trips_at_version_2() {
        use chain_state::{keys, records, state::StateView, State};
        let k = keys::principal(&[4; 32]);
        let plain = Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            created_height: 9,
            anchor: [7; 20],
            handle: "abc".into(),
            wallets: 1,
            ..Principal::default()
        };
        let mut s = State::new();
        super::super::put(&mut s, &k, &plain).unwrap();
        let v1 = s.get(&k).unwrap().unwrap();
        assert_eq!(records::schema_version_of(&v1), Some(1));
        let fields = records::decode_value(fam::PRINCIPAL, &v1).unwrap();
        assert_eq!(records::encode_value(fam::PRINCIPAL, fields).unwrap(), v1, "version 1, byte for byte");
        assert_eq!(super::super::get::<Principal, _>(&s, &k), Ok(plain.clone()));
        assert!(!plain.is_champion());

        let champion = Principal { flags: chain_tx::champions::PRINCIPAL_CHAMPION, ..plain.clone() };
        super::super::put(&mut s, &k, &champion).unwrap();
        let v2 = s.get(&k).unwrap().unwrap();
        assert_eq!(records::schema_version_of(&v2), Some(2));
        assert_eq!((&v2[4..v2.len() - 1], v2.last()), (&v1[4..], Some(&1)), "version 1's fields, then flags");
        let read = super::super::get::<Principal, _>(&s, &k).unwrap();
        assert_eq!(read, champion);
        assert!(read.is_champion());
        // A writer's struct update, as the binding step's mark and the
        // handlers write theirs, keeps the flags and the version.
        super::super::put(&mut s, &k, &Principal { reconcile_day: 20_800, nonce_floor: 3, ..read }).unwrap();
        let again = super::super::get::<Principal, _>(&s, &k).unwrap();
        assert_eq!((again.flags, again.reconcile_day, again.nonce_floor), (1, 20_800, 3));
        assert_eq!(records::schema_version_of(&s.get(&k).unwrap().unwrap()), Some(2));
        // `from_value` reads both forms as `get` does.
        assert_eq!(super::super::from_value::<Principal>(&v1), Ok(plain.clone()));
        assert_eq!(super::super::from_value::<Principal>(&v2), Ok(champion));
        // A version 2 value with flags 0, or with a bit no rule defines, is
        // malformed: no encoding writes it and no read takes it.
        let head = records::decode_value(fam::PRINCIPAL, &v1).unwrap();
        for flags in [0u8, 4, 6] {
            let with = head.iter().cloned().chain([Value::Uint(u128::from(flags))]).collect();
            assert!(records::encode_value_in(fam::PRINCIPAL, 2, with).is_err(), "flags {flags}");
            let mut raw = v1.clone();
            raw[3] = 2;
            raw.push(flags);
            assert!(super::super::from_value::<Principal>(&raw).is_err(), "flags {flags}");
        }
        // Both defined bits read back.
        let both = Principal { flags: chain_tx::champions::PRINCIPAL_FLAGS, ..plain.clone() };
        super::super::put(&mut s, &k, &both).unwrap();
        assert_eq!(super::super::get::<Principal, _>(&s, &k), Ok(both.clone()));
        assert!(both.is_champion() && both.is_founder());
        // Flags cleared, the record is version 1 again, its bytes v1's.
        super::super::put(&mut s, &k, &plain).unwrap();
        assert_eq!(s.get(&k).unwrap().unwrap(), v1);
    }

    #[test]
    fn a_grant_is_live_only_while_active_and_in_its_window() {
        let c = Capability { status: Capability::ACTIVE, not_before: 10, expires_at: 20, ..Capability::default() };
        assert!(!c.live_at(9));
        assert!(c.live_at(10) && c.live_at(19));
        assert!(!c.live_at(20));
        assert!(!Capability { status: Capability::REVOKED, ..c.clone() }.live_at(15));
        assert!(!Capability { status: Capability::OFFERED, ..c }.live_at(15));
    }
}
