//! Section 8's records (CHAIN-SPEC 8.1 to 8.5,
//! registration-tree families 0x0C10 to 0x0C1C, 0x0C21 and 0x0C22,
//! RANDAO's of 4.5 among them), those whose fields are all scalars, and
//! AccountKeys. Finality, whose fields hold two checkpoints, is
//! `consensus::ffg`'s.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;
use chain_tx::schema::Value;

use super::{record, BlsKey, FieldValue, Fields, Record};

record! {
    /// `RandaoState` (0x0C10, 4.5): the running mix, the last epoch a block
    /// reached, the oldest RandaoMix kept, and the anchor's mix, which no
    /// block changes: epochs 0 and 1 draw from it (8.2).
    RandaoState = fam::RANDAO_STATE;
    mix: B32 = "mix",
    last_epoch: u64 = "lastEpoch",
    oldest_epoch: u64 = "oldestEpoch",
    genesis_mix: B32 = "genesisMix",
}

record! {
    /// `RandaoMix[epoch]` (0x0C11, 4.5): an epoch's mix, fixed once a block
    /// of a later epoch exists.
    RandaoMix = fam::RANDAO_MIX;
    mix: B32 = "mix",
}

record! {
    /// `ValidatorAuth[account]` (0x0C12, 8.1): the account's applied
    /// authorization (its version, day, wallet and machine group), its
    /// NAMED keys and its KeyAuthAt entries, its place in the candidate
    /// list (1 plus its index, 0 when unlisted), its last weight and that
    /// weight's TDH day, the time of the block that applied its last
    /// authorization, and its last activity for X: the slot time of its
    /// keys' latest counted vote, or T0 for an account the anchor applied
    /// until its keys vote. Never deleted.
    ValidatorAuth = fam::VALIDATOR_AUTH;
    auth_version: u64 = "authVersion",
    auth_day: u32 = "authDay",
    wallet: [u8; 20] = "wallet",
    machine_group: B32 = "machineGroup",
    keys: u8 = "keys",
    listed: u8 = "listed",
    candidate_at: u32 = "candidateAt",
    weight: u64 = "weight",
    weight_day: u32 = "weightDay",
    authorized_ms: u64 = "authorizedMs",
    last_vote_ms: u64 = "lastVoteMs",
}

record! {
    /// `KeyAuth[keyId]` (0x0C13): which account a validator key belongs
    /// to, its BLS public key, its share of the account's weight, its
    /// status (1 NAMED, 2 DROPPED, 3 BARRED), the day an authorization last
    /// named or dropped it or a fault barred it, and its index in the
    /// account's KeyAuthAt list.
    KeyAuth = fam::KEY_AUTH;
    account: B32 = "account",
    pubkey: BlsKey = "pubkey",
    share: u16 = "share",
    status: u8 = "status",
    changed_day: u32 = "changedDay",
    index: u8 = "index",
}

impl KeyAuth {
    pub const NAMED: u8 = 1;
    pub const DROPPED: u8 = 2;
    pub const BARRED: u8 = 3;
}

record! {
    /// `KeyAuthAt[(account, i)]` (0x0C14): an account's keys, NAMED and
    /// DROPPED, by index.
    KeyAuthAt = fam::KEY_AUTH_AT;
    key_id: B32 = "keyId",
}

/// `CandidateAt[i]` (0x0C15): the accounts that name a key, the roster
/// fix's candidates, each entry with what the fix reads of its account
/// (8.1, draft A): its ValidatorAuth's `weight`, `keys`, `authorizedMs`
/// and `lastVoteMs`, its Incident's `excludedUntilDay` (0 with no record),
/// and `flags` (ADDRESS, BOUND). 8.1's hooks keep them at every write of
/// those inputs (`consensus::invariant`). From rule version 12
/// an address account's entry also carries its wallet's fence
/// (`wallet::fence`): `flags` FENCED and `fenceFlipMs`, the latter written
/// at schemaVersion 2 only when it isn't 0, so no entry an earlier rule
/// version wrote changes a byte.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CandidateAt {
    pub account: B32,
    pub weight: u64,
    pub keys: u8,
    pub flags: u8,
    pub authorized_ms: u64,
    pub last_vote_ms: u64,
    pub excluded_until_day: u32,
    /// From this time the fence is the other way: the `appliesAtMs` of the
    /// wallet's pending change when that change moves the fence, else 0.
    pub fence_flip_ms: u64,
}

impl Record for CandidateAt {
    const FAMILY: u16 = fam::CANDIDATE_AT;
    const FIELDS: &'static [&'static str] =
        &["account", "weight", "keys", "flags", "authorizedMs", "lastVoteMs", "excludedUntilDay"];
    const LATER: bool = true;

    fn from_fields(f: &[Value]) -> Option<CandidateAt> {
        let mut r = Fields::new(f);
        let v = CandidateAt {
            account: r.next()?,
            weight: r.next()?,
            keys: r.next()?,
            flags: r.next()?,
            authorized_ms: r.next()?,
            last_vote_ms: r.next()?,
            excluded_until_day: r.next()?,
            fence_flip_ms: 0,
        };
        r.done().map(|_| v)
    }

    fn to_fields(&self) -> Vec<Value> {
        vec![
            self.account.to_value(),
            self.weight.to_value(),
            self.keys.to_value(),
            self.flags.to_value(),
            self.authorized_ms.to_value(),
            self.last_vote_ms.to_value(),
            self.excluded_until_day.to_value(),
        ]
    }

    fn later(&self) -> Option<(u16, Vec<Value>)> {
        (self.fence_flip_ms != 0).then(|| {
            let mut f = self.to_fields();
            f.push(self.fence_flip_ms.to_value());
            (2, f)
        })
    }

    /// Version 2 carries a `fenceFlipMs` that isn't 0; one with 0 is
    /// written at version 1, so a version 2 with 0 doesn't fit.
    fn from_later(version: u16, f: &[Value]) -> Option<CandidateAt> {
        let (last, head) = f.split_last().filter(|_| version == 2)?;
        let mut v = CandidateAt::from_fields(head)?;
        v.fence_flip_ms = u64::from_value(last)?;
        (v.fence_flip_ms != 0).then_some(v)
    }
}

impl CandidateAt {
    /// An address account: first 12 bytes zero and no Principal under it.
    pub const ADDRESS: u8 = 1;
    /// An address account whose wallet has an AddressBinding, so it reads
    /// as its principal and the fix leaves it off.
    pub const BOUND: u8 = 2;
    /// From rule version 12: an address account whose wallet's
    /// own key is out of its rules under the policy in force
    /// (`wallet::Fence::fenced`); `fenceFlipMs` says when that turns.
    pub const FENCED: u8 = 4;

    /// The entry's fence (`wallet::Fence`).
    pub fn fence(&self) -> crate::wallet::Fence {
        crate::wallet::Fence { fenced: self.flags & Self::FENCED != 0, flip_ms: self.fence_flip_ms }
    }

    /// The entry with fence `f`.
    pub fn set_fence(&mut self, f: crate::wallet::Fence) {
        self.flags = (self.flags & !Self::FENCED) | if f.fenced { Self::FENCED } else { 0 };
        self.fence_flip_ms = f.flip_ms;
    }
}

/// A NAMED key of an account, as AccountKeys holds it: its BLS public key
/// and its share (8.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NamedKey {
    pub pubkey: BlsKey,
    pub share: u16,
}

/// `AccountKeys[account]` (0x0C21, 8.1): the account's NAMED keys,
/// ascending by keyId, and [L] an identity's bound wallets, ascending; an
/// address account's list holds none, its account word being its wallet.
/// The record exists exactly while the account names a key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountKeys {
    pub keys: Vec<NamedKey>,
    pub wallets: Vec<[u8; 20]>,
}

impl Record for AccountKeys {
    const FAMILY: u16 = fam::ACCOUNT_KEYS;
    const FIELDS: &'static [&'static str] = &["keys", "wallets"];

    fn from_fields(f: &[Value]) -> Option<AccountKeys> {
        let mut r = Fields::new(f);
        let keys = r
            .raw()?
            .as_list()?
            .iter()
            .map(|k| {
                let mut s = Fields::new(k.as_struct()?);
                let key = NamedKey { pubkey: s.next()?, share: s.next()? };
                s.done().map(|_| key)
            })
            .collect::<Option<Vec<_>>>()?;
        let wallets = r.raw()?.as_list()?.iter().map(<[u8; 20]>::from_value).collect::<Option<_>>()?;
        r.done()?;
        Some(AccountKeys { keys, wallets })
    }

    fn to_fields(&self) -> Vec<Value> {
        vec![
            Value::List(
                self.keys.iter().map(|k| Value::Struct(vec![k.pubkey.to_value(), k.share.to_value()])).collect(),
            ),
            Value::List(self.wallets.iter().map(FieldValue::to_value).collect()),
        ]
    }
}

record! {
    /// `LapseSweep`, the singleton (0x0C22, 8.1): the lapse sweep under
    /// way, the lease time of the fix that started it and the next index.
    /// A fix that passes over a lapsed entry writes it, one that passes
    /// over none deletes it (`consensus::lapse`).
    LapseSweep = fam::LAPSE_SWEEP;
    lease_at_ms: u64 = "leaseAtMs",
    next: u32 = "next",
}

record! {
    /// `LapseBits[chunk]` (0x0C23, 8.1): the fix's marks of its lapsed
    /// entries, 32,000 list indices a record, bit b of byte b / 8 low
    /// first, trailing zero bytes left out (`consensus::lapse`).
    LapseBits = fam::LAPSE_BITS;
    bits: Vec<u8> = "bits",
}

record! {
    /// `AuthSource[account]` (0x0C24, 8.1, the draft rules
    /// lines 50241-50243 and 50282-50327): how the account last authorized
    /// from rule version 2 on, under either currency, `GRANT` or `CHAIN`,
    /// with the `refBlockNumber` and `authVersion` the item carried, 0 and
    /// 0 for a revoke, the seat's key. A kind 1 that applies writes CHAIN,
    /// a kind 2 GRANT, and rule version 2's activation GRANT for the
    /// anchor's accounts; a kind 3 writes none. No record reads open
    /// without a ValidatorAuth, else CHAIN with `refBlockNumber` 2^64 - 1
    /// and `authVersion` 0. Nothing writes it before AUTH kinds 2 and 3
    /// land.
    AuthSource = fam::AUTH_SOURCE;
    source: u8 = "source",
    ref_block_number: u64 = "refBlockNumber",
    auth_version: u64 = "authVersion",
}

record! {
    /// `FenceScan` (0x0C27, rule version 12): the fence's cursor
    /// over the candidate list. The entries at or above `next` carry their
    /// wallets' fence; those below it may not yet. Written at rule version
    /// 12's activation with the list's length, it walks down a chunk a
    /// block and goes at 0 (`entries::fence_step`). A removal leaves it,
    /// so it may stand past the list's end.
    FenceScan = fam::FENCE_SCAN;
    next: u32 = "next",
}

impl AuthSource {
    pub const GRANT: u8 = 1;
    pub const CHAIN: u8 = 2;
    /// An admitted account's block with no record (8.1 in
    /// draft B, the draft rules): a kind 1 applied under
    /// rule version 1, the holder's own chain authorization after genesis,
    /// which no grant outranks; its `authVersion` reads 0.
    pub const REF_RULE_VERSION_1: u64 = u64::MAX;

    /// `account`'s record, if it has one.
    pub fn read<V: chain_state::state::StateView + ?Sized>(
        view: &V,
        account: &chain_tx::hash::B32,
    ) -> Result<Option<AuthSource>, crate::error::ExecError> {
        let k = chain_state::keys::auth_source(account);
        if !chain_state::records::exists(view, &k)? {
            return Ok(None);
        }
        Ok(Some(super::get::<AuthSource, _>(view, &k)?))
    }

    /// `account`'s source (8.1, the draft rules lines
    /// 50303-50307; the reference's `auth_source` and `derived_source`):
    /// its record's, else open when it has no ValidatorAuth and CHAIN when
    /// it has one, a kind 1 applied under rule version 1. AUTH kind 2's
    /// check 6a reads it: an open account joins by its grant.
    pub fn source<V: chain_state::state::StateView + ?Sized>(
        view: &V,
        account: &chain_tx::hash::B32,
    ) -> Result<Source, crate::error::ExecError> {
        if let Some(r) = AuthSource::read(view, account)? {
            return match r.source {
                AuthSource::GRANT => Ok(Source::Grant),
                AuthSource::CHAIN => Ok(Source::Chain),
                _ => Err(crate::error::ExecError::Invariant("an AuthSource of no source")),
            };
        }
        if chain_state::records::exists(view, &chain_state::keys::validator_auth(account))? {
            return Ok(Source::Chain);
        }
        Ok(Source::Open)
    }

    /// An admitted account's seat key (8.1,
    /// the draft rules lines 50303-50307, step 3's order; the reference's
    /// `auth_ref`): its record's `(refBlockNumber, authVersion)`, else
    /// `(REF_RULE_VERSION_1, 0)`, 2^64 - 1 and 0. The fix reads it only for
    /// an admitted account, which has its ValidatorAuth.
    pub fn seat_ref<V: chain_state::state::StateView + ?Sized>(
        view: &V,
        account: &chain_tx::hash::B32,
    ) -> Result<(u64, u64), crate::error::ExecError> {
        Ok(AuthSource::read(view, account)?
            .map_or((AuthSource::REF_RULE_VERSION_1, 0), |r| (r.ref_block_number, r.auth_version)))
    }

    /// Writes this record for `account` when it differs from the one there,
    /// and says whether it wrote (8.1): every AUTH kind 1 and kind 2 from
    /// rule version 2 on, and rule version 2's activation for the anchor's
    /// accounts, from the start check's `GenesisSeats`.
    pub fn put_if_changed(
        &self,
        s: &mut dyn chain_state::state::StateWrite,
        account: &chain_tx::hash::B32,
    ) -> Result<bool, crate::error::ExecError> {
        if AuthSource::read(&*s, account)?.as_ref() == Some(self) {
            return Ok(false);
        }
        super::put(s, &chain_state::keys::auth_source(account), self)?;
        Ok(true)
    }
}

/// An account's AuthSource reading (8.1, `AuthSource::source`): open, with
/// no record and no ValidatorAuth; GRANT; or CHAIN, a record's or an
/// account with a ValidatorAuth and no record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Open,
    Grant,
    Chain,
}

record! {
    /// `RosterScan` (0x0C16): the scan of the candidates' weights, and the
    /// oldest Roster record kept.
    RosterScan = fam::ROSTER_SCAN;
    scan_day: u32 = "scanDay",
    next: u32 = "next",
    finished_day: u32 = "finishedDay",
    candidates: u32 = "candidates",
    oldest_roster: u32 = "oldestRoster",
}

record! {
    /// `Roster[day]` (0x0C17): the day's roster, which commits its list
    /// held beside the state (`consensus::RosterLists`): W, X, and F, the
    /// part of W held by accounts on their first roster day (8.1).
    Roster = fam::ROSTER;
    roster_root: B32 = "rosterRoot",
    top: B32 = "top",
    keys: u32 = "keys",
    accounts: u32 = "accounts",
    w: u64 = "W",
    x: u64 = "X",
    f: u64 = "F",
    flags: u8 = "flags",
}

record! {
    /// The incoming list committed at the preceding day's roster fix.
    RosterHandover = fam::ROSTER_HANDOVER;
    prior_root: B32 = "priorRoot",
    activation_slot: u64 = "activationSlot",
    day: u32 = "day",
    roster_root: B32 = "rosterRoot",
    fix_schedule: B32 = "fixSchedule",
    rule_version: u32 = "ruleVersion",
    suite: u16 = "suite",
    count: u32 = "count",
    w: u64 = "W",
    x: u64 = "X",
    f: u64 = "F",
    flags: u8 = "flags",
    members_hash: B32 = "membersHash",
    weights_hash: B32 = "weightsHash",
}

impl Roster {
    pub const CAP_INACTIVE: u8 = 1;
    pub const KEPT: u8 = 2;
}

record! {
    /// `Checkpoint[epoch]` (0x0C18): the epoch's checkpoint on this chain.
    Checkpoint = fam::CHECKPOINT;
    root: B32 = "root",
}

record! {
    /// `Participation[epoch]` (0x0C19): one bit a roster index, least
    /// significant first, `ceil(n / 8)` bytes (8.3).
    Participation = fam::PARTICIPATION;
    bits: Vec<u8> = "bits",
}

record! {
    /// `FaultDay[day]` (0x0C1B, 8.5): the day's proven equivocating
    /// weight, whether it is class S, and the bits of the keys proven, by
    /// roster index.
    FaultDay = fam::FAULT_DAY;
    weight: u64 = "weight",
    safety: u8 = "safety",
    bits: Vec<u8> = "bits",
}

record! {
    /// `FaultRaise`, the singleton (0x0C1C, 8.5): the class-S raise under
    /// way, its day and the next roster index.
    FaultRaise = fam::FAULT_RAISE;
    day: u32 = "day",
    next: u32 = "next",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    /// From rule version 12 the fence rides on the entry: one whose
    /// `fenceFlipMs` is 0 is written at schemaVersion 1, byte for byte as
    /// an earlier rule version writes it, FENCED being a `flags` bit; one
    /// with a stamp at schemaVersion 2. Both read back whole, and one that
    /// loses its stamp is version 1 again.
    #[test]
    fn a_candidate_entry_keeps_its_bytes_until_it_carries_a_stamp() {
        use chain_state::state::StateView;
        let k = chain_state::keys::candidate_at(0);
        let mut s = chain_state::State::new();
        let bytes = |s: &chain_state::State| s.get(&k).unwrap().unwrap().to_vec();
        let e = CandidateAt {
            account: [7; 32],
            weight: 8,
            keys: 2,
            flags: CandidateAt::ADDRESS,
            authorized_ms: 9,
            last_vote_ms: 10,
            excluded_until_day: 11,
            fence_flip_ms: 0,
        };
        for x in [e.clone(), CandidateAt { flags: CandidateAt::ADDRESS | CandidateAt::FENCED, ..e.clone() }] {
            crate::typed::put(&mut s, &k, &x).unwrap();
            let v1 = chain_state::records::encode_value(fam::CANDIDATE_AT, x.to_fields()).unwrap();
            assert_eq!(bytes(&s), v1, "version 1, an earlier rule version's bytes");
            assert_eq!(crate::typed::get::<CandidateAt, _>(&s, &k).unwrap(), x);
        }
        let stamped = CandidateAt { fence_flip_ms: 77, ..e.clone() };
        crate::typed::put(&mut s, &k, &stamped).unwrap();
        assert_eq!(chain_state::records::schema_version_of(&bytes(&s)), Some(2));
        assert_eq!(crate::typed::get::<CandidateAt, _>(&s, &k).unwrap(), stamped);
        assert_eq!(stamped.fence(), crate::wallet::Fence { fenced: false, flip_ms: 77 });
        crate::typed::put(&mut s, &k, &e).unwrap();
        assert_eq!(chain_state::records::schema_version_of(&bytes(&s)), Some(1), "its stamp gone: version 1");
        // A version 2 value with no stamp is not an entry.
        let zero = chain_state::records::encode_value_in(fam::CANDIDATE_AT, 2, {
            let mut f = e.to_fields();
            f.push(Value::Uint(0));
            f
        })
        .unwrap();
        chain_state::state::StateWrite::set(&mut s, &k, zero).unwrap();
        assert!(crate::typed::get::<CandidateAt, _>(&s, &k).is_err());
    }

    #[test]
    fn each_struct_is_its_familys() {
        let k = KeyAuth { account: [1; 32], pubkey: BlsKey([2; 48]), share: 3, status: 1, changed_day: 4, index: 5 };
        check(k);
        check(KeyAuthAt { key_id: [6; 32] });
        check(CandidateAt {
            account: [7; 32],
            weight: 8,
            keys: 2,
            flags: CandidateAt::ADDRESS,
            authorized_ms: 9,
            last_vote_ms: 10,
            excluded_until_day: 11,
            fence_flip_ms: 0,
        });
        check(AccountKeys {
            keys: vec![NamedKey { pubkey: BlsKey([3; 48]), share: 4 }, NamedKey { pubkey: BlsKey([5; 48]), share: 1 }],
            wallets: vec![[6; 20]],
        });
        check(LapseSweep { lease_at_ms: 12, next: 13 });
        check(LapseBits { bits: vec![1, 0, 0x80] });
        check(AuthSource { source: AuthSource::CHAIN, ref_block_number: 24_000_000, auth_version: 3 });
        check(RosterScan { scan_day: 1, next: 2, finished_day: 3, candidates: 4, oldest_roster: 5 });
        check(Roster { roster_root: [8; 32], top: [9; 32], keys: 1, accounts: 1, w: 10, x: 6, f: 3, flags: 2 });
        check(Checkpoint { root: [10; 32] });
        check(Participation { bits: vec![1, 0] });
        check(RandaoState { mix: [11; 32], last_epoch: 3, oldest_epoch: 1, genesis_mix: [12; 32] });
        check(RandaoMix { mix: [12; 32] });
        check(ValidatorAuth {
            auth_version: 1,
            auth_day: 2,
            wallet: [3; 20],
            machine_group: [4; 32],
            keys: 5,
            listed: 6,
            candidate_at: 7,
            weight: 8,
            weight_day: 9,
            authorized_ms: 10,
            last_vote_ms: 11,
        });
        check(FaultDay { weight: 1, safety: 1, bits: vec![2, 0] });
        check(FaultRaise { day: 3, next: 4 });
    }

    #[test]
    fn the_source_and_the_seat_key_read_apart() {
        // An account with no record and no ValidatorAuth reads open, and
        // its seat key is the maximum; with a ValidatorAuth and no record it
        // reads CHAIN, the same key; a written record reads as written, and
        // writing it again writes nothing.
        let mut s = chain_state::State::new();
        let a = [7u8; 32];
        assert_eq!(AuthSource::source(&s, &a).unwrap(), Source::Open);
        assert_eq!(AuthSource::seat_ref(&s, &a).unwrap(), (u64::MAX, 0));
        let va = ValidatorAuth { auth_version: 1, authorized_ms: 5, ..ValidatorAuth::default() };
        super::super::put(&mut s, &chain_state::keys::validator_auth(&a), &va).unwrap();
        assert_eq!(AuthSource::source(&s, &a).unwrap(), Source::Chain);
        assert_eq!(AuthSource::seat_ref(&s, &a).unwrap(), (AuthSource::REF_RULE_VERSION_1, 0));
        let grant = AuthSource { source: AuthSource::GRANT, ref_block_number: 24_000_000, auth_version: 3 };
        assert!(grant.put_if_changed(&mut s, &a).unwrap());
        assert!(!grant.put_if_changed(&mut s, &a).unwrap(), "the same record again");
        assert_eq!(
            (AuthSource::source(&s, &a).unwrap(), AuthSource::seat_ref(&s, &a).unwrap()),
            (Source::Grant, (24_000_000, 3))
        );
        let chain = AuthSource { source: AuthSource::CHAIN, ref_block_number: 0, auth_version: 0 };
        assert!(chain.put_if_changed(&mut s, &a).unwrap());
        assert_eq!(
            (AuthSource::source(&s, &a).unwrap(), AuthSource::seat_ref(&s, &a).unwrap()),
            (Source::Chain, (0, 0))
        );
        let b = [8u8; 32];
        let open = AuthSource { source: AuthSource::GRANT, ref_block_number: 1, auth_version: 1 };
        assert!(open.put_if_changed(&mut s, &b).unwrap(), "a record with no ValidatorAuth reads as written");
        assert_eq!(AuthSource::source(&s, &b).unwrap(), Source::Grant);
    }
}
