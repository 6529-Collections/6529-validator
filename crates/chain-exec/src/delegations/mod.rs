//! NFTDelegation's records on the chain (P61 1.14, rule version 6).
//!
//! A record is NFTDelegation's (delegator, collection, delegate, use case,
//! all tokens or one token), with its expiry, under a holder: a wallet
//! (scope 2, ADDRESS, as NFTDelegation's delegator; principal zero signs
//! it) or an identity (scope 1, IDENTITY; it covers every wallet bound to
//! the identity). Each record has two index records, by delegate and by
//! collection, written and deleted with it, so a node answers "whose
//! delegate is d", "who delegated in collection c" and "what did h
//! delegate" from ranges of keys (`query`). Consensus reads none of them
//! by range.
//!
//! - An expired record is kept: it reads as expired from the second its
//!   expiry names (`Delegation::expired_at`), and only DELEGATION_REVOKE
//!   deletes it, as NFTDelegation keeps its records. Expiry 0 means no
//!   expiry, as 6529.io reads it (the identity lead's ruling of 22 Nov),
//!   for an imported record and a SET alike.
//! - The import (unit C) writes every live NFTDelegation record of use
//!   cases 1 to 998 as of B_T as a wallet's record, source IMPORTED, with
//!   the Ethereum block and log index it came from (`imported`,
//!   `write_new`).
//! - DELEGATION_SET writes or replaces a record, source SET
//!   (`handlers::delegation`); DELEGATION_REVOKE deletes one.

use chain_state::keys::{self, family};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::Admitted;
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::ops::{DelegationRevoke, DelegationSet, Op, SCOPE_ADDRESS};
use chain_tx::rules::Rules;

use crate::error::{ExecError, Fail};
use crate::typed::{self, Delegation};

pub mod query;

pub use chain_state::keys::DelegationKey;
pub use chain_tx::ops::{use_case, ALL_COLLECTIONS};

/// The use cases whose records move value, MONEY's under identity policies
/// (chain-tx's `Admitted::policy_class`): every use, minting, airdrops and
/// the primary address.
pub const MONEY_USE_CASES: [u16; 4] = [use_case::ALL, use_case::MINTING, use_case::AIRDROPS, use_case::PRIMARY_ADDRESS];

/// Rule version 10's refusal (the safety audit's E29) of `op` signed by
/// wallet `w` for `principal`: a principal-zero DELEGATION_SET of a MONEY
/// use case by a wallet bound to an identity whose AccountPolicy exists (a
/// policy in force, or one pending in its record) is 0x0212, naming header
/// field 2, the principal (P28 7.1's numbering). Such a record would count in the identity's
/// answer (1.14's readers), but the identity's MONEY rule governs it only
/// at principal p, where the wallet sets it for the identity. `None` under
/// an earlier rule version (`Rules::bound_delegations_governed`), at
/// principal p, for any other operation, and for an unbound wallet or an
/// identity with no policy. DELEGATION_REVOKE stays open: a revoke only
/// narrows. A wallet's record set before p's policy, or before the wallet
/// joined p, stays in state: consensus never removes it, and the API's
/// reader rule (chain-api's `reads::identity_answer_holders`) leaves it out
/// of p's answers while p has a policy, so this refusal relies on that rule
/// staying. A wallet with its own rules (an AccountPolicy at its address)
/// is refused here too, before its rules judge it. Reads `AddressBinding[w]`, and for a bound `w` whether
/// `AccountPolicy[p]` exists: within DELEGATION_SET's opWork, whose
/// envelope is the worst of who may sign it, a wallet of p
/// (`work::V6Signer::Wallet`), which counts the signer's AddressBinding
/// present and p's AccountPolicy absent.
pub fn bound_set_refusal<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    principal: &B32,
    op: &Op,
    w: &[u8; 20],
) -> Result<Option<Reject>, ExecError> {
    if !rules.bound_delegations_governed() || *principal != ZERO32 {
        return Ok(None);
    }
    let Op::DelegationSet(o) = op else { return Ok(None) };
    if !MONEY_USE_CASES.contains(&o.use_case) {
        return Ok(None);
    }
    let Some(p) = crate::policy::bound_to(view, w)? else { return Ok(None) };
    let governed = records::exists(view, &keys::account_policy(&p))?;
    Ok(governed.then_some(Reject::header(codes::SIGNER_THRESHOLD, 2)))
}

/// Step 9's `bound_set_refusal` for a wallet's transaction, admission and
/// execution alike: signer resolution's first check, after the import,
/// waves and pTDH gates and before any handler check.
pub fn bound_set_gate<V: StateView + ?Sized>(view: &V, rules: &Rules, a: &Admitted) -> Result<(), Fail> {
    let Some(w) = a.wallet_address() else { return Ok(()) };
    match bound_set_refusal(view, rules, &a.tx.header.principal, &a.op, &w)? {
        Some(r) => Err(Fail::Rule(r)),
        None => Ok(()),
    }
}

/// The key of a wallet's record (scope 2): holder its address word.
pub fn wallet_key(
    wallet: &[u8; 20],
    collection: [u8; 20],
    delegate: [u8; 20],
    use_case: u16,
    all_tokens: u8,
    token_id: B32,
) -> DelegationKey {
    DelegationKey {
        scope: SCOPE_ADDRESS,
        holder: address_word(wallet),
        collection,
        delegate,
        use_case,
        all_tokens,
        token_id,
    }
}

/// The record a DELEGATION_SET writes for `scope` and `holder`.
pub fn set_key(scope: u8, holder: B32, o: &DelegationSet) -> DelegationKey {
    DelegationKey {
        scope,
        holder,
        collection: o.collection,
        delegate: o.delegate,
        use_case: o.use_case,
        all_tokens: o.all_tokens,
        token_id: o.token_id,
    }
}

/// The record a DELEGATION_REVOKE names.
pub fn revoke_key(o: &DelegationRevoke) -> DelegationKey {
    DelegationKey {
        scope: o.scope,
        holder: o.holder,
        collection: o.collection,
        delegate: o.delegate,
        use_case: o.use_case,
        all_tokens: o.all_tokens,
        token_id: o.token_id,
    }
}

/// The key fields of a stateKey of any of the three delegation families,
/// whichever order it holds them in; `None` for a key of another family or
/// of another length.
pub fn parse_key(k: &[u8]) -> Option<DelegationKey> {
    let fam = keys::family_of(k)?;
    let mut r = Fixed(k.get(2..)?);
    let (scope, holder, collection, delegate) = match fam {
        family::DELEGATION => (r.u8()?, r.b32()?, r.addr()?, r.addr()?),
        family::DELEGATION_BY_DELEGATE => {
            let (delegate, scope, holder, collection) = (r.addr()?, r.u8()?, r.b32()?, r.addr()?);
            (scope, holder, collection, delegate)
        }
        family::DELEGATION_BY_COLLECTION => {
            let (collection, scope, holder, delegate) = (r.addr()?, r.u8()?, r.b32()?, r.addr()?);
            (scope, holder, collection, delegate)
        }
        _ => return None,
    };
    let k = DelegationKey {
        scope,
        holder,
        collection,
        delegate,
        use_case: r.u16()?,
        all_tokens: r.u8()?,
        token_id: r.b32()?,
    };
    r.0.is_empty().then_some(k)
}

/// Reads a key's fixed-width fields in order.
struct Fixed<'a>(&'a [u8]);

impl Fixed<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_at_checked(N)?;
        self.0 = rest;
        head.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take::<1>()?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take::<2>()?))
    }
    fn addr(&mut self) -> Option<[u8; 20]> {
        self.take::<20>()
    }
    fn b32(&mut self) -> Option<B32> {
        self.take::<32>()
    }
}

/// The wallet of a scope-2 (ADDRESS) record; `None` for scope 1, or a
/// holder that is no address word.
pub fn holder_wallet(k: &DelegationKey) -> Option<[u8; 20]> {
    (k.scope == SCOPE_ADDRESS).then(|| word_address(&k.holder)).flatten()
}

impl Delegation {
    /// Whether the record reads as expired at block time `time_ms`: its
    /// expiry, Unix seconds, at or before the block's time in seconds
    /// (P61 1.14); an expiry of 0 never expires (6529.io's meaning, the
    /// identity lead's ruling of 22 Nov). An expired record stays until
    /// revoked.
    pub fn expired_at(&self, time_ms: u64) -> bool {
        self.expiry != NO_EXPIRY && self.expiry <= time_ms / 1_000
    }
}

/// The expiry that never expires: 0, as 6529.io reads NFTDelegation's
/// (the identity lead's ruling of 22 Nov).
pub const NO_EXPIRY: u64 = 0;

/// One record of the Identities v1 file's delegations, as NFTDelegation
/// held it at B_T (P61 4.7's DelegationEntry): what the import's unit C
/// writes, as a wallet's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportedDelegation {
    pub delegator: [u8; 20],
    pub collection: [u8; 20],
    pub delegate: [u8; 20],
    pub use_case: u16,
    /// NFTDelegation's expiry, Unix seconds, clamped to 2^64 - 1; 0 for
    /// none (`NO_EXPIRY`).
    pub expiry: u64,
    pub all_tokens: u8,
    pub token_id: B32,
    /// The registration's Ethereum block and log index.
    pub eth_block: u64,
    pub log_index: u32,
}

/// The record unit C writes for `e` in the block at `height` (P61 1.14,
/// INTERFACES 7.3): `Delegation[(2 ADDRESS, the delegator's word,
/// collection, delegate, useCase, allTokens, tokenId)] = (expiry, 1
/// IMPORTED, height, ethBlock, logIndex, the delegator)`.
pub fn imported(e: &ImportedDelegation, height: u64) -> (DelegationKey, Delegation) {
    let k = wallet_key(&e.delegator, e.collection, e.delegate, e.use_case, e.all_tokens, e.token_id);
    let d = Delegation {
        expiry: e.expiry,
        source: Delegation::IMPORTED,
        set_height: height,
        eth_block: e.eth_block,
        log_index: e.log_index,
        set_by: e.delegator,
    };
    (k, d)
}

/// The record at `k`, or `None` when there is none.
pub fn get<V: StateView + ?Sized>(view: &V, k: &DelegationKey) -> Result<Option<Delegation>, ExecError> {
    let key = k.record();
    if !records::exists(view, &key)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<Delegation, _>(view, &key)?))
}

/// A stored record's source is IMPORTED or SET, so no record is all zero
/// and `typed::put` never deletes one in its place.
fn check_source(d: &Delegation) -> Result<(), ExecError> {
    if !matches!(d.source, Delegation::IMPORTED | Delegation::SET) {
        return Err(ExecError::Invariant("a delegation with no source"));
    }
    Ok(())
}

/// DELEGATION_SET's write: the record at `k`, replacing one with the same
/// key, whose index records stay; a new record writes its two index
/// records. Returns whether the record is new.
pub fn put(s: &mut dyn StateWrite, k: &DelegationKey, d: &Delegation) -> Result<bool, ExecError> {
    check_source(d)?;
    let key = k.record();
    let new = !records::exists(&*s, &key)?;
    typed::put(s, &key, d)?;
    if new {
        records::write(s, &k.by_delegate(), vec![])?;
        records::write(s, &k.by_collection(), vec![])?;
    }
    Ok(new)
}

/// The import's write (unit C): the record and its two index records,
/// reading nothing, since the gate guarantees the keys are absent
/// (INTERFACES 7.3).
pub fn write_new(s: &mut dyn StateWrite, k: &DelegationKey, d: &Delegation) -> Result<(), ExecError> {
    check_source(d)?;
    typed::put(s, &k.record(), d)?;
    records::write(s, &k.by_delegate(), vec![])?;
    records::write(s, &k.by_collection(), vec![])?;
    Ok(())
}

/// DELEGATION_REVOKE's write: deletes the record and its two index
/// records.
pub fn remove(s: &mut dyn StateWrite, k: &DelegationKey) -> Result<(), ExecError> {
    records::remove(s, &k.record())?;
    records::remove(s, &k.by_delegate())?;
    records::remove(s, &k.by_collection())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;
    use chain_tx::ops::SCOPE_IDENTITY;

    fn key(scope: u8, holder: B32, delegate: u8, use_case: u16) -> DelegationKey {
        DelegationKey {
            scope,
            holder,
            collection: ALL_COLLECTIONS,
            delegate: [delegate; 20],
            use_case,
            all_tokens: 1,
            token_id: [0; 32],
        }
    }

    fn set_record(h: u64) -> Delegation {
        Delegation {
            expiry: 2_000_000_000,
            source: Delegation::SET,
            set_height: h,
            set_by: [1; 20],
            ..Default::default()
        }
    }

    #[test]
    fn a_key_reads_back_from_each_family() {
        let k = DelegationKey {
            scope: SCOPE_ADDRESS,
            holder: address_word(&[0x11; 20]),
            collection: [0x22; 20],
            delegate: [0x33; 20],
            use_case: 998,
            all_tokens: 0,
            token_id: [0x44; 32],
        };
        for sk in [k.record(), k.by_delegate(), k.by_collection()] {
            assert_eq!(sk.len(), 110);
            assert_eq!(parse_key(&sk), Some(k));
            // Each family's key decodes under its schema, field for field.
            let (fam, fields) = records::decode_key(&sk).unwrap();
            assert_eq!(fields.len(), 7, "0x{fam:04X}");
        }
        assert_eq!(holder_wallet(&k), Some([0x11; 20]));
        assert_eq!(holder_wallet(&DelegationKey { scope: SCOPE_IDENTITY, ..k }), None);
        assert_eq!(holder_wallet(&DelegationKey { holder: [0xff; 32], ..k }), None, "no address word");
        assert_eq!(parse_key(&k.record()[..109]), None, "a byte short");
        let mut long = k.record();
        long.push(0);
        assert_eq!(parse_key(&long), None, "a byte over");
        assert_eq!(parse_key(&keys::principal(&[1; 32])), None, "another family");
    }

    #[test]
    fn expiry_is_in_seconds_and_inclusive() {
        let d = Delegation { expiry: 1_800_000_000, source: Delegation::SET, ..Delegation::default() };
        assert!(!d.expired_at(1_799_999_999_999));
        assert!(d.expired_at(1_800_000_000_000), "at the expiry second");
        assert!(d.expired_at(1_800_000_000_999));
        let never = Delegation { expiry: u64::MAX, ..d };
        assert!(!never.expired_at(u64::MAX));
        // Expiry 0: no expiry, at any time.
        let none = Delegation { expiry: NO_EXPIRY, ..d };
        for t in [0, 1_000, 1_800_000_000_000, u64::MAX] {
            assert!(!none.expired_at(t), "{t}");
        }
        assert!(Delegation { expiry: 1, ..d }.expired_at(1_000), "1 is a time, the first second");
        assert!(!Delegation { expiry: 1, ..d }.expired_at(999));
    }

    #[test]
    fn a_new_record_writes_its_indexes_and_a_replacement_keeps_them() {
        let mut s = State::new();
        let k = key(SCOPE_IDENTITY, [7; 32], 9, 2);
        assert_eq!(put(&mut s, &k, &set_record(5)), Ok(true));
        for sk in [k.record(), k.by_delegate(), k.by_collection()] {
            assert_eq!(records::exists(&s, &sk), Ok(true));
        }
        assert_eq!(get(&s, &k), Ok(Some(set_record(5))));
        let before = s.len();
        assert_eq!(put(&mut s, &k, &set_record(6)), Ok(false));
        assert_eq!(s.len(), before, "a replacement adds no record");
        assert_eq!(get(&s, &k), Ok(Some(set_record(6))));
        remove(&mut s, &k).unwrap();
        for sk in [k.record(), k.by_delegate(), k.by_collection()] {
            assert_eq!(records::exists(&s, &sk), Ok(false));
        }
        assert_eq!(get(&s, &k), Ok(None));
        assert_eq!(s.len(), State::new().len(), "nothing left behind");
    }

    #[test]
    fn a_record_without_a_source_is_never_written() {
        let mut s = State::new();
        let k = key(SCOPE_IDENTITY, [7; 32], 9, 2);
        let none = Delegation { source: 0, ..set_record(1) };
        assert!(matches!(put(&mut s, &k, &none), Err(ExecError::Invariant(_))));
        assert!(matches!(write_new(&mut s, &k, &none), Err(ExecError::Invariant(_))));
        assert_eq!(records::exists(&s, &k.record()), Ok(false));
    }

    #[test]
    fn an_imported_record_is_its_wallets() {
        let e = ImportedDelegation {
            delegator: [0x0a; 20],
            collection: [0x0c; 20],
            delegate: [0x0d; 20],
            use_case: 997,
            expiry: 1_700_000_000,
            all_tokens: 0,
            token_id: [0x0e; 32],
            eth_block: 18_000_000,
            log_index: 41,
        };
        let (k, d) = imported(&e, 77);
        assert_eq!((k.scope, holder_wallet(&k)), (SCOPE_ADDRESS, Some([0x0a; 20])));
        assert_eq!(
            (k.collection, k.delegate, k.use_case, k.all_tokens, k.token_id),
            (e.collection, e.delegate, 997, 0, e.token_id)
        );
        assert_eq!(
            d,
            Delegation {
                expiry: 1_700_000_000,
                source: Delegation::IMPORTED,
                set_height: 77,
                eth_block: 18_000_000,
                log_index: 41,
                set_by: [0x0a; 20]
            }
        );
        let mut s = State::new();
        write_new(&mut s, &k, &d).unwrap();
        assert_eq!(get(&s, &k), Ok(Some(d)));
        assert_eq!(records::exists(&s, &k.by_delegate()), Ok(true));
        assert_eq!(records::exists(&s, &k.by_collection()), Ok(true));
    }
}
