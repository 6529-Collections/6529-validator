//! AUTH (CHAIN-SPEC 8.1): the one authorization's
//! checks, in order, and what an applied authorization writes.
//!
//! The checks; the first five read no state, the rest read the state at
//! the item's place, after the AUTH items before it. A failure makes the
//! block invalid.
//! 1. `machineGroup` is zero (0x010D, field 6);
//! 2. at most `maxValidatorKeysPerAccount` keys, each `share` 1 to 10,000,
//!    each `pubkey` a BLS public key (1.2), none twice (0x2C11 AUTH_KEYS,
//!    field 7 and the key);
//! 3. a `limitedKey` only with a principal (0x010D, field 8), within 1.3's
//!    grant rules, its start the block's time when `notBefore` is 0 (1.3's
//!    codes, field 8 and the grant's field);
//! 4. the wallet's signature over the EIP-712 digest recovers to `wallet`
//!    under keyType 1's rules (0x0202, 0x0201, field 9), the digest in the
//!    "6529 Validator" domain salted with the verified registry domain;
//! 5. each `pop` verifies over its `popDigest` under the PoP DST (0x2C12
//!    AUTH_POP, field 7 and the key);
//! 6. the account: with `principal` zero, a wallet with no AddressBinding
//!    unless `keys` is empty; otherwise `wallet` bound to `principal`, a
//!    PERSON, ACTIVE (0x2C13 AUTH_ACCOUNT, field 2; 0x2109 HELD, 0x210C
//!    MERGING or MERGED);
//! 7. `authVersion` above the account's ValidatorAuth `authVersion`, 0
//!    when it has none (0x2C14 AUTH_VERSION, field 3); then `keys` empty
//!    only when that ValidatorAuth names a key, `keys` above 0, which an
//!    empty list revokes (0x2C11 AUTH_KEYS, field 7);
//! 8. when `keys` is not empty or `limitedKey` is present, no
//!    authorization of the account applied earlier the same day (0x2C15
//!    AUTH_DAY, field 3);
//! 9. the account's weight on `Meta.tdhCycleCurrent` above 0 when `keys`
//!    is not empty or `limitedKey` is present (0x2C16 AUTH_NO_TDH, field
//!    2), every weight 0 before the first TDH day applies
//!    (`weight_in_force`);
//! 10. no key barred (0x2C1A), and each key another account holds may come
//!     here: a NAMED key only from an address account bound to this
//!     account (0x2C17 KEY_NAMED), a DROPPED one from two days after its
//!     drop (0x2C18 KEY_CHANGED), field 7 and the key;
//! 11. for a `limitedKey`: its grant id not in AuthGrantSeen (0x2C19
//!     AUTH_GRANT_SEEN, field 8), then CAPABILITY_GRANT's handler checks
//!     (5.5).
//!
//! Rule version 2's join rules (8.1, while the rule
//! version in force is 2 or more and the currency $fake6529,
//! `Rules::grant_join_open`) add AUTH kind 2, a daily grant as an
//! authorization, and kind 3, a rejoin by the account's own NAMED key
//! (`apply_items`); a kind 2 for an account whose source is CHAIN fails
//! 0x2C1C (check 6a). Outside them kinds 2 and 3 fail 0x2C10 AUTH_KIND.
//! AuthSource, `(source, refBlockNumber, authVersion)`, is written from
//! rule version 2 on under either currency (`Rules::auth_source_on`):
//! every kind 1 that applies writes CHAIN and every kind 2 GRANT, each
//! with the Ethereum block and authVersion it names, 0 and 0 for a
//! revoke, which the fix's seat order reads. From rule version 2 on check
//! 7 also bounds an item's block (`REF_BLOCK_MARGIN`).
//!
//! From rule version 19 (P61 "A contract wallet's delegate: rule version
//! 19", proposed) a wallet's delegate names the wallet's validator keys:
//! AUTH kind 5, a kind 1 that the delegate signed in a form of its own,
//! and kind 6, a kind 2 that it signed, under the join rules too. Each
//! takes its earlier kind's checks but for the signer, decided at rule
//! version 18's place (`delegate_signer`), and step 1 writes the
//! delegate's Receivable, not the wallet's. Check 7 then gives kinds 1,
//! 2, 5 and 6 a top: an `authVersion` at most 2^32 above the account's
//! (0x2C2A AUTH_VERSION_FAR, `check_auth_version_under`).
//!
//! A refused block's writes, those of the AUTH items before the refused
//! one among them, are the frame's to discard, as for any invalid block.
//!
//! Checks 4 and 5 use the registry domain for the network family
//! configured by the release. On the main network this is the main
//! domain. At startup `verify_genesis_grants` checks the genesis files
//! against their pin (section 8.1). It is the only way for callers
//! outside this module to obtain a `VerifiedRegistryDomain`,
//! which every entry point that checks a signature takes, so no block
//! reads a domain from anywhere else. rc.16 salted a chain authorization
//! with the main network's domain on every network (rc.17's item 11).
//!
//! A node's pool judges a held item outside any block, cheapest first:
//! `check_account`, checks 6 to 10 alone, then `check_signatures_memo`,
//! checks 1 to 5 with checks 4 and 5's answers kept in a `SigMemo`. A
//! block's AUTH (`apply`) uses neither: it recovers and verifies every
//! signature and proof itself.

use std::collections::BTreeMap;

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{
    check_auth_version_under, daily_pop_digest, pop_digest, rejoin_digest, validator_key_id, AuthItem, Authorization,
    Rejoin, RosterFile, ROSTER_AUTHORIZATIONS, ROSTER_GRANTS,
};
use chain_tx::hash::{address_word, Abi, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::Op;
use chain_tx::sig::SigError;

use super::entries;
use super::roster;
use super::{Counted, Cx8, Refused};
use crate::error::{ExecError, Fail};
use crate::params::Env;
use crate::typed::{
    self, AccountKeys, AuthSource, KeyAuth, KeyAuthAt, Meta, NamedKey, Principal, Source, TdhDay, ValidatorAuth,
};

fn gap() -> ExecError {
    ExecError::Invariant("a slot past the rule schedule")
}

/// What an applied authorization did (8.1): its account and the weight it
/// wrote; the keys it moved from another account, `(keyId, from)`; those
/// it names, ascending; those it dropped and deleted; the address whose
/// Receivable it wrote, the wallet's or, for a kind 5 or a kind 6, its
/// delegate's key's; and the limited key's grant id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Applied {
    pub account: B32,
    pub weight: u64,
    pub moved: Vec<(B32, B32)>,
    pub named: Vec<B32>,
    pub dropped: Vec<B32>,
    pub deleted: Vec<B32>,
    pub receivable: Option<[u8; 20]>,
    pub grant_id: Option<B32>,
    /// From rule version 2 on (8.1), the AuthSource source a kind 1 or a
    /// kind 2 holds after it, CHAIN or GRANT, the record read first and
    /// written when it differs. None before, and for a kind 3, which
    /// writes none.
    pub source: Option<u8>,
    /// The item's state work (8.1), consensus work outside every RU budget.
    pub work: Work,
}

/// AUTH's state work for an item (8.1): the records it read and the
/// records it wrote, new, changed or deleted, each once, the grant
/// handler's included; the wallets check 9's cap read in the TDH day's
/// list; and the RU: 500 a read, 6,400 a write, 1,000 a cap wallet and
/// CAPABILITY_GRANT's opWork, 18,200, for a limited key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Work {
    pub reads: u64,
    pub writes: u64,
    pub cap_wallets: u64,
    pub ru: u64,
}

/// The state an item runs on, counting for its work every record it reads
/// and the value each record it writes had before, so a write that leaves
/// a record as it was counts nothing.
struct Metered<'s> {
    s: &'s mut dyn StateWrite,
    read: std::cell::RefCell<std::collections::BTreeSet<Vec<u8>>>,
    before: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl Metered<'_> {
    fn first_write(&mut self, key: &[u8]) -> Result<(), chain_state::StateError> {
        if !self.before.contains_key(key) {
            let was = self.s.get(key)?;
            self.before.insert(key.to_vec(), was);
        }
        Ok(())
    }

    fn writes(&self) -> Result<u64, ExecError> {
        let mut n = 0;
        // A renewal's LapseBits writes are the block's, outside RU (8.1).
        for (k, was) in self.before.iter().filter(|(k, _)| !super::lapse::is_renewal_record(k)) {
            if self.s.get(k).map_err(|e| ExecError::State(e.into()))? != *was {
                n += 1;
            }
        }
        Ok(n)
    }
}

impl StateView for Metered<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, chain_state::StateError> {
        self.read.borrow_mut().insert(key.to_vec());
        self.s.get(key)
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<chain_state::Entries, chain_state::StateError> {
        let out = self.s.range_counted(prefix, count)?;
        self.read.borrow_mut().extend(out.iter().map(|(k, _)| k.clone()));
        Ok(out)
    }
}

impl StateWrite for Metered<'_> {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), chain_state::StateError> {
        self.first_write(key)?;
        self.s.set(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), chain_state::StateError> {
        self.first_write(key)?;
        self.s.delete(key)
    }
}

/// The state CAPABILITY_GRANT's handler writes through when an
/// authorization enrolls a limited key: the handler is metered as 5.4
/// meters one, whose state bytes read each record it writes, so each of
/// the grant's records is a record the item reads (8.1's work, "the
/// grant's records"; vector `authWork`'s limited keys).
struct ReadsWrites<'s> {
    s: &'s mut dyn StateWrite,
}

impl StateView for ReadsWrites<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, chain_state::StateError> {
        self.s.get(key)
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<chain_state::Entries, chain_state::StateError> {
        self.s.range_counted(prefix, count)
    }
}

impl StateWrite for ReadsWrites<'_> {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), chain_state::StateError> {
        self.s.get(key)?;
        self.s.set(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), chain_state::StateError> {
        self.s.get(key)?;
        self.s.delete(key)
    }
}

/// Whose digests an authorization's wallet signature and its keys' proofs
/// were made over (checks 4 and 5, 8.1), each under the verified registry
/// domain (`VerifiedRegistryDomain`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signed {
    /// The chain's own: the ValidatorAuthorization digest with this
    /// chain's NETWORK_ID, each proof over `pop_digest`. Every AUTH kind 1,
    /// and a genesis account of the authorization form (RosterFile v1).
    Chain,
    /// A daily grant (8.1): the ValidatorGrant's digest (P53 §5.2) and each
    /// proof over P53 §5.1's `popDigest`, as daily validators signed them.
    /// A genesis account of the grant form (RosterFile v2).
    DailyGrant,
}

/// Which AUTH kind an authorization-shaped item is (8.1): kind 1, the
/// chain's own authorization, or kind 2, a daily grant under the join
/// rules, read as an authorization of principal and machine group zero
/// with no limited key (`GrantAuthorization::authorization`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Authorization,
    Grant,
}

/// Whose form an item's `walletSignature` was made over (P61 "A contract
/// wallet's delegate: rule version 19", "A delegate's validator
/// authorization", proposed): the wallet's own, a kind 1's or a kind 2's
/// and every genesis account's; or its delegate's under the item's
/// `delegateSeq`, `ValidatorAuthorizationByDelegate` in a kind 5 and
/// `ValidatorGrantByDelegate` in a kind 6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum By {
    Wallet,
    Delegate(u64),
}

/// Who check 4 found signed: the wallet, or for a kind 5 or a kind 6 the
/// address `key` the delegate's form recovered to, with the item's `seq`,
/// which the signer's tests compare with the wallet's record
/// (`delegate_signer`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignedBy {
    Wallet,
    Delegate { key: [u8; 20], seq: u64 },
}

impl SignedBy {
    /// The address the signature proves, whose Receivable write step 1
    /// writes: the wallet's, or the delegate's key and never the wallet.
    fn prover(self, wallet: &[u8; 20]) -> [u8; 20] {
        match self {
            SignedBy::Wallet => *wallet,
            SignedBy::Delegate { key, .. } => key,
        }
    }
}

/// Check 7's bound from rule version 2 on (8.1,
/// the draft rules): an item's `refBlockNumber` at most
/// the newest applied TDH day's cutoff block plus two days of Ethereum's
/// 12-second blocks.
pub const REF_BLOCK_MARGIN: u64 = 14_400;

/// Whether an authorization seats something: it names keys or a limited
/// key. One that names neither is a revoke, which check 7's bound passes
/// and whose AuthSource stores block 0 and authVersion 0 (8.1).
fn seats_something(it: &Authorization) -> bool {
    !it.keys.is_empty() || it.limited().is_some()
}

/// Whether check 7's bound reads the TDH day's header for `it` (8.1): from
/// rule version 2 on, under either currency, for an item that seats
/// something, once a TDH day has applied (`Meta.tdhCycleCurrent` above 0).
fn reads_ref_bound(a: &At, it: &Authorization) -> bool {
    a.rules.auth_source_on() && seats_something(it) && a.tdh_day != 0
}

/// Check 9's weight, a kind 1's or a kind 2's, and kind 3's (8.1 at
/// the draft rules line 48953 and lines 50385-50387):
/// the account's weight on the TDH day in force, `Meta.tdhCycleCurrent`,
/// and 0 before the first TDH day applies (`tdhCycleCurrent` 0), when
/// there is no such day, whatever lists a node holds. It is the
/// reference's `weight_in_force`. `weight::account_weight` already reads
/// no day before the first, and leaves exist on a chain only once a TDH
/// day has applied (lines 56319-56326), so no reachable state
/// changes: the gate states the rule where check 9 reads the weight. A
/// revoke's weight, which check 9 computes for every authorization and
/// the item writes, is 0 there too, and the item's reads are the same
/// (grant_join's `a_revoke_before_the_first_tdh_day_weighs_0` and
/// `a_rejoin_before_the_first_tdh_day_has_no_weight`).
fn weight_in_force<V: StateView + ?Sized>(view: &V, env: &Env<'_>, a: &At, account: &B32) -> Result<u64, ExecError> {
    if a.tdh_day == 0 {
        return Ok(0);
    }
    super::weight::account_weight(view, env.tdh, account)
}

/// What the anchor gives a genesis account in place of a block's (8.1,
/// 4.7): the file's weight for check 9's, its `tdhDay` as `weightDay`,
/// T0 as `authorizedMs`, and the form it was signed in.
#[derive(Clone, Copy, Debug)]
struct Genesis {
    weight: u64,
    tdh_day: u32,
    t0: u64,
    signed: Signed,
}

/// `one` under 8.1's work.
#[allow(clippy::too_many_arguments)]
fn metered(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    env: &Env<'_>,
    domain: &VerifiedRegistryDomain,
    it: &Authorization,
    kind: Kind,
    by: By,
    anchor: Option<Genesis>,
    renewals: &mut super::lapse::Renewals,
) -> Result<Result<Applied, Reject>, ExecError> {
    let limited = it.limited().is_some();
    // Check 7's bound reads the TdhDay header, which the cap's own reads of
    // the TDH day leave out of the count: its read is the item's (8.1, its
    // row's 14,300 holds it).
    let bound = u64::from(reads_ref_bound(&at(&*s, cx)?, it));
    let mut got = meter(s, cx, anchor.is_none(), limited, |m| one(m, cx, env, domain, it, kind, by, anchor, renewals))?;
    if let Ok(out) = got.as_mut() {
        if bound > 0 {
            let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
            out.work.reads += bound;
            let w = out.work;
            out.work.ru = chain_tx::work::auth_work_in(w.reads, w.writes, w.cap_wallets, limited, rules);
        }
    }
    Ok(got)
}

/// An item under 8.1's work: `run` on the state as `Metered` counts it,
/// then its reads, writes, the wallets check 9's cap reads (`cap`, none
/// at the anchor) and their RU at the rule set's prices.
fn meter(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    cap: bool,
    limited: bool,
    run: impl FnOnce(&mut dyn StateWrite) -> Result<Result<Applied, Reject>, ExecError>,
) -> Result<Result<Applied, Reject>, ExecError> {
    let mut m = Metered { s, read: Default::default(), before: BTreeMap::new() };
    let mut out = match run(&mut m)? {
        Ok(a) => a,
        Err(r) => return Ok(Err(r)),
    };
    // The cap reads the TDH day's list through `TdhDay`'s roots: that read
    // is the list's, which the 1,000 a cap wallet prices (8.1).
    let tdh_day = keys::family::TDH_DAY.to_be_bytes();
    // A renewal's LapseSweep and LapseBits reads are block state work, the
    // block's `renewals` (8.1's renewal rule and
    // 8.3), never the item's: its row stays 7 reads and 5 writes.
    let reads =
        m.read.borrow().iter().filter(|k| k[..2] != tdh_day && !super::lapse::is_renewal_record(k)).count() as u64;
    let writes = m.writes()?;
    let cap_wallets = if cap { roster::wallets(&*m.s, &out.account)?.len() as u64 } else { 0 };
    // At the rule set's prices (5.4): rule set L's 9 November table, else
    // rule version 1's.
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
    let ru = chain_tx::work::auth_work_in(reads, writes, cap_wallets, limited, rules);
    out.work = Work { reads, writes, cap_wallets, ru };
    Ok(Ok(out))
}

/// The block's day and time, `Meta.tdhCycleCurrent`, and the rule values
/// at the block's slot.
struct At {
    day: u32,
    now: u64,
    tdh_day: u32,
    rules: chain_tx::rules::Rules,
}

fn at<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>) -> Result<At, ExecError> {
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?.clone();
    let now = cx.sched.slot_start_ms(cx.slot).ok_or_else(gap)?;
    let day = u32::try_from(cx.sched.cycle_day(cx.slot).ok_or_else(gap)?).map_err(|_| gap())?;
    let tdh_day = typed::get::<Meta, _>(view, &keys::meta())?.tdh_cycle_current;
    Ok(At { day, now, tdh_day, rules })
}

/// Checks 1 to 5, which read no state: the digest the wallet signed, the
/// chain's or, for a grant-form genesis account, the daily grant's, under
/// `domain`. The block path: every recovery and proof computed
/// (`checks_1_to_5` with no memo).
fn stateless(
    cx: &Cx8<'_>,
    a: &At,
    domain: &VerifiedRegistryDomain,
    it: &Authorization,
    signed: Signed,
    by: By,
) -> Result<(B32, SignedBy), Reject> {
    checks_1_to_5(cx, a, domain, it, signed, by, None)
}

/// Checks 1 to 5. With no memo, check 4 is `chain_tx::sig::recover_secp256k1`
/// and check 5 the BLS's `verify_pop`, as a block's checks are; with a
/// memo, each answer it keeps is used and each it lacks is computed and
/// kept (`recover_kept`, `pop_kept`). The digest the wallet's form or its
/// delegate's gives (`By`), and who signed it. For a kind 5 or a kind 6,
/// check 4 is kind 1's over the delegate's form: keyType 1's rules give an
/// address, or fail as they do, 0x0202 or 0x0201 at field 9, and the
/// address is compared with nothing yet (`delegate_signer` does, at the
/// first check that reads state). Each key's proof binds the wallet, as
/// for every kind: the keys are the wallet's, not the delegate's.
fn checks_1_to_5(
    cx: &Cx8<'_>,
    a: &At,
    domain: &VerifiedRegistryDomain,
    it: &Authorization,
    signed: Signed,
    by: By,
    mut memo: Option<&mut dyn SigMemo>,
) -> Result<(B32, SignedBy), Reject> {
    shape(it, &a.rules)?;
    let mut seen = std::collections::BTreeSet::new();
    for (i, k) in it.keys.iter().enumerate() {
        let i = i as u32 + 1;
        if !(1..=10_000).contains(&k.share) || !cx.bls.decodes_pubkey(&k.pubkey) {
            return Err(Reject::field(codes::AUTH_KEYS, 7, i));
        }
        if !seen.insert(validator_key_id(&k.pubkey)) {
            return Err(Reject::field(codes::AUTH_KEYS, 7, i));
        }
    }
    if let Some(g) = it.limited() {
        if it.principal == ZERO32 {
            return Err(Reject::field(codes::FIELD_RULE, 8, 0));
        }
        let header = TxHeader { not_before: a.now, ..TxHeader::default() };
        Op::CapabilityGrant(g.clone())
            .check(&header, &a.rules)
            .map_err(|r| Reject::field(r.code, 8, r.detail >> 16))?;
    }
    // Checks 4 and 5 under the start check's domain, never a second source
    // (8.1).
    let rd = domain.domain();
    let nid = &a.rules.network_id;
    let digest = match (signed, by) {
        (Signed::Chain, By::Wallet) => it.digest(nid, rd),
        (Signed::DailyGrant, By::Wallet) => it.grant_digest(rd)?,
        (Signed::Chain, By::Delegate(seq)) => it.delegate_digest(nid, rd, seq)?,
        (Signed::DailyGrant, By::Delegate(seq)) => it.delegate_grant_digest(rd, seq)?,
    };
    let recovered = match memo.as_deref_mut() {
        None => chain_tx::sig::recover_secp256k1(&digest, &it.wallet_signature),
        Some(m) => recover_kept(m, &digest, &it.wallet_signature),
    };
    let signer = match by {
        By::Wallet => {
            check_4(recovered, &it.wallet, 9)?;
            SignedBy::Wallet
        }
        By::Delegate(seq) => SignedBy::Delegate { key: recovered_at(recovered, 9)?, seq },
    };
    for (i, k) in it.keys.iter().enumerate() {
        let kid = validator_key_id(&k.pubkey);
        let pd = match signed {
            Signed::Chain => pop_digest(&a.rules.network_id, &kid, &it.wallet),
            Signed::DailyGrant => daily_pop_digest(rd, &kid, &it.wallet),
        };
        let ok = match memo.as_deref_mut() {
            None => cx.bls.verify_pop(&pd, &k.pubkey, &k.pop),
            Some(m) => pop_kept(m, cx, &pd, &k.pubkey, &k.pop),
        };
        if !ok {
            return Err(Reject::field(codes::AUTH_POP, 7, i as u32 + 1));
        }
    }
    Ok((digest, signer))
}

/// Check 4's verdict on a recovery (8.1): the wallet signed, else 0x0202
/// NONCANONICAL_SIGNATURE for a signature keyType 1's form refuses and
/// 0x0201 BAD_SIGNATURE for any other, at the item's `field`.
fn check_4(recovered: Result<[u8; 20], SigError>, wallet: &[u8; 20], field: u32) -> Result<(), Reject> {
    if recovered_at(recovered, field)? == *wallet {
        Ok(())
    } else {
        Err(Reject::field(codes::BAD_SIGNATURE, field, 0))
    }
}

/// The address a recovery gives under keyType 1's rules, else 0x0202
/// NONCANONICAL_SIGNATURE for a signature keyType 1's form refuses and
/// 0x0201 BAD_SIGNATURE for any other, at the item's `field`: check 4 for
/// a kind 5 or a kind 6, whose address the signer's tests read.
fn recovered_at(recovered: Result<[u8; 20], SigError>, field: u32) -> Result<[u8; 20], Reject> {
    recovered.map_err(|e| {
        let code = if e.is_encoding() { codes::NONCANONICAL_SIGNATURE } else { codes::BAD_SIGNATURE };
        Reject::field(code, field, 0)
    })
}

/// Check 1 and check 2's count: `machineGroup` zero (0x010D, field 6) and
/// at most `maxValidatorKeysPerAccount` keys (0x2C11, field 7). They read
/// no state and decode nothing, so `check_account` runs them first too.
fn shape(it: &Authorization, rules: &chain_tx::rules::Rules) -> Result<(), Reject> {
    if it.machine_group != ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 6, 0));
    }
    if it.keys.len() > usize::from(rules.max_validator_keys_per_account) {
        return Err(Reject::field(codes::AUTH_KEYS, 7, 0));
    }
    Ok(())
}

/// Check 4 through a memo. keyType 1's form, `v` in {27, 28} and a low
/// `s`, is checked every time, before the memo is read, so no kept answer
/// passes a signature the form refuses; the memo answers for the
/// recovery alone, which is `recover_secp256k1`'s, kept whole, errors
/// included.
fn recover_kept(m: &mut dyn SigMemo, digest: &B32, sig: &[u8; 65]) -> Result<[u8; 20], SigError> {
    chain_tx::sig::check_secp256k1_encoding(sig)?;
    if let Some(w) = m.wallet(digest, sig) {
        return w;
    }
    let w = chain_tx::sig::recover_secp256k1(digest, sig);
    m.keep_wallet(digest, sig, w);
    w
}

/// Check 5 for one key through a memo: its kept answer, else the BLS's,
/// kept.
fn pop_kept(m: &mut dyn SigMemo, cx: &Cx8<'_>, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> bool {
    if let Some(ok) = m.pop(digest, pubkey, pop) {
        return ok;
    }
    let ok = cx.bls.verify_pop(digest, pubkey, pop);
    m.keep_pop(digest, pubkey, pop, ok);
    ok
}

/// Checks 4 and 5's answers a node's pool keeps (8.1). Each is a pure
/// function of the bytes it reads: check 4's of the digest and the
/// signature, check 5's of the proof's digest, the key and the proof. A
/// pool judges a held item again at each head and takes copies from every
/// peer, and a later authVersion reuses its proofs, since popDigest binds
/// no authVersion; so it can keep the answers and look them up. Only the
/// pool's checks read a memo (`check_signatures_memo`); a block's never
/// do. A memo may forget an answer, which costs a check again; it must
/// never give another answer than the one kept for the same bytes.
pub trait SigMemo {
    /// Check 4's kept answer for `sig` over `digest`: the wallet it
    /// recovers, or why it recovers none.
    fn wallet(&mut self, digest: &B32, sig: &[u8; 65]) -> Option<Result<[u8; 20], SigError>>;
    /// Keeps check 4's answer.
    fn keep_wallet(&mut self, digest: &B32, sig: &[u8; 65], wallet: Result<[u8; 20], SigError>);
    /// Check 5's kept answer for `pop` by `pubkey` over `digest`.
    fn pop(&mut self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> Option<bool>;
    /// Keeps check 5's answer.
    fn keep_pop(&mut self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96], ok: bool);
}

/// A memo that keeps nothing: every answer computed.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoMemo;

impl SigMemo for NoMemo {
    fn wallet(&mut self, _: &B32, _: &[u8; 65]) -> Option<Result<[u8; 20], SigError>> {
        None
    }
    fn keep_wallet(&mut self, _: &B32, _: &[u8; 65], _: Result<[u8; 20], SigError>) {}
    fn pop(&mut self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> Option<bool> {
        None
    }
    fn keep_pop(&mut self, _: &B32, _: &[u8; 48], _: &[u8; 96], _: bool) {}
}

/// A memo of at most `most` answers of each check, keyed by every byte the
/// check reads. Past `most` it starts again empty, which costs checks,
/// never a wrong answer. `computed` and `kept_hits` count the answers it
/// was given and those it gave back.
#[derive(Clone, Debug, Default)]
pub struct KeptSigs {
    most: usize,
    wallets: BTreeMap<(B32, [u8; 65]), Result<[u8; 20], SigError>>,
    pops: BTreeMap<(B32, [u8; 48], [u8; 96]), bool>,
    pub computed: u64,
    pub kept_hits: u64,
}

impl KeptSigs {
    pub fn new(most: usize) -> KeptSigs {
        KeptSigs { most, ..KeptSigs::default() }
    }

    /// The answers kept, check 4's and check 5's.
    pub fn len(&self) -> usize {
        self.wallets.len() + self.pops.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl SigMemo for KeptSigs {
    fn wallet(&mut self, digest: &B32, sig: &[u8; 65]) -> Option<Result<[u8; 20], SigError>> {
        let w = self.wallets.get(&(*digest, *sig)).copied();
        self.kept_hits += u64::from(w.is_some());
        w
    }

    fn keep_wallet(&mut self, digest: &B32, sig: &[u8; 65], wallet: Result<[u8; 20], SigError>) {
        if self.wallets.len() >= self.most {
            self.wallets.clear();
        }
        self.computed += 1;
        self.wallets.insert((*digest, *sig), wallet);
    }

    fn pop(&mut self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> Option<bool> {
        let ok = self.pops.get(&(*digest, *pubkey, *pop)).copied();
        self.kept_hits += u64::from(ok.is_some());
        ok
    }

    fn keep_pop(&mut self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96], ok: bool) {
        if self.pops.len() >= self.most {
            self.pops.clear();
        }
        self.computed += 1;
        self.pops.insert((*digest, *pubkey, *pop), ok);
    }
}

/// Checks 1 to 5 of one authorization as the first AUTH item of a block
/// at `cx.slot` (8.1), reading no state but `Meta` for the block's TDH
/// day: the block path's own (`stateless`), every signature and proof
/// computed, under `domain`, the start check's. A pool's reference for
/// `check_signatures_memo`.
pub fn check_signatures<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    domain: &VerifiedRegistryDomain,
    it: &Authorization,
) -> Result<Result<(), Reject>, ExecError> {
    let a = at(view, cx)?;
    Ok(stateless(cx, &a, domain, it, Signed::Chain, By::Wallet).map(|_| ()))
}

/// `check_signatures` for a pool: checks 1 to 5, checks 4 and 5 through
/// `memo` (`SigMemo`): an answer it keeps is used, one it lacks is
/// computed and kept. keyType 1's form is checked every time. Its verdict
/// is `check_signatures`'s, for any memo that gives back only what it was
/// given.
pub fn check_signatures_memo<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    domain: &VerifiedRegistryDomain,
    it: &Authorization,
    memo: &mut dyn SigMemo,
) -> Result<Result<(), Reject>, ExecError> {
    let a = at(view, cx)?;
    Ok(checks_1_to_5(cx, &a, domain, it, Signed::Chain, By::Wallet, Some(memo)).map(|_| ()))
}

/// Check 6: the account the authorization names. Under native membership
/// (`native`, 1.14) principal zero names the wallet's address account,
/// bound or not, with keys or without, and a non-zero principal fails
/// 0x2C13 AUTH_ACCOUNT, field 2: identities authorize no validator in rule
/// version 6.
fn account<V: StateView + ?Sized>(
    view: &V,
    it: &Authorization,
    native: bool,
) -> Result<Result<B32, Reject>, ExecError> {
    let refuse = |code| Ok(Err(Reject::field(code, 2, 0)));
    if native {
        return match it.principal == ZERO32 {
            true => Ok(Ok(address_word(&it.wallet))),
            false => refuse(codes::AUTH_ACCOUNT),
        };
    }
    let b = crate::bindings::binding_of(view, &it.wallet)?;
    if it.principal == ZERO32 {
        if b.is_some() && !it.keys.is_empty() {
            return refuse(codes::AUTH_ACCOUNT);
        }
        return Ok(Ok(address_word(&it.wallet)));
    }
    if b.is_none_or(|b| b.principal_id != it.principal) {
        return refuse(codes::AUTH_ACCOUNT);
    }
    let pk = keys::principal(&it.principal);
    if !records::exists(view, &pk)? {
        return refuse(codes::AUTH_ACCOUNT);
    }
    let pr = typed::get::<Principal, _>(view, &pk)?;
    if pr.kind != Principal::PERSON {
        return refuse(codes::AUTH_ACCOUNT);
    }
    match pr.status {
        Principal::HELD => refuse(codes::IDENTITY_HELD),
        Principal::MERGING | Principal::MERGED => refuse(codes::MERGED),
        _ => Ok(Ok(it.principal)),
    }
}

/// An account's ValidatorAuth, if it has one.
fn auth_of<V: StateView + ?Sized>(view: &V, account: &B32) -> Result<Option<ValidatorAuth>, ExecError> {
    let k = keys::validator_auth(account);
    records::exists(view, &k)?.then(|| typed::get::<ValidatorAuth, _>(view, &k)).transpose()
}

fn key_auth<V: StateView + ?Sized>(view: &V, kid: &B32) -> Result<Option<KeyAuth>, ExecError> {
    let k = keys::key_auth(kid);
    records::exists(view, &k)?.then(|| typed::get::<KeyAuth, _>(view, &k)).transpose()
}

/// Checks 6 to 10: the account and its weight. `versioned` is false for
/// a RosterFile v2 account alone, which the anchor seats at its grant's
/// `authVersion` as it is, 0 included, check 7's first part left out
/// (8.1's v2 bullet and its authVersion row, the draft rules lines
/// 50111-50114 and 48825): a later chain
/// authorization must exceed it.
#[allow(clippy::too_many_arguments)]
fn stateful(
    s: &dyn StateWrite,
    env: &Env<'_>,
    a: &At,
    it: &Authorization,
    weight: Option<u64>,
    versioned: bool,
    kind: Kind,
    signer: SignedBy,
) -> Result<Result<(B32, u64), Reject>, ExecError> {
    match signer {
        // The one way to sign (rule version 18, whatever the gate): the
        // wallet's signature is a key's, so a wallet that signs by approval
        // fails KEY_ON_APPROVAL_WALLET at the wallet signature, field 9,
        // before its account is read. The block's AUTH section reads the
        // state before its transactions, so an APPROVAL_PROVE later in the
        // block meets the mark this item writes.
        SignedBy::Wallet => {
            if crate::approvals::key_refused(s, &a.rules, &it.wallet)? {
                return Ok(Err(Reject::field(codes::KEY_ON_APPROVAL_WALLET, 9, 0)));
            }
        }
        // A kind 5's or a kind 6's signer, decided at the same place.
        SignedBy::Delegate { key, seq } => {
            if let Err(r) = delegate_signer(s, &a.rules, &it.wallet, &key, seq)? {
                return Ok(Err(r));
            }
        }
    }
    let account = match account(s, it, a.rules.native_membership())? {
        Ok(x) => x,
        Err(r) => return Ok(Err(r)),
    };
    // Check 6 from rule version 12 (the fence): a kind 1 or a
    // kind 3 from a wallet whose own key is out of its rules at the
    // block's time (`wallet::Fence`) fails 0x2C29 AUTH_KEY_FENCED, field 1,
    // a revoke too: a fenced key takes no validator on or off. A kind 2,
    // the daily network's grant, is left to the fix, which seats no
    // fenced account however it was authorized.
    if kind == Kind::Authorization && a.rules.validator_seat() && crate::wallet::fence_of(s, &it.wallet)?.at(a.now) {
        return Ok(Err(Reject::field(codes::AUTH_KEY_FENCED, 1, 0)));
    }
    let va = auth_of(s, &account)?;
    let grant = kind == Kind::Grant;
    // Check 6a (rule version 2): a kind 2 for an account whose source is
    // CHAIN, a chain authorization's or a chain leave's, older grant or
    // newer, fails 0x2C1C at GrantAuthorization's field 1.
    if grant && AuthSource::source(s, &account)? == Source::Chain {
        return Ok(Err(Reject::field(codes::AUTH_GRANT_CLOSED, 1, 0)));
    }
    // Check 7. A kind 2 or a kind 6 for an account with no ValidatorAuth
    // takes any authVersion, 0 included, as at a v2 anchor; from rule
    // version 19 at most 2^32 above the account's, 0x2C2A, before the
    // rest of check 7 (`check_auth_version_under`).
    if versioned {
        let applied = va.as_ref().map(|v| v.auth_version);
        if let Err(r) = check_auth_version_under(it.auth_version, applied, grant, &a.rules) {
            return Ok(Err(r));
        }
    }
    let bounded = reads_ref_bound(a, it);
    // An empty list revokes, so it needs a NAMED key to revoke: an AUTH
    // item pays no fee, and checks 7 to 9 keep it from writing state for
    // nothing, neither check 8 nor check 9 limiting an empty list (8.1).
    if it.keys.is_empty() && va.as_ref().is_none_or(|v| v.keys == 0) {
        return Ok(Err(Reject::field(codes::AUTH_KEYS, 7, 0)));
    }
    // Check 7's bound (8.1): from rule version 2 on,
    // an item that seats something names a block at most the newest
    // applied TDH day's cutoff block plus `REF_BLOCK_MARGIN`, else 0x2C28
    // AUTH_REF_BLOCK (field 4). It passes before the first TDH day, and a
    // revoke is exempt.
    if bounded {
        let td =
            typed::get_present::<TdhDay, _>(s, &keys::tdh_day(a.tdh_day), "the TDH day in force keeps its header")?;
        if it.ref_block_number > td.cutoff_number.saturating_add(REF_BLOCK_MARGIN) {
            return Ok(Err(Reject::field(codes::AUTH_REF_BLOCK, 4, 0)));
        }
    }
    let names = seats_something(it);
    if va.as_ref().is_some_and(|v| v.auth_day == a.day) && names {
        return Ok(Err(Reject::field(codes::AUTH_DAY, 3, 0)));
    }
    let weight = match weight {
        Some(w) => w,
        None => weight_in_force(s, env, a, &account)?,
    };
    if names && weight == 0 {
        return Ok(Err(Reject::field(codes::AUTH_NO_TDH, 2, 0)));
    }
    for (i, k) in it.keys.iter().enumerate() {
        let i = i as u32 + 1;
        let Some(rec) = key_auth(s, &validator_key_id(&k.pubkey))? else { continue };
        if rec.status == KeyAuth::BARRED {
            return Ok(Err(Reject::field(codes::KEY_BARRED, 7, i)));
        }
        if rec.account == account {
            continue;
        }
        if rec.status == KeyAuth::DROPPED {
            if rec.changed_day.saturating_add(2) > a.day {
                return Ok(Err(Reject::field(codes::KEY_CHANGED, 7, i)));
            }
        } else if roster::effective(s, &rec.account, a.rules.reads_through_bindings())? != account {
            return Ok(Err(Reject::field(codes::KEY_NAMED, 7, i)));
        }
    }
    Ok(Ok((account, weight)))
}

/// A kind 5's or a kind 6's signer (P61 "A contract wallet's delegate:
/// rule version 19", "The checks of a kind 5 or kind 6 item", proposed),
/// decided at rule version 18's place, the first check that reads state,
/// by three tests in order. `key` is the address check 4 recovered from
/// the delegate's form, and `seq` the item's `delegateSeq`.
/// 1. `key` is `wallet_delegate(wallet)`, else 0x0201 BAD_SIGNATURE at the
///    signature, field 9. There is none while `ethInputFrozen` is 1, and
///    while `approvalsContract` is zero no delegate signs, with the same
///    code.
/// 2. `seq` is the record's `seq`, else 0x1001 STALE_VERSION at
///    `delegateSeq`, field 10: the item was signed under another term.
/// 3. `key`'s Receivable does not have APPROVAL_SIGNER, else 0x021A
///    KEY_ON_APPROVAL_WALLET at the signature, field 9: rule version 18's
///    test, read for the key that signed. The wallet's own Receivable has
///    it and is not read.
///
/// A kind 6's caller moves fields 9 and 10 to 6 and 7 (`grant_detail`).
/// It reads `WalletDelegate[wallet]` as it stands at the item's place,
/// before the block's transactions: an appointment in the same block
/// counts from the next block's items.
fn delegate_signer(
    s: &dyn StateWrite,
    rules: &chain_tx::rules::Rules,
    wallet: &[u8; 20],
    key: &[u8; 20],
    seq: u64,
) -> Result<Result<(), Reject>, ExecError> {
    let not_the_delegate = Reject::field(codes::BAD_SIGNATURE, 9, 0);
    if !chain_tx::approvals::gate_open(rules) {
        return Ok(Err(not_the_delegate));
    }
    if crate::wallet_delegates::wallet_delegate(s, rules, wallet)? != Some(*key) {
        return Ok(Err(not_the_delegate));
    }
    let rec = crate::wallet_delegates::record(s, wallet)?
        .ok_or(ExecError::Invariant("a wallet's delegate with no WalletDelegate record"))?;
    if seq != rec.seq {
        return Ok(Err(Reject::field(codes::STALE_VERSION, chain_tx::consensus::DELEGATE_SEQ_FIELD, 0)));
    }
    if crate::approvals::key_refused(s, rules, key)? {
        return Ok(Err(Reject::field(codes::KEY_ON_APPROVAL_WALLET, 9, 0)));
    }
    Ok(Ok(()))
}

/// A pool's first checks of one authorization on `s`, as the first AUTH
/// item of a block at `cx.slot` (8.1): check 1 and check 2's key count,
/// which read no state (`shape`), then checks 6 to 10, the account, its
/// authVersion and day, its weight and its keys. Nothing is written, no
/// key is decoded and no signature checked, so a pool runs them before
/// the rest of checks 2 to 5: an item from a wallet with no TDH then costs
/// a few reads, not a secp256k1 recovery and a proof a key, and one with
/// too many keys no read at all. Its refusal is `apply`'s for an item that
/// fails check 1 or check 2's count, or that passes checks 1 to 5 and
/// fails one of 6 to 10. An item that fails the rest of checks 2 to 5 may
/// pass here or take a code of checks 6 to 10, which is not `apply`'s, so
/// a pool refuses on it and keeps no code from it. An item that passes
/// still takes `apply` whole, checks 11 and 12 among it. Rule values not
/// in force at `cx.slot` (`env.params`) are the caller's error, as in a
/// block.
pub fn check_account(
    s: &dyn StateWrite,
    cx: &Cx8<'_>,
    env: &Env<'_>,
    it: &Authorization,
) -> Result<Result<(), Reject>, ExecError> {
    super::in_force(cx, env.params)?;
    let a = at(s, cx)?;
    if let Err(r) = shape(it, &a.rules) {
        return Ok(Err(r));
    }
    Ok(stateful(s, env, &a, it, None, true, Kind::Authorization, SignedBy::Wallet)?.map(|_| ()))
}

/// The key leaves its account's list: the list's last takes its place,
/// its KeyAuth the new index. A NAMED key lowers the account's `keys`, and
/// 8.1's hook follows it (check 10's take, 8.5's bar): the key leaves the
/// account's AccountKeys, and its entry's `keys` follows while it stays
/// listed with a key left (an account left with none leaves the list, by
/// its caller).
/// Returns the records the hook read and wrote: for a NAMED key the
/// account's AccountKeys, and its entry while it stays listed.
pub(crate) fn list_remove(s: &mut dyn StateWrite, account: &B32, kid: &B32) -> Result<(u64, u64), ExecError> {
    let va = typed::get_present::<ValidatorAuth, _>(
        &*s,
        &keys::validator_auth(account),
        "a key's account with no ValidatorAuth",
    )?;
    let rec = typed::get_present::<KeyAuth, _>(&*s, &keys::key_auth(kid), "a listed key with no KeyAuth")?;
    let last = va.listed.checked_sub(1).ok_or(ExecError::Invariant("a key leaving an empty list"))?;
    if rec.index != last {
        let lk =
            typed::get_present::<KeyAuthAt, _>(&*s, &keys::key_auth_at(account, last), "a key list with a gap")?.key_id;
        typed::put(s, &keys::key_auth_at(account, rec.index), &KeyAuthAt { key_id: lk })?;
        let lr = typed::get_present::<KeyAuth, _>(&*s, &keys::key_auth(&lk), "a listed key with no KeyAuth")?;
        typed::put(s, &keys::key_auth(&lk), &KeyAuth { index: rec.index, ..lr })?;
    }
    records::remove(s, &keys::key_auth_at(account, last))?;
    let named = u8::from(rec.status == KeyAuth::NAMED);
    let keys_left = va.keys.checked_sub(named).ok_or(ExecError::Invariant("an account's keys below 0"))?;
    typed::put(s, &keys::validator_auth(account), &ValidatorAuth { listed: last, keys: keys_left, ..va.clone() })?;
    if named == 0 {
        return Ok((0, 0));
    }
    entries::keys_drop(s, account, &rec.pubkey)?;
    if keys_left > 0 && va.candidate_at != 0 {
        entries::set(s, account, |e| e.keys = keys_left)?;
        return Ok((2, 2));
    }
    Ok((1, 1))
}

/// The key joins the account's list at its end: returns its index.
fn list_add(s: &mut dyn StateWrite, account: &B32, kid: &B32) -> Result<u8, ExecError> {
    let va = typed::get_present::<ValidatorAuth, _>(
        &*s,
        &keys::validator_auth(account),
        "a key's account with no ValidatorAuth",
    )?;
    let j = va.listed;
    typed::put(s, &keys::key_auth_at(account, j), &KeyAuthAt { key_id: *kid })?;
    let listed = j.checked_add(1).ok_or(ExecError::Invariant("a key list past 255"))?;
    typed::put(s, &keys::validator_auth(account), &ValidatorAuth { listed, ..va })?;
    Ok(j)
}

/// The writes of an authorization that passed its checks (8.1, "What an
/// applied authorization writes"), in order.
#[allow(clippy::too_many_arguments)]
fn write(
    s: &mut dyn StateWrite,
    a: &At,
    it: &Authorization,
    signer: SignedBy,
    account: B32,
    weight: u64,
    weight_day: u32,
    authorized_ms: u64,
    renewals: &mut super::lapse::Renewals,
) -> Result<Applied, ExecError> {
    let mut out = Applied { account, weight, ..Applied::default() };
    // 1. The Receivable of the address the signature proves (1.10), the
    // v1 value where it has none: the wallet's, or for a kind 5 or a kind
    // 6 its delegate's key's, and none for the wallet (P61 "A contract
    // wallet's delegate: rule version 19", proposed).
    let prover = signer.prover(&it.wallet);
    let rk = keys::receivable(&prover);
    if !records::exists(&*s, &rk)? {
        records::write(s, &rk, vec![])?;
        out.receivable = Some(prover);
    }
    // 2. ValidatorAuth.
    let vk = keys::validator_auth(&account);
    let va = auth_of(&*s, &account)?.unwrap_or_default();
    let va = ValidatorAuth {
        auth_version: it.auth_version,
        auth_day: a.day,
        wallet: it.wallet,
        machine_group: it.machine_group,
        weight,
        weight_day,
        authorized_ms,
        ..va
    };
    typed::put(s, &vk, &va)?;
    // 3. Each key, ascending by keyId.
    let new: BTreeMap<B32, &chain_tx::consensus::AuthKey> =
        it.keys.iter().map(|k| (validator_key_id(&k.pubkey), k)).collect();
    for (kid, k) in &new {
        let rec = key_auth(&*s, kid)?;
        if let Some(rec) = rec.clone().filter(|r| r.account == account) {
            // A key this account holds: its share; a DROPPED one is NAMED
            // again from the block's day.
            let changed_day = if rec.status == KeyAuth::NAMED { rec.changed_day } else { a.day };
            if rec.status != KeyAuth::NAMED {
                let cur = typed::get::<ValidatorAuth, _>(&*s, &vk)?;
                let keys = cur.keys.checked_add(1).ok_or(ExecError::Invariant("an account's NAMED keys past 255"))?;
                typed::put(s, &vk, &ValidatorAuth { keys, ..cur })?;
            }
            typed::put(
                s,
                &keys::key_auth(kid),
                &KeyAuth { share: k.share, status: KeyAuth::NAMED, changed_day, ..rec },
            )?;
            out.named.push(*kid);
            continue;
        }
        let mut changed_day = a.day;
        if let Some(rec) = rec {
            // A key another account holds, which check 10 let through: it
            // leaves that account's list, and that account the candidate
            // list when it then names no key. A NAMED one, an address
            // account's key its principal lists, names this account
            // already, so it keeps its changedDay.
            let old = rec.account;
            if rec.status == KeyAuth::NAMED {
                changed_day = rec.changed_day;
                out.moved.push((*kid, old));
            }
            list_remove(s, &old, kid)?;
            let ov = typed::get::<ValidatorAuth, _>(&*s, &keys::validator_auth(&old))?;
            // [L] A NAMED key, the bound address account's: this account
            // takes that account's activity when it is later, so the
            // activity moves with the key (8.1), under a rule set with
            // identities whose bindings follow the TDH day
            // (`Rules::bound_validator_rules`). Rule versions 1 to 5 have
            // no binding, and under native membership (rule version 6) an
            // address account's key moves to no principal, so no NAMED key
            // moves (1.14).
            if rec.status == KeyAuth::NAMED && a.rules.bound_validator_rules() {
                let cur = typed::get::<ValidatorAuth, _>(&*s, &vk)?;
                if ov.last_vote_ms > cur.last_vote_ms {
                    typed::put(s, &vk, &ValidatorAuth { last_vote_ms: ov.last_vote_ms, ..cur })?;
                }
            }
            if ov.keys == 0 && ov.candidate_at != 0 {
                roster::candidate_remove(s, &old)?;
            }
        }
        let index = list_add(s, &account, kid)?;
        let ka = KeyAuth {
            account,
            pubkey: typed::BlsKey(k.pubkey),
            share: k.share,
            status: KeyAuth::NAMED,
            changed_day,
            index,
        };
        typed::put(s, &keys::key_auth(kid), &ka)?;
        let cur = typed::get::<ValidatorAuth, _>(&*s, &vk)?;
        let n = cur.keys.checked_add(1).ok_or(ExecError::Invariant("an account's keys past 255"))?;
        typed::put(s, &vk, &ValidatorAuth { keys: n, ..cur })?;
        out.named.push(*kid);
    }
    // 4. Each key the list holds that `keys` leaves out, from the list's
    // last index down: the entry that moves into a leaving key's index was
    // walked already.
    let listed = typed::get::<ValidatorAuth, _>(&*s, &vk)?.listed;
    for i in (0..listed).rev() {
        let kid =
            typed::get_present::<KeyAuthAt, _>(&*s, &keys::key_auth_at(&account, i), "a key list with a gap")?.key_id;
        if new.contains_key(&kid) {
            continue;
        }
        let rec = typed::get_present::<KeyAuth, _>(&*s, &keys::key_auth(&kid), "a listed key with no KeyAuth")?;
        if rec.status == KeyAuth::NAMED {
            typed::put(s, &keys::key_auth(&kid), &KeyAuth { status: KeyAuth::DROPPED, changed_day: a.day, ..rec })?;
            let cur = typed::get::<ValidatorAuth, _>(&*s, &vk)?;
            let keys = cur.keys.checked_sub(1).ok_or(ExecError::Invariant("a NAMED key its account does not count"))?;
            typed::put(s, &vk, &ValidatorAuth { keys, ..cur })?;
            out.dropped.push(kid);
        } else if rec.changed_day.saturating_add(2) <= a.day {
            list_remove(s, &account, &kid)?;
            records::remove(s, &keys::key_auth(&kid))?;
            out.deleted.push(kid);
        }
    }
    // 5. The candidate list: an account that names a key and is not
    // listed joins with its whole entry, one that names none leaves; a
    // listed one's entry takes its new weight, keys, authorizedMs and
    // lastVoteMs (8.1's hook). Then its AccountKeys becomes the item's
    // keys ascending by keyId, all NAMED now, with [L] an identity's bound
    // wallets, or goes for an empty list.
    let cur = typed::get::<ValidatorAuth, _>(&*s, &vk)?;
    if cur.keys != 0 && cur.candidate_at == 0 {
        roster::candidate_add(s, &account, a.rules.reads_through_bindings(), a.rules.validator_seat())?;
    } else if cur.keys == 0 && cur.candidate_at != 0 {
        roster::candidate_remove(s, &account)?;
    } else {
        entries::set(s, &account, |e| {
            e.weight = cur.weight;
            e.keys = cur.keys;
            e.authorized_ms = cur.authorized_ms;
            e.last_vote_ms = cur.last_vote_ms;
        })?;
        // 8.1's renewal rule: while a pass runs, the renewed
        // entry clears its own lapse mark; a join or a leave clears none.
        super::lapse::clear_own(s, &account, super::lapse::Renewer::Auth, renewals)?;
    }
    let keys: Vec<NamedKey> =
        new.values().map(|k| NamedKey { pubkey: typed::BlsKey(k.pubkey), share: k.share }).collect();
    let wallets = entries::wallets_of(&*s, &account)?;
    entries::keys_put(s, &account, Some(AccountKeys { keys, wallets }))?;
    Ok(out)
}

/// Why the anchor or a node's start check refuses a genesis roster file:
/// its version is neither 1 nor 2; its `tdhDay` is not a day before the
/// genesis day, entry 0's; the file breaks its own rules
/// (`RosterFile::check`), at account `index`; or an account's
/// authorization fails a check, its refusal given. The start check's own
/// are 0x2C27 GENESIS_FILES at its field (8.1,
/// the draft rules): 1, no roster file; 2, the files not
/// this chain's genesis by the pin; 3, a roster file with no account,
/// which the anchor refuses too. A roster file that does not decode gives
/// the codec's refusal (`Roster`). The release that carries such a file is
/// broken, or the node's registry domain or pin is not the chain's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorRefused {
    Version { version: u16 },
    TdhDay { tdh_day: u32, genesis_day: u32 },
    File { index: usize },
    Account { index: usize, reject: Reject },
    GenesisFiles { field: u32 },
    Roster { reject: Reject },
}

impl AnchorRefused {
    /// No roster file among the genesis files (0x2C27, field 1). A node
    /// that refuses at its start without the file conforms: it writes
    /// nothing either way (8.1, the draft rules lines
    /// 50293-50298), so rule version 2's activation, which takes the start
    /// check's `GenesisSeats`, never meets a missing file.
    pub const NO_ROSTER: AnchorRefused = AnchorRefused::GenesisFiles { field: 1 };
    /// The files not this chain's genesis by the pin (0x2C27, field 2).
    pub const NOT_GENESIS: AnchorRefused = AnchorRefused::GenesisFiles { field: 2 };
    /// A roster file with no account (0x2C27, field 3).
    pub const EMPTY: AnchorRefused = AnchorRefused::GenesisFiles { field: 3 };

    /// The spec's code and field for a refusal it gives one: 0x2C27 at its
    /// field, a check's refusal at its own, the codec's for a roster that
    /// does not decode. None for the anchor's static refusals, the version,
    /// the `tdhDay` and the file's own rules, which give no code.
    pub fn code_field(&self) -> Option<(u16, u32)> {
        match *self {
            AnchorRefused::GenesisFiles { field } => Some((codes::GENESIS_FILES, field)),
            AnchorRefused::Account { reject, .. } | AnchorRefused::Roster { reject } => {
                Some((reject.code, reject.detail >> 16))
            }
            AnchorRefused::Version { .. } | AnchorRefused::TdhDay { .. } | AnchorRefused::File { .. } => None,
        }
    }
}

/// What a node's start check holds the genesis files to (8.1): on a fresh
/// start the release's pinned genesis files root; on a restart from a
/// checkpoint the chain's `RandaoState.genesisMix`, which the anchor drew
/// from that root (`randao::anchor_mix`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GenesisPin {
    FilesRoot(B32),
    Mix(B32),
}

/// The node verifies the registry domain at startup (section 8.1).
/// It checks the first account's wallet signature on the pinned genesis
/// roster under the domain for the configured network family. The main
/// network uses the main domain.
/// Outside this module only `verify_genesis_grants` makes one,
/// and every check 4 and 5 takes one, a block's and the anchor's: a node
/// given a wrong domain stops at its start, before it executes a block,
/// where it would otherwise refuse blocks other nodes accept. A node's
/// executor holds it beside the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedRegistryDomain {
    domain: B32,
}

impl VerifiedRegistryDomain {
    /// The domain the start check verified.
    pub fn domain(&self) -> &B32 {
        &self.domain
    }
}

/// The genesis roster's seats as a node's start check read them from its
/// pinned files (8.1): each account of the roster file in file order, the
/// entry's wallet's address word, with its entry's `refBlockNumber` and
/// `authVersion`, which rule version 2's activation writes. The
/// activation's account is "its entry's wallet's address account, check
/// 6's account, since every genesis authorization has `principal` zero"
/// (8.1, the draft rules): no
/// principal exists at the anchor (lines 50176-50177), the anchor refuses
/// a file whose authorization names one (`RosterFile::check`), and the
/// pin binds the start check's bytes to the file that chain's anchor
/// applied, so a principal never names a seat. Only
/// `verify_genesis_grants` makes one, from the bytes it pinned, so rule
/// version 2's activation, which writes the anchor's accounts' AuthSource
/// records from it, reads only the release's genesis roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisSeats {
    seats: Vec<(B32, u64, u64)>,
}

impl GenesisSeats {
    /// Each seat, `(account, refBlockNumber, authVersion)`, in file order.
    pub fn seats(&self) -> &[(B32, u64, u64)] {
        &self.seats
    }
}

/// What a node's start check verified (8.1): the registry domain, the
/// token every check 4 and 5 takes, and the genesis roster's seats, which
/// rule version 2's activation takes. Neither is made anywhere else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedGenesis {
    pub domain: VerifiedRegistryDomain,
    pub seats: GenesisSeats,
    /// The imports' plans (P61 1.14's identity import, kind 1, and later
    /// kinds), one for each kind whose file hash the node's schedule sets
    /// non-zero: built from the release's files by the start check's file
    /// part (`crate::import::verify_files`), which refuses a release
    /// without them. Slot processing's activation and system work's import
    /// step read them; nothing else makes one.
    pub imports: crate::import::Imports,
}

/// A node's start check (8.1, the reference's
/// `start_check_roster`), at every start, from the anchor or a checkpoint,
/// on its release's genesis `files`, each `(name, bytes)`:
/// 1. a file named "roster", else 0x2C27 field 1 (`NO_ROSTER`), before the
///    root is computed;
/// 2. the files against `pin` (`GenesisPin`), their `genesisFilesRoot`
///    (`chain_state::anchor::genesis_files_root`) the pinned root, or its
///    anchor mix on `network_id` the chain's genesisMix, else 0x2C27 field
///    2 (`NOT_GENESIS`), before any signature, so the token proves the
///    domain for this chain's genesis and for no other file;
/// 3. the roster file decoded, else the codec's refusal (`Roster`);
/// 4. check 4 alone, the wallet's signature with no pairing, of its first
///    account in file order, under `registry_domain` (0x0201 or 0x0202,
///    field 9), a file of no account refused with 0x2C27 field 3
///    (`EMPTY`, `first_account`).
///
/// It reads no state and writes nothing; a node that gets a refusal does
/// not start. Otherwise it gives the domain as the token every later
/// check 4 and 5 takes, and the roster's seats (`GenesisSeats`) from the
/// same pinned bytes.
pub fn verify_genesis_grants(
    files: &[(&str, &[u8])],
    network_id: &B32,
    registry_domain: &B32,
    pin: GenesisPin,
) -> Result<VerifiedGenesis, AnchorRefused> {
    let roster = files.iter().find(|(name, _)| *name == "roster").ok_or(AnchorRefused::NO_ROSTER)?.1;
    let root = chain_state::anchor::genesis_files_root(files).map_err(|_| AnchorRefused::NOT_GENESIS)?;
    let pinned = match pin {
        GenesisPin::FilesRoot(r) => root == r,
        GenesisPin::Mix(m) => super::randao::anchor_mix(network_id, &root) == m,
    };
    if !pinned {
        return Err(AnchorRefused::NOT_GENESIS);
    }
    let file = RosterFile::decode(roster).map_err(|reject| AnchorRefused::Roster { reject })?;
    let domain = first_account(&file, network_id, registry_domain)?;
    let seats = file
        .accounts
        .iter()
        .map(|ga| (address_word(&ga.auth.wallet), ga.auth.ref_block_number, ga.auth.auth_version))
        .collect();
    Ok(VerifiedGenesis { domain, seats: GenesisSeats { seats }, imports: crate::import::Imports::default() })
}

/// The start check's check 4 on a decoded roster `file`: the first
/// account in file order, under `registry_domain`. A v1 account's digest
/// is the chain's own authorization on `network_id`, the chain's
/// NETWORK_ID; a v2 account's is its daily grant, which binds no network.
/// It refuses a version other than 1 or 2 (`Version`), a file of no
/// account (0x2C27 field 3, `EMPTY`), and a first account whose signature
/// does not recover to its wallet, with check 4's code at field 9
/// (`Account` at index 0). The anchor runs it on the file it applies, and its token goes
/// no further than that file's accounts.
fn first_account(
    file: &RosterFile,
    network_id: &B32,
    registry_domain: &B32,
) -> Result<VerifiedRegistryDomain, AnchorRefused> {
    if file.version != ROSTER_AUTHORIZATIONS && file.version != ROSTER_GRANTS {
        return Err(AnchorRefused::Version { version: file.version });
    }
    let first = &file.accounts.first().ok_or(AnchorRefused::EMPTY)?.auth;
    let refused = |reject| AnchorRefused::Account { index: 0, reject };
    let digest = if file.by_grants() {
        first.grant_digest(registry_domain)
    } else {
        first.try_digest(network_id, registry_domain)
    }
    .map_err(refused)?;
    let recovered = chain_tx::sig::recover_secp256k1(&digest, &first.wallet_signature);
    check_4(recovered, &first.wallet, 9).map_err(refused)?;
    Ok(VerifiedRegistryDomain { domain: *registry_domain })
}

/// The anchor's section 8 records (8.1, 4.7) from the genesis file
/// `roster`, at slot 0 of the activation day: each account's authorization
/// applied as a block would apply it, its signature and proofs the chain's
/// (RosterFile v1) or its daily grant's (v2, check 7 left out), with the
/// file's weight and `tdhDay` in place of check 9, its wallet's
/// Receivable, `authorizedMs` and `lastVoteMs` T0; then the activation
/// day's roster, fixed as a fix builds it (every account active at T0, so
/// X is W), RosterScan's `oldestRoster` the activation day. A version
/// other than 1 or 2 is refused first, then a `tdhDay` at or after the
/// activation day, then the file's own rules, then the start check: a
/// file of no account, and the first account's signature. `groups` are
/// rule version 1's designated groups on a chain (`cap::groups_v1`).
/// Returns the roster.
///
/// The file's own rules (`RosterFile::check`, 8.1,
/// the draft rules): "No principal exists at the anchor, so
/// every authorization has `principal` zero, names at least one key and has no
/// limited key"; the accounts strictly ascending, each weight positive. A file
/// that breaks one is refused at the first account that does (`File`), v1 or
/// v2, before any signature: the node does not start from it, as the
/// reference's `anchor_roster` asserts and the tooling refuses it. A genesis
/// authorization's `machineGroup` is zero "by check 1, which the anchor runs
/// as a block does (0x010D, field 6)" (lines 50177-50180): it is no
/// rule of the file's, so a file that names one is refused at that account's
/// check 1 (`Account`, 0x010D FIELD_RULE at field 6), where the tooling names
/// it "machineGroup not zero".
///
/// The release configures `registry_domain` for the network family
/// (section 8.1). On the main network it uses
/// `chain_tx::consensus::registry_domain()`. A development network uses
/// `commit::network::registry_domain`. After the file checks the anchor
/// runs startup check 4
/// (`first_account`), which refuses a file of no account, and every
/// account's checks 4 and 5 take the token it gives, which stays inside
/// the anchor: a v1 account's
/// chain authorization, on the chain's NETWORK_ID, and a v2 account's
/// daily grant alike. It is not committed, no genesis file or root holds
/// it, so every node of a network must be given the same value; one given
/// another refuses the anchor at the first account's check 4 (0x0201,
/// field 9).
///
/// Assumption: the start check after the version, `tdhDay` and the file's
/// own rules, not before them, so a file that breaks one is refused for it
/// as before: a first account with no keys, which its signature covers,
/// stays a `File` refusal.
pub fn anchor(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    env: &Env<'_>,
    file: &chain_tx::consensus::RosterFile,
    groups: &[super::cap::Group],
    registry_domain: &B32,
) -> Result<Result<roster::Fixed, AnchorRefused>, ExecError> {
    // RosterFile v1 carries chain authorizations, v2 daily grants (8.1);
    // any other version is no roster file, whoever built it.
    let signed = match file.version {
        ROSTER_AUTHORIZATIONS => Signed::Chain,
        ROSTER_GRANTS => Signed::DailyGrant,
        version => return Ok(Err(AnchorRefused::Version { version })),
    };
    // The weights' day is a finished day before the genesis day, entry
    // 0's, v1 or v2: a static check (8.1's first-roster bullet,
    // the draft rules). Assumption:
    // before the file's own rules, as the reference's anchor_roster and
    // check_roster check it first; 8.1's text gives no order.
    let day = u32::try_from(cx.sched.cycle_day(cx.slot).ok_or_else(gap)?).map_err(|_| gap())?;
    if file.tdh_day >= day {
        return Ok(Err(AnchorRefused::TdhDay { tdh_day: file.tdh_day, genesis_day: day }));
    }
    if let Err(index) = file.check() {
        return Ok(Err(AnchorRefused::File { index }));
    }
    let network_id = cx.sched.rules_at(cx.slot).ok_or_else(gap)?.network_id;
    let domain = match first_account(file, &network_id, registry_domain) {
        Ok(d) => d,
        Err(refused) => return Ok(Err(refused)),
    };
    let t0 = cx.sched.slot_start_ms(cx.slot).ok_or_else(gap)?;
    for (index, ga) in file.accounts.iter().enumerate() {
        if let Err(reject) = apply_genesis(s, cx, env, &domain, &ga.auth, ga.weight, file.tdh_day, t0, signed)? {
            return Ok(Err(AnchorRefused::Account { index, reject }));
        }
    }
    let at = roster::FixAt { day, slot: cx.slot, lease_ms: t0, anchor: true };
    Ok(Ok(roster::fix(s, cx, env.tdh, at, groups)?))
}

/// 5.7's merge, step 3: the merged account's authorization ends (8.1).
/// Each key it names becomes DROPPED on day `day`, and it leaves the
/// candidate list. Its ValidatorAuth stays, so no older authorization of
/// it is applied again. Returns the keys dropped, in its list's order.
pub fn end_authorization(s: &mut dyn StateWrite, account: &B32, day: u32) -> Result<Vec<B32>, ExecError> {
    let vk = keys::validator_auth(account);
    let Some(va) = auth_of(&*s, account)? else { return Ok(vec![]) };
    let mut out = Vec::new();
    for i in 0..va.listed {
        let kid =
            typed::get_present::<KeyAuthAt, _>(&*s, &keys::key_auth_at(account, i), "a key list with a gap")?.key_id;
        let rec = typed::get_present::<KeyAuth, _>(&*s, &keys::key_auth(&kid), "a listed key with no KeyAuth")?;
        if rec.status == KeyAuth::NAMED {
            typed::put(s, &keys::key_auth(&kid), &KeyAuth { status: KeyAuth::DROPPED, changed_day: day, ..rec })?;
            out.push(kid);
        }
    }
    let va = typed::get::<ValidatorAuth, _>(&*s, &vk)?;
    typed::put(s, &vk, &ValidatorAuth { keys: 0, ..va.clone() })?;
    if va.candidate_at != 0 {
        roster::candidate_remove(s, account)?;
    }
    // 8.1's hook: it names no key now.
    entries::keys_put(s, account, None)?;
    Ok(out)
}

/// `H("6529.AuthGrant.v1", bytes32 digest)`: the limited key's grant id.
pub fn grant_id(digest: &B32) -> B32 {
    Abi::tagged("6529.AuthGrant.v1").bytes32(digest).hash()
}

/// [L] Check 12's count: the listed accounts the item's takes
/// leave with no NAMED key, so leave the candidate list in the same item
/// (an identity taking all of its bound address account's keys).
fn takes_leave(view: &dyn StateWrite, it: &Authorization, account: &B32) -> Result<u64, ExecError> {
    let mut taken: BTreeMap<B32, u8> = BTreeMap::new();
    for k in &it.keys {
        let kk = keys::key_auth(&validator_key_id(&k.pubkey));
        if !records::exists(view, &kk)? {
            continue;
        }
        let rec = typed::get::<KeyAuth, _>(view, &kk)?;
        if rec.account != *account && rec.status == KeyAuth::NAMED {
            *taken.entry(rec.account).or_insert(0) += 1;
        }
    }
    let mut out = 0;
    for (a, n) in taken {
        let va = typed::get_present::<ValidatorAuth, _>(
            view,
            &keys::validator_auth(&a),
            "a NAMED key's account with no ValidatorAuth",
        )?;
        if va.candidate_at != 0 && va.keys == n {
            out += 1;
        }
    }
    Ok(out)
}

/// One authorization at its place in AUTH (checks 1 to 12, then the
/// writes), a kind 1 or a kind 2's, or a kind 5 or a kind 6's, which its
/// wallet's delegate signed (`By`). `weight` stands in for check 9's at
/// the anchor, which applies the genesis file's (4.7), with `weight_day`
/// and `authorized_ms`. A kind 2's checks are a v2 anchor's: its daily
/// grant's digests, check 6a, and check 7 eased for an account with no
/// ValidatorAuth.
#[allow(clippy::too_many_arguments)]
fn one(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    env: &Env<'_>,
    domain: &VerifiedRegistryDomain,
    it: &Authorization,
    kind: Kind,
    by: By,
    anchor: Option<Genesis>,
    renewals: &mut super::lapse::Renewals,
) -> Result<Result<Applied, Reject>, ExecError> {
    let a = at(&*s, cx)?;
    let signed = match (anchor, kind) {
        (Some(g), _) => g.signed,
        (None, Kind::Grant) => Signed::DailyGrant,
        (None, Kind::Authorization) => Signed::Chain,
    };
    let (digest, signer) = match stateless(cx, &a, domain, it, signed, by) {
        Ok(d) => d,
        Err(r) => return Ok(Err(r)),
    };
    // Check 7 holds for every AUTH item and a v1 genesis account, not a
    // v2 one (`stateful`).
    let versioned = anchor.is_none_or(|g| g.signed == Signed::Chain);
    let (account, weight) = match stateful(&*s, env, &a, it, anchor.map(|g| g.weight), versioned, kind, signer)? {
        Ok(x) => x,
        Err(r) => return Ok(Err(r)),
    };
    let mut gid = None;
    if let Some(g) = it.limited() {
        let id = grant_id(&digest);
        if records::exists(&*s, &keys::auth_grant_seen(&id))? {
            return Ok(Err(Reject::field(codes::AUTH_GRANT_SEEN, 8, 0)));
        }
        // CAPABILITY_GRANT's handler checks, on a copy first, so a
        // refusal leaves nothing written.
        let mut trial = chain_state::Overlay::new(&*s);
        match crate::handlers::grant::enroll(&mut trial, &it.principal, g, &env.block, env.params, &id) {
            Ok(()) => {}
            Err(Fail::Rule(r)) => return Ok(Err(r)),
            Err(Fail::Stop(e)) => return Err(e),
        }
        gid = Some((id, g));
    }
    // Check 12: a join, an account off the candidate list naming keys,
    // needs the list below maxCandidates (8.1), less the listed accounts
    // its takes leave with no NAMED key, which leave in the same item.
    // It refuses no join while each block after a fix leaves the lapse
    // sweep room for maxItems removals, 122,100 RU in rule version 1; a
    // block whose settle or raise takes the budget leaves it room for one,
    // and a join can be refused until the sweep catches up.
    let cur = auth_of(&*s, &account)?;
    let listed = cur.as_ref().is_some_and(|v| v.candidate_at != 0);
    if !it.keys.is_empty() && !listed {
        let n = u64::from(roster::scan(&*s)?.candidates);
        if n.saturating_sub(takes_leave(&*s, it, &account)?) >= a.rules.max_candidates() {
            return Ok(Err(Reject::field(codes::AUTH_LIST_FULL, 7, 0)));
        }
    }
    let (weight_day, authorized_ms) = match anchor {
        Some(g) => (g.tdh_day, g.t0),
        None => (a.tdh_day, a.now),
    };
    let mut out = write(s, &a, it, signer, account, weight, weight_day, authorized_ms, renewals)?;
    if let Some((id, g)) = gid {
        let mut through = ReadsWrites { s: &mut *s };
        match crate::handlers::grant::enroll(&mut through, &it.principal, g, &env.block, env.params, &id) {
            Ok(()) => {}
            Err(Fail::Rule(_)) => return Err(ExecError::Invariant("a grant its trial passed refused")),
            Err(Fail::Stop(e)) => return Err(e),
        }
        records::write(s, &keys::auth_grant_seen(&id), vec![])?;
        out.grant_id = Some(id);
    }
    // From rule version 2 on, under either currency, every kind 1 that
    // applies writes AuthSource CHAIN and every kind 2 GRANT, each with the
    // Ethereum block and authVersion it names, a revoke 0 and 0, the
    // record read first (8.1). Nothing changes at the anchor; rule version
    // 2's activation writes its accounts'.
    if anchor.is_none() && a.rules.auth_source_on() {
        let source = if kind == Kind::Grant { AuthSource::GRANT } else { AuthSource::CHAIN };
        let (ref_block_number, auth_version) =
            if seats_something(it) { (it.ref_block_number, it.auth_version) } else { (0, 0) };
        AuthSource { source, ref_block_number, auth_version }.put_if_changed(s, &account)?;
        out.source = Some(source);
    }
    Ok(Ok(out))
}

/// A kind 2's refusal at its own fields (8.1): kind 1's field moved to
/// GrantAuthorization's, `wallet` 1 for checks 6 and 9, `authVersion` 2
/// for checks 7 and 8, `refBlockNumber` 3 for check 7's bound, `keys` 5
/// for checks 2, 5, 7's second part, 10 and 12, and `walletSignature` 6
/// for check 4. Check 6a's names field 1 already. A kind 6's too (rule
/// version 19): the signer's tests at `walletSignature` 6, and
/// `delegateSeq`, a kind 5's field 10, at 7.
fn grant_detail(r: Reject) -> Reject {
    if r.code == codes::AUTH_GRANT_CLOSED {
        return r;
    }
    let field = match r.detail >> 16 {
        2 => 1,
        3 => 2,
        4 => 3,
        7 => 5,
        9 => 6,
        10 => 7,
        f => f,
    };
    Reject::field(r.code, field, r.detail & 0xFFFF)
}

/// Kind 3's checks, in order (8.1, rule version 2), then its writes:
/// 1. `day` the block's day, else 0x2C1D REJOIN_DAY (field 3);
/// 2. `keyId`'s KeyAuth NAMED and the account's, else 0x2C1E REJOIN_KEY
///    (field 2);
/// 3. the account off the candidate list, and 4. a counted vote since its
///    last authorization or rejoin, `lastVoteMs` above `authorizedMs`,
///    else 0x2C1F REJOIN_NOT_DUE (field 1); from rule version 12
///    (the fence) an address account's wallet not fenced at the
///    block's time (`wallet::Fence`), else 0x2C29 AUTH_KEY_FENCED
///    (field 1), as check 6 refuses a kind 1;
/// 5. check 9, its weight above 0, 0 before the first TDH day applies
///    (`weight_in_force`), else 0x2C16 AUTH_NO_TDH (field 1);
/// 6. check 12, the list below `maxCandidates`, else 0x2C1B
///    AUTH_LIST_FULL (field 1);
/// 7. `signature` over `rejoin_digest` by that KeyAuth's pubkey, under the
///    vote's DST, else 0x2C1E REJOIN_KEY (field 4).
///
/// It writes two things, in order (8.1):
/// ValidatorAuth's `authorizedMs` the block's time, `authDay` its day,
/// `weight` and `weightDay` as an authorization's step 2 writes them,
/// `authVersion` and `lastVoteMs` as they were; then the account's
/// candidate entry, whole, as a join. So the lease starts again and the
/// account counts in X only by voting again. It reads and writes no
/// AuthSource: a rejoin leaves `refBlockNumber`, the seat's key, as it
/// was.
fn rejoin(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    env: &Env<'_>,
    rj: &Rejoin,
) -> Result<Result<Applied, Reject>, ExecError> {
    let a = at(&*s, cx)?;
    if rj.day != a.day {
        return Ok(Err(Reject::field(codes::REJOIN_DAY, 3, 0)));
    }
    let account = rj.account;
    let Some(rec) = key_auth(&*s, &rj.key_id)?.filter(|r| r.account == account && r.status == KeyAuth::NAMED) else {
        return Ok(Err(Reject::field(codes::REJOIN_KEY, 2, 0)));
    };
    let va = typed::get_present::<ValidatorAuth, _>(
        &*s,
        &keys::validator_auth(&account),
        "a NAMED key's account with no ValidatorAuth",
    )?;
    if va.candidate_at != 0 || va.last_vote_ms <= va.authorized_ms {
        return Ok(Err(Reject::field(codes::REJOIN_NOT_DUE, 1, 0)));
    }
    if a.rules.validator_seat() {
        if let Some(w) = chain_tx::hash::word_address(&account) {
            if crate::wallet::fence_of(&*s, &w)?.at(a.now) {
                return Ok(Err(Reject::field(codes::AUTH_KEY_FENCED, 1, 0)));
            }
        }
    }
    let weight = weight_in_force(&*s, env, &a, &account)?;
    if weight == 0 {
        return Ok(Err(Reject::field(codes::AUTH_NO_TDH, 1, 0)));
    }
    if u64::from(roster::scan(&*s)?.candidates) >= a.rules.max_candidates() {
        return Ok(Err(Reject::field(codes::AUTH_LIST_FULL, 1, 0)));
    }
    let digest = rejoin_digest(&a.rules.network_id, &account, rj.day);
    let signed = cx.bls.decodes_signature(&rj.signature)
        && cx.bls.verify_counted(&digest, &[(&rec.pubkey.0, 1)], &rj.signature) == Counted::Verifies;
    if !signed {
        return Ok(Err(Reject::field(codes::REJOIN_KEY, 4, 0)));
    }
    let out = Applied { account, weight, ..Applied::default() };
    let renewed = ValidatorAuth { authorized_ms: a.now, auth_day: a.day, weight, weight_day: a.tdh_day, ..va };
    typed::put(s, &keys::validator_auth(&account), &renewed)?;
    roster::candidate_add(s, &account, a.rules.reads_through_bindings(), a.rules.validator_seat())?;
    Ok(Ok(out))
}

/// A block's AUTH (8.1), after VOTES: each item in order, its checks
/// against the state the items before it left, then its writes. The first
/// refusal makes the block invalid (`Refused`, `item` its place from 0).
/// Checks 4 and 5 run under `domain`, the start check's. `renewals` is the
/// block's, VOTES' reads in it already: a renewal's LapseSweep and chunk
/// reads go there, once a block (8.1).
pub fn apply(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    env: &Env<'_>,
    domain: &VerifiedRegistryDomain,
    items: &[Authorization],
    renewals: &mut super::lapse::Renewals,
) -> Result<Result<Vec<Applied>, Refused>, ExecError> {
    super::in_force(cx, env.params)?;
    let mut out = Vec::with_capacity(items.len());
    for (i, it) in items.iter().enumerate() {
        match metered(s, cx, env, domain, it, Kind::Authorization, By::Wallet, None, renewals)? {
            Ok(a) => out.push(a),
            Err(reject) => return refused_at(i, reject),
        }
    }
    Ok(Ok(out))
}

fn refused_at<T>(i: usize, reject: Reject) -> Result<Result<T, Refused>, ExecError> {
    let item = u16::try_from(i).map_err(|_| ExecError::Invariant("an AUTH section past 2^16 items"))?;
    Ok(Err(Refused { item, reject }))
}

/// `apply` over AUTH items of every kind (8.1), as a block's AUTH holds
/// them: kind 1 under every rule version; kinds 2 and 3 while the join
/// rules run (`Rules::grant_join_open`); kind 5 from rule version 19
/// (`Rules::wallet_delegates`), and kind 6 there while the join rules run
/// too; any other, 0x2C10 AUTH_KIND, as
/// `chain_tx::consensus::decode_auth_item_under` reads them. A kind 2 is
/// checked and applied as an authorization of principal and machine
/// group zero and no limited key, its refusal at GrantAuthorization's
/// fields; a kind 3 by `rejoin`, under its own work row, its cap wallets
/// counted as a kind 1's. A kind 5 is checked as a kind 1 and a kind 6 as
/// a kind 2, but for the signer: the wallet's delegate, in its own form
/// (`By::Delegate`, `delegate_signer`).
pub fn apply_items(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    env: &Env<'_>,
    domain: &VerifiedRegistryDomain,
    items: &[AuthItem],
    renewals: &mut super::lapse::Renewals,
) -> Result<Result<Vec<Applied>, Refused>, ExecError> {
    super::in_force(cx, env.params)?;
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
    let (open, delegates) = (rules.grant_join_open(), rules.wallet_delegates());
    let (chain, grant) = (Kind::Authorization, Kind::Grant);
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let got = match item {
            AuthItem::Authorization(it) => metered(s, cx, env, domain, it, chain, By::Wallet, None, renewals)?,
            AuthItem::ByDelegate(it, seq) if delegates => {
                metered(s, cx, env, domain, it, chain, By::Delegate(*seq), None, renewals)?
            }
            AuthItem::ByDelegate(..) => Err(Reject::new(codes::AUTH_KIND)),
            _ if !open => Err(Reject::new(codes::AUTH_KIND)),
            AuthItem::Grant(g) => {
                let by = By::Wallet;
                metered(s, cx, env, domain, &g.authorization(), grant, by, None, renewals)?.map_err(grant_detail)
            }
            AuthItem::GrantByDelegate(g, seq) if delegates => {
                let by = By::Delegate(*seq);
                metered(s, cx, env, domain, &g.authorization(), grant, by, None, renewals)?.map_err(grant_detail)
            }
            AuthItem::GrantByDelegate(..) => Err(Reject::new(codes::AUTH_KIND)),
            AuthItem::Rejoin(rj) => meter(s, cx, true, false, |m| rejoin(m, cx, env, rj))?,
        };
        match got {
            Ok(a) => out.push(a),
            Err(reject) => return refused_at(i, reject),
        }
    }
    Ok(Ok(out))
}

/// The anchor's application of a genesis account (8.1, 4.7): every check
/// a block makes, with the file's weight in place of check 9's and the
/// file's `tdhDay` as `weightDay`; `authorizedMs` and `lastVoteMs` T0.
/// `signed` is the form its signature and proofs were made in: the chain's,
/// or a daily grant's (`Signed`), each under `domain`, the start check's.
#[allow(clippy::too_many_arguments)]
pub fn apply_genesis(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    env: &Env<'_>,
    domain: &VerifiedRegistryDomain,
    it: &Authorization,
    weight: u64,
    tdh_day: u32,
    t0: u64,
    signed: Signed,
) -> Result<Result<Applied, Reject>, ExecError> {
    // The anchor runs no lapse pass, so a genesis account's renewal, if
    // any, reads LapseSweep alone, which is no block's work.
    let g = Genesis { weight, tdh_day, t0, signed };
    let got = metered(s, cx, env, domain, it, Kind::Authorization, By::Wallet, Some(g), &mut Default::default())?;
    let out = match got {
        Ok(a) => a,
        Err(r) => return Ok(Err(r)),
    };
    let vk = keys::validator_auth(&out.account);
    let va = typed::get::<ValidatorAuth, _>(&*s, &vk)?;
    typed::put(s, &vk, &ValidatorAuth { last_vote_ms: t0, ..va })?;
    // 8.1's hook: the entry's lastVoteMs, T0.
    entries::set(s, &out.account, |e| e.last_vote_ms = t0)?;
    Ok(Ok(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::fixture::{mark, roster as day_list, sched, Marked, N0, NID};
    use crate::params::{Block, Params};
    use crate::settle::EveryHolder;
    use crate::tdh::{HeldLists, Lists, TdhLeaf};
    use crate::typed::AddressBinding;
    use chain_state::State;
    use chain_tx::consensus::AuthKey;
    use chain_tx::testing::Wallet;

    #[test]
    fn kept_sigs_keys_every_byte_a_check_reads() {
        // A pool's memo (`KeptSigs`) answers only for the bytes its answer
        // was computed from: check 4's for a digest and a signature, check
        // 5's for a digest, a key and a proof. Another digest under the
        // same signature, or another key or digest under the same proof,
        // misses, and check 4 through it recovers again.
        let w = Wallet::from_seed(b"kept sigs");
        let (d1, d2) = ([1u8; 32], [2u8; 32]);
        let sig = w.sign(&d1);
        let mut m = KeptSigs::new(16);
        assert_eq!(recover_kept(&mut m, &d1, &sig), Ok(w.address()));
        assert_eq!((m.computed, m.wallet(&d1, &sig)), (1, Some(Ok(w.address()))));
        assert_eq!(m.wallet(&d2, &sig), None, "another digest, the same signature");
        let mut other = sig;
        other[0] ^= 1;
        assert_eq!(m.wallet(&d1, &other), None, "another signature");
        // Through check 4: d2 recovers again, to another wallet.
        let again = recover_kept(&mut m, &d2, &sig);
        assert_eq!((m.computed, again), (2, chain_tx::sig::recover_secp256k1(&d2, &sig)));
        assert_ne!(again, Ok(w.address()));
        // Check 5's answers.
        let (pk, pop) = ([3u8; 48], [4u8; 96]);
        m.keep_pop(&d1, &pk, &pop, true);
        assert_eq!(m.pop(&d1, &pk, &pop), Some(true));
        assert_eq!(m.pop(&d1, &[5u8; 48], &pop), None, "another key, the same digest and proof");
        assert_eq!(m.pop(&d2, &pk, &pop), None, "another digest");
        assert_eq!(m.pop(&d1, &pk, &[6u8; 96]), None, "another proof");
        // Past `most` it starts again: a forgotten answer, never another.
        let mut small = KeptSigs::new(1);
        small.keep_pop(&d1, &pk, &pop, true);
        small.keep_pop(&d2, &pk, &pop, false);
        assert_eq!((small.pop(&d1, &pk, &pop), small.pop(&d2, &pk, &pop)), (None, Some(false)));
    }

    fn wallet(seed: &str) -> Wallet {
        Wallet::from_seed(seed.as_bytes())
    }

    /// TDH day N0 applied, each wallet a cluster of its own with `tdh`.
    fn world(weights: &[([u8; 20], u64)]) -> (State, HeldLists) {
        let mut s = State::new();
        let mut leaves: Vec<TdhLeaf> = weights
            .iter()
            .map(|(w, x)| TdhLeaf { wallet: *w, cid: [w[0]; 32], identity_tdh: *x, wallet_tdh: *x, wallet_count: 1 })
            .collect();
        leaves.sort_by_key(|l| l.wallet);
        let mut held = HeldLists::new();
        let d = held.insert_lists(N0, Lists { leaves, changes: vec![], pairs: vec![], actors: vec![] }).unwrap();
        typed::put(&mut s, &keys::tdh_day(N0), &d.tdh_day()).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: N0 }).unwrap();
        (s, held)
    }

    /// The main network's registry domain as the start check gives it.
    fn main_domain() -> VerifiedRegistryDomain {
        VerifiedRegistryDomain { domain: chain_tx::consensus::registry_domain() }
    }

    /// `w`'s authorization of test keys `(seed, share)`, its proofs and
    /// signature good, in the main family's salt.
    fn auth(w: &Wallet, principal: B32, version: u64, ks: &[(u8, u16)]) -> Authorization {
        let keys = ks
            .iter()
            .map(|&(seed, share)| {
                let pubkey = [seed; 48];
                let pop = mark(&pop_digest(&NID, &validator_key_id(&pubkey), &w.address()), 1);
                AuthKey { pubkey, share, pop }
            })
            .collect();
        let mut it = Authorization {
            wallet: w.address(),
            principal,
            auth_version: version,
            ref_block_number: 0,
            ref_block_hash: ZERO32,
            machine_group: ZERO32,
            keys,
            limited_key: None,
            wallet_signature: [0; 65],
        };
        it.wallet_signature = w.sign(&it.digest(&NID, main_domain().domain()));
        it
    }

    fn kid(seed: u8) -> B32 {
        validator_key_id(&[seed; 48])
    }

    #[test]
    fn check_6_under_native_membership() {
        // 1.14 (N4): principal zero names the wallet's address account,
        // bound or not, with keys or without; a non-zero principal fails
        // 0x2C13, field 2, even the wallet's own identity's. Rule set L's
        // check refuses keys from a bound wallet at principal zero.
        let w = Wallet::from_seed(b"native check 6");
        let p: B32 = [0x5c; 32];
        let mut s = State::new();
        typed::put(&mut s, &keys::principal(&p), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        let a = address_word(&w.address());
        let refused = Ok(Err(Reject::field(codes::AUTH_ACCOUNT, 2, 0)));
        for (bound, native) in [(false, true), (true, true), (false, false)] {
            let mut v = s.copy_full();
            if bound {
                let b = AddressBinding { principal_id: p, ..AddressBinding::default() };
                typed::put(&mut v, &keys::address_binding(&w.address()), &b).unwrap();
            }
            assert_eq!(account(&v, &auth(&w, ZERO32, 1, &[(1, 1)]), native), Ok(Ok(a)), "keys, bound {bound}");
            assert_eq!(account(&v, &auth(&w, ZERO32, 1, &[]), native), Ok(Ok(a)), "no keys, bound {bound}");
        }
        let mut v = s.copy_full();
        let b = AddressBinding { principal_id: p, ..AddressBinding::default() };
        typed::put(&mut v, &keys::address_binding(&w.address()), &b).unwrap();
        assert_eq!(account(&v, &auth(&w, p, 1, &[(1, 1)]), true), refused, "an identity authorizes no validator");
        assert_eq!(account(&v, &auth(&w, p, 1, &[(1, 1)]), false), Ok(Ok(p)), "rule set L's");
        assert_eq!(account(&v, &auth(&w, ZERO32, 1, &[(1, 1)]), false), refused, "rule set L: a bound wallet's keys");
    }

    /// AUTH at `slot` (four slots a day from day N0).
    fn run(s: &mut State, held: &HeldLists, slot: u64, items: &[Authorization]) -> Result<Vec<Applied>, Refused> {
        try_run(s, held, slot, items).unwrap()
    }

    /// `run`, a stopped block's error given back.
    fn try_run(
        s: &mut State,
        held: &HeldLists,
        slot: u64,
        items: &[Authorization],
    ) -> Result<Result<Vec<Applied>, Refused>, ExecError> {
        try_run_in(s, held, slot, items, &sched(2))
    }

    /// `try_run` under schedule `sc`.
    fn try_run_in(
        s: &mut State,
        held: &HeldLists,
        slot: u64,
        items: &[Authorization],
        sc: &chain_tx::schedule::Schedule,
    ) -> Result<Result<Vec<Applied>, Refused>, ExecError> {
        let (sc, r) = (sc.clone(), day_list());
        // The block's rule values are its slot's (`consensus::in_force`).
        let params = Params::new(sc.rules_at(slot).unwrap().clone());
        let cx = Cx8 {
            slot,
            parent_slot: slot - 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        };
        let env = Env {
            block: Block { height: 2, time_ms: sc.slot_start_ms(slot).unwrap() },
            params: &params,
            tdh: held,
            entry_ordinal: &crate::EntryOrdinal::new(),
        };
        let mut o = chain_state::Overlay::new(&*s);
        let out = apply(&mut o, &cx, &env, &main_domain(), items, &mut Default::default())?;
        let d = o.into_diff();
        if out.is_ok() {
            s.apply(&d).unwrap();
        }
        Ok(out)
    }

    /// Rule version 12's fence at check 6 (`wallet::Fence`): a kind 1 from
    /// a wallet whose own key is out of its rules, a HELPER or no member,
    /// fails 0x2C29 AUTH_KEY_FENCED, field 1, a revoke too, in a block and
    /// in the pool (`check_account`) alike. A full member's passes, and a
    /// wallet with no rules of its own as before; a waiting change counts
    /// from its appliesAtMs; rule version 11 reads no fence.
    #[test]
    fn check_6_refuses_a_fenced_wallet_from_rule_version_12() {
        use chain_tx::shared::{MEMBER_HELPER, MEMBER_WALLET};
        let w = wallet("a fenced wallet");
        let (s0, held) = world(&[(w.address(), 100)]);
        let v12 = sched(2).map_rule_sets(|r| r.clone().into_control_preview(0).with_seat());
        let v11 = sched(2).map_rule_sets(|r| r.clone().into_control_preview(0));
        assert!(v12.rules_at(1).unwrap().validator_seat() && !v11.rules_at(1).unwrap().validator_seat());
        let with = |own: Option<u8>, next: Option<(Option<u8>, u64)>| {
            let mut s = s0.copy_full();
            let rec = crate::wallet::fence_record(&w.address(), own, next);
            crate::wallet::put(&mut s, &w.address(), &rec, false).unwrap();
            s
        };
        let fenced = || Refused { item: 0, reject: refused(codes::AUTH_KEY_FENCED, 1, 0) };
        let names = || auth(&w, ZERO32, 1, &[(1, 1)]);
        let go = |s: &mut State, sc: &chain_tx::schedule::Schedule, it: Authorization| {
            try_run_in(s, &held, 1, &[it], sc).unwrap().map(|_| ())
        };
        assert_eq!(go(&mut s0.copy_full(), &v12, names()), Ok(()), "no rules of its own");
        assert_eq!(go(&mut with(Some(MEMBER_WALLET), None), &v12, names()), Ok(()), "a full member");
        for own in [Some(MEMBER_HELPER), None] {
            assert_eq!(go(&mut with(own, None), &v12, names()), Err(fenced()), "{own:?}");
            assert_eq!(go(&mut with(own, None), &v11, names()), Ok(()), "{own:?} under rule version 11");
        }
        // A revoke from a fenced key too: it takes the owner's validator
        // off no more than it puts one on.
        let mut s = s0.copy_full();
        assert_eq!(go(&mut s, &v12, names()), Ok(()));
        crate::wallet::put(&mut s, &w.address(), &crate::wallet::fence_record(&w.address(), None, None), false)
            .unwrap();
        let revoke = auth(&w, ZERO32, 2, &[]);
        assert_eq!(try_run_in(&mut s, &held, 5, &[revoke], &v12).unwrap().map(|_| ()), Err(fenced()));
        // A waiting change: from its appliesAtMs, the block's time.
        let at = v12.slot_start_ms(1).unwrap();
        assert_eq!(go(&mut with(Some(MEMBER_WALLET), Some((None, at + 1))), &v12, names()), Ok(()), "not yet due");
        assert_eq!(go(&mut with(Some(MEMBER_WALLET), Some((None, at))), &v12, names()), Err(fenced()), "due");
        assert_eq!(go(&mut with(None, Some((Some(MEMBER_WALLET), at))), &v12, names()), Ok(()), "back, due");
        // The pool's first checks say the same.
        let s = with(Some(MEMBER_HELPER), None);
        let (r, params) = (day_list(), Params::new(v12.rules_at(1).unwrap().clone()));
        let cx = Cx8 {
            slot: 1,
            parent_slot: 0,
            parent_root: [0; 32],
            sched: &v12,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        };
        let env = Env {
            block: Block { height: 2, time_ms: at },
            params: &params,
            tdh: &held,
            entry_ordinal: &crate::EntryOrdinal::new(),
        };
        assert_eq!(check_account(&s, &cx, &env, &names()).unwrap(), Err(fenced().reject));
    }

    fn va(s: &State, a: &B32) -> ValidatorAuth {
        typed::get::<ValidatorAuth, _>(s, &keys::validator_auth(a)).unwrap()
    }

    fn ka(s: &State, k: &B32) -> Option<KeyAuth> {
        key_auth(s, k).unwrap()
    }

    fn refused(code: u16, f: u32, i: u32) -> Reject {
        Reject::field(code, f, i)
    }

    #[test]
    fn an_account_names_drops_and_deletes_its_keys() {
        let w = wallet("auth a");
        let a = address_word(&w.address());
        let (mut s, held) = world(&[(w.address(), 50)]);
        // Day N0: keys 1 and 2. Receivable, ValidatorAuth, the keys in
        // ascending keyId order, and the candidate list.
        let got = run(&mut s, &held, 1, &[auth(&w, ZERO32, 1, &[(1, 1), (2, 3)])]).unwrap();
        let mut named = vec![kid(1), kid(2)];
        named.sort();
        assert_eq!((got[0].account, got[0].weight, got[0].named.clone()), (a, 50, named.clone()));
        assert_eq!(got[0].receivable, Some(w.address()));
        assert!(records::exists(&s, &keys::receivable(&w.address())).unwrap());
        let v = va(&s, &a);
        assert_eq!(
            (v.auth_version, v.auth_day, v.wallet, v.keys, v.listed, v.candidate_at),
            (1, N0, w.address(), 2, 2, 1)
        );
        assert_eq!((v.weight, v.weight_day, v.authorized_ms), (50, N0, u64::from(N0) * 86_400_000 + 21_600_000));
        for (i, k) in named.iter().enumerate() {
            let r = ka(&s, k).unwrap();
            assert_eq!((r.account, r.status, r.changed_day, r.index), (a, KeyAuth::NAMED, N0, i as u8));
        }
        assert_eq!(roster::scan(&s).unwrap().candidates, 1);
        // The same day: keys again refused (check 8), no keys accepted,
        // dropping both, which takes the account off the candidate list.
        let again = run(&mut s, &held, 2, &[auth(&w, ZERO32, 2, &[(1, 1)])]).unwrap_err();
        assert_eq!(again, Refused { item: 0, reject: refused(codes::AUTH_DAY, 3, 0) });
        let v1 = run(&mut s, &held, 2, &[auth(&w, ZERO32, 1, &[])]).unwrap_err();
        assert_eq!(v1.reject, refused(codes::AUTH_VERSION, 3, 0));
        let got = run(&mut s, &held, 2, &[auth(&w, ZERO32, 2, &[])]).unwrap();
        assert_eq!(got[0].dropped.len(), 2);
        assert!(named.iter().all(|k| ka(&s, k).unwrap().status == KeyAuth::DROPPED));
        let v = va(&s, &a);
        assert_eq!((v.keys, v.listed, v.candidate_at), (0, 2, 0));
        assert_eq!(roster::scan(&s).unwrap().candidates, 0);
        // Day N0 + 1: key 2 named again, NAMED from that day; key 1 stays
        // DROPPED, its drop a day old.
        let got = run(&mut s, &held, 5, &[auth(&w, ZERO32, 3, &[(2, 1)])]).unwrap();
        assert_eq!((got[0].named.clone(), got[0].deleted.clone()), (vec![kid(2)], vec![]));
        assert_eq!((ka(&s, &kid(2)).unwrap().status, ka(&s, &kid(2)).unwrap().changed_day), (KeyAuth::NAMED, N0 + 1));
        assert_eq!(ka(&s, &kid(1)).unwrap().status, KeyAuth::DROPPED);
        // Day N0 + 2: key 1, dropped two days before, leaves the list and its
        // KeyAuth goes; key 2 moves into its index.
        let got = run(&mut s, &held, 9, &[auth(&w, ZERO32, 4, &[(2, 1)])]).unwrap();
        assert_eq!(got[0].deleted, vec![kid(1)]);
        assert!(ka(&s, &kid(1)).is_none());
        assert_eq!((va(&s, &a).listed, ka(&s, &kid(2)).unwrap().index), (1, 0));
        assert_eq!(typed::get::<KeyAuthAt, _>(&s, &keys::key_auth_at(&a, 0)).unwrap().key_id, kid(2));
    }

    #[test]
    fn a_key_count_out_of_step_stops_the_block() {
        // ValidatorAuth.keys counts the account's NAMED keys, at most 255
        // (8.1): a state where naming one passes 255, or dropping one
        // passes 0, is one no rule makes, and the block stops.
        let w = wallet("auth counts");
        let a = address_word(&w.address());
        let (mut s, held) = world(&[(w.address(), 50)]);
        run(&mut s, &held, 1, &[auth(&w, ZERO32, 1, &[(1, 1), (2, 3)])]).unwrap();
        let k = keys::validator_auth(&a);
        let mut broken = s.copy_full();
        typed::put(&mut broken, &k, &ValidatorAuth { keys: 0, ..va(&s, &a) }).unwrap();
        // An empty list from a count of 0 is refused first, at check 7;
        // one naming another key drops both the next day.
        let empty = run(&mut broken.copy_full(), &held, 2, &[auth(&w, ZERO32, 2, &[])]).unwrap_err();
        assert_eq!(empty.reject, refused(codes::AUTH_KEYS, 7, 0));
        let why = try_run(&mut broken, &held, 5, &[auth(&w, ZERO32, 2, &[(3, 1)])]).unwrap_err();
        assert_eq!(why, ExecError::Invariant("a NAMED key its account does not count"));
        // Both dropped, then a count of 255 with key 2 named again.
        run(&mut s, &held, 2, &[auth(&w, ZERO32, 2, &[])]).unwrap();
        let full = ValidatorAuth { keys: 255, ..va(&s, &a) };
        typed::put(&mut s, &k, &full).unwrap();
        let why = try_run(&mut s, &held, 5, &[auth(&w, ZERO32, 3, &[(2, 1)])]).unwrap_err();
        assert_eq!(why, ExecError::Invariant("an account's NAMED keys past 255"));
    }

    #[test]
    fn auth_under_other_rule_values_stops() {
        // 3.4: AUTH reads the rule values in force at the block's slot; a
        // block given another set, here another network's, stops.
        let w = wallet("auth rules");
        let (s, held) = world(&[(w.address(), 50)]);
        let (sc, r) = (sched(2), day_list());
        let cx = Cx8 {
            slot: 1,
            parent_slot: 0,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        };
        let other = Params::with_later_ops();
        let env = Env {
            block: Block { height: 2, time_ms: sc.slot_start_ms(1).unwrap() },
            params: &other,
            tdh: &held,
            entry_ordinal: &crate::EntryOrdinal::new(),
        };
        let mut o = chain_state::Overlay::new(&s);
        let got = apply(&mut o, &cx, &env, &main_domain(), &[auth(&w, ZERO32, 1, &[(1, 1)])], &mut Default::default());
        assert_eq!(got, Err(ExecError::Invariant("the block's rule values are not the ones in force at its slot")));
    }

    #[test]
    fn who_may_take_a_key() {
        // Check 10: a key another account names is refused (0x2C17); a
        // DROPPED one until two days after its drop (0x2C18), then it moves;
        // a BARRED one never (0x2C1A). Check 9: no TDH, unless no keys; and
        // check 7: no keys only from an account with a ValidatorAuth.
        let (x, y, z) = (wallet("auth x"), wallet("auth y"), wallet("auth z"));
        let (mut s, held) = world(&[(x.address(), 40), (y.address(), 30)]);
        run(&mut s, &held, 1, &[auth(&x, ZERO32, 1, &[(5, 1)])]).unwrap();
        let named = run(&mut s, &held, 1, &[auth(&y, ZERO32, 1, &[(5, 1)])]).unwrap_err();
        assert_eq!(named.reject, refused(codes::KEY_NAMED, 7, 1));
        let none = run(&mut s, &held, 1, &[auth(&z, ZERO32, 1, &[(6, 1)])]).unwrap_err();
        assert_eq!(none.reject, refused(codes::AUTH_NO_TDH, 2, 0));
        let nothing = run(&mut s, &held, 1, &[auth(&z, ZERO32, 1, &[])]).unwrap_err();
        assert_eq!(nothing.reject, refused(codes::AUTH_KEYS, 7, 0), "no keys and no ValidatorAuth to revoke");
        run(&mut s, &held, 5, &[auth(&x, ZERO32, 2, &[])]).unwrap();
        // An empty list revokes, so it needs a NAMED key to
        // revoke: x, which names none since its revocation, may send no
        // other, a day on or not.
        for slot in [6, 9] {
            let again = run(&mut s, &held, slot, &[auth(&x, ZERO32, 3, &[])]).unwrap_err();
            assert_eq!(again.reject, refused(codes::AUTH_KEYS, 7, 0), "no keys once it names none, slot {slot}");
        }
        let changed = run(&mut s, &held, 9, &[auth(&y, ZERO32, 1, &[(5, 1)])]).unwrap_err();
        assert_eq!(changed.reject, refused(codes::KEY_CHANGED, 7, 1));
        let got = run(&mut s, &held, 13, &[auth(&y, ZERO32, 1, &[(5, 1)])]).unwrap();
        assert!(got[0].moved.is_empty(), "a DROPPED key is not moved: it named nobody");
        let r = ka(&s, &kid(5)).unwrap();
        let ya = address_word(&y.address());
        assert_eq!((r.account, r.status, r.changed_day, r.index), (ya, KeyAuth::NAMED, N0 + 3, 0));
        assert_eq!(va(&s, &address_word(&x.address())).listed, 0);
        let k = keys::key_auth(&kid(5));
        typed::put(&mut s, &k, &KeyAuth { status: KeyAuth::BARRED, ..r }).unwrap();
        let barred = run(&mut s, &held, 17, &[auth(&x, ZERO32, 3, &[(5, 1)])]).unwrap_err();
        assert_eq!(barred.reject, refused(codes::KEY_BARRED, 7, 1));
    }

    /// A limited key that is its struct's zero value is no limited key, as
    /// the reference's `has_limited` reads it (8.1, P28's optional): its
    /// CE is the absent option's and its digest lists none
    /// (`Authorization::limited`). So an address account's item holding
    /// one is applied as the item without it, with no principal needed, no
    /// grant written and the same work, where reading `limited_key` as a
    /// grant refused it at check 3 (0x010D, field 8).
    #[test]
    fn a_zero_limited_key_is_none() {
        use chain_tx::ops::CapabilityGrant;
        let w = wallet("auth zero grant");
        let (s, held) = world(&[(w.address(), 40)]);
        let zero = CapabilityGrant {
            grantee_kind: 0,
            grantee: ZERO32,
            grantee_key_type: 0,
            grantee_public_key: vec![],
            ops: vec![],
            flags: 0,
            scopes: vec![],
            budgets: vec![],
            not_before: 0,
            expires_at: 0,
            accept_mode: 0,
        };
        let plain = auth(&w, ZERO32, 1, &[(7, 1)]);
        let with_zero = Authorization { limited_key: Some(zero), ..plain.clone() };
        let rd = main_domain();
        assert_eq!(
            with_zero.digest(&NID, rd.domain()),
            plain.digest(&NID, rd.domain()),
            "the same digest, so the same signature"
        );
        assert_eq!(with_zero.limited(), None);
        let (mut a, mut b) = (s.copy_full(), s);
        let got = run(&mut a, &held, 1, &[with_zero]).unwrap();
        let want = run(&mut b, &held, 1, std::slice::from_ref(&plain)).unwrap();
        assert_eq!(got, want);
        assert_eq!((got[0].grant_id, got[0].named.clone()), (None, vec![kid(7)]));
        assert_eq!(a.roots(), b.roots(), "the same writes");
    }

    #[test]
    fn a_limited_key_is_a_grant_once() {
        // Checks 3 and 11: a limited key needs a principal (0x010D, field
        // 8); CAPABILITY_GRANT's handler checks run on a copy, so a refusal
        // writes nothing; an applied one writes its grant under
        // H("6529.AuthGrant.v1", digest) and AuthGrantSeen, which refuses
        // that grant id again (0x2C19).
        use chain_tx::ops::CapabilityGrant;
        let p1 = wallet("auth l1");
        let (mut s, held) = world(&[(p1.address(), 20)]);
        let p: B32 = [0x52; 32];
        let pr = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&p), &pr).unwrap();
        crate::bindings::bind(&mut s, &p, &p1.address(), 1, [0; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        let sk = chain_tx::testing::SessionKey::from_seed(b"auth limited");
        let grant = |expires_at| CapabilityGrant {
            grantee_kind: 1,
            grantee: sk.key_id(),
            grantee_key_type: 2,
            grantee_public_key: sk.public_key().to_vec(),
            ops: vec![0x0102],
            flags: 0,
            scopes: vec![],
            budgets: vec![
                chain_tx::ops::BudgetLimit { kind: 1, asset_id: ZERO32, limit: 1_000 },
                chain_tx::ops::BudgetLimit {
                    kind: 4,
                    asset_id: chain_tx::ids::asset_fake6529(),
                    limit: 10u128.pow(19),
                },
            ],
            not_before: 0,
            expires_at,
            accept_mode: 1,
        };
        let signed = |mut it: Authorization| {
            it.wallet_signature = p1.sign(&it.digest(&NID, main_domain().domain()));
            it
        };
        let with = |principal, g| signed(Authorization { limited_key: Some(g), ..auth(&p1, principal, 1, &[(9, 1)]) });
        let far = (u64::from(N0) + 30) * 86_400_000;
        let zero = run(&mut s, &held, 1, &[with(ZERO32, grant(far))]).unwrap_err();
        assert_eq!(zero.reject, refused(codes::FIELD_RULE, 8, 0));
        let mut full = s.copy_full();
        let max = Params::with_later_ops().max_session_keys;
        let now = typed::get::<Principal, _>(&full, &keys::principal(&p)).unwrap();
        typed::put(&mut full, &keys::principal(&p), &Principal { session_keys: max, ..now }).unwrap();
        let before = full.roots();
        let limit = run(&mut full, &held, 1, &[with(p, grant(far))]).unwrap_err();
        assert_eq!(limit.reject, refused(codes::SESSION_KEY_LIMIT, 0, 0), "the handler's check");
        assert_eq!(full.roots(), before);
        let it = with(p, grant(far));
        let got = run(&mut s, &held, 1, std::slice::from_ref(&it)).unwrap();
        let id = grant_id(&it.digest(&NID, main_domain().domain()));
        assert_eq!(got[0].grant_id, Some(id));
        assert!(records::exists(&s, &keys::capability(&id)).unwrap());
        assert!(records::exists(&s, &keys::auth_grant_seen(&id)).unwrap());
        // Check 8 holds a limited key with no keys to the account's one
        // authorization of the day (0x2C15).
        let lone = signed(Authorization { limited_key: Some(grant(far)), ..auth(&p1, p, 2, &[]) });
        let day = run(&mut s.copy_full(), &held, 2, &[lone]).unwrap_err();
        assert_eq!(day.reject, refused(codes::AUTH_DAY, 3, 0));
        // The same digest again, from a later day and authVersion 1 again
        // passing check 7 only on a state with no ValidatorAuth: the grant
        // id is seen.
        let mut t = s.copy_full();
        records::remove(&mut t, &keys::validator_auth(&p)).unwrap();
        let seen = run(&mut t, &held, 5, std::slice::from_ref(&it)).unwrap_err();
        assert_eq!(seen.reject, refused(codes::AUTH_GRANT_SEEN, 8, 0));
    }

    /// Rule version 18's rule set on the fixture's clock (`sched`'s slots):
    /// the champions' preview on NID, co-signing opened at 17, then
    /// champion key creation at 18, as chain-tx's champion_keys tests
    /// compose it.
    fn rv18_on(r: &chain_tx::rules::Rules) -> chain_tx::rules::Rules {
        use chain_tx::rules::Rules;
        use chain_tx::{champion_keys as ck, cosign};
        let champs = Rules::champions_preview(NID);
        let r17 = cosign::opened(Rules { version: cosign::FROM_RULE_VERSION, ..champs }, 17);
        Rules { slot_ms: r.slot_ms, ..ck::opened(Rules { version: ck::RULE_VERSION, ..r17 }) }
    }

    #[test]
    fn no_limited_key_reaches_enroll_under_native_membership() {
        // Checks 3 and 6 under native membership, at rule versions 6 and
        // 18: a limited key of key type 2 from the wallet bound to c, an
        // ACTIVE PERSON and a released champion, fails at principal zero
        // 0x010D, field 8, and at c 0x2C13, field 2, before any of
        // CAPABILITY_GRANT's checks or the term key's run: nothing is
        // written, no Capability, no AuthGrantSeen and no ChampionTermKey.
        // Rule set L's enroll through AUTH is
        // a_limited_key_is_a_grant_once's.
        use chain_tx::ops::{budget, BudgetLimit, CapabilityGrant, ACCEPT_NONE, GRANTEE_KEY};
        let w = wallet("auth native limited");
        let c: B32 = [0x4e; 32];
        let sk = chain_tx::testing::SessionKey::from_seed(b"auth native limited key");
        let row6 = sched(2).map_rule_sets(|r| r.clone().into_row6_preview());
        let row18 = sched(2).map_rule_sets(rv18_on);
        for (v, sc) in [(6, &row6), (18, &row18)] {
            let rules = sc.rules_at(1).unwrap();
            assert!(rules.native_membership(), "rule version {v}");
            assert_eq!(rules.champion_keys(), v == 18, "rule version {v}");
            let (mut s, held) = world(&[(w.address(), 20)]);
            let pr = Principal {
                kind: Principal::PERSON,
                status: Principal::ACTIVE,
                flags: chain_tx::champions::PRINCIPAL_CHAMPION,
                ..Principal::default()
            };
            typed::put(&mut s, &keys::principal(&c), &pr).unwrap();
            crate::bindings::bind(&mut s, &c, &w.address(), 1, [0; 32], 0, 1, &rules.currency_asset).unwrap();
            let release = crate::typed::ChampionRelease { slot: 1, time_ms: u64::from(N0) * 86_400_000 };
            typed::put(&mut s, &keys::champion_release(&c), &release).unwrap();
            let g = CapabilityGrant {
                grantee_kind: GRANTEE_KEY,
                grantee: sk.key_id(),
                grantee_key_type: 2,
                grantee_public_key: sk.public_key().to_vec(),
                ops: vec![chain_tx::ops::code::PROFILE_REPLACE],
                flags: 0,
                scopes: vec![],
                budgets: vec![BudgetLimit { kind: budget::FEE, asset_id: rules.currency_asset, limit: 10u128.pow(19) }],
                not_before: 0,
                expires_at: (u64::from(N0) + 30) * 86_400_000,
                accept_mode: ACCEPT_NONE,
            };
            // The grant itself passes check 3's body rules, so c's refusal
            // is check 6's.
            let header = TxHeader { not_before: sc.slot_start_ms(1).unwrap(), ..TxHeader::default() };
            assert_eq!(Op::CapabilityGrant(g.clone()).check(&header, rules), Ok(()), "rule version {v}");
            let with = |principal| {
                let mut it = Authorization { limited_key: Some(g.clone()), ..auth(&w, principal, 1, &[(9, 1)]) };
                it.wallet_signature = w.sign(&it.digest(&NID, main_domain().domain()));
                it
            };
            let before = s.roots();
            let cases = [(ZERO32, refused(codes::FIELD_RULE, 8, 0)), (c, refused(codes::AUTH_ACCOUNT, 2, 0))];
            for (principal, want) in cases {
                let got = try_run_in(&mut s, &held, 1, &[with(principal)], sc).unwrap().unwrap_err();
                assert_eq!(got.reject, want, "rule version {v}");
                assert_eq!(s.roots(), before, "rule version {v}: nothing written");
            }
            let id = grant_id(&with(c).digest(&NID, main_domain().domain()));
            assert!(!records::exists(&s, &keys::capability(&id)).unwrap());
            assert!(!records::exists(&s, &keys::auth_grant_seen(&id)).unwrap());
            assert!(!records::exists(&s, &keys::champion_term_key(&c, 0)).unwrap());
        }
    }

    #[test]
    fn an_identitys_account_and_its_wallets_key() {
        // Check 6, and a NAMED key moving from a bound wallet's address
        // account to its identity, its changedDay kept.
        let (p1, p2) = (wallet("auth p1"), wallet("auth p2"));
        let (mut s, held) = world(&[(p1.address(), 20), (p2.address(), 25)]);
        let a1 = address_word(&p1.address());
        run(&mut s, &held, 1, &[auth(&p1, ZERO32, 1, &[(7, 1)])]).unwrap();
        let p: B32 = [0x51; 32];
        let person = |status| Principal { kind: Principal::PERSON, status, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&p), &person(Principal::ACTIVE)).unwrap();
        let unbound = run(&mut s, &held, 5, &[auth(&p1, p, 1, &[(7, 1)])]).unwrap_err();
        assert_eq!(unbound.reject, refused(codes::AUTH_ACCOUNT, 2, 0));
        crate::bindings::bind(&mut s, &p, &p1.address(), 1, [0; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        crate::bindings::bind(&mut s, &p, &p2.address(), 1, [0; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        let zero = run(&mut s, &held, 5, &[auth(&p1, ZERO32, 2, &[(8, 1)])]).unwrap_err();
        assert_eq!(zero.reject, refused(codes::AUTH_ACCOUNT, 2, 0), "a bound wallet names keys for its principal");
        // With no keys it may still revoke for its own address account.
        let mut t = s.copy_full();
        let got = run(&mut t, &held, 5, &[auth(&p1, ZERO32, 2, &[])]).unwrap();
        assert_eq!((got[0].account, got[0].dropped.clone()), (a1, vec![kid(7)]));
        for (status, code) in [(Principal::HELD, codes::IDENTITY_HELD), (Principal::MERGED, codes::MERGED)] {
            let mut t = s.copy_full();
            typed::put(&mut t, &keys::principal(&p), &person(status)).unwrap();
            assert_eq!(run(&mut t, &held, 5, &[auth(&p1, p, 1, &[(7, 1)])]).unwrap_err().reject, refused(code, 2, 0));
        }
        // 7.3 and 1.9: a validator account is an identity or an address
        // account, never a shared account. A wallet bound to a SHARED
        // principal names no keys for it.
        let mut t = s.copy_full();
        let shared = Principal { kind: Principal::SHARED, ..person(Principal::ACTIVE) };
        typed::put(&mut t, &keys::principal(&p), &shared).unwrap();
        let no = run(&mut t, &held, 5, &[auth(&p1, p, 1, &[(7, 1)])]).unwrap_err();
        assert_eq!(no.reject, refused(codes::AUTH_ACCOUNT, 2, 0), "a shared account is no validator account");
        let got = run(&mut s, &held, 5, &[auth(&p2, p, 1, &[(7, 1)])]).unwrap();
        assert_eq!((got[0].account, got[0].weight), (p, 45), "the identity's weight over both wallets");
        assert_eq!(got[0].moved, vec![(kid(7), a1)]);
        let r = ka(&s, &kid(7)).unwrap();
        assert_eq!((r.account, r.changed_day), (p, N0), "it named p from the binding already");
        let v1 = va(&s, &a1);
        assert_eq!((v1.keys, v1.listed, v1.candidate_at), (0, 0, 0), "the address account leaves the list");
        assert_eq!(roster::scan(&s).unwrap().candidates, 1);
        let b = typed::get::<AddressBinding, _>(&s, &keys::address_binding(&p1.address())).unwrap();
        assert_eq!(b.principal_id, p);
    }

    #[test]
    fn a_limited_key_with_no_keys_is_bounded_and_stores_its_block() {
        // [L] 8.1's block bound (the draft rules lines
        // 50344-50348): an identity's kind 1 with a limited key and no keys
        // revokes its NAMED keys but enrolls a limited key, so it is no
        // revoke. From rule version 2 on check 7 bounds its block, the TDH
        // day in force's cutoff plus REF_BLOCK_MARGIN (0x2C28, field 4),
        // and AuthSource stores its own block and authVersion, not 0 and 0
        // (`seats_something`). p names a key on N0 under rule version 1,
        // then sends the item on N0 + 1 under the join rules.
        use chain_tx::ops::CapabilityGrant;
        let p1 = wallet("auth lk bound");
        let (mut s, held) = world(&[(p1.address(), 20)]);
        let p: B32 = [0x53; 32];
        let pr = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&p), &pr).unwrap();
        crate::bindings::bind(&mut s, &p, &p1.address(), 1, [0; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        let named = AuthItem::Authorization(Box::new(auth(&p1, p, 1, &[(9, 1)])));
        try_items(&mut s, &held, 1, &[named]).unwrap().unwrap();
        assert_eq!(va(&s, &p).keys, 1);
        let sk = chain_tx::testing::SessionKey::from_seed(b"auth limited bound");
        let grant = CapabilityGrant {
            grantee_kind: 1,
            grantee: sk.key_id(),
            grantee_key_type: 2,
            grantee_public_key: sk.public_key().to_vec(),
            ops: vec![0x0102],
            flags: 0,
            scopes: vec![],
            budgets: vec![
                chain_tx::ops::BudgetLimit { kind: 1, asset_id: ZERO32, limit: 1_000 },
                chain_tx::ops::BudgetLimit {
                    kind: 4,
                    asset_id: chain_tx::ids::asset_fake6529(),
                    limit: 10u128.pow(19),
                },
            ],
            not_before: 0,
            expires_at: (u64::from(N0) + 30) * 86_400_000,
            accept_mode: 1,
        };
        let lone = |block: u64| {
            let mut it =
                Authorization { limited_key: Some(grant.clone()), ref_block_number: block, ..auth(&p1, p, 2, &[]) };
            it.wallet_signature = p1.sign(&it.digest(&NID, main_domain().domain()));
            AuthItem::Authorization(Box::new(it))
        };
        let cutoff = typed::get::<TdhDay, _>(&s, &keys::tdh_day(N0)).unwrap().cutoff_number;
        let bound = cutoff + REF_BLOCK_MARGIN;
        let past = try_items(&mut s.copy_full(), &held, 5, &[lone(bound + 1)]).unwrap().unwrap_err();
        assert_eq!(past.reject, refused(codes::AUTH_REF_BLOCK, 4, 0));
        let got = try_items(&mut s, &held, 5, &[lone(bound)]).unwrap().unwrap();
        assert_eq!((got[0].account, got[0].source), (p, Some(AuthSource::CHAIN)));
        assert!(got[0].grant_id.is_some(), "the limited key enrolled");
        let rec = AuthSource::read(&s, &p).unwrap().expect("its AuthSource");
        assert_eq!((rec.source, rec.ref_block_number, rec.auth_version), (AuthSource::CHAIN, bound, 2));
        assert_eq!(va(&s, &p).keys, 0, "its NAMED key revoked");
    }

    /// `fixture::sched`'s rules from day N0, then rule version 2, the join
    /// rules, from N0 + 1, slot 4.
    fn join_sched() -> chain_tx::schedule::Schedule {
        use chain_tx::schedule::{Entry, Schedule};
        let r = sched(2).rules_at(0).unwrap().clone();
        let t0 = u64::from(N0) * 86_400_000;
        Schedule::new_l(vec![Entry::new(1, r.params(), 0, t0), Entry::new(2, vec![], 4, t0 + 86_400_000)], NID)
    }

    /// AUTH items of every kind at `slot` on `join_sched` (`apply_items`).
    fn try_items(
        s: &mut State,
        held: &HeldLists,
        slot: u64,
        items: &[AuthItem],
    ) -> Result<Result<Vec<Applied>, Refused>, ExecError> {
        try_items_in(s, held, slot, items, &join_sched())
    }

    /// `try_items` under schedule `sc`.
    fn try_items_in(
        s: &mut State,
        held: &HeldLists,
        slot: u64,
        items: &[AuthItem],
        sc: &chain_tx::schedule::Schedule,
    ) -> Result<Result<Vec<Applied>, Refused>, ExecError> {
        let (sc, r) = (sc.clone(), day_list());
        let params = Params::new(sc.rules_at(slot).unwrap().clone());
        let cx = Cx8 {
            slot,
            parent_slot: slot - 1,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        };
        let env = Env {
            block: Block { height: 2, time_ms: sc.slot_start_ms(slot).unwrap() },
            params: &params,
            tdh: held,
            entry_ordinal: &crate::EntryOrdinal::new(),
        };
        let mut o = chain_state::Overlay::new(&*s);
        let out = apply_items(&mut o, &cx, &env, &main_domain(), items, &mut Default::default())?;
        let d = o.into_diff();
        if out.is_ok() {
            s.apply(&d).unwrap();
        }
        Ok(out)
    }

    #[test]
    fn a_rejoin_checks_in_order_then_writes() {
        // AUTH kind 3 (8.1). Under rule version 1 it
        // fails 0x2C10. Under the join rules, on N0 + 1: not due while
        // listed or with no vote since its authorization (0x2C1F, field 1);
        // then the day (0x2C1D, field 3), the key (0x2C1E, field 2), the
        // list's room (0x2C1B, field 1) and the signature (0x2C1E, field 4).
        // Applied, it writes authorizedMs the block's time and authDay its
        // day, lastVoteMs and authVersion kept, and the account
        // joins the list; it reads and writes no AuthSource. A second the
        // same day is not due.
        use crate::typed::RosterScan;
        let w = wallet("auth rejoin");
        let a = address_word(&w.address());
        let (mut s, held) = world(&[(w.address(), 50)]);
        let k1 = AuthItem::Authorization(Box::new(auth(&w, ZERO32, 1, &[(1, 1)])));
        try_items(&mut s, &held, 1, &[k1]).unwrap().unwrap();
        let rj = |day: u32, key: u8, signed_day: u32| {
            let signature = mark(&rejoin_digest(&NID, &a, signed_day), 1);
            AuthItem::Rejoin(Rejoin { account: a, key_id: kid(key), day, signature })
        };
        let no = |s: &State, slot: u64, item: AuthItem| {
            try_items(&mut s.copy_full(), &held, slot, &[item]).unwrap().unwrap_err().reject
        };
        assert_eq!(no(&s, 1, rj(N0, 1, N0)), Reject::new(codes::AUTH_KIND), "rule version 1");
        let day = N0 + 1;
        assert_eq!(no(&s, 5, rj(day, 1, day)), refused(codes::REJOIN_NOT_DUE, 1, 0), "listed");
        // Off the list, as the lapse sweep leaves it, its key still NAMED.
        roster::candidate_remove(&mut s, &a).unwrap();
        assert_eq!(no(&s, 5, rj(day, 1, day)), refused(codes::REJOIN_NOT_DUE, 1, 0), "no vote since");
        let before = va(&s, &a);
        let voted = ValidatorAuth { last_vote_ms: before.authorized_ms + 1, ..before.clone() };
        typed::put(&mut s, &keys::validator_auth(&a), &voted).unwrap();
        assert_eq!(no(&s, 5, rj(N0, 1, N0)), refused(codes::REJOIN_DAY, 3, 0), "another day");
        assert_eq!(no(&s, 5, rj(day, 2, day)), refused(codes::REJOIN_KEY, 2, 0), "no key of the account's");
        let mut full = s.copy_full();
        let max = join_sched().rules_at(5).unwrap().max_candidates();
        let sc = roster::scan(&full).unwrap();
        typed::put(&mut full, &keys::roster_scan(), &RosterScan { candidates: max as u32, ..sc }).unwrap();
        assert_eq!(no(&full, 5, rj(day, 1, day)), refused(codes::AUTH_LIST_FULL, 1, 0), "the list full");
        assert_eq!(no(&s, 5, rj(day, 1, N0)), refused(codes::REJOIN_KEY, 4, 0), "signed for another day");
        let got = try_items(&mut s, &held, 5, &[rj(day, 1, day)]).unwrap().unwrap();
        assert_eq!((got[0].account, got[0].weight, got[0].source), (a, 50, None));
        assert_eq!(AuthSource::read(&s, &a).unwrap(), None, "no AuthSource");
        let after = va(&s, &a);
        let t5 = join_sched().slot_start_ms(5).unwrap();
        assert_eq!(
            (after.authorized_ms, after.auth_day, after.last_vote_ms, after.auth_version, after.weight),
            (t5, day, voted.last_vote_ms, 1, 50)
        );
        assert_ne!(after.candidate_at, 0, "listed again");
        assert_eq!(no(&s, 5, rj(day, 1, day)), refused(codes::REJOIN_NOT_DUE, 1, 0), "a second the same day");
    }

    #[test]
    fn a_rejoin_from_a_fenced_wallet_fails_from_rule_version_12() {
        // Kind 3 under rule version 12's fence: due, its key NAMED, but
        // its wallet's own key out of the wallet's rules, 0x2C29 field 1;
        // a full member again, it rejoins.
        use chain_tx::shared::{MEMBER_HELPER, MEMBER_WALLET};
        let sc = join_sched().map_rule_sets(|r| match r.version >= chain_tx::rules::JOIN_RULE_VERSION {
            true => r.clone().into_control_preview(0).with_seat(),
            false => r.clone(),
        });
        assert!(sc.rules_at(5).unwrap().validator_seat());
        let w = wallet("auth rejoin fenced");
        let a = address_word(&w.address());
        let (mut s, held) = world(&[(w.address(), 50)]);
        let k1 = AuthItem::Authorization(Box::new(auth(&w, ZERO32, 1, &[(1, 1)])));
        try_items_in(&mut s, &held, 1, &[k1], &sc).unwrap().unwrap();
        roster::candidate_remove(&mut s, &a).unwrap();
        let before = va(&s, &a);
        typed::put(
            &mut s,
            &keys::validator_auth(&a),
            &ValidatorAuth { last_vote_ms: before.authorized_ms + 1, ..before },
        )
        .unwrap();
        let day = N0 + 1;
        let rj = || {
            let signature = mark(&rejoin_digest(&NID, &a, day), 1);
            AuthItem::Rejoin(Rejoin { account: a, key_id: kid(1), day, signature })
        };
        let rules_of = |s: &mut State, own: u8| {
            crate::wallet::put(s, &w.address(), &crate::wallet::fence_record(&w.address(), Some(own), None), false)
                .unwrap();
        };
        let mut fenced = s.copy_full();
        rules_of(&mut fenced, MEMBER_HELPER);
        let got = try_items_in(&mut fenced, &held, 5, &[rj()], &sc).unwrap().unwrap_err();
        assert_eq!(got.reject, refused(codes::AUTH_KEY_FENCED, 1, 0));
        rules_of(&mut s, MEMBER_WALLET);
        assert_eq!(try_items_in(&mut s, &held, 5, &[rj()], &sc).unwrap().unwrap()[0].account, a);
    }

    #[test]
    fn a_grants_refusal_names_its_own_fields() {
        // A kind 2's refusal (8.1): kind 1's fields 2, 3, 4, 7 and 9
        // become GrantAuthorization's 1, 2, 3, 5 and 6, the key's index
        // kept; check 6a's 0x2C1C names field 1 already.
        for (kind1, kind2) in [(2, 1), (3, 2), (4, 3), (7, 5), (9, 6)] {
            assert_eq!(grant_detail(refused(codes::AUTH_KEYS, kind1, 3)), refused(codes::AUTH_KEYS, kind2, 3));
        }
        let closed = refused(codes::AUTH_GRANT_CLOSED, 1, 0);
        assert_eq!(grant_detail(closed), closed);
    }

    /// The one way to sign (rule version 18, whatever the gate): the
    /// wallet's signature is a key's, so a wallet that signs by approval
    /// fails KEY_ON_APPROVAL_WALLET (0x021A) at the wallet signature, field
    /// 9, its value unchanged. Below rule version 18, or without the
    /// approvals' flag, no mark is read.
    #[test]
    fn an_approval_signers_authorization_is_refused_where_the_approvals_run() {
        use chain_tx::rules::Rules;
        let w = wallet("an approval signer");
        let (mut s, held) = world(&[(w.address(), 100)]);
        crate::approvals::prove_signer(&mut s, &w.address()).unwrap();
        let was = s.get(&keys::receivable(&w.address())).unwrap();
        let open = |r: &Rules| Rules { version: chain_tx::approvals::RULE_VERSION, eth_approvals: true, ..r.clone() };
        let on = sched(2).map_rule_sets(open);
        let refused_at_9 = Refused { item: 0, reject: refused(codes::KEY_ON_APPROVAL_WALLET, 9, 0) };
        let names = || auth(&w, ZERO32, 1, &[(1, 1)]);
        let mut t = s.copy_full();
        assert_eq!(try_run_in(&mut t, &held, 1, &[names()], &on).unwrap().map(|_| ()), Err(refused_at_9));
        assert_eq!(t.get(&keys::receivable(&w.address())).unwrap(), was);
        assert_eq!(try_run_in(&mut s, &held, 1, &[names()], &sched(2)).unwrap().map(|_| ()), Ok(()));
    }

    // AUTH kinds 5 and 6, a wallet's delegate's, and check 7's top (rule
    // version 19).
    mod delegates;
}
