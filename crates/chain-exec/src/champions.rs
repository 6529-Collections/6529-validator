//! Founder-run champions in execution (rule version 17; chain-tx's
//! `champions` holds the parts with no state): how a transaction is found
//! to be a champion's, step 9's checks on it, the daily cap's writes, and
//! the freeze rule over state.
//!
//! - **A champion's transaction** (`of_tx`): its principal is a champion,
//!   whatever signs it, found by the flag on the Principal step 9 reads
//!   already; or entry 0 is a champion's wallet signing for any account,
//!   principal zero included, found by its Receivable at schemaVersion 2
//!   with `flags` bit 0, which the envelope reads already; its champion is
//!   the wallet's AddressBinding's principal (`wallet_champion`), a read
//!   the envelope makes already at an identity's principal but not at
//!   principal zero or a shared account's. The checks' price counts it at
//!   principal zero, and from rule version 17 at a shared account's
//!   principal too; a rule set that runs the champions without co-signing,
//!   which only a test composes, makes it there without charging it
//!   (`binding_charged`). A champion's wallet signing in any other role, a
//!   joiner, a fee mode 2 sponsor, a co-signer, a merge source, a new
//!   signer or, from rule version 17, a WALLET_COSIGNER entry's key, is
//!   refused (`signer_rule`), first of the wallet signers' checks
//!   (`signer_rule_in_order`). No other transaction reads a record more.
//! - **Step 9**, after the tip rule and the sponsor part and before the
//!   nonce (`check`), for a champion's transaction, reads the Champion, the
//!   REP total and the cap over the champion's wallet, and refuses it,
//!   inadmissible: frozen at the block's time by the record, or by the live
//!   score, REP + TDH on the current day, below zero (CHAMPION_FROZEN);
//!   paused (CHAMPION_PAUSED). After the fee's checks the day's `outToday`
//!   and `maxFee` over the cap refuse it too (`check_cap`, DAILY_OUT,
//!   header field 13).
//! - **The envelope** (`envelope`) writes the Champion's `outDay` and
//!   `outToday`, `maxFee` added, whatever the handler does. After a handler
//!   that succeeds (`after_handler`) the net fall of the wallet's and the
//!   champion's balances in the currency is added, or, past the cap, the
//!   handler fails DAILY_OUT, its writes undone, and is charged.
//! - **The freeze rule** (`run_rule`) moves the record's two times on the
//!   live score (`chain_tx::champions::Freeze::step`): in CHAMPION_CREATE,
//!   CHAMPION_UPDATE, a rating of a champion (RATING_SET, PTDH_RATE) and
//!   the daily champion pass (`scan`).
//! - **One key signs at a time** (rule version 18, `one_key`): in signer
//!   resolution, after a session key's own checks and before the signer
//!   rule, a key-type-2 key signs at a champion only as the key of the
//!   block's term, or of the term before while the block's term has none
//!   (NOT_RELEASED, TERM_CLOSED, header field 4, inadmissible).
//! - **A key grant signed before rule version 18** (`signed_before_keys`):
//!   step 9's item 5, after the nonce, refuses a key-type-2 CAPABILITY_GRANT
//!   at a champion whose header `ruleVersion` is below 18
//!   (SIGNED_BEFORE_KEYS, header field 1, inadmissible).

use chain_state::keys::{self, HolderKind};
use chain_state::records::{self, AccessError};
use chain_state::state::{StateView, StateWrite};
use chain_tx::champion_keys as ck;
use chain_tx::champions as ch;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::Admitted;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{TxHeader, ROLE_COSIGNER, ROLE_JOINER, ROLE_MERGE_SOURCE, ROLE_SPONSOR};
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::schema::Value;
use chain_tx::wallet_delegates::KEY_TYPE_DELEGATE;
use chain_tx::wallet_rules::ROLE_NEW_SIGNER;

use crate::error::{ExecError, Fail};
use crate::levels;
use crate::tdh::TdhInputs;
use crate::typed::{self, Balance, BoundAt, Champion, ChampionRelease, ChampionTermKey, Principal};

/// The Receivable's schemaVersion that marks a champion's one wallet.
pub const RECEIVABLE_SCHEMA_VERSION: u16 = 2;

/// Whether `w` is a champion's one wallet: its Receivable at schemaVersion
/// 2 with `flags` bit 0 (`chain_tx::champions::RECEIVABLE_CHAMPION_WALLET`).
/// `false` for a version 1 Receivable or none. A version 2 value whose
/// `flags` are 0 or set a bit no rule defines, which no writer writes, is
/// malformed: its decode refuses it (`records::decode_value_in`), a broken
/// record.
pub fn is_champion_wallet<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<bool, ExecError> {
    let k = keys::receivable(w);
    let Some(v) = view.get(&k).map_err(AccessError::State)? else { return Ok(false) };
    if records::schema_version_of(&v) == Some(records::SCHEMA_VERSION) {
        records::decode_value(keys::family::RECEIVABLE, &v).map_err(AccessError::Record)?;
        return Ok(false);
    }
    let (_, f) = records::decode_value_in(keys::family::RECEIVABLE, &v).map_err(AccessError::Record)?;
    let flags = f.first().and_then(Value::as_uint).ok_or(ExecError::Invariant("a Receivable's flags that aren't"))?;
    Ok(flags & u128::from(ch::RECEIVABLE_CHAMPION_WALLET) != 0)
}

/// The champion whose one wallet `w` is, or `None`: for a champion's
/// wallet (`is_champion_wallet`), its AddressBinding's principal, since the
/// wallet stays bound while its identity is a champion. A marked wallet
/// with no binding, which no rule leaves, names no champion, zero, whose
/// transaction step 9 refuses as frozen (`check`) rather than stop the
/// block.
pub fn wallet_champion<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<Option<B32>, ExecError> {
    if !is_champion_wallet(view, w)? {
        return Ok(None);
    }
    Ok(Some(crate::bindings::binding_of(view, w)?.map_or(ZERO32, |b| b.principal_id)))
}

/// Marks `w` a champion's one wallet: its Receivable at version 2 with
/// `flags` bit 0 (CHAMPION_CREATE), any bit a version 2 value already has
/// kept. Over no value or a version 1 value it writes bit 0 alone, as it
/// always has; an approval signer's value, bit 1, never meets it, since
/// the consent refuses an approval signer first (the one way to sign).
pub fn mark_wallet(s: &mut dyn StateWrite, w: &[u8; 20]) -> Result<(), ExecError> {
    let k = keys::receivable(w);
    let mut bits = u128::from(ch::RECEIVABLE_CHAMPION_WALLET);
    if let Some(v) = s.get(&k).map_err(AccessError::State)? {
        if records::schema_version_of(&v) != Some(records::SCHEMA_VERSION) {
            let (_, f) = records::decode_value_in(keys::family::RECEIVABLE, &v).map_err(AccessError::Record)?;
            let flags = f.first().and_then(Value::as_uint);
            bits |= flags.ok_or(ExecError::Invariant("a Receivable's flags that aren't"))?;
        }
    }
    records::write_in(s, &k, RECEIVABLE_SCHEMA_VERSION, vec![Value::Uint(bits)])?;
    Ok(())
}

/// 1.10's proof of W's address: its Receivable, written only where none
/// is present, so a champion's wallet's keeps its version 2. Every writer
/// of a Receivable after the anchor goes through it or writes only where
/// none is present.
pub fn prove(s: &mut dyn StateWrite, w: &[u8; 20]) -> Result<(), ExecError> {
    let k = keys::receivable(w);
    if !records::exists(&*s, &k)? {
        records::write(s, &k, vec![])?;
    }
    Ok(())
}

/// PENDING_CLAIM's proof of the claimant's address (1.10). From rule
/// version 17 (`from_17`) it is every other proof's (`prove`): the version
/// 1 presence record only where no Receivable is, so a champion's wallet's
/// version 2 stays and a proven address is not written again. Below 17 the
/// version 1 record is written whole, as it always was, so earlier blocks
/// replay byte for byte.
pub fn prove_claimant(s: &mut dyn StateWrite, w: &[u8; 20], from_17: bool) -> Result<(), ExecError> {
    if from_17 {
        return prove(s, w);
    }
    records::write(s, &keys::receivable(w), vec![])?;
    Ok(())
}

/// The champion a transaction is, and its one wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Whose {
    pub champion: B32,
    pub wallet: [u8; 20],
    /// Found through the wallet's Receivable, entry 0's, rather than the
    /// principal's flag: the wallet signs for another account than its
    /// champion, principal zero among them.
    pub via_wallet: bool,
}

/// The champion's one wallet: `BoundAt[(c, 0)]`.
pub fn one_wallet<V: StateView + ?Sized>(view: &V, c: &B32) -> Result<[u8; 20], ExecError> {
    Ok(typed::get::<BoundAt, _>(view, &keys::bound_at(c, 0))?.address)
}

/// Whose transaction `a` is, under a rule set that runs the champions: its
/// principal's, when that is a champion; else entry 0's wallet's champion,
/// when entry 0 is a champion's wallet. `None` otherwise, and always below
/// the champions' rule version.
pub fn of_tx<V: StateView + ?Sized>(view: &V, rules: &Rules, a: &Admitted) -> Result<Option<Whose>, ExecError> {
    of_signer(view, rules, &a.tx.header.principal, a.wallet_address())
}

/// `of_tx` for a transaction at `principal` whose entry 0 is `wallet`'s,
/// `Admitted::wallet_address`: a wallet's own key, `None` for a session
/// key. Chain-api's draft reads it before there is a transaction.
pub fn of_signer<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    principal: &B32,
    wallet: Option<[u8; 20]>,
) -> Result<Option<Whose>, ExecError> {
    if !rules.champions() {
        return Ok(None);
    }
    let p = *principal;
    if p != ZERO32 && typed::get::<Principal, _>(view, &keys::principal(&p))?.is_champion() {
        return Ok(Some(Whose { champion: p, wallet: one_wallet(view, &p)?, via_wallet: false }));
    }
    let Some(w) = wallet else { return Ok(None) };
    Ok(wallet_champion(view, &w)?.map(|c| Whose { champion: c, wallet: w, via_wallet: true }))
}

/// Whether step 9's champion checks for `whose` at `principal` charge the
/// wallet's AddressBinding, the read that finds the champion through
/// entry 0's wallet where the envelope doesn't make it (`CHECKS_ZERO`
/// against `CHECKS`, chain-tx's `work::champions`):
/// - at principal zero, under every rule set that runs the champions;
/// - from rule version 17, where co-signing opens
///   (`Rules::wallet_cosign_open`), wherever entry 0's wallet found the
///   champion (`Whose::via_wallet`): a shared account's principal, where the
///   champions' preview (test-only, the champions without co-signing) reads
///   it without charging, a known under-charge of price only. The spec puts
///   no gate on this charge (the draft rules in
///   draft A); the gate changes nothing on the table, which opens both in
///   row 17, since before co-signing opens no wallet can sign for a shared
///   principal's champion. At an
///   identity's principal that is not the champion's the envelope has read
///   the binding already, and signer resolution refuses the transaction
///   before step 9 compares its bound: the wallet is bound to the champion;
/// - never at the champion's own principal, where the Principal's flag
///   finds it and `BoundAt[(c, 0)]` is the one bound wallet cap(c) prices.
///
/// The rule set at the block decides, whatever `ruleVersion` the
/// transaction names.
pub fn binding_charged(rules: &Rules, principal: &B32, whose: Option<&Whose>) -> bool {
    *principal == ZERO32 || (rules.wallet_cosign_open() && whose.is_some_and(|w| w.via_wallet))
}

/// Step 9's champion terms for one transaction (`terms`). Step 9 adds
/// `bound` to its bound and meters `read` and `term_key`; chain-api's
/// draft adds `bound` to its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChampionTerms {
    /// The champion checks' reads (`admission_checks`), in the bound and
    /// the meter alike.
    pub read: u64,
    /// The term key's grant's reads (`term_key_grant`), in the meter.
    pub term_key: u64,
    /// The term key's grant's part of the least maxWork, its reads and its
    /// record (`term_key_least`), in the bound.
    pub term_key_least: u64,
    /// The one-key rule's reads at their most (`one_key`), in the bound
    /// alone.
    pub one_key: u64,
    /// Whether the transaction is at its champion's own principal, the
    /// champion found by the Principal's flag and not through a wallet.
    pub own_champion: bool,
}

impl ChampionTerms {
    /// What step 9's bound adds: the checks' reads, the term key's grant's
    /// least maxWork and the one-key rule's reads.
    pub fn bound(&self) -> u64 {
        self.read.saturating_add(self.term_key_least).saturating_add(self.one_key)
    }

    /// Only the Champion's own term grant can start the paired day.
    /// A sponsor never contributes to the Champion's paid counter.
    pub(crate) fn grant_day(&self, rules: &Rules, mode: u8) -> bool {
        self.own_champion
            && self.term_key != 0
            && matches!(mode, 0 | 3)
            && matches!(rules.joint_version(), 19 | 20)
            && rules.joint_19()
    }

    /// The bound reserves the two missing rows. Actual settlement counts
    /// only the reads, writes and positive growth used on this branch.
    pub fn bound_for(&self, rules: &Rules, mode: u8) -> u64 {
        if !self.grant_day(rules, mode) {
            return self.bound();
        }
        let bytes = GRANT_DAY_BYTES * u64::from(rules.state_ru_per_byte);
        self.bound().saturating_add(grant_day_work(rules, true)).saturating_add(bytes)
    }
}

// Principal and day fee records: 42 + 75 key bytes, 20 bytes each,
// and the existing 64-byte leaf cost on each new key.
pub(crate) const GRANT_DAY_BYTES: u64 = 42 + 75 + 2 * (20 + 64);

pub(crate) fn grant_day_work(rules: &Rules, fresh: bool) -> u64 {
    let p = rules.prices();
    4 * p.read() + (1 + u64::from(fresh)) * p.commit()
}

/// Step 9's champion terms for a transaction at `principal` whose entry 0
/// is a key of type `key_type`, running `op` under `rules`, `whose` its
/// champion (`of_tx`, `of_signer`).
pub fn terms(rules: &Rules, principal: &B32, key_type: u8, op: &Op, whose: Option<&Whose>) -> ChampionTerms {
    let binding = binding_charged(rules, principal, whose);
    let champion_read = chain_tx::work::champions::admission_checks(whose.is_some(), op, binding);
    // Champion key creation (rule version 18): the term key's grant, a
    // key-type-2 CAPABILITY_GRANT at the champion's own principal, reads
    // its release and its term's key, 6,100, in the bound and the meter
    // alike, whatever the reads find; its record's 178 bytes count in the
    // least maxWork too (`term_key_least`). The rule set at the block
    // decides, whatever `ruleVersion` the header names.
    let own_champion = whose.is_some_and(|w| !w.via_wallet && w.champion == *principal);
    let (term_key, term_key_least) = match own_champion {
        true => {
            (chain_tx::work::champions::term_key_grant(op, rules), chain_tx::work::champions::term_key_least(op, rules))
        }
        false => (0, 0),
    };
    // The one-key rule (rule version 18, "One key signs at a time"): a
    // key-type-2 key at the champion's own principal reads the release and
    // up to two term keys, 9,800 at most. Step 9 isn't metered, so this is
    // in the bound alone: step 9's meter never adds it (the draft rules
    // lines 849-858 and 30438-30454).
    let one_key_bound = chain_tx::work::champions::one_key(key_type, own_champion, rules);
    ChampionTerms { read: champion_read, term_key, term_key_least, one_key: one_key_bound, own_champion }
}

/// Step 9's signer rule (5.7's part 2, the first of the wallet signers'
/// checks): a champion's wallet signs only as entry 0. Each entry after
/// entry 0, in list order, whose address is a champion's wallet fails
/// CHAMPION_SIGNER naming its signature item, inadmissible: IDENTITY_JOIN's
/// joiner (the body's `wallet`, which step 8 proved), a fee mode 2
/// sponsor, each co-signer and merge source (`cosigners`, their addresses
/// in list order), each NEW_SIGNER (`new_signers`, the key addresses step
/// 8 verified, in list order) and, from rule version 17, where co-signing
/// opens role 8 (`Rules::wallet_cosign_open`), each WALLET_COSIGNER entry
/// by its key address (`role8`, each entry's wallet and the key address
/// step 8 verified, in list order), not the wallet it signs for. Their
/// Receivables are the ones the envelope reads to prove them.
///
/// It fails closed: an entry after entry 0 it can't give an address, a
/// role it doesn't know, a JOINER off IDENTITY_JOIN, a SPONSOR with no
/// fee mode 2 sponsor, or more entries of a role than addresses handed on,
/// fails SIGNATURE_LIST naming that entry, and addresses handed on beyond
/// the list's entries fail it naming the list. Step 5 and step 8 leave
/// none of these, so it is never reached; a later rule version that opens
/// a role places it here.
pub fn signer_rule<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    new_signers: &[[u8; 20]],
    role8: &[([u8; 20], [u8; 20])],
) -> Result<(), Fail> {
    signer_rule_keyed(view, rules, a, cosigners, new_signers, role8, &[])
}

/// `signer_rule` from rule version 19 (`wallet_delegates`). A keyType-24
/// entry after entry 0 is read by its key address d, not by the wallet it
/// signs for. `keys` holds each such entry's list index, counted from 0,
/// and d, as `Recovered::delegate_keys` holds them. So a later entry whose
/// d is a champion's wallet fails CHAMPION_SIGNER naming it. Entry 0's d
/// is never read, so a champion's wallet signs a contract wallet's entry 0
/// as its delegate. A keyType-24 entry with no key address in `keys`
/// fails closed, SIGNATURE_LIST naming it.
pub fn signer_rule_keyed<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    new_signers: &[[u8; 20]],
    role8: &[([u8; 20], [u8; 20])],
    keys: &[(usize, [u8; 20])],
) -> Result<(), Fail> {
    if !rules.champions() {
        return Ok(());
    }
    let item = |i: usize| u32::try_from(i + 1).unwrap_or(u32::MAX);
    let unplaced = |detail: u32| Fail::Rule(Reject::signatures(codes::SIGNATURE_LIST, detail));
    let sponsor = chain_tx::sponsor::mode2_sponsor(&a.tx.header);
    let (mut listed, mut news) = (cosigners.iter(), new_signers.iter());
    let mut keys8 = role8.iter().map(|(_, k)| k);
    for (i, e) in a.tx.signatures.iter().enumerate().skip(1) {
        let w = match e.role {
            ROLE_COSIGNER | ROLE_MERGE_SOURCE => listed.next(),
            ROLE_NEW_SIGNER => news.next(),
            chain_tx::cosign::ROLE if rules.wallet_cosign_open() => keys8.next(),
            ROLE_JOINER => match &a.op {
                Op::IdentityJoin(j) => Some(&j.wallet),
                _ => None,
            },
            ROLE_SPONSOR => sponsor.as_ref(),
            _ => None,
        };
        let w = w.ok_or_else(|| unplaced(item(i)))?;
        let key = keys.iter().find(|(j, _)| *j == i).map(|(_, d)| d);
        let w = if e.key_type == KEY_TYPE_DELEGATE { key.ok_or_else(|| unplaced(item(i)))? } else { w };
        if is_champion_wallet(view, w)? {
            return Err(Fail::Rule(Reject::signatures(codes::CHAMPION_SIGNER, item(i))));
        }
    }
    if listed.next().is_some() || news.next().is_some() || keys8.next().is_some() {
        return Err(unplaced(0));
    }
    Ok(())
}

/// Step 9's part 2 from rule version 17 up to the signer rule, then the
/// rule, so it runs first of the wallet signers' checks in admission
/// (`tx::admit_signed_at`) and in execution (`tx::run` and its kin) alike,
/// after part 1's identity checks (`signer::identity_checks`), which the
/// caller has run at principal `pr`, `None` at principal zero:
/// 1. a session key's own three checks (`signer::session_key`, 0x0206,
///    0x0207, 0x0208), then from rule version 18 the one-key rule
///    (`one_key`, 0x3157, 0x3158), and none of the next;
/// 2. a shared account as the principal of an operation not its own
///    (`envelope::SHARED_ACCOUNT_OPS`), KEY_NOT_BOUND naming header field
///    2;
/// 3. a PENDING_CLAIM, AWARD_DELIVERY_SET or AWARD_CLAIM with principal
///    zero on a bound address, 0x2101 (`handlers::pending::check_signer`),
///    as step 9 has always checked it, under the same rule set;
/// 4. the signer rule (`signer_rule`), every transaction's, a session
///    key's included, over `role8` too from rule version 17.
///
/// From rule version 17 the caller gives co-signing's refusal of P's
/// record, the keyId's or the keyId's EverydaySpend that it can't read
/// (`cosign::context`) between the identity checks and item 1, as 5.7
/// orders them, so it comes before items 1 to 4, a shared account's own
/// operations among them; co-signing's own check, its gate first, comes
/// after item 4.
///
/// Items 1 and 2 run again later in both paths, and item 3 in execution;
/// each reads what it read there and writes nothing. The one-key rule runs
/// here alone, in both paths. Below rule version
/// 17 nothing here runs. Step 9's body part, a champion's signature in a
/// body field, has no code: rule version 17 opens no field it reads, as
/// ORDER_FILL's `signed` is shut at step 6 (`market_ops::Open::of`).
#[allow(clippy::too_many_arguments)]
pub fn signer_rule_in_order<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    pr: Option<&Principal>,
    cosigners: &[[u8; 20]],
    new_signers: &[[u8; 20]],
    role8: &[([u8; 20], [u8; 20])],
    time_ms: u64,
) -> Result<(), Fail> {
    signer_rule_in_order_keyed(view, rules, a, pr, cosigners, new_signers, role8, &[], time_ms)
}

/// `signer_rule_in_order` with its signer rule reading each keyType-24
/// entry after entry 0 by its key address, from `keys`
/// (`signer_rule_keyed`, rule version 19).
#[allow(clippy::too_many_arguments)]
pub fn signer_rule_in_order_keyed<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    pr: Option<&Principal>,
    cosigners: &[[u8; 20]],
    new_signers: &[[u8; 20]],
    role8: &[([u8; 20], [u8; 20])],
    keys: &[(usize, [u8; 20])],
    time_ms: u64,
) -> Result<(), Fail> {
    if !rules.champions() {
        return Ok(());
    }
    let h = &a.tx.header;
    match pr {
        None => {
            if rules.reads_through_bindings()
                && !rules.held_transfers
                && chain_tx::ops::ADDRESS_ACCOUNT_OPS.contains(&a.op.code())
            {
                crate::handlers::pending::check_signer(view, h)?;
            }
        }
        Some(pr) if h.is_session_key() => {
            crate::signer::session_key(view, a, time_ms)?;
            one_key(view, rules, h, pr, time_ms)?;
        }
        Some(pr) => {
            if pr.kind == Principal::SHARED && !a.shared_account_allowed_in(rules) {
                return Err(Fail::Rule(Reject::header(codes::KEY_NOT_BOUND, 2)));
            }
        }
    }
    signer_rule_keyed(view, rules, a, cosigners, new_signers, role8, keys)
}

/// One key signs at a time (rule version 18, 5.7's item 2): under a rule
/// set that runs champion key creation, a key-type-2 key signing at a
/// champion c, the header's principal, whose Principal step 9 has read
/// (`pr`), signs only as c's term key at the block's time `time_ms`. With
/// no `ChampionRelease[c]` it fails NOT_RELEASED, and no term key is read.
/// Else the key must be `ChampionTermKey`'s for the block's term, counted
/// from the release's time, or, while that term has none stored, the term
/// before's; any other key fails TERM_CLOSED. A block before the release
/// or in a term past `u32` has no term, so it fails TERM_CLOSED too. Each
/// names header field 4, inadmissible and free. The rule set at the block
/// decides, whatever `ruleVersion` the header names. It reads 9,800 at
/// most, in step 9's bound alone (chain-tx's `work::champions::one_key`).
/// The section's rule and 5.7's item 2 are the draft rules lines 30438-30454
/// and 44168-44175.
pub fn one_key<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    h: &TxHeader,
    pr: &Principal,
    time_ms: u64,
) -> Result<(), Fail> {
    if !rules.champion_keys() || h.key_type != 2 || !pr.is_champion() {
        return Ok(());
    }
    let c = h.principal;
    let rk = keys::champion_release(&c);
    if !records::exists(view, &rk)? {
        return Err(Fail::Rule(Reject::header(codes::NOT_RELEASED, 4)));
    }
    let closed = || Fail::Rule(Reject::header(codes::TERM_CLOSED, 4));
    let t0 = typed::get::<ChampionRelease, _>(view, &rk)?.time_ms;
    let Some(now) = ck::term_of(t0, time_ms) else { return Err(closed()) };
    let signs = match term_key(view, &c, now)? {
        Some(k) => k == h.key_id,
        None => match now.checked_sub(1) {
            Some(before) => term_key(view, &c, before)?.is_some_and(|k| k == h.key_id),
            None => false,
        },
    };
    if signs {
        Ok(())
    } else {
        Err(closed())
    }
}

/// The keyId `ChampionTermKey[(c, term)]` holds, or `None` where no record
/// is.
fn term_key<V: StateView + ?Sized>(view: &V, c: &B32, term: u32) -> Result<Option<B32>, ExecError> {
    let k = keys::champion_term_key(c, term);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<ChampionTermKey, _>(view, &k)?.key_id))
}

/// A key grant signed before rule version 18 (1.5's exception, 5.7's item
/// 5): under a rule set that runs champion key creation, a CAPABILITY_GRANT
/// with `granteeKeyType` 2 at a champion, its own principal
/// (`at_champion`, by the Principal step 9 has read), whose header
/// `ruleVersion` is below 18, fails SIGNED_BEFORE_KEYS naming header field
/// 1, inadmissible and free, its nonce unused. Step 9 runs it after the
/// nonce, beside held transfers' 0x290E and the proposal forms' 0x2215. It
/// reads no state, and its bound is the section's own rule version, which
/// takes no schedule key. 1.5's fourth exception, the section's gate and
/// 5.7's item 5 are the draft rules lines 815-818, 30467-30484 and
/// 44236-44240.
pub fn signed_before_keys(rules: &Rules, a: &Admitted, at_champion: bool) -> Result<(), Fail> {
    let key_grant = matches!(&a.op, Op::CapabilityGrant(o) if o.grantee_key_type == 2);
    // A grant signed before the joint rule cannot silently become a term key.
    // Keep the original threshold for prior schedules and permit grants
    // signed in the first eligible row to cross into the next currency.
    let first = if rules.joint_19() { 19 } else { ck::RULE_VERSION };
    if rules.champion_keys() && at_champion && key_grant && a.tx.header.rule_version < first {
        return Err(Fail::Rule(Reject::header(codes::SIGNED_BEFORE_KEYS, 1)));
    }
    Ok(())
}

/// Step 9's champion checks, in order, for a champion's transaction at the
/// block's time `t_ms`: frozen by the record, or by the live score, both
/// CHAMPION_FROZEN; paused, CHAMPION_PAUSED. Each inadmissible and free,
/// with no detail. Returns the Champion record for the cap's check and the
/// envelope.
///
/// A champion's mark with no Champion record, which CHAMPION_CREATE never
/// leaves, refuses the transaction as frozen rather than stop the block.
pub fn check<V: StateView + ?Sized>(view: &V, inputs: &dyn TdhInputs, w: &Whose, t_ms: u64) -> Result<Champion, Fail> {
    let frozen = || Fail::Rule(Reject::new(codes::CHAMPION_FROZEN));
    let k = keys::champion(&w.champion);
    if w.champion == ZERO32 || !records::exists(view, &k)? {
        return Err(frozen());
    }
    let rec = typed::get::<Champion, _>(view, &k)?;
    if rec.frozen_at(t_ms) {
        return Err(frozen());
    }
    let live = levels::inputs_now(view, inputs, &w.champion)?;
    if ch::score_negative(live.rep, live.tdh) {
        return Err(frozen());
    }
    if rec.paused != 0 {
        return Err(Fail::Rule(Reject::new(codes::CHAMPION_PAUSED)));
    }
    Ok(rec)
}

/// Step 9's daily cap, after the fee's checks: the day's `outToday` and the
/// header's `maxFee` at most `dailyOutCap`, else DAILY_OUT naming header
/// field 13, `maxFee`; inadmissible.
pub fn check_cap(rec: &Champion, max_fee: u128, t_ms: u64) -> Result<(), Fail> {
    let out = ch::out_today(rec.out_day, rec.out_today, t_ms);
    if !ch::within_cap(out, max_fee, 0, rec.daily_out_cap) {
        return Err(Fail::Rule(Reject::header(codes::DAILY_OUT, 13)));
    }
    Ok(())
}

/// The envelope's write, as the Nonce's, whatever the handler does:
/// `outDay` becomes the block's UTC day and `outToday` that day's, plus
/// `maxFee`. Returns the record written.
pub fn envelope(
    s: &mut dyn StateWrite,
    w: &Whose,
    rec: Champion,
    max_fee: u128,
    t_ms: u64,
) -> Result<Champion, ExecError> {
    let out = ch::out_today(rec.out_day, rec.out_today, t_ms);
    let rec = Champion { out_day: ch::utc_day(t_ms), out_today: ch::out_after(out, max_fee, 0), ..rec };
    typed::put(s, &keys::champion(&w.champion), &rec)?;
    Ok(rec)
}

/// What the champion holds in the currency `currency` where the daily cap
/// measures it: its wallet's address account's Balance and its own,
/// held at 2^128 - 1, which no supply reaches.
pub fn holdings<V: StateView + ?Sized>(view: &V, w: &Whose, currency: &B32) -> Result<u128, ExecError> {
    let wallet =
        typed::get::<Balance, _>(view, &keys::balance(HolderKind::Address, &address_word(&w.wallet), currency))?;
    let own = typed::get::<Balance, _>(view, &keys::balance(HolderKind::Principal, &w.champion, currency))?;
    Ok(wallet.amount.saturating_add(own.amount))
}

/// After a handler that succeeded: its net fall of the champion's holdings,
/// `before` less `after` (0 when they rose), counts against the day's cap.
/// Past it the handler fails DAILY_OUT, no detail; else `outToday` rises by
/// it, in `rec`, the Champion as the handler left it (the envelope's
/// `outDay` and `outToday`, and its cap), which the caller writes back.
pub fn after_handler(rec: &Champion, before: u128, after: u128) -> Result<Champion, Fail> {
    let fall = before.saturating_sub(after);
    if !ch::within_cap(rec.out_today, 0, fall, rec.daily_out_cap) {
        return Err(Fail::Rule(Reject::new(codes::DAILY_OUT)));
    }
    Ok(Champion { out_today: ch::out_after(rec.out_today, 0, fall), ..rec.clone() })
}

/// The freeze rule for champion `c` at `t_ms` with its live score, REP and
/// TDH on the current TDH day (`Freeze::step`): writes the Champion when
/// its freeze moves. Returns whether it wrote. Nothing for an id with no
/// Champion.
pub fn run_rule(s: &mut dyn StateWrite, inputs: &dyn TdhInputs, c: &B32, t_ms: u64) -> Result<bool, ExecError> {
    let k = keys::champion(c);
    if !records::exists(&*s, &k)? {
        return Ok(false);
    }
    let live = levels::inputs_now(&*s, inputs, c)?;
    let rec = typed::get::<Champion, _>(&*s, &k)?;
    let f = rec.freeze().step(ch::score_negative(live.rep, live.tdh), t_ms);
    if f == rec.freeze() {
        return Ok(false);
    }
    typed::put(s, &k, &rec.with_freeze(f))?;
    Ok(true)
}

/// The daily champion pass (system work, after the rating scan) within
/// `budget`, at the block's time `t_ms`. With no pass under way
/// (`scanDay` 0), the pass of day D, `Meta.tdhCycleCurrent`, starts at no
/// cost once D is past `finishedDay` and the rating scan has finished D
/// (`RatingScan.finishedDay` at least D, or no RatingScan, since 5.6
/// starts its scan only while the record exists): `scanDay` D and `next`
/// the count. Each unit takes the champion at `ChampionAt[next - 1]` and runs
/// the freeze rule with its live score (`run_rule`); at `next` 0 the pass
/// ends, `finishedDay` D and `scanDay` 0. Its first unit always runs, so
/// the step never stalls. Nothing before the first champion makes
/// ChampionScan. Returns its work.
pub fn scan(s: &mut dyn StateWrite, inputs: &dyn TdhInputs, budget: u64, t_ms: u64) -> Result<u64, ExecError> {
    use chain_tx::work::champions::PASS_UNIT;
    let k = keys::champion_scan();
    if !records::exists(&*s, &k)? {
        return Ok(0);
    }
    let before = typed::get::<typed::ChampionScan, _>(&*s, &k)?;
    let mut sc = before.clone();
    if sc.scan_day == 0 {
        let d = typed::get::<typed::Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
        let rk = keys::rating_scan();
        let rated = !records::exists(&*s, &rk)? || typed::get::<typed::RatingScan, _>(&*s, &rk)?.finished_day >= d;
        if d > sc.finished_day && rated {
            sc.scan_day = d;
            sc.next = sc.count;
        }
    }
    let mut used: u64 = 0;
    while sc.scan_day != 0 && sc.next > 0 && (used == 0 || used.saturating_add(PASS_UNIT) <= budget) {
        let c = typed::get_present::<typed::ChampionAt, _>(
            &*s,
            &keys::champion_at(sc.next - 1),
            "a ChampionAt below count",
        )?;
        sc.next -= 1;
        run_rule(s, inputs, &c.champion, t_ms)?;
        if sc.next == 0 {
            sc.finished_day = sc.scan_day;
            sc.scan_day = 0;
        }
        used = used.saturating_add(PASS_UNIT);
    }
    if sc != before {
        typed::put(s, &k, &sc)?;
    }
    Ok(used)
}

#[cfg(test)]
mod tests;
