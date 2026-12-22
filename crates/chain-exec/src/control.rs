//! The identity control rule (D194, item 3; chain-tx's `control`):
//! for an identity with no policy in force, who may change its wallets and
//! set its first policy.
//!
//! **Control changes** are IDENTITY_JOIN, IDENTITY_REMOVE naming a wallet
//! other than entry 0's, and the identity's first POLICY_SET. Step 9 has
//! checked their signers: entry 0 and its role-2 co-signers, each bound to
//! p, none twice (chain-tx's `control_signers`); an IDENTITY_JOIN's joiner
//! (role 4) is never one of them. The handler (`decide`):
//! 1. every signer must be senior, else 0x2116 NOT_SENIOR naming its
//!    signature entry (entry 0 item 1; a co-signer j item 2 + j, after an
//!    IDENTITY_JOIN's joiner item 3 + j);
//!    under rule version 9's wallet rules a co-signer with a wallet policy
//!    of its own counts only when its rule for class POLICY is met by the
//!    transaction's signers (the accounts row's `wallet::wallet_rule_met`),
//!    else 0x0212 SIGNER_THRESHOLD naming its entry; an entry 0 with a
//!    wallet policy is the identity's one signer, its co-signers its
//!    policy's, which step 9 has judged (`wallet::admit`);
//! 2. a removal of a probationary wallet applies at once;
//! 3. signed by more than half of p's senior wallets, the change applies
//!    at once;
//! 4. otherwise it waits (`propose`): at most 2 of p's pending changes per
//!    proposing wallet (entry 0) and 32 per identity, else 0x2117
//!    CHANGE_LIMIT; `ControlChange[changeId]`, changeId `ObjectId(txId, 0,
//!    opType)`, due at the block's time plus memberChangeDelayMs; its id
//!    and proposer appended to `ControlPending[p]`; a CONTROL_DUE item
//!    queued at its due time. The change keeps its co-signers, so the due
//!    step can judge their wallet rules again.
//!
//! Every control change, and a cancel of one, first deletes p's lapsed
//! changes (`settle_lapsed`): a lapsed change stays only until p's next
//! control change, so p's pending and lapsed changes together stay within
//! ControlPending's 32.
//!
//! **Seniority** (`Clock::standing`) reads what every binding stores: its
//! `via` and `boundCycle` against `Meta.tdhCycleCurrent` N, in TDH days as
//! 5.7 counts seniority.
//! - `via` 8 JOINED, a wallet one wallet joined (every join before the
//!   control rule, and a join that applied after its wait): probationary
//!   while N < max(boundCycle, F) + P, F the UTC day the control rule began
//!   (`Rules::control_since_ms`), P memberChangeDelayMs in whole days;
//!   then senior. A rule set that runs the rule with no start recorded
//!   fails closed: F is the block's own day, so no such wallet is senior.
//! - `via` 1 ANCHOR, IDENTITY_CREATE's wallet: senior at once, whatever its
//!   `boundCycle`. It is the identity's only wallet when it binds, and with
//!   no senior wallet nothing could change p. Rule version 8 (the handle
//!   limits) has CREATE write `boundCycle` the TDH day, as JOIN does, so
//!   the day can't decide it. Under native membership only CREATE writes
//!   ANCHOR; a removal that moves the anchor keeps the new anchor's `via`.
//! - any other `via`, the import's 7, 9 MAJORITY, a wallet a majority
//!   joined, and 5 MERGED: senior once boundCycle + seniorDays <= N. The
//!   import writes boundCycle 0, so its wallets are senior from the start.
//!   From rule version 10 IDENTITY_MERGE's start writes each wallet it
//!   moves into p with `via` 5 and boundCycle the merge's TDH day (5.7's
//!   step 1 as rule version 10 changes it), so a merged-in wallet is
//!   junior for seniorDays, as a majority's join is: a merge too needs
//!   more than one wallet's say. 5.7's own merge (`bindings::rule`), which
//!   keeps boundCycle, runs under no native membership.
//!
//! **Due** (`due`, the CONTROL_DUE item, 5.8's pattern): when its bucket
//! runs, a change still pending applies only if still valid
//! (`lapse_reason`, in order: p a PERSON still ACTIVE; from rule version 17
//! a join's p no champion (reason 11); no policy in force;
//! its proposer still bound to p; a join's wallet still unbound, out of
//! its rejoin wait and p below maxWalletsPerIdentity; a removal's wallet
//! still bound to p and not its last; a first policy's members all still
//! bound to p; and under wallet rules, the proposer's and each co-signer
//! still bound to p meeting its wallet rule for POLICY over the change's
//! signers, a joiner with no wallet policy, and for a first policy no
//! wallet of p with one; last, from rule version 19, each delegate that
//! signed still in the term it signed in (reason 13), and for a change a
//! contract wallet signed, the Ethereum input not frozen and the gate open
//! (reason 12)). One that applies is forgotten; a join binds its
//! wallet with `via` 8 JOINED. One that lapses has no effect and is kept,
//! LAPSED, with its reason (`lapse`) and the time, out of p's pending list
//! and in its lapsed one. A removal's wallet's own wallet rules never
//! govern its removal: else a stolen wallet could set a policy and make
//! itself unremovable.
//!
//! **Cancel** (`cancel`, POLICY_CANCEL kind 4): the change exists, is p's
//! and is pending, else 0x1002 naming field 2; with no policy in force, entry 0 is
//! senior, else 0x2116 naming item 1 (with a policy, step 9 has checked its
//! POLICY rule). The change is forgotten; its CONTROL_DUE item finds
//! nothing and does nothing.
//!
//! Work (5.4), charged as made at the rule set's prices: Meta and each of
//! p's wallets' BoundAt entry and binding for the standing; a pending
//! change's ControlPending, the new ControlChange, the queue's head and
//! bucket, and its CONTROL_DUE item's work, prepaid
//! (`work::control_due_work`); a cancel's ControlChange, p's AccountPolicy,
//! Meta, signer binding and ControlPending; under the wallet rules each
//! co-signer's wallet record (12 RU a byte, or an absent read). CONTROL_DUE
//! costs the same work from the system budget when it runs, its wallet
//! rules' re-read included (`work::CONTROL_DUE_READS`).

use chain_state::keys;
use chain_state::queue::{self, Item, EXPIRY};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{CHANGE_FIRST_POLICY, CHANGE_JOIN, CHANGE_REMOVE};
use chain_tx::hash::{word_address, B32};
use chain_tx::ops::code;
use chain_tx::rules::Rules;
use chain_tx::shared::{class, Policy};
use chain_tx::wallet_delegates as wd;

use crate::error::{ExecError, Fail};
use crate::handlers::Cx;
use crate::membership;
use crate::params::{Env, DAY_MS};
use crate::signer::Signer;
use crate::typed::{self, AccountPolicy, AddressBinding, ControlChange, ControlPending, Meta, Principal};
use crate::wallet_delegates::Signed;

/// AddressBinding `via` of the control rule: a wallet joined at once by a
/// senior majority, senior seniorDays after it was bound.
pub const VIA_MAJORITY: u8 = 9;

/// The control rule's queue item (5.8): `objectRef` the change, `data`
/// empty; it applies or lapses the change (`due`).
pub const CONTROL_DUE: u16 = 0x0F45;

/// Why a change lapsed when it came due (`ControlChange::reason`). They
/// are in the order `lapse_reason` checks them, with two exceptions:
/// `CHAMPION` is checked right after `IDENTITY`, and `TERM_ENDED` before
/// `SIGNERS_WAIT`. The spec lists them, and the app's read names them
/// (`word`).
pub mod lapse {
    /// p is no longer an ACTIVE PERSON.
    pub const IDENTITY: u8 = 1;
    /// A policy came into force for p.
    pub const POLICY: u8 = 2;
    /// The proposer is no longer bound to p.
    pub const PROPOSER: u8 = 3;
    /// A join's wallet is bound to an identity.
    pub const WALLET_BOUND: u8 = 4;
    /// A join's wallet is in its rejoin wait from another identity.
    pub const REJOIN_WAIT: u8 = 5;
    /// p holds maxWalletsPerIdentity wallets.
    pub const IDENTITY_FULL: u8 = 6;
    /// A removal's wallet is no longer bound to p.
    pub const WALLET_GONE: u8 = 7;
    /// A removal's wallet is p's last.
    pub const LAST_WALLET: u8 = 8;
    /// A first policy's member is no longer bound to p.
    pub const MEMBER_GONE: u8 = 9;
    /// A wallet the change acts through now has wallet rules that forbid
    /// it (rule version 9's wallet rules).
    pub const WALLET_RULE: u8 = 10;
    /// A join's identity is a champion (founder-run champions, rule
    /// version 17), which keeps exactly one wallet.
    pub const CHAMPION: u8 = 11;
    /// A change that a contract wallet's approval or delegate signed came
    /// due while the Ethereum input was frozen or the gate closed (rule
    /// version 19, `wallet_delegates::signers_wait`). A waiting policy
    /// change's item lapses it for the same reason.
    pub const SIGNERS_WAIT: u8 = 12;
    /// A change that a delegate signed came due in another term of that
    /// delegate (rule version 19, `wallet_delegates::term_holds`); tested
    /// before `SIGNERS_WAIT`. A waiting policy change's item lapses it for
    /// the same reason.
    pub const TERM_ENDED: u8 = 13;

    /// The reason's words, as the app's read shows them.
    pub fn word(r: u8) -> &'static str {
        match r {
            IDENTITY => "identity not active",
            POLICY => "a policy came into force",
            PROPOSER => "proposer no longer in the identity",
            WALLET_BOUND => "wallet joined an identity",
            REJOIN_WAIT => "wallet in its rejoin wait",
            IDENTITY_FULL => "identity full",
            WALLET_GONE => "wallet already gone",
            LAST_WALLET => "last wallet",
            MEMBER_GONE => "a policy member left",
            WALLET_RULE => "wallet rule not met",
            CHAMPION => "identity is a champion",
            SIGNERS_WAIT => "signed by approval or by a delegate, while neither counts",
            TERM_ENDED => "signed by a delegate whose term has ended",
            _ => "unknown",
        }
    }
}

/// The most pending changes of one identity one wallet proposes.
pub const MAX_PENDING_PER_WALLET: usize = 2;

/// The most pending changes of one identity: two for each of the 16
/// wallets an identity can hold (ControlPending's CE bound).
pub const MAX_PENDING_PER_IDENTITY: usize = chain_state::records::MAX_CONTROL_PENDING as usize;

/// CONTROL_DUE's work from the system budget at prices `p`
/// (`work::control_due_work`, which the proposing transaction prepays).
pub fn due_work(p: &chain_tx::work::Prices) -> u64 {
    chain_tx::work::control_due_work(p)
}

/// A wallet's standing under the control rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Counts toward a majority, cancels a pending change, removes a
    /// probationary wallet alone.
    Senior,
    /// Joined by one wallet, for P days from the later of its join and the
    /// control rule's start: any senior wallet removes it at once.
    Probation,
    /// Joined by a majority (or bound by the import or IDENTITY_CREATE)
    /// less than seniorDays ago.
    Junior,
}

/// What seniority reads: the TDH day applied (`Meta.tdhCycleCurrent`) and
/// the rule values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    pub tdh_day: u32,
    pub senior_days: u32,
    pub probation_days: u32,
    /// F: the UTC day the control rule began (`Rules::control_since_ms`).
    pub since_day: u32,
}

impl Clock {
    /// The clock at TDH day `tdh_day` under `rules`, read at block time
    /// `now_ms`. F is the day of `Rules::control_since_ms`, which the
    /// schedule sets at the rule's first entry. With none recorded, which no
    /// schedule gives a rule set that runs the rule, it fails closed: F is
    /// the day of `now_ms`, so a wallet one wallet joined stays
    /// probationary.
    pub fn at(tdh_day: u32, rules: &Rules, now_ms: u64) -> Clock {
        let since = match rules.control_since_ms {
            0 => now_ms,
            t => t,
        };
        Clock {
            tdh_day,
            senior_days: u32::from(rules.senior_days),
            probation_days: chain_tx::control::probation_days(rules.member_change_delay_ms),
            since_day: u32::try_from(since / DAY_MS).unwrap_or(u32::MAX),
        }
    }

    /// The clock as state holds it at block time `now_ms`: one read of Meta.
    pub fn read<V: StateView + ?Sized>(view: &V, rules: &Rules, now_ms: u64) -> Result<Clock, ExecError> {
        Ok(Clock::at(typed::get::<Meta, _>(view, &keys::meta())?.tdh_cycle_current, rules, now_ms))
    }

    /// The standing of a wallet bound by `b` (the module's doc).
    pub fn standing(&self, b: &AddressBinding) -> Standing {
        let n = u64::from(self.tdh_day);
        if b.via == AddressBinding::ANCHOR {
            return Standing::Senior;
        }
        if b.via == membership::VIA_JOINED {
            let from = u64::from(b.bound_cycle.max(self.since_day));
            return if n < from + u64::from(self.probation_days) { Standing::Probation } else { Standing::Senior };
        }
        if u64::from(b.bound_cycle) + u64::from(self.senior_days) <= n {
            Standing::Senior
        } else {
            Standing::Junior
        }
    }
}

/// An identity's bound wallets with their standing, in BoundAt order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wallets {
    pub list: Vec<([u8; 20], Standing)>,
}

impl Wallets {
    /// p's wallets as state holds them under `clock`: each BoundAt entry and
    /// its AddressBinding, two reads a wallet (`reads`).
    pub fn read<V: StateView + ?Sized>(view: &V, p: &B32, clock: &Clock) -> Result<Wallets, ExecError> {
        let mut list = Vec::new();
        for w in crate::bindings::bound_wallets(view, p)? {
            let b = crate::bindings::binding_of(view, &w)?
                .ok_or(ExecError::Invariant("a BoundAt entry with no binding"))?;
            list.push((w, clock.standing(&b)));
        }
        Ok(Wallets { list })
    }

    /// The reads `read` made.
    pub fn reads(&self) -> u64 {
        2 * self.list.len() as u64
    }

    /// How many are senior.
    pub fn seniors(&self) -> usize {
        self.list.iter().filter(|(_, s)| *s == Standing::Senior).count()
    }

    /// The standing of `w`, `None` when it is not one of them.
    pub fn standing(&self, w: &[u8; 20]) -> Option<Standing> {
        self.list.iter().find(|(x, _)| x == w).map(|(_, s)| *s)
    }
}

/// What a control change does now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It applies in this transaction.
    AtOnce,
    /// It waits memberChangeDelayMs as a pending change.
    Waits,
}

/// Entry 0's wallet: a control change is wallet-only.
fn entry_0(cx: &Cx<'_>) -> Result<[u8; 20], Fail> {
    match cx.signer {
        Signer::Wallet { address } => Ok(*address),
        _ => Err(Fail::Stop(ExecError::Invariant("a control change signed by other than an identity's wallet"))),
    }
}

/// Reads p's standing for a control change of `cx`, charged at the rule
/// set's read price: Meta, and each wallet's BoundAt entry and binding.
pub fn standing_of(s: &dyn StateWrite, cx: &Cx<'_>) -> Result<Wallets, Fail> {
    let read = cx.params.prices().read();
    cx.meter.add(read)?;
    let clock = Clock::read(s, &cx.params.rules, cx.block.time_ms)?;
    let ws = Wallets::read(s, &cx.header.principal, &clock)?;
    cx.meter.add(read * ws.reads())?;
    Ok(ws)
}

/// The operation a control change of `kind` is.
fn op_of(kind: u8) -> u16 {
    match kind {
        CHANGE_JOIN => code::IDENTITY_JOIN,
        CHANGE_REMOVE => code::IDENTITY_REMOVE,
        _ => code::POLICY_SET,
    }
}

/// The control rule's decision for control change `kind` of `cx`, whose
/// target is `target` (a removal's wallet): checks 1 to 3 of the module's
/// doc. Each signer is named by its item as step 9 names it
/// (`envelope::cosigner_item`): after the joiner on IDENTITY_JOIN, after
/// a sponsor under fee mode 2.
pub fn decide<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx<'_>,
    ws: &Wallets,
    kind: u8,
    target: Option<&[u8; 20]>,
) -> Result<Outcome, Fail> {
    let first = entry_0(cx)?;
    let op = op_of(kind);
    let wallet_rules = cx.params.rules.wallet_policies();
    let wallet_path = path_of(view, cx, &first)? == ControlChange::PATH_WALLET;
    let identity_cos: &[[u8; 20]] = if wallet_path { &[] } else { cx.cosigners };
    let item = |j: usize| chain_tx::envelope::cosigner_item(op, cx.header, j);
    let signers = std::iter::once((first, 1u32)).chain(identity_cos.iter().enumerate().map(|(j, c)| (*c, item(j))));
    let mut n = 0usize;
    for (w, it) in signers {
        if ws.standing(&w) != Some(Standing::Senior) {
            return Err(Fail::Rule(Reject::signatures(codes::NOT_SENIOR, it)));
        }
        n += 1;
    }
    // Each co-signer's own wallet rule for POLICY over the transaction's
    // signers: its record read, charged as made (12 RU a byte, or an absent
    // read).
    if wallet_rules && !wallet_path {
        let all = signing_keys(cx, &first);
        let prices = cx.params.prices();
        // Under the strict reading (chain-tx's `wallet_record`) a record that
        // can't be the co-signer's fails 0x1002, no field
        // (`wallet::wallet_rule_met_for_handler`).
        let (rules, t) = (&cx.params.rules, cx.block.time_ms);
        for (j, c) in cx.cosigners.iter().enumerate() {
            let bytes = crate::wallet::record_bytes(view, c)?;
            cx.meter.add(bytes.map_or(prices.absent(), chain_tx::work::policy_read))?;
            if bytes.is_some() && !crate::wallet::wallet_rule_met_for_handler(view, rules, c, &all, class::POLICY, t)? {
                return Err(Fail::Rule(Reject::signatures(codes::SIGNER_THRESHOLD, item(j))));
            }
        }
    }
    if kind == CHANGE_REMOVE && target.and_then(|t| ws.standing(t)) == Some(Standing::Probation) {
        return Ok(Outcome::AtOnce);
    }
    Ok(if 2 * n > ws.seniors() { Outcome::AtOnce } else { Outcome::Waits })
}

/// How p's signers are counted for `cx` (`ControlChange::path`): under
/// wallet rules an entry 0 with a wallet policy is p's one signer, its
/// co-signers its policy's, which step 9 judged (`wallet::admit`, whose
/// read of the record is step 9's); otherwise entry 0 and its co-signers
/// are p's wallets.
fn path_of<V: StateView + ?Sized>(view: &V, cx: &Cx<'_>, first: &[u8; 20]) -> Result<u8, ExecError> {
    let wallet = cx.params.rules.wallet_policies() && crate::wallet::record_bytes(view, first)?.is_some();
    Ok(if wallet { ControlChange::PATH_WALLET } else { ControlChange::PATH_IDENTITY })
}

/// The transaction's signing keys' addresses: entry 0's as step 8 proved
/// it (`Cx::signer_key`, the wallet itself when none is given), then the
/// co-signers'.
fn signing_keys(cx: &Cx<'_>, first: &[u8; 20]) -> Vec<[u8; 20]> {
    std::iter::once(cx.signer_key.unwrap_or(*first)).chain(cx.cosigners.iter().copied()).collect()
}

/// `ControlPending[p]`, empty when absent.
fn pending_of<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<(ControlPending, bool), ExecError> {
    let k = keys::control_pending(p);
    let present = records::exists(view, &k)?;
    let rec = if present { typed::get::<ControlPending, _>(view, &k)? } else { ControlPending::default() };
    Ok((rec, present))
}

/// A waiting change's `flags` and `delegateSeqs` (rule version 19), from
/// how its list signed (`Cx::signed`). The flags are its signers' key
/// types' (chain-tx's `wallet_delegates::flags_of` over `CONTROL_ROLES`).
/// Under `BY_DELEGATE` there is a number for each signer, in list order: a
/// delegate's term, or 0 for any other entry. A list of keys alone, and any
/// list under an earlier rule set, gives no flag and no number.
pub fn signed_by(signed: &[Signed]) -> (u8, Vec<u64>) {
    let flags = wd::flags_of(signed.iter().map(|s| (s.role, s.key_type)), &wd::CONTROL_ROLES);
    let seqs = match flags & wd::BY_DELEGATE {
        0 => Vec::new(),
        _ => signed
            .iter()
            .filter(|s| wd::CONTROL_ROLES.contains(&s.role))
            .map(|s| if s.key_type == wd::KEY_TYPE_DELEGATE { s.term } else { 0 })
            .collect(),
    };
    (flags, seqs)
}

/// Puts control change `kind` of `cx` in waiting (check 4 of the module's
/// doc): `wallet` the joiner or the wallet to remove, `policy` a first
/// policy's. From rule version 19 a change that a contract wallet signed
/// keeps its flags and its delegates' terms (`signed_by`), at
/// schemaVersion 2.
pub fn propose(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    kind: u8,
    wallet: [u8; 20],
    policy: Option<Policy>,
) -> Result<(), Fail> {
    let (p, proposer) = (cx.header.principal, entry_0(cx)?);
    let prices = cx.params.prices();
    let (mut list, present) = pending_of(&*s, &p)?;
    cx.meter.add(if present { prices.read() } else { prices.absent() })?;
    clear_lapsed(s, &mut list)?;
    if list.by(&proposer) >= MAX_PENDING_PER_WALLET
        || list.changes.len() + list.lapsed.len() >= MAX_PENDING_PER_IDENTITY
    {
        return Err(Fail::field(codes::CHANGE_LIMIT, 0));
    }
    let id = chain_tx::ids::object_id(cx.tx_id, 0, op_of(kind));
    let ck = keys::control_change(&id);
    cx.meter.add(prices.absent())?;
    if records::exists(&*s, &ck)? {
        return Err(Fail::Stop(ExecError::Invariant("a control change's id from txId exists already")));
    }
    let due_ms =
        cx.block.time_ms.checked_add(cx.params.member_change_delay_ms).ok_or(Fail::field(codes::ARITHMETIC, 0))?;
    let (flags, delegate_seqs) = signed_by(cx.signed);
    let change = ControlChange {
        principal_id: p,
        kind,
        proposer,
        wallet,
        due_ms,
        policy,
        cosigners: cx.cosigners.to_vec(),
        status: ControlChange::PENDING,
        reason: 0,
        lapsed_ms: 0,
        signer_key: cx.signer_key.unwrap_or(proposer),
        path: path_of(&*s, cx, &proposer)?,
        flags,
        delegate_seqs,
    };
    typed::put(s, &ck, &change)?;
    list.changes.push(id);
    list.proposers.push(proposer);
    typed::put(s, &keys::control_pending(&p), &list)?;
    // The queue's head and the due bucket's count, and the CONTROL_DUE
    // item's work, prepaid: a change made and cancelled pays for the item
    // it leaves in the queue.
    cx.meter.add(2 * prices.read())?;
    cx.meter.add(due_work(prices))?;
    let item = Item { kind: CONTROL_DUE, due_time: due_ms, object_ref: id, data: Vec::new() };
    queue::add(s, EXPIRY, cx.block.time_ms, item).map_err(ExecError::from)?;
    Ok(())
}

/// Deletes change `id` of p and its entry in `ControlPending[p]` (the
/// record goes with its last entry); with `clear`, p's lapsed changes too.
fn forget(s: &mut dyn StateWrite, p: &B32, id: &B32, clear: bool) -> Result<(), ExecError> {
    records::remove(s, &keys::control_change(id))?;
    let (mut list, _) = pending_of(&*s, p)?;
    unlist(&mut list, id)?;
    if clear {
        clear_lapsed(s, &mut list)?;
    }
    typed::put(s, &keys::control_pending(p), &list)
}

/// Takes change `id` out of p's pending lists. The two lists run side by
/// side, one proposer for each change; a record where they don't is state
/// no write makes, so it fails closed as an invariant rather than reading
/// past the proposers' end.
fn unlist(list: &mut ControlPending, id: &B32) -> Result<(), ExecError> {
    let i = list
        .changes
        .iter()
        .position(|x| x == id)
        .ok_or(ExecError::Invariant("a control change missing from its identity's list"))?;
    if !in_step(list) {
        return Err(ExecError::Invariant("an identity's pending changes and their proposers differ in length"));
    }
    list.changes.remove(i);
    list.proposers.remove(i);
    Ok(())
}

/// Whether p's pending lists run side by side, one proposer for each
/// change, as every write leaves them.
fn in_step(list: &ControlPending) -> bool {
    list.proposers.len() == list.changes.len()
}

/// Deletes the lapsed changes `list` names and empties its lapsed list:
/// deletions, which read nothing and add no state.
fn clear_lapsed(s: &mut dyn StateWrite, list: &mut ControlPending) -> Result<(), ExecError> {
    for id in list.lapsed.drain(..) {
        records::remove(s, &keys::control_change(&id))?;
    }
    Ok(())
}

/// A control change that applies at once deletes p's lapsed changes
/// (the module's doc): `ControlPending[p]` read, charged as made.
pub fn settle_lapsed(s: &mut dyn StateWrite, cx: &Cx<'_>) -> Result<(), Fail> {
    let p = cx.header.principal;
    let prices = cx.params.prices();
    let (mut list, present) = pending_of(&*s, &p)?;
    cx.meter.add(if present { prices.read() } else { prices.absent() })?;
    if !list.lapsed.is_empty() {
        clear_lapsed(s, &mut list)?;
        typed::put(s, &keys::control_pending(&p), &list)?;
    }
    Ok(())
}

/// Lapses change `id` of p, `c`, for `reason` at `now_ms`: kept LAPSED
/// with its reason, out of p's pending lists and in its lapsed one.
fn lapse_change(s: &mut dyn StateWrite, id: &B32, c: ControlChange, reason: u8, now_ms: u64) -> Result<(), ExecError> {
    let p = c.principal_id;
    let (mut list, _) = pending_of(&*s, &p)?;
    unlist(&mut list, id)?;
    list.lapsed.push(*id);
    typed::put(s, &keys::control_pending(&p), &list)?;
    let lapsed = ControlChange { status: ControlChange::LAPSED, reason, lapsed_ms: now_ms, ..c };
    typed::put(s, &keys::control_change(id), &lapsed)
}

/// The reads a wallet's removal made, for the caller's meter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Removed {
    pub ptdh: crate::ptdh::mask::Reads,
    /// 1.9's unbinding rule's member bindings.
    pub bindings: u64,
    /// The anchor's move over p's BoundAt list.
    pub anchor: u64,
    /// The validator seat's read of ValidatorSeat[p] (rule version 12).
    pub seat: u64,
}

/// IDENTITY_REMOVE's effects (1.14, and 1.9's unbinding rule under
/// identity policies): `w` unbound from p, `LeftAt[w] = (now, p)`, and the
/// anchor moved to the lowest bound address when it was `w`.
pub fn remove_effects(
    s: &mut dyn StateWrite,
    p: &B32,
    w: &[u8; 20],
    now_ms: u64,
    rules: &Rules,
) -> Result<Removed, ExecError> {
    let pr = membership::principal(&*s, p)?;
    let at = rules.identity_policies().then_some(now_ms);
    let u = membership::unbind_under(s, p, w, rules, at)?;
    membership::set_left(s, w, now_ms, p)?;
    let mut anchor = 0;
    if pr.anchor == *w {
        let (lowest, read) = membership::lowest_bound(&*s, p)?;
        anchor = read;
        let to = lowest.ok_or(ExecError::Invariant("an identity left with no wallet"))?;
        let now = membership::principal(&*s, p)?;
        typed::put(s, &keys::principal(p), &Principal { anchor: to, ..now })?;
    }
    Ok(Removed { ptdh: u.ptdh, bindings: u.bindings, anchor, seat: u.seat })
}

/// IDENTITY_JOIN's effects (1.14): `w` bound to p with `via`, `boundCycle`
/// `Meta.tdhCycleCurrent`. Returns the pTDH reads.
pub fn join_effects(
    s: &mut dyn StateWrite,
    p: &B32,
    w: &[u8; 20],
    via: u8,
    height: u64,
    rules: &Rules,
) -> Result<crate::ptdh::mask::Reads, ExecError> {
    let cycle = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
    membership::bind(s, p, w, via, cycle, height, rules.ptdh())
}

/// The CONTROL_DUE item (the module's doc), in the block `env` gives.
pub fn due(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    let now = env.block.time_ms;
    // The queue hands over no item before its bucket ends (5.8); one here
    // would leave its change listed with no item to apply it.
    if it.due_time > now {
        return Err(ExecError::Invariant("a CONTROL_DUE item run before its due time"));
    }
    let ck = keys::control_change(&it.object_ref);
    if !records::exists(&*s, &ck)? {
        // Cancelled.
        return Ok(());
    }
    let c = typed::get::<ControlChange, _>(&*s, &ck)?;
    // The change and its item are written together, with one due time, and
    // only a pending change has its item still queued.
    if c.due_ms != it.due_time || c.status != ControlChange::PENDING {
        return Err(ExecError::Invariant("a control change that is not its CONTROL_DUE item's pending change"));
    }
    let p = c.principal_id;
    let rules = &env.params.rules;
    if let Some(reason) = lapse_reason(&*s, &c, now, rules)? {
        return lapse_change(s, &it.object_ref, c, reason, now);
    }
    match c.kind {
        CHANGE_JOIN => {
            join_effects(s, &p, &c.wallet, membership::VIA_JOINED, env.block.height, rules)?;
        }
        CHANGE_REMOVE => {
            remove_effects(s, &p, &c.wallet, now, rules)?;
        }
        _ => {
            let policy = c.policy.clone().ok_or(ExecError::Invariant("a first policy's change with no policy"))?;
            crate::policy::put(s, &p, &AccountPolicy { policy, pending: None, seq: 0 })?;
        }
    }
    // A policy that comes into force ends the control rule for p: its
    // lapsed changes go with the change.
    forget(s, &p, &it.object_ref, c.kind == CHANGE_FIRST_POLICY)
}

/// Whether change `c` may still apply at `now_ms` (the module's doc).
pub fn still_valid<V: StateView + ?Sized>(
    view: &V,
    c: &ControlChange,
    now_ms: u64,
    rules: &Rules,
) -> Result<bool, ExecError> {
    Ok(lapse_reason(view, c, now_ms, rules)?.is_none())
}

/// Why change `c` can no longer apply at `now_ms`, the first reason in
/// `lapse`'s order; `None` while it is still valid (the module's doc).
pub fn lapse_reason<V: StateView + ?Sized>(
    view: &V,
    c: &ControlChange,
    now_ms: u64,
    rules: &Rules,
) -> Result<Option<u8>, ExecError> {
    let p = c.principal_id;
    let pr = typed::get::<Principal, _>(view, &keys::principal(&p))?;
    if pr.kind != Principal::PERSON || pr.status != Principal::ACTIVE {
        return Ok(Some(lapse::IDENTITY));
    }
    // Founder-run champions (rule version 17): a join that comes due for a
    // champion, proposed before it was marked, lapses right after reason 1,
    // by the flag on the Principal reason 1 reads.
    if c.kind == CHANGE_JOIN && rules.champions() && pr.is_champion() {
        return Ok(Some(lapse::CHAMPION));
    }
    if records::exists(view, &keys::account_policy(&p))? {
        return Ok(Some(lapse::POLICY));
    }
    // A change lapses when its proposer has left p or been removed from it.
    if crate::policy::bound_to(view, &c.proposer)? != Some(p) {
        return Ok(Some(lapse::PROPOSER));
    }
    let reason = match c.kind {
        CHANGE_JOIN => {
            if crate::bindings::binding_of(view, &c.wallet)?.is_some() {
                Some(lapse::WALLET_BOUND)
            } else if membership::rejoin_waits(view, &c.wallet, Some(&p), now_ms, rules.rejoin_wait_ms)? {
                Some(lapse::REJOIN_WAIT)
            } else if pr.wallets >= rules.max_wallets_per_identity {
                Some(lapse::IDENTITY_FULL)
            } else {
                None
            }
        }
        CHANGE_REMOVE => {
            if crate::bindings::binding_of(view, &c.wallet)?.is_none_or(|b| b.principal_id != p) {
                Some(lapse::WALLET_GONE)
            } else if pr.wallets < 2 {
                Some(lapse::LAST_WALLET)
            } else {
                None
            }
        }
        CHANGE_FIRST_POLICY => {
            let policy = c.policy.as_ref().ok_or(ExecError::Invariant("a first policy's change with no policy"))?;
            let mut gone = None;
            for m in &policy.members {
                let a = word_address(&m.id);
                if a.is_none() || crate::policy::bound_to(view, &a.unwrap_or_default())? != Some(p) {
                    gone = Some(lapse::MEMBER_GONE);
                    break;
                }
            }
            gone
        }
        _ => return Err(ExecError::Invariant("a control change of no kind")),
    };
    if reason.is_some() {
        return Ok(reason);
    }
    if rules.wallet_policies() && wallet_rules_forbid(view, c, now_ms)? {
        return Ok(Some(lapse::WALLET_RULE));
    }
    signers_lapse(view, c, rules)
}

/// Rule version 19's two reasons, last and in this order (a contract
/// wallet's delegate). Reason 13: a term number that isn't 0 is no
/// longer the `seq` of its signer's WalletDelegate record, one read for
/// each such number. Reason 12: the change has `BY_CONTRACT_WALLET` while
/// nothing signs for a contract wallet (`wallet_delegates::signers_wait`),
/// which reads nothing. A change with no flag passes both.
fn signers_lapse<V: StateView + ?Sized>(view: &V, c: &ControlChange, rules: &Rules) -> Result<Option<u8>, ExecError> {
    if !c.delegate_seqs.is_empty() {
        let wallets = c.signer_wallets();
        if wallets.len() != c.delegate_seqs.len() {
            return Err(ExecError::Invariant("a control change's term numbers and its signers differ in length"));
        }
        for (w, seq) in wallets.iter().zip(&c.delegate_seqs) {
            if *seq != 0 && !crate::wallet_delegates::term_holds(view, w, *seq)? {
                return Ok(Some(lapse::TERM_ENDED));
            }
        }
    }
    let flagged = c.flags & wd::BY_CONTRACT_WALLET != 0;
    Ok((flagged && crate::wallet_delegates::signers_wait(rules)).then_some(lapse::SIGNERS_WAIT))
}

/// Whether rule version 9's wallet rules now forbid change `c` (re-read
/// when it comes due, not only when it was proposed), over the
/// change's signing keys, entry 0's proved key (`signer_key`) and the
/// co-signers': the proposer's rule for POLICY (`wallet::wallet_rule_met`);
/// on the IDENTITY path each co-signer's still bound to p, as at the
/// proposal (on the WALLET path the co-signers are the proposer's own
/// policy's keys, which its rule counts); a joiner with a wallet policy (as
/// `wallet::check_joiner` refuses one); for a first policy, a wallet of p
/// with one (as `wallet::check_first_identity_policy`). A removal's
/// target's own wallet rules are never checked.
fn wallet_rules_forbid<V: StateView + ?Sized>(view: &V, c: &ControlChange, now_ms: u64) -> Result<bool, ExecError> {
    let p = c.principal_id;
    let signers: Vec<[u8; 20]> = std::iter::once(c.signer_key).chain(c.cosigners.iter().copied()).collect();
    if !crate::wallet::wallet_rule_met(view, &c.proposer, &signers, class::POLICY, now_ms)? {
        return Ok(true);
    }
    if c.path == ControlChange::PATH_IDENTITY {
        for co in &c.cosigners {
            if crate::policy::bound_to(view, co)? == Some(p)
                && !crate::wallet::wallet_rule_met(view, co, &signers, class::POLICY, now_ms)?
            {
                return Ok(true);
            }
        }
    }
    match c.kind {
        CHANGE_JOIN => Ok(crate::wallet::record_bytes(view, &c.wallet)?.is_some()),
        CHANGE_FIRST_POLICY => {
            for w in crate::bindings::bound_wallets(view, &p)? {
                if crate::wallet::record_bytes(view, &w)?.is_some() {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

/// POLICY_CANCEL of kind 4 (the module's doc): `id` the change.
pub fn cancel(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<(), Fail> {
    let p = cx.header.principal;
    let prices = cx.params.prices();
    let ck = keys::control_change(id);
    cx.meter.add(prices.read())?;
    let present = records::exists(&*s, &ck)?;
    if !present || {
        let c = typed::get::<ControlChange, _>(&*s, &ck)?;
        c.principal_id != p || c.status != ControlChange::PENDING
    } {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    // With a policy in force step 9 has checked its POLICY rule; with none,
    // the one wallet that signs must be senior. p's AccountPolicy is read
    // here, charged as made: 12 RU a byte, or an absent read.
    let bytes = crate::tx::policy_read_bytes(&*s, &p)?;
    cx.meter.add(bytes.map_or(prices.absent(), chain_tx::work::policy_read))?;
    if bytes.is_none() {
        let w = entry_0(cx)?;
        cx.meter.add(2 * prices.read())?;
        let clock = Clock::read(&*s, &cx.params.rules, cx.block.time_ms)?;
        let b = crate::bindings::binding_of(&*s, &w)?
            .ok_or(ExecError::Invariant("a signer step 9 bound has no binding"))?;
        if clock.standing(&b) != Standing::Senior {
            return Err(Fail::Rule(Reject::signatures(codes::NOT_SENIOR, 1)));
        }
    }
    cx.meter.add(prices.read())?;
    // Pending lists out of step (`unlist`) are state no write makes. A
    // cancel, which a wallet signs, refuses it as it refuses a change it
    // can't find, so the block goes on; CONTROL_DUE, which no one signs,
    // stops the block on it (`due`).
    let (list, _) = pending_of(&*s, &p)?;
    if !in_step(&list) {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    forget(s, &p, id, true)?;
    Ok(())
}

/// An identity's pending control changes, oldest first, as a reader shows
/// them: each change's id and record.
pub fn pending_changes<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<Vec<(B32, ControlChange)>, ExecError> {
    let (list, _) = pending_of(view, p)?;
    listed(view, &list.changes)
}

/// An identity's lapsed control changes, in the order they lapsed, each
/// with its record (its reason and time): kept until p's next control
/// change.
pub fn lapsed_changes<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<Vec<(B32, ControlChange)>, ExecError> {
    let (list, _) = pending_of(view, p)?;
    listed(view, &list.lapsed)
}

fn listed<V: StateView + ?Sized>(view: &V, ids: &[B32]) -> Result<Vec<(B32, ControlChange)>, ExecError> {
    ids.iter()
        .map(|id| {
            Ok((
                *id,
                typed::get_present::<ControlChange, _>(
                    view,
                    &keys::control_change(id),
                    "a listed control change is missing",
                )?,
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(via: u8, bound_cycle: u32) -> AddressBinding {
        AddressBinding { principal_id: [1; 32], via, bound_cycle, ..AddressBinding::default() }
    }

    #[test]
    fn standing_by_via_and_day() {
        let day = 20_790u32;
        let rules = Rules::control_preview([0; 32], u64::from(day) * DAY_MS);
        let at = |n: u32| Clock::at(n, &rules, u64::from(n) * DAY_MS);
        // The import writes boundCycle 0: senior at once. IDENTITY_CREATE's
        // anchor is senior at once whatever its boundCycle: 0 before rule
        // version 8, the TDH day from it.
        assert_eq!(at(day).standing(&binding(membership::VIA_IMPORTED, 0)), Standing::Senior);
        for cycle in [0, day, day + 5] {
            assert_eq!(at(day).standing(&binding(AddressBinding::ANCHOR, cycle)), Standing::Senior, "{cycle}");
        }
        // A majority's join on the same day is junior: the anchor's case is
        // its own.
        assert_eq!(at(day).standing(&binding(VIA_MAJORITY, day)), Standing::Junior);
        // A majority's join, and a merge's wallet (rule version 10 writes
        // the merge's TDH day): junior for seniorDays, then senior.
        for via in [VIA_MAJORITY, AddressBinding::MERGED] {
            let m = binding(via, day + 1);
            assert_eq!(at(day + 1).standing(&m), Standing::Junior, "{via}");
            assert_eq!(at(day + 2).standing(&m), Standing::Junior, "{via}");
            assert_eq!(at(day + 3).standing(&m), Standing::Senior, "{via}");
        }
        // A join before the control rule: probationary until F + 7.
        let early = binding(membership::VIA_JOINED, day - 4);
        assert_eq!(at(day + 6).standing(&early), Standing::Probation);
        assert_eq!(at(day + 7).standing(&early), Standing::Senior);
        // A one-wallet join after it: 7 days from its own day.
        let late = binding(membership::VIA_JOINED, day + 10);
        assert_eq!(at(day + 16).standing(&late), Standing::Probation);
        assert_eq!(at(day + 17).standing(&late), Standing::Senior);
    }

    #[test]
    fn with_no_start_recorded_the_clock_fails_closed() {
        // A rule set that runs the rule with `control_since_ms` 0, which no
        // schedule gives it: F is the block's own day, so a wallet one wallet
        // joined is probationary however long ago it joined, and every other
        // standing is unchanged.
        let rules = Rules::control_preview([0; 32], 0);
        assert!(rules.control_rule());
        let joined = binding(membership::VIA_JOINED, 100);
        for day in [200u32, 20_000, 30_000] {
            let c = Clock::at(day, &rules, u64::from(day) * DAY_MS);
            assert_eq!(c.since_day, day);
            assert_eq!(c.standing(&joined), Standing::Probation, "day {day}");
            assert_eq!(c.standing(&binding(membership::VIA_IMPORTED, 0)), Standing::Senior);
            assert_eq!(c.standing(&binding(VIA_MAJORITY, 100)), Standing::Senior);
        }
        // With a start recorded the probation ends.
        let started = Rules { control_since_ms: 150 * DAY_MS, ..rules };
        assert_eq!(Clock::at(200, &started, 200 * DAY_MS).standing(&joined), Standing::Senior);
    }

    #[test]
    fn the_due_items_work() {
        let w1 = chain_tx::rules::Rules::control_preview([0; 32], 0);
        assert_eq!(chain_tx::work::CONTROL_DUE_READS, 84);
        assert_eq!(chain_tx::work::CONTROL_DUE_WALLET_RECORDS, 32);
        assert_eq!(chain_tx::work::WALLET_RECORD_DUE_READ, 5_600);
        assert_eq!(due_work(w1.prices()), 52 * 3_700 + 32 * 5_600 + 5_000);
        assert_eq!(due_work(w1.prices()), 376_600);
    }

    #[test]
    fn a_change_leaves_its_lists_side_by_side_and_mismatched_lists_fail_closed() {
        let (a, b) = ([0xa1; 32], [0xb2; 32]);
        let mut list = ControlPending { changes: vec![a, b], proposers: vec![[1; 20], [2; 20]], lapsed: vec![] };
        unlist(&mut list, &a).unwrap();
        assert_eq!((list.changes.clone(), list.proposers.clone()), (vec![b], vec![[2; 20]]));
        // a change it doesn't list
        assert!(matches!(unlist(&mut list, &a), Err(ExecError::Invariant(_))));
        // one proposer short, or one too many: an invariant, the lists as they were
        for proposers in [vec![], vec![[2; 20], [3; 20]]] {
            let mut odd = ControlPending { changes: vec![b], proposers: proposers.clone(), lapsed: vec![] };
            assert!(matches!(unlist(&mut odd, &b), Err(ExecError::Invariant(_))));
            assert_eq!((odd.changes, odd.proposers), (vec![b], proposers));
        }
    }
}
