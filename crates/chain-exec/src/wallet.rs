//! Rules on any wallet in execution (rule version 9, proposed: DESIGN B4
//! and B5; chain-tx's `wallet_rules` holds the parts with no state).
//!
//! - **The record.** `AccountPolicy[ADDRESS W]`, keyed by W's address word,
//!   at `schemaVersion` 2 (`WalletRecord`): Policy version 2, a pending
//!   change, `seq`, the lock and `lockCooldown`. A due change applies
//!   lazily, as 1.9's: every reader takes it as in force (`settled`), and
//!   a RECOVERY that comes into force ends any lock. Identities' and
//!   shared accounts' records stay `schemaVersion` 1 (`crate::policy`).
//! - **Step 8** reads the record for a wallet signer (`of_tx`), so entry
//!   0's key address is compared with `keyId` only when W has none
//!   (chain-tx's `verify_signature_with`); its read is charged at step 9's
//!   policy-read price once a transaction (`tx`).
//! - **A record that can't be read** (chain-tx's `wallet_record`): under
//!   the strict reading steps 8 and 9 read W's record and bucket through
//!   `record_in` and `bucket_in`, so one that can't be W's refuses W's
//!   transaction, free, and the block goes on (`refusal`: 0x1009 for one
//!   too long, 0x0219 otherwise). Rule versions 9 to 11 read them as they
//!   shipped (`record`, `bucket`). `paying_wallet` and the identities'
//!   member checks read only whether the record exists.
//! - **Step 9** (`admit`, `resolve`): chain-tx's `wallet_rules::judge`
//!   over role 0's key address and the co-signers', with W's bucket and
//!   balance read only for a currency payment; then a POLICY_SET's or
//!   RECOVERY_START's NEW_SIGNER entries (0x010F for one not needed) and a
//!   WALLET_LOCK's own refusal (LOCK_REFUSED). A first POLICY_SET on an
//!   address account with no record is signed by W's own key alone, its
//!   new members with NEW_SIGNER entries (`first_policy`).
//! - **The handlers** (`run`): POLICY_SET and RECOVERY_START at opVersion 2,
//!   POLICY_CANCEL with principal zero, WALLET_LOCK. An EVERYDAY payment's
//!   bucket is written after its transfer succeeds (`record_spend`, one of
//!   the fee's kind of writes, outside the meter, as FeeSpend's).
//! - **Identities and wallet policies** (B5): a wallet with a policy
//!   cannot be named by an identity's policy, nor take a first policy of
//!   its own while one names it, nor join an identity (0x2212
//!   POLICY_ON_MEMBER, `check_identity_members`, `check_joiner`).
//! - **The shared function** every caller that asks "does this wallet's
//!   participation meet its rule for this class" uses: `wallet_rule_met`.

use chain_state::keys::{self, HolderKind};
use chain_state::records::{self, AccessError};
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{Admitted, Signers};
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::ops::{Op, PolicyCancel, CANCEL_CONTROL, CANCEL_PROPOSAL, CANCEL_RECOVERY, CANCEL_WEAKENING};
use chain_tx::rules::Rules;
use chain_tx::schema::Value;
use chain_tx::shared::class;
use chain_tx::wallet_record;
use chain_tx::wallet_rules::{
    self as wr, Bucket, Lock, LockRecord, Path, Verdict, WalletOp, WalletPolicy, WalletState, ROLE_NEW_SIGNER,
};

use crate::error::{ExecError, Fail};
use crate::handlers::proposal_actions::Members17;
use crate::handlers::Cx;
use crate::money;
use crate::signer::{self, Signer};
use crate::typed::{self, EverydaySpend, PendingPolicy};

/// AccountPolicy's schemaVersion for an address account.
pub const SCHEMA_VERSION: u16 = 2;

/// A change waiting on a wallet's policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletPending {
    /// `PendingPolicy::WEAKENING` or `PendingPolicy::RECOVERY`, from rule
    /// version 19 with bit 7 (`PendingPolicy::BY_CONTRACT_WALLET`) when a
    /// contract wallet's approval or delegate signed it.
    pub kind: u8,
    pub policy: WalletPolicy,
    pub applies_at_ms: u64,
}

impl WalletPending {
    /// Whether the change still waits at `t_ms` (`PendingPolicy::waits`):
    /// with bit 7 until its item has run, else until `applies_at_ms`.
    pub fn waits_at(&self, t_ms: u64) -> bool {
        PendingPolicy::waits(self.kind, self.applies_at_ms, t_ms)
    }
}

/// `AccountPolicy[ADDRESS W]` at `schemaVersion` 2 (DESIGN B4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletRecord {
    pub policy: WalletPolicy,
    pub pending: Option<WalletPending>,
    pub seq: u64,
    pub locks: LockRecord,
    /// When the `soloStop` member last stopped a recovery alone, 0 for
    /// never (safety row E13).
    pub last_solo_stop_ms: u64,
}

fn zero_policy2() -> Value {
    let z = || Value::Uint(0);
    Value::Struct(vec![z(), Value::List(vec![]), Value::List(vec![]), z(), z(), z()])
}

fn u(x: impl Into<u128>) -> Value {
    Value::Uint(x.into())
}

fn addr_of(v: &Value) -> Option<[u8; 20]> {
    v.as_bytes()?.try_into().ok()
}

impl WalletRecord {
    /// A first policy, in force at once with `seq` 0 and no lock.
    pub fn first(policy: WalletPolicy) -> WalletRecord {
        WalletRecord { policy, pending: None, seq: 0, locks: LockRecord::default(), last_solo_stop_ms: 0 }
    }

    /// The value fields of `AccountPolicyValue2`.
    pub fn to_fields(&self) -> Vec<Value> {
        let pending = match &self.pending {
            None => Value::Struct(vec![u(0u8), zero_policy2(), u(0u64)]),
            Some(p) => Value::Struct(vec![u(p.kind), p.policy.to_value(), u(p.applies_at_ms)]),
        };
        let lock = match self.locks.lock {
            None => Value::Struct(vec![Value::Bytes(vec![0; 20]), u(0u8), u(0u64), u(0u64)]),
            Some(l) => Value::Struct(vec![
                Value::Bytes(l.locker.to_vec()),
                u(u8::from(l.confirmed)),
                u(l.since_ms),
                u(l.lapse_at_ms),
            ]),
        };
        let cooldown =
            self.locks.cooldown.iter().map(|(m, until)| Value::Struct(vec![Value::Bytes(m.to_vec()), u(*until)]));
        vec![
            self.policy.to_value(),
            pending,
            u(self.seq),
            lock,
            Value::List(cooldown.collect()),
            u(self.last_solo_stop_ms),
        ]
    }

    /// The record from its value fields; `None` when they don't fit.
    pub fn from_fields(f: &[Value]) -> Option<WalletRecord> {
        let [policy, pending, seq, lock, cooldown, solo] = f else { return None };
        let policy = WalletPolicy::from_value(policy)?;
        let p = pending.as_struct()?;
        let kind: u8 = p.first()?.as_uint()?.try_into().ok()?;
        let pending = match kind {
            0 => None,
            _ if !PendingPolicy::kind_decodes(kind) => return None,
            _ => Some(WalletPending {
                kind,
                policy: WalletPolicy::from_value(p.get(1)?)?,
                applies_at_ms: p.get(2)?.as_uint()?.try_into().ok()?,
            }),
        };
        let l = lock.as_struct()?;
        let locker = addr_of(l.first()?)?;
        let lock = match locker == [0; 20] {
            true => None,
            false => Some(Lock {
                locker,
                confirmed: l.get(1)?.as_uint()? == 1,
                since_ms: l.get(2)?.as_uint()?.try_into().ok()?,
                lapse_at_ms: l.get(3)?.as_uint()?.try_into().ok()?,
            }),
        };
        let cooldown = cooldown
            .as_list()?
            .iter()
            .map(|c| {
                let c = c.as_struct()?;
                Some((addr_of(c.first()?)?, c.get(1)?.as_uint()?.try_into().ok()?))
            })
            .collect::<Option<_>>()?;
        Some(WalletRecord {
            policy,
            pending,
            seq: seq.as_uint()?.try_into().ok()?,
            locks: LockRecord { lock, cooldown },
            last_solo_stop_ms: solo.as_uint()?.try_into().ok()?,
        })
    }

    /// The kind of a pending change that still waits at `t_ms`
    /// (`WalletPending::waits_at`), WEAKENING or RECOVERY, bit 7 aside.
    pub fn pending_kind(&self, t_ms: u64) -> Option<u8> {
        self.pending.as_ref().filter(|p| p.waits_at(t_ms)).map(|p| PendingPolicy::base(p.kind))
    }

    /// Whether a RECOVERY waits, not yet due, at `t_ms`.
    pub fn recovery_pending(&self, t_ms: u64) -> bool {
        self.pending_kind(t_ms) == Some(PendingPolicy::RECOVERY)
    }

    /// Whether a RECOVERY waiting at `t_ms` holds the lock past its
    /// `lapseAtMs` (B4, draft 3): a recovery whose RECOVERY_START came before
    /// `lapseAtMs` holds it until it applies, is stopped or is replaced; one
    /// started at or after `lapseAtMs` never does. Every RECOVERY_START ends
    /// a lock past its lapse before it writes (`recovery_start`), and a lock
    /// set while a recovery waits lapses after that recovery's start, so a
    /// waiting recovery and a lock in the record always have the recovery
    /// started first: the hold is the recovery waiting.
    pub fn hold(&self, t_ms: u64) -> bool {
        self.locks.lock.is_some() && self.recovery_pending(t_ms)
    }

    /// Whether the wallet is locked at `t_ms`.
    pub fn locked(&self, t_ms: u64) -> bool {
        self.locks.live(t_ms, self.hold(t_ms))
    }
}

/// The record's key: W's address word.
pub fn key(w: &[u8; 20]) -> Vec<u8> {
    keys::account_policy(&address_word(w))
}

/// `AccountPolicy[ADDRESS W]`, if W has a policy, as rule versions 9 to 11
/// read it: a record that doesn't fit stops the block. Steps 8 and 9 read
/// it through `record_in`.
pub fn record<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<Option<WalletRecord>, ExecError> {
    Ok(record_sized(view, w)?.map(|(r, _)| r))
}

/// `record` with the length of the value stored, from one read; `record`
/// reads through it.
pub fn record_sized<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<Option<(WalletRecord, usize)>, ExecError> {
    let Some(bytes) = view.get(&key(w)).map_err(AccessError::State)? else { return Ok(None) };
    Ok(Some((decode(&bytes)?, bytes.len())))
}

/// W's record from its value's bytes, as `record` reads it.
pub(crate) fn decode(bytes: &[u8]) -> Result<WalletRecord, ExecError> {
    let (_, f) = records::decode_value_in(keys::family::ACCOUNT_POLICY, bytes).map_err(AccessError::Record)?;
    WalletRecord::from_fields(&f).ok_or(ExecError::Invariant("a wallet's AccountPolicy that doesn't fit"))
}

/// What the strict reading (chain-tx's `wallet_record`) makes of a value at
/// W's record's key: `None` for one that reads as a wallet's record; 0x1009
/// for one longer than `WALLET_POLICY_VALUE_MAX_BYTES`, checked first; 0x0219
/// for one that doesn't decode at `schemaVersion` 2 as a wallet's record, or
/// whose `seq` is 2^64 - 1, which no change can follow (`settled` and a
/// POLICY_SET add 1 to it).
pub fn refusal(bytes: &[u8]) -> Option<Reject> {
    if wallet_record::too_long(bytes.len()) {
        return Some(wallet_record::oversized());
    }
    let fits = records::decode_value_in(keys::family::ACCOUNT_POLICY, bytes)
        .ok()
        .filter(|(version, _)| *version == SCHEMA_VERSION)
        .and_then(|(_, f)| WalletRecord::from_fields(&f))
        .is_some_and(|rec| rec.seq < u64::MAX);
    (!fits).then(wallet_record::unreadable)
}

/// `AccountPolicy[ADDRESS W]` as steps 8 and 9 read it under `rules`: from
/// the strict reading (`Rules::wallet_record_strict`) a value that can't be
/// W's record (`refusal`) refuses W's transaction, free, before anything is
/// metered; otherwise as `record`. A state that can't give the value stops
/// the block under either.
pub fn record_in<V: StateView + ?Sized>(view: &V, rules: &Rules, w: &[u8; 20]) -> Result<Option<WalletRecord>, Fail> {
    let Some(bytes) = view.get(&key(w)).map_err(AccessError::State)? else { return Ok(None) };
    if rules.wallet_record_strict {
        if let Some(r) = refusal(&bytes) {
            return Err(Fail::Rule(r));
        }
    }
    Ok(Some(decode(&bytes)?))
}

/// The length of W's record, for step 9's policy read (12 RU a byte).
pub fn record_bytes<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<Option<usize>, ExecError> {
    Ok(view.get(&key(w)).map_err(AccessError::State)?.map(|v| v.len()))
}

/// Writes W's record at `schemaVersion` 2, `lockCooldown` cut to the
/// members of the policy in force (`LockRecord::members_only`, the spec
/// judge's M1): members who left take their entries with them, so the
/// list never passes its 16 and the record its 4,020 bytes.
///
/// From rule version 12 (`fences`, `Rules::validator_seat`) every write
/// keeps W's fence on W's CandidateAt entry: when the record written
/// holds another fence than the one before (`fence`), the entry's goes
/// with it (`entries::set`: ValidatorAuth read, and when listed the entry
/// read and written). Every change to W's rules is a write here, so no
/// handler can leave the entry behind. Returns the records that keeping
/// read, which the handler charges at the read price (`charge_fence`):
/// none when the fence stays; else W's ValidatorAuth, and W's entry when
/// W is listed. The record's own read before is step 8's.
pub fn put(s: &mut dyn StateWrite, w: &[u8; 20], rec: &WalletRecord, fences: bool) -> Result<u64, ExecError> {
    let before = if fences { Some(fence_of(&*s, w)?) } else { None };
    let mut rec = rec.clone();
    rec.locks.members_only(&rec.policy);
    let v = records::encode_value_in(keys::family::ACCOUNT_POLICY, SCHEMA_VERSION, rec.to_fields())
        .map_err(AccessError::Record)?;
    s.set(&key(w), v).map_err(AccessError::State)?;
    if let Some(before) = before {
        let after = fence(&rec, w);
        if after != before {
            let listed = crate::consensus::entries::set(s, &address_word(w), |e| e.set_fence(after))?;
            return Ok(1 + u64::from(listed));
        }
    }
    Ok(0)
}

/// A handler's charge for keeping the entry's fence (`put`'s reads), at
/// the read price.
fn charge_fence(cx: &Cx<'_>, reads: u64) -> Result<(), Fail> {
    if reads > 0 {
        cx.meter.add(reads * cx.params.prices().read())?;
    }
    Ok(())
}

/// A wallet's fence (rule version 12; P61 "Identity validator
/// seat: rule version 12"): whether W's own key address is out of W's
/// rules, a HELPER or no member, so W's validator can't authorize and its
/// account doesn't seat. `fenced` under the policy in force as the record
/// holds it; `flip_ms` the pending change's `appliesAtMs` when that
/// change's policy fences W the other way, else 0, so a change that comes
/// due needs no event. A change with bit 7 (rule version 19) flips nothing
/// by the clock: 0 while it waits, and its POLICY_DUE item's write of the
/// record moves the fence. No record, no fence (`Fence::default`).
///
/// The one copy of the rule: AUTH's check, every CandidateAt write, the
/// activation's pass, the fix by records and 8.1's invariant read it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fence {
    pub fenced: bool,
    pub flip_ms: u64,
}

impl Fence {
    /// Whether W is fenced at `t_ms`: the other way from `flip_ms` on.
    pub fn at(self, t_ms: u64) -> bool {
        self.fenced != (self.flip_ms != 0 && t_ms >= self.flip_ms)
    }
}

/// Whether `policy` fences W: it lists W's own key address as no WALLET
/// member.
fn fences(policy: &WalletPolicy, w: &[u8; 20]) -> bool {
    !matches!(policy.member(w), Some((_, chain_tx::shared::MEMBER_WALLET)))
}

/// W's fence from its record as stored (`Fence`).
pub fn fence(rec: &WalletRecord, w: &[u8; 20]) -> Fence {
    let fenced = fences(&rec.policy, w);
    let flip_ms = match &rec.pending {
        Some(p) if !PendingPolicy::flagged(p.kind) && fences(&p.policy, w) != fenced => p.applies_at_ms,
        _ => 0,
    };
    Fence { fenced, flip_ms }
}

/// W's fence as its record holds it (`fence`): one read, the record
/// decoded only when present.
pub fn fence_of<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<Fence, ExecError> {
    Ok(record(view, w)?.map(|r| fence(&r, w)).unwrap_or_default())
}

/// The fence's tests' wallet rules: two other wallets, [1; 20] and
/// [2; 20], both full members, whose pair meets every class, and W's own
/// key at `own` (MEMBER_WALLET, MEMBER_HELPER) or none.
#[cfg(test)]
pub(crate) fn fence_policy(w: &[u8; 20], own: Option<u8>) -> WalletPolicy {
    use chain_tx::shared::{node, PolicyMember, PolicyNode, MEMBER_WALLET};
    let mut members: Vec<PolicyMember> =
        own.map(|kind| PolicyMember { kind, id: address_word(w) }).into_iter().collect();
    let first = members.len() as u8;
    members.push(PolicyMember { kind: MEMBER_WALLET, id: address_word(&[1; 20]) });
    members.push(PolicyMember { kind: MEMBER_WALLET, id: address_word(&[2; 20]) });
    let pair = || {
        vec![
            PolicyNode::new(node::MEMBER, vec![], vec![first]),
            PolicyNode::new(node::MEMBER, vec![], vec![first + 1]),
            PolicyNode::new(node::ALL, vec![0, 1], vec![]),
        ]
    };
    WalletPolicy::from_rules(
        members,
        vec![(class::MONEY, pair()), (class::POLICY, pair()), (class::RECOVERY, pair()), (class::EVERYDAY, pair())],
        100,
        7,
    )
}

/// `fence_policy`'s record, in force, with a change to `next` waiting
/// until `at` when given.
#[cfg(test)]
pub(crate) fn fence_record(w: &[u8; 20], own: Option<u8>, next: Option<(Option<u8>, u64)>) -> WalletRecord {
    let mut rec = WalletRecord::first(fence_policy(w, own));
    rec.pending = next.map(|(own, at)| WalletPending {
        kind: PendingPolicy::WEAKENING,
        policy: fence_policy(w, own),
        applies_at_ms: at,
    });
    rec
}

/// The record with a change due at `t_ms` in force, `seq` + 1; a RECOVERY
/// that comes into force ends any lock (B4: the new policy starts
/// unlocked). A change with bit 7 is never due here, whatever the time: it
/// waits for its POLICY_DUE item (`WalletPending::waits_at`).
pub fn settled(rec: WalletRecord, t_ms: u64) -> Result<WalletRecord, ExecError> {
    match rec.pending {
        Some(p) if !p.waits_at(t_ms) => {
            let mut locks = rec.locks;
            if p.kind == PendingPolicy::RECOVERY {
                locks.lock = None;
            }
            Ok(WalletRecord {
                policy: p.policy,
                pending: None,
                seq: rec.seq.checked_add(1).ok_or(ExecError::Invariant("a policy's seq past 2^64"))?,
                locks,
                last_solo_stop_ms: rec.last_solo_stop_ms,
            })
        }
        _ => Ok(rec),
    }
}

/// W's record as in force at `t_ms`, if W has one.
pub fn in_force<V: StateView + ?Sized>(view: &V, w: &[u8; 20], t_ms: u64) -> Result<Option<WalletRecord>, ExecError> {
    record(view, w)?.map(|r| settled(r, t_ms)).transpose()
}

/// `in_force` as steps 8 and 9 read it under `rules` (`record_in`). A
/// record the strict reading takes has `seq` below 2^64 - 1, so `settled`
/// never stops on it.
pub fn in_force_in<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    w: &[u8; 20],
    t_ms: u64,
) -> Result<Option<WalletRecord>, Fail> {
    Ok(record_in(view, rules, w)?.map(|r| settled(r, t_ms)).transpose()?)
}

/// The wallet whose policy step 8 and step 9 read for a transaction:
/// under wallet rules (`Rules::wallet_policies`), a wallet signer's (keyType
/// 1, 5 or 6 with no `authRef`) `keyId`, W.
pub fn wallet_of(rules: &Rules, a: &Admitted) -> Option<[u8; 20]> {
    if !rules.wallet_policies() {
        return None;
    }
    a.wallet_address()
}

/// W and its record in force, when the transaction is a wallet's with a
/// policy: the record step 8 reads (`in_force_in`). From the strict
/// reading a record that can't be W's refuses the transaction (`refusal`).
pub fn of_tx<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    t_ms: u64,
) -> Result<Option<([u8; 20], WalletRecord)>, Fail> {
    let Some(w) = wallet_of(rules, a) else { return Ok(None) };
    Ok(in_force_in(view, rules, &w, t_ms)?.map(|r| (w, r)))
}

/// Whether the transaction is a first POLICY_SET on an address account:
/// opVersion 2 with principal zero, for a wallet with no record.
pub fn is_first_policy(rules: &Rules, a: &Admitted, has_record: bool) -> bool {
    !has_record && matches!(a.op, Op::PolicySet2(_)) && wallet_of(rules, a).is_some()
}

/// What wallet W's class reads of an escrow (P61 1.33, rule version 11,
/// `chain_tx::wallet_rules::escrow_read`): the Escrow that ESCROW_FUND,
/// ESCROW_REFUND or ESCROW_CANCEL names, its asset and whether its
/// `refundTo` is W (`wr::EscrowRead::Found`), or `Absent` for an Escrow that
/// is absent, which the class reads as MONEY. From rule version 15 the
/// Channel CHANNEL_CLOSE_COOP names, whether W is its provider
/// (`wr::EscrowRead::Channel`), or `Absent`. `NotRead` for any other
/// operation, whose class reads no record.
///
/// The read as rule versions 11 and 15 shipped it, and the one rule
/// versions before 18 make: an Escrow that doesn't decode stops the block.
/// Step 9 reads W's class through `escrow_facts_in`, which takes the rule
/// set; a reader of step 9's class calls that, and this name says which
/// rule versions this one is for.
pub fn escrow_facts_shipped<V: StateView + ?Sized>(
    view: &V,
    op: &Op,
    w: &[u8; 20],
) -> Result<wr::EscrowRead, ExecError> {
    let Some(id) = wr::escrow_read(op) else { return Ok(wr::EscrowRead::NotRead) };
    // 6529 AI's paid channels (rule version 15): a close's class reads its
    // Channel the same way, W its provider or not.
    if let Op::ChannelCloseCoop(_) = op {
        let k = keys::channel(&id);
        if !records::exists(view, &k)? {
            return Ok(wr::EscrowRead::Absent);
        }
        let ch = typed::get::<typed::Channel, _>(view, &k)?;
        return Ok(wr::EscrowRead::Channel { provider_is_wallet: ch.provider == address_word(w) });
    }
    let k = keys::escrow(&id);
    if !records::exists(view, &k)? {
        return Ok(wr::EscrowRead::Absent);
    }
    let e = typed::get::<typed::Escrow, _>(view, &k)?;
    Ok(wr::EscrowRead::Found(wr::EscrowFacts { asset_id: e.asset_id, refund_to_wallet: e.refund_to == *w }))
}

/// `escrow_facts_shipped` as step 9 reads it for W's class under `rules`
/// (P61 1.29 "Records and work", "An Escrow that can't be read"; 1.33):
/// from rule version 18 (`Rules::escrow_read_strict`,
/// `chain_tx::escrow_record`) an Escrow that ESCROW_FUND, ESCROW_REFUND or
/// ESCROW_CANCEL names and that doesn't decode refuses W's transaction,
/// 0x0219, free, with nothing written, and the block goes on; before it
/// the read stops the block, as it shipped. Only those three are read
/// strictly: any other operation's read, CHANNEL_CLOSE_COOP's Channel, is
/// as it shipped under every rule set. W's checks read W's class
/// through it at their start, on admission's path (`admit`) and from step
/// 9 (`resolve`), and co-signing's context reads the same Escrow through
/// it (`cosign::context`).
pub fn escrow_facts_in<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    op: &Op,
    w: &[u8; 20],
) -> Result<wr::EscrowRead, Fail> {
    let escrow_op = matches!(op, Op::EscrowFund(_) | Op::EscrowRefund(_) | Op::EscrowCancel(_));
    if !rules.escrow_read_strict || !escrow_op {
        return Ok(escrow_facts_shipped(view, op, w)?);
    }
    let Some(id) = wr::escrow_read(op) else { return Ok(wr::EscrowRead::NotRead) };
    let Some(bytes) = view.get(&keys::escrow(&id)).map_err(AccessError::State)? else {
        return Ok(wr::EscrowRead::Absent);
    };
    // `typed::get`'s own decoder, so this read and the one before rule
    // version 18 can't disagree on a value that decodes.
    let Ok(escrow) = typed::from_value::<typed::Escrow>(&bytes) else {
        return Err(Fail::Rule(wallet_record::unreadable()));
    };
    Ok(wr::EscrowRead::Found(wr::EscrowFacts { asset_id: escrow.asset_id, refund_to_wallet: escrow.refund_to == *w }))
}

/// The Escrow facts the meter's class reads count by
/// (`everyday_spend_reads`): `escrow_facts_in`'s, but an Escrow that
/// doesn't decode is counted as the one read it is with W's class unread,
/// so no EverydaySpend read, and never refused or stopped on here. From
/// rule version 18 the transaction is refused at the start of W's checks,
/// after the gates and the identity checks, on admission's path and the
/// block's alike, so both give one code; the bound and the meter come
/// after that refusal. Before 18 the read stops the block, as it shipped.
fn escrow_facts_counted<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    op: &Op,
    w: &[u8; 20],
) -> Result<wr::EscrowRead, ExecError> {
    match escrow_facts_in(view, rules, op, w) {
        Ok(e) => Ok(e),
        Err(Fail::Rule(_)) => Ok(wr::EscrowRead::NotRead),
        Err(Fail::Stop(e)) => Err(e),
    }
}

/// Step 9's EverydaySpend read for wallet W's class (5.4, B5): one, at the
/// read price, for a payment (`WalletOp::Payment`). On the rows up to rule
/// version 10 the only payment is a BALANCE_TRANSFER of the currency, so
/// they meter as rule version 9 shipped (its frozen metering test); from
/// rule version 11 an escrow's create and fund in the currency are
/// payments too, a fund known by its Escrow (`escrow_facts_counted`). A later
/// row's payment arm is counted here, with no change to the meter or the
/// bounds. The bucket is W's own: a reader that charges no bucket may
/// leave this part out.
pub fn everyday_spend_reads<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    op: &Op,
    w: &[u8; 20],
    t_ms: u64,
) -> Result<u64, ExecError> {
    let escrow = escrow_facts_counted(view, rules, op, w)?;
    let class = wr::wallet_op_in(op, t_ms, rules, escrow);
    Ok(u64::from(matches!(class, Some(WalletOp::Payment { .. }))))
}

/// Step 9's Escrow read for wallet W's class (P61 1.33, rule version 11):
/// one, at the read price, for ESCROW_FUND, ESCROW_REFUND and
/// ESCROW_CANCEL, whose class reads the Escrow its `escrowId` names,
/// present or not: a fund's asset, a refund's or a cancel's `refundTo`
/// (`wr::escrow_read`). The class can't be read without it, so this part
/// is never left out.
pub fn escrow_reads(op: &Op) -> u64 {
    u64::from(wr::escrow_read(op).is_some())
}

/// Step 9's record reads for wallet W's class beyond its AccountPolicy,
/// each at the read price, which the meter and every bound count as
/// `judge` reads them: its EverydaySpend read (`everyday_spend_reads`) and
/// its Escrow read (`escrow_reads`).
pub fn class_reads<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    op: &Op,
    w: &[u8; 20],
    t_ms: u64,
) -> Result<u64, ExecError> {
    Ok(everyday_spend_reads(view, rules, op, w, t_ms)? + escrow_reads(op))
}

/// `EverydaySpend[W]`, (0, 0) when absent.
pub fn bucket<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<Bucket, ExecError> {
    let r = typed::get::<EverydaySpend, _>(view, &keys::everyday_spend(&address_word(w)))?;
    Ok(Bucket { used: r.used, at_ms: r.at_ms })
}

/// `bucket` as step 9 reads it under `rules`: from the strict reading
/// (`Rules::wallet_record_strict`) a value that doesn't decode as an
/// EverydaySpend record refuses W's transaction, 0x0219, free, as W's own
/// record does (`record_in`).
pub fn bucket_in<V: StateView + ?Sized>(view: &V, rules: &Rules, w: &[u8; 20]) -> Result<Bucket, Fail> {
    if !rules.wallet_record_strict {
        return Ok(bucket(view, w)?);
    }
    let k = keys::everyday_spend(&address_word(w));
    let Some(bytes) = view.get(&k).map_err(AccessError::State)? else { return Ok(Bucket::default()) };
    let read = records::decode_value(<EverydaySpend as typed::Record>::FAMILY, &bytes)
        .ok()
        .and_then(|f| <EverydaySpend as typed::Record>::from_fields(&f));
    match read {
        Some(r) => Ok(Bucket { used: r.used, at_ms: r.at_ms }),
        None => Err(Fail::Rule(wallet_record::unreadable())),
    }
}

/// Writes an EVERYDAY payment's bucket.
pub fn record_spend(s: &mut dyn StateWrite, w: &[u8; 20], b: Bucket) -> Result<(), ExecError> {
    typed::put(s, &keys::everyday_spend(&address_word(w)), &EverydaySpend { used: b.used, at_ms: b.at_ms })
}

/// What step 9 found for a wallet's transaction, for the handlers and the
/// bucket's write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletStep {
    pub wallet: [u8; 20],
    /// Role 0's key address, then the co-signers', in list order.
    pub signers: Vec<[u8; 20]>,
    /// The NEW_SIGNER entries' key addresses, ascending.
    pub new_signers: Vec<[u8; 20]>,
    /// The NEW_SIGNER entries the transaction needed.
    pub needed: Vec<[u8; 20]>,
    /// The judgement, for a wallet with a policy; `None` for a first
    /// policy.
    pub verdict: Option<Verdict>,
    /// The work of the reads step 9 made beyond W's record for a member
    /// approval (rule version 15, proposed,
    /// `handlers::proposal_actions::step9_approve3`): the meter charges
    /// them; 0 for any other transaction.
    pub held_reads: u64,
    /// From rule version 17 (delayed large payments, `holds`): what the
    /// section found and what the handler writes after it.
    pub holds: Option<crate::holds::HoldStep>,
    /// Rule version 17's findings of step 9 for a member approval at
    /// principal zero (`member_groups`): its role-8 groups and a phone
    /// alone's CoSpend, for the handler
    /// (`handlers::proposal_actions::approve3_with`); empty otherwise.
    pub members: Members17,
}

/// The members of `new` that need a NEW_SIGNER entry, reading the
/// Receivable of each member that is new and did not sign.
fn needed<V: StateView + ?Sized>(
    view: &V,
    new: &WalletPolicy,
    old: Option<&WalletPolicy>,
    signed: &[[u8; 20]],
) -> Result<Vec<[u8; 20]>, ExecError> {
    let mut proven = Vec::new();
    for m in &new.policy.members {
        let Some(a) = word_address(&m.id) else { continue };
        let kept = old.is_some_and(|o| o.member(&a).is_some_and(|(_, k)| k == m.kind));
        if !kept && !signed.contains(&a) && records::exists(view, &keys::receivable(&a))? {
            proven.push(a);
        }
    }
    Ok(wr::needs_new_signer(new, old, signed, &|a| proven.contains(a)))
}

/// The list position of the first NEW_SIGNER entry, 0-based.
fn first_new_entry(a: &Admitted) -> usize {
    a.tx.signatures.iter().position(|s| s.role == ROLE_NEW_SIGNER).unwrap_or(0)
}

/// Step 9 for wallet W with a policy (B5), over `signers` (role 0's key
/// address, then the co-signers') and the NEW_SIGNER entries' key
/// addresses: chain-tx's judgement, reading W's bucket and balance for a
/// currency payment only; then the NEW_SIGNER entries a POLICY_SET or
/// RECOVERY_START needs, each one not needed 0x010F naming it; and a
/// WALLET_LOCK that would change nothing, LOCK_REFUSED. A payment's
/// spendable takes `maxFee` off W's balance only when the account may be
/// charged the fee (`may_pay_fee`, `fees::sponsor::account_may_pay`): a
/// fee a sponsor pays whatever the outcome is the sponsor's (P61 1.34).
/// The signer rules hold whoever pays.
#[allow(clippy::too_many_arguments)]
pub fn judge<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    wallet: &([u8; 20], WalletRecord),
    signers: &[[u8; 20]],
    new_signers: &[[u8; 20]],
    t_ms: u64,
    may_pay_fee: bool,
) -> Result<WalletStep, Fail> {
    own_rules_with(view, rules, a, wallet, signers, new_signers, &[], t_ms, may_pay_fee)
}

/// The same check with the WALLET_COSIGNER entries' wallets and key addresses,
/// `role8`, as step 8 verified them, in list order: a member approval's
/// groups at principal zero (rule version 17, `member_groups`), which
/// step 9 checks after W's own check (`handlers::proposal_actions::
/// step9_approve3_with`). Empty at a principal, where role 8 is
/// co-signing's and never reaches here.
#[allow(clippy::too_many_arguments)]
pub fn own_rules_with<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    (w, rec): &([u8; 20], WalletRecord),
    signers: &[[u8; 20]],
    new_signers: &[[u8; 20]],
    role8: &[([u8; 20], [u8; 20])],
    t_ms: u64,
    may_pay_fee: bool,
) -> Result<WalletStep, Fail> {
    let (mut bucket_left, mut spendable) = (0, 0);
    // W's class, its Escrow read strictly from rule version 18: one that
    // doesn't decode refuses here, at the start of W's checks, 0x0219, free.
    let escrow = escrow_facts_in(view, rules, &a.op, w)?;
    if let Some(WalletOp::Payment { .. }) = wr::wallet_op_in(&a.op, t_ms, rules, escrow) {
        if rec.policy.rule(class::EVERYDAY).is_some() {
            bucket_left = bucket_in(view, rules, w)?.left(rec.policy.daily_limit, t_ms);
        }
        let balance = money::balance(view, HolderKind::Address, &address_word(w), &rules.currency_asset)?;
        let fee = if may_pay_fee { a.tx.header.max_fee } else { 0 };
        spendable = balance.saturating_sub(fee).saturating_sub(rules.everyday_reserve);
    }
    let waits = control_waits(view, rules, a)?;
    let st = WalletState {
        policy: &rec.policy,
        pending: rec.pending_kind(t_ms),
        locked: rec.locked(t_ms),
        bucket_left,
        spendable,
        solo_ok: rec.last_solo_stop_ms == 0 || t_ms >= rec.last_solo_stop_ms.saturating_add(wr::SOLO_STOP_EVERY_MS),
        escrow,
        named_pending: named_pending(view, rules, a, t_ms)?,
        control_waits: waits,
        control_senior: waits && control_senior(view, a, w, t_ms, rules)?,
    };
    let mut verdict = wr::judge(&st, a, signers, t_ms, rules)?;
    // Rule version 15 (proposed): a member approval's own parts of step 9
    // after W's judgement, one key one member and the safety approval, and
    // then the tip rule, in the section's step-9 order (`wr::judge` leaves
    // it to here for `Path::Approve`); from rule version 17 its groups and
    // a phone alone's conditions among them.
    let (held_reads, members) = match &a.op {
        Op::ProposalApprove3(o) => {
            use crate::handlers::proposal_actions as pa;
            let own = pa::own_rules_of(rules, rec, o, &verdict);
            let me = pa::Approver { wallet: w, record: Some(rec), signers, own: Some(own) };
            let (step, members) = pa::step9_approve3_with(view, rules, a, o, &me, role8, t_ms)?;
            pa::safety_clears(&mut verdict, &step);
            (step.reads, members)
        }
        _ => (0, Members17::default()),
    };
    if verdict.path == wr::Path::Approve {
        wr::tip_rule(&rec.policy, &a.tx.header, verdict.set).map_err(Fail::Rule)?;
    }
    let need = match &a.op {
        Op::PolicySet2(new) => needed(view, new, Some(&rec.policy), signers)?,
        Op::RecoveryStart2(r) => needed(view, &r.policy, Some(&rec.policy), signers)?,
        _ => Vec::new(),
    };
    wr::check_new_signers(&need, new_signers, first_new_entry(a))?;
    if let Op::WalletLock(l) = &a.op {
        let confirmed = matches!(verdict.path, Path::Lock { confirmed: true });
        let mut locks = rec.locks.clone();
        locks.apply(l.action, signers[0], confirmed, t_ms, rec.hold(t_ms))?;
    }
    // Rule version 17 (delayed large payments): the window, the holds and
    // the safety bucket, last.
    let holds = crate::holds::step9(view, rules, a, w, rec, &verdict, signers, t_ms)?;
    Ok(WalletStep {
        wallet: *w,
        signers: signers.to_vec(),
        new_signers: new_signers.to_vec(),
        needed: need,
        verdict: Some(verdict),
        held_reads,
        holds,
        members,
    })
}

/// For a POLICY_CANCEL that names a principal, under the strict reading
/// (`Rules::wallet_record_strict`): the kind of the change waiting, not yet
/// due, in the principal's AccountPolicy, as its handler reads it
/// (`policy::record` then `policy::settled` at the block's time), for
/// `wr::judge`'s cancel rule; `None` when it has no record or nothing
/// waits. The cancel rule applies to a wallet's own cancels and to an
/// identity principal's. A shared principal under rule version 10's
/// shared accounts by wallets (`Rules::shared_signers_by_wallet_rules`)
/// goes through `signer::check_shared` instead, which `judge` never sees:
/// at rule version 12 the cancel rule doesn't apply to it. The record is
/// the one step 9 has already read for the principal
/// (`signer::with_account_in`), read the same strict way, so one that
/// can't be the principal's refuses here too, 0x0219 or 0x1009; it is no
/// new read and adds no work. `None` for any other transaction.
fn named_pending<V: StateView + ?Sized>(view: &V, rules: &Rules, a: &Admitted, t_ms: u64) -> Result<Option<u8>, Fail> {
    let p = a.tx.header.principal;
    if !rules.wallet_record_strict || p == ZERO32 || !matches!(a.op, Op::PolicyCancel(_)) {
        return Ok(None);
    }
    let Some(rec) = crate::policy::record_strict(view, true, &p)? else { return Ok(None) };
    Ok(crate::policy::settled(rec, t_ms)?.pending.map(|c| PendingPolicy::base(c.kind)))
}

/// For a POLICY_CANCEL of kind 4 that names a principal p, under the strict
/// reading (`Rules::wallet_record_strict`): whether its handler
/// (`control::cancel`) finds a change to cancel, ControlChange[proposalId]
/// present, p's and PENDING, for `wr::judge`'s cancel rule (P61 1.29,
/// the reference). Step 9 reads what the handler reads, in its order,
/// and adds no work: refused here, the cancel is charged nothing, and
/// admitted, the handler reads and charges the record at the read price as
/// before, within the admission figure for kind 4 (work.rs's
/// `control_cancel_extra`). `false` for any other transaction.
fn control_waits<V: StateView + ?Sized>(view: &V, rules: &Rules, a: &Admitted) -> Result<bool, ExecError> {
    let p = a.tx.header.principal;
    let Op::PolicyCancel(c) = &a.op else { return Ok(false) };
    if !rules.wallet_record_strict || p == ZERO32 || c.kind != CANCEL_CONTROL {
        return Ok(false);
    }
    let k = keys::control_change(&c.proposal_id);
    if !records::exists(view, &k)? {
        return Ok(false);
    }
    let change = typed::get::<typed::ControlChange, _>(view, &k)?;
    Ok(change.principal_id == p && change.status == typed::ControlChange::PENDING)
}

/// For the same cancel, its change pending (`control_waits`): whether its
/// handler's seniority check passes, for `wr::judge`'s cancel rule. With an
/// AccountPolicy record p's POLICY rule governs, which step 9 has checked,
/// and the handler checks no seniority. With none, the one wallet that
/// signs, W, must be Senior on the control clock at the block's time
/// (`control::Clock`), else the handler refuses it 0x2116 naming the
/// signatures at 1, charged; under the strict reading that refusal is step
/// 9's, free (P61 1.29). The reads are the handler's,
/// and add no work: p's AccountPolicy, which step 9 has already read for p
/// (`signer::with_account_in`); Meta and W's binding, new at step 9, which
/// the handler reads and charges at the read price when the cancel is
/// admitted (`control_cancel_extra` counts both). A missing binding, which
/// the identity's checks before this rule out, reads as not Senior.
fn control_senior<V: StateView + ?Sized>(
    view: &V,
    a: &Admitted,
    w: &[u8; 20],
    t_ms: u64,
    rules: &Rules,
) -> Result<bool, ExecError> {
    if crate::tx::policy_read_bytes(view, &a.tx.header.principal)?.is_some() {
        return Ok(true);
    }
    let clock = crate::control::Clock::read(view, rules, t_ms)?;
    let binding = crate::bindings::binding_of(view, w)?;
    Ok(binding.is_some_and(|b| clock.standing(&b) == crate::control::Standing::Senior))
}

/// 0x010F naming the first co-signer's entry, for a wallet that takes none:
/// item 2, or 3 after a fee mode 2 sponsor's entry.
fn first_cosigner_refused(a: &Admitted) -> Reject {
    Reject::signatures(codes::SIGNATURE_LIST, chain_tx::envelope::first_cosigner_of(&a.tx) as u32 + 1)
}

/// Step 9 for a first POLICY_SET on an address account (B5): signed by W's
/// own key (step 8 compared it with `keyId`) with no co-signer (0x010F
/// naming the first co-signer's entry, as for any wallet with no policy:
/// item 2, or 3 after a fee mode 2 sponsor's entry), each new member that
/// needs it proving itself with a NEW_SIGNER entry, and none other (0x010F
/// naming it).
pub fn first_policy<V: StateView + ?Sized>(
    view: &V,
    a: &Admitted,
    w: &[u8; 20],
    cosigners: &[[u8; 20]],
    new_signers: &[[u8; 20]],
) -> Result<WalletStep, Fail> {
    let Op::PolicySet2(new) = &a.op else {
        return Err(Fail::Stop(ExecError::Invariant("a first policy that is none")));
    };
    if !cosigners.is_empty() {
        return Err(Fail::Rule(first_cosigner_refused(a)));
    }
    let need = needed(view, new, None, &[*w])?;
    wr::check_new_signers(&need, new_signers, first_new_entry(a))?;
    Ok(WalletStep {
        wallet: *w,
        signers: vec![*w],
        new_signers: new_signers.to_vec(),
        needed: need,
        verdict: None,
        held_reads: 0,
        holds: None,
        members: Members17::default(),
    })
}

/// Step 9 for an operation of the row with principal zero by a wallet with
/// no policy (`None` for any other transaction, which is checked as
/// before): a first POLICY_SET (`first_policy`); a RECOVERY_START or
/// WALLET_LOCK, which no rule allows, 0x0212 (as 1.9's identity with no
/// policy has no RECOVERY rule); a POLICY_CANCEL by W's own key alone,
/// whose handler finds nothing waiting (0x1002).
fn no_policy<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    new_signers: &[[u8; 20]],
) -> Result<Option<WalletStep>, Fail> {
    let Some(w) = wallet_of(rules, a).filter(|_| a.tx.header.principal == ZERO32) else { return Ok(None) };
    match &a.op {
        Op::PolicySet2(_) => first_policy(view, a, &w, cosigners, new_signers).map(Some),
        Op::RecoveryStart2(_) | Op::WalletLock(_) => Err(Fail::Rule(Reject::signatures(codes::SIGNER_THRESHOLD, 0))),
        Op::PolicyCancel(_) if !cosigners.is_empty() => Err(Fail::Rule(first_cosigner_refused(a))),
        Op::PolicyCancel(_) => Ok(Some(WalletStep {
            wallet: w,
            signers: vec![w],
            new_signers: vec![],
            needed: vec![],
            verdict: None,
            held_reads: 0,
            holds: None,
            members: Members17::default(),
        })),
        _ => Ok(None),
    }
}

/// From rule version 17 a PAYMENT_HOLD of a wallet with no policy, which
/// has no EVERYDAY rule and no live hold: a HOLD 0x0432 naming field 1,
/// a CANCEL 0x0433.
fn hold_without_policy(rules: &Rules, a: &Admitted) -> Result<(), Fail> {
    if !rules.payments_held() {
        return Ok(());
    }
    match &a.op {
        Op::PaymentHold(o) if o.action == chain_tx::holds::HOLD => {
            Err(Fail::Rule(Reject::field(codes::NOT_A_PAYMENT, 1, 0)))
        }
        Op::PaymentHold(_) => Err(Fail::Rule(Reject::new(codes::NO_SUCH_HOLD))),
        _ => Ok(()),
    }
}

/// From rule version 10 a shared account's every transaction takes the
/// shared accounts' check (`signer::check_shared`), a wallet with a policy
/// named by `keyId` included, so neither `admit` nor `resolve` judges it by
/// that wallet's own table (B5): a payment of the account's money is then
/// MONEY for the wallet, never EVERYDAY within its bucket.
fn shared_by_wallets<V: StateView + ?Sized>(view: &V, rules: &Rules, p: &B32) -> Result<bool, ExecError> {
    signer::shared_by_wallets_at(view, rules, p)
}

/// Step 8's and step 9's signer checks at admission for a wallet's
/// transaction under wallet rules (`tx::admit_signed_at`): for W with a
/// policy the judgement, then for a principal the identity's own checks
/// with W as its one wallet; for a first POLICY_SET the first policy's.
/// `None` when neither applies, and the caller checks the signers as
/// before. The fee allowance counts per the judgement with principal zero,
/// and per the identity's rule otherwise. At principal zero a member
/// approval's WALLET_COSIGNER entries (rule version 17, `member_groups`)
/// are checked as its groups (`own_rules_with`), and their key addresses go on
/// after the co-signers', in list order, so execution receives them
/// (`cosign::split_cosigners`).
pub fn admit<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    recovered: &chain_tx::envelope::Recovered,
    wallet: Option<&([u8; 20], WalletRecord)>,
    t_ms: u64,
) -> Result<Option<Signers>, Fail> {
    let cosigners = recovered.cosigners();
    let role8 = groups_of(a, recovered.wallet_cosigners());
    let handed: Vec<[u8; 20]> = cosigners.iter().copied().chain(role8.iter().map(|(_, k)| *k)).collect();
    let signers = |fee_allowance| Signers { cosigners: handed.clone(), fee_allowance };
    let Some(wallet) = wallet else {
        if !shared_by_wallets(view, rules, &a.tx.header.principal)? {
            hold_without_policy(rules, a)?;
        }
        return Ok(no_policy(view, rules, a, cosigners, recovered.new_signers())?.map(|_| signers(false)));
    };
    // For a principal, the identity sees W as one bound wallet (B5): its
    // own checks with no co-signer come first, as 5.7 orders them; W's
    // co-signers are W's policy's.
    let p = a.tx.header.principal;
    if shared_by_wallets(view, rules, &p)? {
        return Ok(None);
    }
    let identity = match p == ZERO32 {
        true => None,
        false => {
            let pr = typed::get::<crate::typed::Principal, _>(view, &keys::principal(&p))?;
            // As tx::admit's, F5's rule included: a wallet the identity's
            // policy in force or pending names removes itself only under
            // the POLICY rule.
            Some(signer::with_account_in(view, rules, &p, &pr, t_ms, |account, pending| {
                let leaving =
                    rules.identity_policies() && chain_tx::envelope::self_removal_governed(a, account, pending);
                chain_tx::envelope::check_signers_governed_in(a, &[], account, leaving, rules.ptdh_classes())
            })?)
        }
    };
    let role0 =
        recovered.signer().ok_or(ExecError::Invariant("a policy wallet's entry 0 that step 8 did not prove"))?;
    let all: Vec<[u8; 20]> = std::iter::once(role0).chain(cosigners.iter().copied()).collect();
    // Admission has no fee step: a fee mode 3 transaction's fee may be W's,
    // a sponsored one's is left to the block's step 9, which knows whether
    // its allowance pays a failure (`fees::sponsor::account_may_pay`). This
    // pre-check is never the last word: the block (chain-block's frame) and
    // the pool (`frame::judge`) both run `execute_charged_in` right after
    // `admit_signed_at`, whose step 9 judges again with the exact answer. A
    // transaction passed here that the exact spendable refuses is refused
    // there with the same 0x0217, field 2, and nothing between the two
    // checks refuses first; one refused here is refused there too.
    let may_pay_fee = a.tx.header.fee_mode == 3;
    let step = own_rules_with(view, rules, a, wallet, &all, recovered.new_signers(), role8, t_ms, may_pay_fee)?;
    // `fee_allowance` is the flag the fee step (`fees::FeeStep::new`) uses
    // when the account's own balance pays: with principal zero W's, so W's
    // judgement; for p, the identity's leftover, so the identity's rule
    // (the code judge's S1). When fee coverage picks W to pay p's fee
    // instead, step 9 in `tx::run` counts the charge by W's judgement
    // (`set_wallet_counts`), against W's FeeSpend, and holds W to
    // everydayReserve: the pool's judgement and a block's both run it
    // (`admit_signed_at`, then `execute_charged_in`), so they decide alike.
    Ok(Some(match identity {
        None => signers(step.verdict.is_some_and(|v| v.counts)),
        Some(id) => signers(id.fee_allowance),
    }))
}

/// Step 9's signer resolution in execution (`tx::run`) for a wallet's
/// transaction under wallet rules: as `admit`, from the key addresses
/// step 8 verified (`wallet_rules::derived_signers`), and the signer the
/// handler sees: `PreIdentity` with principal zero, the identity's
/// `Wallet` otherwise. `None` when neither a policy nor a first policy
/// applies. `may_pay_fee`: whether the account may be charged the fee
/// (`own_rules_with`). `role8`: the WALLET_COSIGNER entries' wallets and key
/// addresses (`cosign::split_cosigners`), a member approval's groups at
/// principal zero (`own_rules_with`).
#[allow(clippy::too_many_arguments)]
pub fn resolve<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    role8: &[([u8; 20], [u8; 20])],
    wallet: Option<&([u8; 20], WalletRecord)>,
    t_ms: u64,
    may_pay_fee: bool,
) -> Result<Option<(Signer, WalletStep)>, Fail> {
    let p = a.tx.header.principal;
    if shared_by_wallets(view, rules, &p)? {
        return Ok(None);
    }
    let Some(wallet) = wallet else {
        hold_without_policy(rules, a)?;
        // With no policy only a wallet's transaction at principal zero
        // under wallet rules has a step (`no_policy`), so nothing is
        // derived for any other, at any rule version.
        if wallet_of(rules, a).filter(|_| p == ZERO32).is_none() {
            return Ok(None);
        }
        let news = wr::derived_new_signers(a);
        let step = no_policy(view, rules, a, cosigners, &news)?;
        return Ok(step.map(|st| (Signer::PreIdentity { address: st.wallet }, st)));
    };
    // A principal's checks first, with W as its one wallet (5.7's order).
    let s = match p == ZERO32 {
        true => Signer::PreIdentity { address: wallet.0 },
        false => signer::resolve_signed_in(view, rules, a, t_ms, &[])?,
    };
    let (role0, news) = wr::derived_signers(a);
    let role0 = role0.ok_or(ExecError::Invariant("a wallet's entry 0 that does not derive"))?;
    let all: Vec<[u8; 20]> = std::iter::once(role0).chain(cosigners.iter().copied()).collect();
    let step = own_rules_with(view, rules, a, wallet, &all, &news, groups_of(a, role8), t_ms, may_pay_fee)?;
    Ok(Some((s, step)))
}

/// The WALLET_COSIGNER entries a member approval carries as groups: all
/// of them at principal zero, where only `member_groups::open` lets them
/// in (step 5); none at a principal, where they are co-signing's.
pub fn groups_of<'r>(a: &Admitted, role8: &'r [([u8; 20], [u8; 20])]) -> &'r [([u8; 20], [u8; 20])] {
    match a.tx.header.principal == ZERO32 {
        true => role8,
        false => &[],
    }
}

/// Whether `run` executes the operation for a wallet's step (`WalletStep`):
/// the row's own operations, and POLICY_CANCEL with principal zero.
pub fn handles(a: &Admitted) -> bool {
    match &a.op {
        Op::PolicySet2(_) | Op::RecoveryStart2(_) | Op::WalletLock(_) => true,
        // Rule version 17: a hold's or a cancel's writes are the section's
        // (`holds::apply`).
        Op::PaymentHold(_) => true,
        Op::PolicyCancel(_) => a.tx.header.principal == ZERO32,
        _ => false,
    }
}

/// The handlers of the row's operations (B4, B5), after step 9 (`step`).
pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, op: &Op, step: &WalletStep) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let w = &step.wallet;
    let rec = in_force(&*s, w, now)?;
    match (op, rec) {
        (Op::PolicySet2(new), None) => first_policy_set(s, cx, step, new),
        (Op::PolicySet2(new), Some(rec)) => policy_set(s, cx, step, new, rec),
        (Op::RecoveryStart2(r), Some(rec)) => recovery_start(s, cx, step, r, rec),
        (Op::PolicyCancel(o), rec) => policy_cancel(s, cx, step, o, rec),
        (Op::WalletLock(l), Some(mut rec)) => {
            let confirmed = matches!(step.verdict.map(|v| v.path), Some(Path::Lock { confirmed: true }));
            let held = rec.hold(now);
            rec.locks.apply(l.action, step.signers[0], confirmed, now, held)?;
            charge_fence(cx, put(s, w, &rec, cx.params.rules.validator_seat())?)?;
            Ok(())
        }
        // Rule version 17: PAYMENT_HOLD writes what step 9 found, after
        // this (`holds::apply`).
        (Op::PaymentHold(_), Some(_)) if step.holds.is_some() => Ok(()),
        _ => Err(Fail::Stop(ExecError::Invariant("a wallet operation step 9 did not admit"))),
    }
}

/// Each member of `new` that `old` does not name adds its read at the
/// rule set's price before its check (1.9's metering); the first that
/// needed a NEW_SIGNER entry and has none fails 0x2206 naming it.
fn check_members(cx: &Cx<'_>, new: &WalletPolicy, old: Option<&WalletPolicy>, step: &WalletStep) -> Result<(), Fail> {
    let price = cx.params.prices().new_member();
    for (i, m) in new.policy.members.iter().enumerate() {
        let a = word_address(&m.id).ok_or(ExecError::Invariant("a member that is no address word"))?;
        if old.is_none_or(|o| o.member_index(&a).is_none()) && price > 0 {
            cx.meter.add(price)?;
        }
        if step.needed.contains(&a) && !step.new_signers.contains(&a) {
            return Err(Fail::Rule(Reject::field(codes::MEMBER_UNPROVEN, 2, i as u32 + 1)));
        }
    }
    Ok(())
}

/// A key wallet's rules name a key (rule version 19, chain-tx's
/// `wallet_delegates::check_wallet_rules`): POLICY_SET's and
/// RECOVERY_START's check after the members', in the place an identity's
/// nodes check has. It reads each member's Receivable at a present read's
/// price, a member the policy in force names too. Then it refuses the first
/// class rule that no list with a key in it can meet, 0x2218 with field 3
/// and its root's position, charged. A member signs by key unless its
/// Receivable has APPROVAL_SIGNER. Under an earlier rule set, and for an
/// account with a principal, it reads nothing and refuses nothing.
fn check_rules_name_a_key(view: &dyn StateWrite, cx: &Cx<'_>, new: &chain_tx::shared::Policy) -> Result<(), Fail> {
    let rules = &cx.params.rules;
    if !rules.wallet_delegates() || cx.header.principal != ZERO32 {
        return Ok(());
    }
    let read = cx.params.prices().read();
    let mut by_key = Vec::with_capacity(new.members.len());
    for m in &new.members {
        cx.meter.add(read)?;
        let a = word_address(&m.id).ok_or(ExecError::Invariant("a member that is no address word"))?;
        by_key.push(!crate::approvals::is_approval_signer(view, &a)?);
    }
    let keyed = |i: usize| by_key.get(i).copied().unwrap_or(false);
    chain_tx::wallet_delegates::check_wallet_rules(rules, &cx.header.principal, new, keyed).map_err(Fail::Rule)
}

/// A first POLICY_SET on an address account: refused while an identity's
/// policy, in force or pending, names W (0x2212, detail 0); else in force
/// at once, `seq` 0 (B5).
fn first_policy_set(s: &mut dyn StateWrite, cx: &Cx<'_>, step: &WalletStep, new: &WalletPolicy) -> Result<(), Fail> {
    check_members(cx, new, None, step)?;
    check_rules_name_a_key(&*s, cx, &new.policy)?;
    if named_by_identity_policy(&*s, cx, &step.wallet)? {
        return Err(Fail::Rule(Reject::new(wr::POLICY_ON_MEMBER)));
    }
    charge_fence(cx, put(s, &step.wallet, &WalletRecord::first(new.clone()), cx.params.rules.validator_seat())?)?;
    Ok(())
}

/// POLICY_SET at opVersion 2 with a policy in force (B4): at once when it
/// strengthens the policy and no HELPER signed it (`seq` + 1, a pending
/// WEAKENING deleted, a pending RECOVERY kept); otherwise it waits as
/// WEAKENING for `policyDelayMs`, replacing one, and fails 0x220F against
/// a pending RECOVERY. The subset charge as 1.9's.
fn policy_set(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    step: &WalletStep,
    new: &WalletPolicy,
    rec: WalletRecord,
) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    check_members(cx, new, Some(&rec.policy), step)?;
    check_rules_name_a_key(&*s, cx, &new.policy)?;
    cx.meter.add(chain_tx::shared::policy_set_work_at(&new.policy, true, cx.params.prices().subset()))?;
    let helpers = step.verdict.is_some_and(|v| v.helpers);
    let recovery = rec.recovery_pending(now);
    let held = rec.hold(now);
    let mut rec = rec;
    rec.locks.tidy(now, held);
    // Rule version 17 (delayed large payments): for a wallet with an
    // EVERYDAY rule, a change of who meets STOP waits `policyDelayMs` even
    // when it is stricter, so whoever meets MONEY can't take away at once
    // the signers who can cancel their holds.
    let stop_waits = cx.params.rules.payments_held()
        && chain_tx::holds::holds_wallet(&rec.policy)
        && chain_tx::holds::stop_changes(&rec.policy, new);
    if wr::strengthens(&rec.policy, new) && !helpers && !stop_waits {
        rec.pending = rec.pending.filter(|p| PendingPolicy::base(p.kind) == PendingPolicy::RECOVERY);
        rec.seq = rec.seq.checked_add(1).ok_or(ExecError::Invariant("a policy's seq past 2^64"))?;
        rec.policy = new.clone();
    } else {
        if recovery {
            return Err(Fail::field(codes::RECOVERY_PENDING, 0));
        }
        let applies_at_ms =
            now.checked_add(cx.params.policy_delay_ms).ok_or(ExecError::Invariant("a policy change past 2^64 ms"))?;
        let kind = waiting_kind(s, cx, &step.wallet, PendingPolicy::WEAKENING, applies_at_ms)?;
        rec.pending = Some(WalletPending { kind, policy: new.clone(), applies_at_ms });
    }
    charge_fence(cx, put(s, &step.wallet, &rec, cx.params.rules.validator_seat())?)?;
    Ok(())
}

/// RECOVERY_START at opVersion 2 (B4): its policy waits as RECOVERY for
/// the delay its starters earned (step 9's `Path::Recovery`), replacing
/// any pending change, which step 9 has held to the STOP rule. A lock past
/// its `lapseAtMs` ends first (draft 3): a recovery started at or after the
/// lapse never holds it, and a replaced one that held it ended without
/// applying.
fn recovery_start(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    step: &WalletStep,
    r: &wr::RecoveryStart2,
    rec: WalletRecord,
) -> Result<(), Fail> {
    let new = &r.policy;
    let now = cx.block.time_ms;
    check_members(cx, new, Some(&rec.policy), step)?;
    check_rules_name_a_key(&*s, cx, &new.policy)?;
    let Some(Path::Recovery(kind)) = step.verdict.map(|v| v.path) else {
        return Err(Fail::Stop(ExecError::Invariant("a RECOVERY_START step 9 did not judge one")));
    };
    let delay = rec.policy.delay_ms(kind, cx.params.policy_delay_ms);
    let applies_at_ms = now.checked_add(delay).ok_or(ExecError::Invariant("a recovery past 2^64 ms"))?;
    let mut rec = rec;
    let held = rec.hold(now);
    rec.locks.tidy(now, held);
    rec.locks.hold_ended(now);
    let kind = waiting_kind(s, cx, &step.wallet, PendingPolicy::RECOVERY, applies_at_ms)?;
    rec.pending = Some(WalletPending { kind, policy: new.clone(), applies_at_ms });
    // Rule version 17 (delayed large payments): who started it, by key
    // address, which its stop's tip reads; a later start overwrites it.
    if cx.params.rules.payments_held() {
        let ps = crate::holds::starters_written(&rec.policy, r.starters, applies_at_ms);
        crate::holds::write_starters(s, &step.wallet, &ps)?;
    }
    charge_fence(cx, put(s, &step.wallet, &rec, cx.params.rules.validator_seat())?)?;
    Ok(())
}

/// The `kind` W's change of `kind` due at `applies_at_ms` waits with: from
/// rule version 19, with bit 7, its PendingTerms and its POLICY_DUE item
/// when entry 0 or a co-signer is keyType 3 or 24 (`policy::due`); else
/// `kind`, written as before.
fn waiting_kind(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &[u8; 20], kind: u8, applies_at_ms: u64) -> Result<u8, Fail> {
    match crate::policy::due::of_signers(&cx.params.rules, cx.signed) {
        Some(t) => crate::policy::due::write(s, cx, &address_word(w), kind, applies_at_ms, &t),
        None => Ok(kind),
    }
}

/// POLICY_CANCEL with principal zero (B4): deletes W's pending change of
/// its kind, not yet due, else 0x1002 naming field 1; kind 3 finds no
/// proposal of a wallet's (0x1002, field 2). A stopped RECOVERY that held a
/// lock past its lapse ends that lock at once (draft 3).
fn policy_cancel(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    step: &WalletStep,
    o: &PolicyCancel,
    rec: Option<WalletRecord>,
) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let kind = match o.kind {
        CANCEL_WEAKENING => PendingPolicy::WEAKENING,
        CANCEL_RECOVERY => PendingPolicy::RECOVERY,
        CANCEL_PROPOSAL => return Err(Fail::field(codes::NOT_FOUND, 2)),
        // Kind 4, or a kind no rule set takes: step 6 refuses each at
        // principal zero (P61 1.40, "The definition", and 5.5's step 6
        // table), so no transaction brings one here. An
        // implementation guard with no spec line of its own: a caller that
        // admits one another way gets step 6's refusal, 0x010D naming field
        // 1, never a stop.
        _ => return Err(Fail::field(codes::FIELD_RULE, 1)),
    };
    match rec {
        Some(mut rec) if rec.pending_kind(now) == Some(kind) => {
            let held = rec.hold(now);
            rec.locks.tidy(now, held);
            rec.pending = None;
            rec.locks.hold_ended(now);
            rec.locks.tidy(now, false);
            if step.verdict.is_some_and(|v| v.path == Path::SoloStop) {
                rec.last_solo_stop_ms = now;
            }
            // Rule version 17: a stopped recovery's starters go with it.
            if kind == PendingPolicy::RECOVERY && cx.params.rules.payments_held() {
                crate::holds::delete_starters(s, &step.wallet)?;
            }
            charge_fence(cx, put(s, &step.wallet, &rec, cx.params.rules.validator_seat())?)?;
            Ok(())
        }
        _ => Err(Fail::field(codes::NOT_FOUND, 1)),
    }
}

// ------------------------------------------------------------ identities

// Every record the checks below read is charged at the rule set's read
// price (5.4's `read`, `Prices::read`), before it is read, one read per
// record (the code judge's M3): a wallet's AccountPolicy, an identity's
// AccountPolicy, a wallet's AddressBinding, a BoundAt entry. A check stops
// at its first failure, and is charged for the reads it made.

/// Whether an identity's policy, in force or pending, names `w` (B5): the
/// identity W is bound to. Reads W's AddressBinding and, when W is bound,
/// the identity's AccountPolicy, each charged at the read price.
pub fn named_by_identity_policy(view: &dyn StateWrite, cx: &Cx<'_>, w: &[u8; 20]) -> Result<bool, Fail> {
    let read = cx.params.prices().read();
    cx.meter.add(read)?;
    let Some(p) = crate::policy::bound_to(view, w)? else { return Ok(false) };
    cx.meter.add(read)?;
    // From rule version 11 (`fail_closed`), an identity record that is a
    // wallet's own rules is read as naming W, so the first POLICY_SET is
    // refused (0x2212), never a stop; below it the read stops, as before.
    // No Principal sits at an address word, so neither is reached.
    if crate::policy::fail_closed_only(&cx.params.rules) && crate::policy::holds_wallet_rules(view, &p)? {
        return Ok(true);
    }
    // Under the strict reading (chain-tx's `wallet_record`) an identity's
    // record that can't be its own fails the POLICY_SET, 0x1002
    // (`policy::record_for_handler`).
    let Some(rec) = crate::policy::record_for_handler(view, &cx.params.rules, &p)? else { return Ok(false) };
    let rec = crate::policy::settled(rec, cx.block.time_ms)?;
    let names = |pol: &chain_tx::shared::Policy| pol.member_index(w).is_some();
    Ok(names(&rec.policy) || rec.pending.as_ref().is_some_and(|x| names(&x.policy)))
}

/// An identity's POLICY_SET or RECOVERY_START under wallet rules (B5): a
/// member that is a wallet with its own policy fails 0x2212 naming field
/// 2 and its position, after 1.9's member checks. Each member's
/// AccountPolicy[ADDRESS member] is read in list order, each read charged
/// at the read price, up to the first that fails. Nothing, and no charge,
/// under a rule set without wallet rules, or from rule version 17
/// (`Rules::wallet_cosign_open`), where an identity's policy may name a
/// wallet with rules, which signs for it through its own rules (P61
/// "Co-signing through a wallet's own rules", `crate::cosign`).
pub fn check_identity_members(view: &dyn StateWrite, cx: &Cx<'_>, new: &chain_tx::shared::Policy) -> Result<(), Fail> {
    if !cx.params.wallet_policies() || cx.params.rules.wallet_cosign_open() {
        return Ok(());
    }
    let read = cx.params.prices().read();
    for (i, m) in new.members.iter().enumerate() {
        let Some(a) = word_address(&m.id) else { continue };
        cx.meter.add(read)?;
        if records::exists(view, &key(&a))? {
            return Err(Fail::Rule(Reject::field(wr::POLICY_ON_MEMBER, 2, i as u32 + 1)));
        }
    }
    Ok(())
}

/// An identity's first POLICY_SET under wallet rules (B5): an identity one
/// of whose bound wallets has its own policy cannot set one (0x2212, detail
/// 0), since such a wallet signs only through its own rule and the first
/// policy needs every bound wallet's signature. Each bound wallet's BoundAt
/// entry and AccountPolicy are read, two reads charged at the read price
/// before them, up to the first that fails. Nothing, and no charge, under a
/// rule set without wallet rules, or from rule version 17, which lifts the
/// refusal (P61 "Co-signing through a wallet's own rules", `crate::cosign`).
pub fn check_first_identity_policy(view: &dyn StateWrite, cx: &Cx<'_>, p: &B32) -> Result<(), Fail> {
    if !cx.params.wallet_policies() || cx.params.rules.wallet_cosign_open() {
        return Ok(());
    }
    let read = cx.params.prices().read();
    for w in crate::bindings::bound_wallets(view, p)? {
        cx.meter.add(2 * read)?;
        if records::exists(view, &key(&w))? {
            return Err(Fail::Rule(Reject::new(wr::POLICY_ON_MEMBER)));
        }
    }
    Ok(())
}

/// IDENTITY_JOIN's joiner under wallet rules (B5): a wallet with its own
/// policy fails 0x2212 naming field 1, since the JOINER entry is one
/// signature and its policy may need more. The joiner's AccountPolicy is
/// one read, charged at the read price. Nothing, and no charge, under a
/// rule set without wallet rules.
pub fn check_joiner(view: &dyn StateWrite, cx: &Cx<'_>, joiner: &[u8; 20]) -> Result<(), Fail> {
    if !cx.params.wallet_policies() {
        return Ok(());
    }
    cx.meter.add(cx.params.prices().read())?;
    if records::exists(view, &key(joiner))? {
        return Err(Fail::Rule(Reject::field(wr::POLICY_ON_MEMBER, 1, 0)));
    }
    Ok(())
}

// ------------------------------------------------------------ the function

/// Does wallet `w`'s participation meet its rule for `class` (B5)? The one
/// function rule #3 (F5), IDENTITY_MERGE's entries (F2/F3) and, from rule
/// version 10, ACCOUNT members call. `signers` are the key addresses that
/// signed. With no policy, W's own key among them; with one, the policy in
/// force at `t_ms` evaluated over its members among them
/// (`WalletPolicy::rule_met`: EVERYDAY met by MONEY too, and false while
/// locked; STOP by POLICY without a STOP rule). Not the minimal-set rule:
/// a caller that needs one checks it over the whole transaction.
pub fn wallet_rule_met<V: StateView + ?Sized>(
    view: &V,
    w: &[u8; 20],
    signers: &[[u8; 20]],
    class: u8,
    t_ms: u64,
) -> Result<bool, ExecError> {
    Ok(rule_met(in_force(view, w, t_ms)?, w, signers, class, t_ms))
}

/// `wallet_rule_met` under `rules`, reading W's record as step 9 does
/// (`in_force_in`): from the strict reading, a record that can't be W's
/// refuses the transaction that reads it, free (`refusal`).
pub fn wallet_rule_met_in<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    w: &[u8; 20],
    signers: &[[u8; 20]],
    class: u8,
    t_ms: u64,
) -> Result<bool, Fail> {
    Ok(rule_met(in_force_in(view, rules, w, t_ms)?, w, signers, class, t_ms))
}

/// `wallet_rule_met_in` as a handler reads it: a record that can't be W's
/// fails the operation with 0x1002, no field, charged, as the policy
/// handlers' reader does (`policy::record_for_handler`).
pub fn wallet_rule_met_for_handler<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    w: &[u8; 20],
    signers: &[[u8; 20]],
    class: u8,
    t_ms: u64,
) -> Result<bool, Fail> {
    wallet_rule_met_in(view, rules, w, signers, class, t_ms).map_err(|f| match f {
        Fail::Rule(_) => Fail::field(codes::NOT_FOUND, 0),
        stop => stop,
    })
}

fn rule_met(rec: Option<WalletRecord>, w: &[u8; 20], signers: &[[u8; 20]], class: u8, t_ms: u64) -> bool {
    match rec {
        None => signers.contains(w),
        Some(rec) => rec.policy.rule_met(class, signers, rec.locked(t_ms)),
    }
}

/// The wallet with a policy whose own balance pays a transaction's fee
/// (rule version 9, proposed), once fee coverage has chosen the payer: an
/// identity's wallet payer (`FeeStep::wallet`: the signing wallet, or a
/// session key's anchor wallet), or with principal zero the signing wallet
/// W. `None` under a rule set without wallet rules, for any other payer,
/// or a wallet with no policy.
pub fn paying_wallet<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    h: &chain_tx::header::TxHeader,
    f: &crate::fees::FeeStep<'_>,
) -> Result<Option<[u8; 20]>, ExecError> {
    use crate::fees::Payer;
    if !rules.wallet_policies() {
        return Ok(None);
    }
    let w = match (f.wallet(), f.account_terms().map(|t| t.payer())) {
        (Some(w), _) => Some(w),
        (None, Some(Payer::Address | Payer::AddressAccount)) if h.principal == ZERO32 => word_address(&h.key_id),
        _ => None,
    };
    match w {
        Some(w) if record_bytes(view, &w)?.is_some() => Ok(Some(w)),
        _ => Ok(None),
    }
}

/// A transaction that counts against a policy wallet's daily fee allowance
/// leaves `everydayReserve` in the wallet after its `worst()` charge (B4,
/// draft 3), whatever the allowance's day's first transaction may do:
/// else 0x0217 naming header field 13, `maxFee`, free. An EVERYDAY payment
/// is held to the reserve with its amount at step 9's judgement first.
pub fn check_reserve(fee: &crate::fees::Fee, rules: &Rules) -> Result<(), Fail> {
    if fee.payer_balance().saturating_sub(fee.worst()) < rules.everyday_reserve {
        return Err(Fail::Rule(Reject::header(wr::OVER_DAILY_LIMIT, 13)));
    }
    Ok(())
}

/// What step 9's signer resolution says of a draft's daily fee allowance
/// before fee coverage, from the key addresses its signatures will carry:
/// `signers`, role 0's then the co-signers' (W's own key alone when empty),
/// and `new_signers`, the NEW_SIGNER entries'. Returns whether the charge
/// counts against the account's allowance (`Signers::fee_allowance`) and,
/// for a wallet with a policy, whether its judgement counts it against the
/// wallet's own (`Verdict::counts`), as `admit` and `tx::run` decide them;
/// a refusal of the signer rules is step 9's. API drafts run it, so a draft
/// and the block agree (`fees::sponsor::draft_checks`).
pub fn draft_counts<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    signers: &[[u8; 20]],
    new_signers: &[[u8; 20]],
    may_pay_fee: bool,
    t_ms: u64,
) -> Result<(bool, Option<bool>), Fail> {
    let own: Vec<[u8; 20]> = a.wallet_address().into_iter().collect();
    let signers = if signers.is_empty() { own.as_slice() } else { signers };
    let wallet = of_tx(view, rules, a, t_ms)?;
    let counts = match &wallet {
        Some(w) => judge(view, rules, a, w, signers, new_signers, t_ms, may_pay_fee)?.verdict.map(|v| v.counts),
        None => None,
    };
    let p = a.tx.header.principal;
    if p == ZERO32 {
        return Ok((counts == Some(true), counts));
    }
    // An identity's transaction: its own checks, with W as one bound wallet
    // when W has a policy (B5), else over the co-signers.
    let cosigners: &[[u8; 20]] = if wallet.is_some() { &[] } else { signers.get(1..).unwrap_or(&[]) };
    let pr = typed::get::<crate::typed::Principal, _>(view, &keys::principal(&p))?;
    let s = signer::with_account_in(view, rules, &p, &pr, t_ms, |account, pending| {
        let leaving = rules.identity_policies() && chain_tx::envelope::self_removal_governed(a, account, pending);
        chain_tx::envelope::check_signers_governed_in(a, cosigners, account, leaving, rules.ptdh_classes())
    })?;
    Ok((s.fee_allowance, counts))
}

/// Whether a transaction's fee allowance counts against `account`: W's
/// address word for a wallet's transaction with principal zero, the
/// principal otherwise.
pub fn allowance_account(h: &chain_tx::header::TxHeader) -> B32 {
    if h.principal == ZERO32 {
        h.key_id
    } else {
        h.principal
    }
}

#[cfg(test)]
mod tests;
