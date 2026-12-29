//! The expiry queue's items (CHAIN-SPEC §5.8) and a block's run of the
//! queue (§4.4, in chain-state's `queue::run`).
//!
//! An item acts only if the record it reclaims is still the one it was
//! queued for, as its `objectRef` and `data` name it; otherwise it does
//! nothing.
//!
//! | Kind | Item | When it runs |
//! | --- | --- | --- |
//! | 0x0F31 | GRANT_END: `objectRef` the grant, `data` empty | If `Capability[grantId]` still exists with `expiresAt` at or before the run, it is deleted; its SessionKey too if that record still names this grant, after its lanes are folded as NAMESPACE_CLEANUP folds them; and an ACTIVE grant's counts fall (`grants`, and `sessionKeys` for an ACTIVE key) |
//! | 0x0F32 | HANDLE_COOLDOWN_END: `objectRef` zero, `data` the handle | If `Handle[handle]` is RESERVED with `reservedUntil` equal to the item's `dueTime`, and before the identity extras with holder zero, it is deleted; under the identity extras whatever its holder, and its holder's `HandleTakeBack` with it when that names it (E7, E15) |
//! | 0x0F33 | NAMESPACE_CLEANUP: `objectRef` the grant, `data` the principal then the keyId | If `SessionKey[p, key]` is still REVOKED under this grant: for each lane in `lanesUsed`, `nonceFloor` rises to that lane's next if higher and the Nonce record is deleted; then the SessionKey record is deleted |
//! | 0x0F34 | SPONSOR_END: `objectRef` a fee allowance, `data` empty | P61 "Fee sponsors: rule version 11": if `SponsorAllowance[allowanceId]` still exists, its balance goes to the sponsor's address at once, or into `burned` when its asset is retired, and the allowance and its SponsorUse records are deleted (`handlers::sponsor::end`); 53,100 flat |
//! | 0x0F3C | PENDING_EXPIRE: `objectRef` the pending credit, `data` empty | If `Pending[pendingId]` still exists with `expiresMs` at or before the run, its balance goes back to the sender's principal and the counts fall (`money::expire`) |
//! | 0x0F3D | PROPOSAL_END: `objectRef` the proposal, `data` empty | If `Proposal[proposalId]` exists: an OPEN or CANCELLED one becomes ENDED and its counts fall; one with no approver is deleted, else PROPOSAL_PURGE is queued with the same `objectRef` and `dueTime` (`handlers::proposal::end`). A NETWORK proposal (rule version 19): an OPEN one's count falls to 0, then the Proposal and its NetworkVotes are deleted, with no purge (`handlers::network::end`); 27,200 |
//! | 0x0F3E | PROPOSAL_PURGE: `objectRef` the proposal, `data` uint8 n | If `Proposal[proposalId]` exists: its last n approvers are deleted; while any remain it queues itself again with n = min(16, those left), else the Proposal is deleted (`handlers::proposal::purge`) |
//! | 0x0F3F | KEEP_DUE: `objectRef` the identity, `data` empty | CHAIN-SPEC 5.7 (`bindings::held::keep_due`) |
//! | 0x0F38 | AI_CHANNEL_SETTLE: `objectRef` a channel, `data` empty | 6529 AI's paid channels (rule version 15): if `Channel[channelId]` still exists, `deposited - paid` goes back to its buyer's address and the channel and its Balance are deleted (`handlers::ai_channels::settle`); 23,500 flat, as ESCROW_END's first class |
//! | 0x0F37 | OCCURRENCE: `objectRef` a poll, `data` its close time as a uint64 | P61 1.16: if the poll is OPEN with that `closeTime`, it closes with its Result (`decisions::polls::close`); 14,800 at rule version 7's prices |
//! | 0x0F40 | ESCROW_END: `objectRef` an escrow, `data` its class | P61 "Escrow: rule version 11": the escrow's end, its six cases (`handlers::escrow::end`); 23,500 for class 1 and 323,200 for class 2, flat |
//! | 0x0F41 | HOLD_END: `objectRef` a wallet W's address word, `data` a holdId then endMs | Rule version 17: see below; 8,700 |
//! | 0x0F44 | APPROVAL_PROVEN_END: `objectRef` a wallet's address word, `data` a changeId | Rule version 18 (proposed): if `EthApprovalProven[(wallet, changeId)]` exists with `expiresMs` the item's due time, it is deleted (`approvals::proven_end`); 8,700 |
//! | 0x0F45 | CONTROL_DUE: `objectRef` a pending control change, `data` empty | The identity control rule: if `ControlChange[changeId]` still exists, it applies when still valid, else lapses, and is forgotten (`control::due`); 376,600 under W1 (`control::due_work`; control.rs `the_due_items_work`), which the proposing transaction prepays |
//! | 0x0F47 | POLICY_DUE: `objectRef` an account, `data` the count of terms, one byte | Rule version 19 (proposed): if `PendingTerms[account]` is still the PENDING record of this due time and count, the account's waiting change with bit 7 comes into force with the bit cleared, or lapses with reason 13 or 12, else the dead record is deleted (`policy::due`); 21,700 + 3,700 per term (`work::policy_due_work`), which the writer prepays |
//! | 0x0F80 | ETH_PROOF_END: `objectRef` zero, `data` the stateKey of a record of reading by proof | P61 rule version 13: its five cases (`eth::proof_end`); 8,700, 16,100 in case 4 |
//! | 0x0F78 | OUTBOX_END: `objectRef` an outbox entry's index as a word, `data` the class byte (1 CHECK with the tries left, 2 END) | P61 1.25, rule version 18: CHECK's five cases and END's settle (`outbox::run_end`); 20,500 and 28,900, by the class |
//! | 0x0F79 | DELIVERY_JOB_END by entry index or job ID | 1.31, JOBS returns expired entries' escrows and CLAIM_END returns unclaimed earnings |
//! | 0x0F86 | RECEIPT_END: `objectRef` the receipt, `data` empty | Where the rule set holds NFT sends: if `Receipt[receiptId]` still exists with `expiresMs` at or before the run, its units go back to its sender (`handlers::nft::receipt_end`); 44,300 at rule version 7's prices |
//! | 0x0F87 | ORDER_END: `objectRef` a stored order, `data` empty | Rule version 14's market: if the Order still exists and has expired, its units are released and UNLISTED written (`handlers::market::order_end`); 20,300, the four records it reads at most and its event (`work::market::ORDER_END_RUN`) |
//!
//! Under a rule set with messaging devices (P61 "Messaging devices and
//! records", rule version 18, proposed; `Rules::devices`), GRANT_END, when
//! it deletes the grant's SessionKey, also deletes the key's MlsDevice
//! record when present (`handlers::devices::end_with_key`), and costs one
//! read more, 75,300 to 79,000 (the draft rules lines 26314-26321 at
//! the reference); NAMESPACE_CLEANUP does not change. A key enrolled
//! again under a later grant names that grant, so the earlier grant's
//! GRANT_END leaves its new record alone.
//!
//! An item that queues an item does so while it runs, before the queue
//! counts it done, so the new item lands at the end of the head bucket
//! (§4.4). Each item costs its kind's work from the system budget;
//! PROPOSAL_PURGE costs 5,000 and 3,000 per approver its `data` names, and
//! KEEP_DUE 165,000: 5,000 and 10,000 for each of the 16 wallets a
//! principal can hold, whatever maxWalletsPerIdentity is (draft A,
//! `held::keep_due_work`).
//!
//! HOLD_END (rule version 17, `holds::hold_end`): if `HeldPayments[W]`
//! holds a hold whose holdId and endMs both match the item's, with endMs at
//! or before the run, that hold is removed, and the record deleted when
//! none is left; anything else is left alone. Its 8,700 (HeldPayments
//! present and 5,000 of compute, `HOLD_END_RU`) is prepaid by the HOLD
//! that queued it.

use chain_state::keys;
use chain_state::queue::{
    self, Item, ETH_PROOF_END, EXPIRY, GRANT_END, HANDLE_COOLDOWN_END, KEEP_DUE, NAMESPACE_CLEANUP, OUTBOX_END,
};
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::hash::{B32, ZERO32};

use crate::bindings::{self, held};
use crate::decisions::polls;
use crate::error::ExecError;
use crate::handlers::ai_audit;
use crate::handlers::ai_channels;
use crate::handlers::ai_payments::request;
use crate::handlers::escrow;
use crate::handlers::handle::handle_key;
use crate::handlers::proposal;
use crate::handlers::sponsor;
use crate::money;
use crate::nonce::{self, LANES};
use crate::params::Env;
use crate::typed::{self, Capability, Handle, HandleTakeBack, Principal, SessionKey};
use crate::work;

/// PENDING_EXPIRE's kind (CHAIN-SPEC 5.8). It moves to chain-state's
/// queue constants beside GRANT_END when that crate adds it.
pub const PENDING_EXPIRE: u16 = 0x0F3C;

/// GRANT_END for a grant ending at `expires_at`.
pub fn grant_end(grant_id: &B32, expires_at: u64) -> Item {
    Item { kind: GRANT_END, due_time: expires_at, object_ref: *grant_id, data: Vec::new() }
}

/// HANDLE_COOLDOWN_END for a handle RESERVED until `until`.
///
/// Ruling (spec lane, 2026-11-08): its `objectRef` is zero and its `data` the handle.
pub fn cooldown_end(handle: &str, until: u64) -> Item {
    Item { kind: HANDLE_COOLDOWN_END, due_time: until, object_ref: ZERO32, data: handle.as_bytes().to_vec() }
}

/// NAMESPACE_CLEANUP for a key revoked at `now`, due at once.
pub fn namespace_cleanup(grant_id: &B32, principal: &B32, key_id: &B32, now: u64) -> Item {
    Item { kind: NAMESPACE_CLEANUP, due_time: now, object_ref: *grant_id, data: [&principal[..], &key_id[..]].concat() }
}

/// The 6529 NFT's RECEIPT_END (P61 "6529 NFT basics", its held sends).
pub use chain_tx::nft_held::RECEIPT_END;

/// RECEIPT_END for a receipt expiring at `expires_ms`.
pub fn receipt_end(receipt_id: &B32, expires_ms: u64) -> Item {
    Item { kind: RECEIPT_END, due_time: expires_ms, object_ref: *receipt_id, data: Vec::new() }
}

/// PENDING_EXPIRE for a pending credit expiring at `expires_ms`.
pub fn pending_expire(pending_id: &B32, expires_ms: u64) -> Item {
    Item { kind: PENDING_EXPIRE, due_time: expires_ms, object_ref: *pending_id, data: Vec::new() }
}

type Effect = fn(&mut dyn StateWrite, &Item, &Env<'_>) -> Result<(), ExecError>;

type QueueHandler = (u16, Effect, fn(&Item) -> u64);

fn combined_item(kind: u16) -> bool {
    matches!(kind, 0x0f23 | 0x0f39 | 0x0f54 | 0x0f88 | 0x0f89 | 0x0f8b..=0x0f8e)
}

fn on_combined(p: &crate::params::Params) -> bool {
    chain_tx::actions::active(&p.rules)
}

// The switch's phase 5 visits jobs but leaves their 0F79 items queued
// (1.31, 3.6). They also run if the queue reaches them first. Keep the
// class prices and expiry handler only, never new funding or claims.
fn retiring_jobs(r: &chain_tx::Rules) -> bool {
    r.version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION
        && r.delivery()
        && r.holds_key(chain_tx::params::OUTBOX_VALUE_REGISTER)
        && chain_tx::r19_bridge::registered_ends(r)
}

fn draft_item(kind: u16) -> Option<QueueHandler> {
    use crate::handlers;
    Some(match kind {
        handlers::ai_payments::request::EXPIRY => {
            (chain_tx::actions::POST, handlers::ai_payments::request::expire, handlers::ai_payments::item_cost)
        }
        0x0f23 => (0x1113, handlers::champion_governance::run_item, handlers::champion_governance::item_cost),
        0x0f39 => (0x1035, handlers::ai_audit::run_item, handlers::ai_audit::item_cost),
        0x0f3a => (0x1006, handlers::ai_payments::run_item, handlers::ai_payments::item_cost),
        0x0f3b => (0x1018, handlers::ai_payments::run_item, handlers::ai_payments::item_cost),
        0x0f43 => (0x0b06, handlers::r19_bridge::run_item, handlers::r19_bridge::item_cost),
        0x0f46 => (0x0906, handlers::r19_assets::run_item, handlers::r19_assets::item_cost),
        0x0f48 => (0x0b10, handlers::standing::run_item, handlers::standing::item_cost),
        0x0f49 => (0x0b10, handlers::standing::run_item, handlers::standing::item_cost),
        0x0f88 => (0x1422, handlers::market::extended::run_item, handlers::market::extended::item_cost),
        0x0f89 => (0x1425, handlers::market::extended::run_item, handlers::market::extended::item_cost),
        0x0f8b => (0x1428, handlers::market::extended::run_item, handlers::market::extended::item_cost),
        0x0f8c => (0x1428, handlers::market::extended::run_item, handlers::market::extended::item_cost),
        0x0f8d => (0x142b, handlers::market::extended::run_item, handlers::market::extended::item_cost),
        0x0f8e => (0x142d, handlers::market::extended::run_item, handlers::market::extended::item_cost),
        0x0f53 => (0x101b, handlers::ai_payments::run_item, handlers::ai_payments::item_cost),
        _ => return None,
    })
}

/// Runs one item's effect at block time `now`, a pending credit's return
/// in the currency `cur`, under a rule set without the identity extras or
/// messaging devices. The queue never hands over an item before its due
/// time; this does nothing for one that is not yet due, so a caller outside
/// the queue can't run one early either.
pub fn run_item(s: &mut dyn StateWrite, it: &Item, now: u64, cur: &B32) -> Result<(), ExecError> {
    run_item_in(s, it, now, cur, false, false)
}

/// `run_item` under a rule set whose `identity_extras` is `extras`: from
/// them HANDLE_COOLDOWN_END deletes a reservation whatever its holder (E7,
/// E15); before them only one with holder zero, as rule versions 1 to 9
/// ran it, since this code replays their history. Without messaging
/// devices.
pub fn run_item_with(s: &mut dyn StateWrite, it: &Item, now: u64, cur: &B32, extras: bool) -> Result<(), ExecError> {
    run_item_in(s, it, now, cur, extras, false)
}

/// `run_item` under a rule set's identity extras (`extras`, as
/// `run_item_with` takes them) and messaging devices (`devices`,
/// `Rules::devices`): with devices, GRANT_END also deletes the ended key's
/// MlsDevice record. The queue's (`run_item_at`).
pub fn run_item_in(
    s: &mut dyn StateWrite,
    it: &Item,
    now: u64,
    cur: &B32,
    extras: bool,
    devices: bool,
) -> Result<(), ExecError> {
    if it.due_time > now {
        return Ok(());
    }
    match it.kind {
        GRANT_END => end_grant(s, &it.object_ref, now, devices),
        HANDLE_COOLDOWN_END => end_cooldown(s, it, extras),
        NAMESPACE_CLEANUP => clean_namespaces(s, it),
        PENDING_EXPIRE => money::expire(s, &it.object_ref, cur, now).map(|_| ()),
        proposal::PROPOSAL_END => proposal::end(s, it, now),
        proposal::PROPOSAL_PURGE => proposal::purge(s, it, now),
        crate::handlers::market::ORDER_END => crate::handlers::market::order_end(s, it, now),
        // Rule version 17 (delayed large payments): a hold past its end.
        chain_tx::holds::HOLD_END => crate::holds::hold_end(s, it, now),
        // Rule version 18 (proposed): a proven approval at its end.
        chain_tx::approvals::APPROVAL_PROVEN_END => crate::approvals::proven_end(s, it),
        KEEP_DUE => Err(ExecError::Invariant("a KEEP_DUE run without its block (run_item_at)")),
        kind => Err(ExecError::Unsupported { what: "a queue item kind without an effect here", code: kind }),
    }
}

/// Runs one item's effect in the block `env` gives: `run_item`, and
/// KEEP_DUE, which reads the day's lists and the rule values.
pub fn run_item_at(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    // An executed NETWORK proposal can also create a freeze notice.
    // No earlier version of CHAMPION_ACT or key rotation is required.
    if it.kind == 0x0f23 && on_combined(env.params) {
        if it.due_time > env.block.time_ms {
            return Ok(());
        }
        return crate::handlers::champion_governance::run_item(s, it, env);
    }
    if it.kind == chain_tx::r19_bridge::HASHLOCK_END && env.params.rules.joint_19() && env.params.rules.runs(0x0b06, 1)
    {
        return if it.due_time <= env.block.time_ms {
            crate::handlers::r19_bridge::run_item(s, it, env)
        } else {
            Ok(())
        };
    }
    if let Some((op, run, _)) = draft_item(it.kind) {
        if (env.params.rules.private_full_19()
            || (combined_item(it.kind) && on_combined(env.params))
            || (it.kind == request::EXPIRY && request::retiring(env.params))
            || (it.kind == ai_audit::ROUND && ai_audit::retiring(env.params))
            || (matches!(it.kind, 0x0f48 | 0x0f49) && chain_tx::standing::enabled(&env.params.rules))
            || (matches!(it.kind, 0x0f3a | 0x0f3b | 0x0f53) && chain_tx::ai_payments::extended(&env.params.rules))
            || (it.kind == 0x0f46 && env.params.rules.direct_allowances()))
            && env.params.rules.runs(op, 1)
        {
            return if it.due_time <= env.block.time_ms { run(s, it, env) } else { Ok(()) };
        }
    }
    // P61 "Fee sponsors: rule version 11": an allowance's end pays its
    // sponsor at the block's height, in the currency in force.
    if it.kind == sponsor::SPONSOR_END {
        if it.due_time <= env.block.time_ms {
            sponsor::end(s, it, env)?;
        }
        return Ok(());
    }
    if it.kind == KEEP_DUE && it.due_time <= env.block.time_ms {
        return held::keep_due(s, it, env, &mut Vec::new(), bindings::Detail::Spec);
    }
    // P61 "Escrow: rule version 11": an escrow's end pays at the block's
    // height, in the currency in force.
    if it.kind == escrow::ESCROW_END {
        // The queue runs an item only once its bucket has ended, so one not
        // yet due is a broken queue.
        if it.due_time > env.block.time_ms {
            return Err(ExecError::Invariant("an ESCROW_END run before its due time"));
        }
        escrow::end(s, it, env)?;
        return Ok(());
    }
    // 6529 AI's paid channels (rule version 15): a channel past its
    // settleAt refunds its rest to the buyer. Only CHANNEL_OPEN queues one,
    // and one queued runs whatever the rule set in force.
    if it.kind == ai_channels::AI_CHANNEL_SETTLE {
        if it.due_time > env.block.time_ms {
            return Err(ExecError::Invariant("an AI_CHANNEL_SETTLE run before its due time"));
        }
        if chain_tx::ai_payments::extended(&env.params.rules) {
            return crate::halt_clock::bridge(s, env, it);
        }
        ai_channels::settle(s, it, env)?;
        return Ok(());
    }
    // Held transfers: a held credit goes back to its sender's address.
    if it.kind == PENDING_EXPIRE && env.params.held_transfers {
        if it.due_time <= env.block.time_ms {
            money::expire_to_address(
                s,
                &it.object_ref,
                &env.params.currency_asset,
                env.block.time_ms,
                env.block.height,
            )?;
        }
        return Ok(());
    }
    // The identity control rule: a pending control change comes due.
    if it.kind == crate::control::CONTROL_DUE {
        return crate::control::due(s, it, env);
    }
    // Rule version 19: a policy's waiting change that a contract wallet
    // signed comes due. Only a rule-19 writer queues one, and one queued
    // runs whatever the rule set in force.
    if it.kind == crate::policy::due::POLICY_DUE {
        return crate::policy::due::due(s, it, env);
    }
    // The 6529 NFT's held sends: a receipt nobody took goes back. Only a
    // rule set that holds sends queues one, and one queued runs whatever
    // the rule set in force.
    if it.kind == RECEIPT_END {
        if it.due_time <= env.block.time_ms {
            crate::handlers::nft::receipt_end_in(s, &it.object_ref, env.block.time_ms, Some(&env.params.rules))?;
        }
        return Ok(());
    }
    // P61 1.16: a poll's close writes its Result at the block's height.
    if it.kind == polls::OCCURRENCE {
        if it.due_time <= env.block.time_ms {
            polls::close(s, it, env.block.height)?;
        }
        return Ok(());
    }
    // P61 rule version 13: a record of reading by proof past its keep time.
    if it.kind == ETH_PROOF_END {
        if it.due_time <= env.block.time_ms {
            crate::eth::proof_end::run(s, it, env.block.time_ms, &env.params.rules)?;
        }
        return Ok(());
    }
    // P61 1.25 (rule version 18): an outbox entry's automatic end. The
    // queue hands none over before its due time; one that came early would
    // be consumed without its CHECK, so it stops the node instead.
    if it.kind == OUTBOX_END {
        if it.due_time > env.block.time_ms {
            return Err(ExecError::Invariant("an OUTBOX_END before its due time"));
        }
        crate::outbox::run_end_in(s, it, env.block.time_ms, env.block.height, on_combined(env.params))?;
        return Ok(());
    }
    if it.kind == queue::DELIVERY_JOB_END && (on_combined(env.params) || retiring_jobs(&env.params.rules)) {
        if it.due_time > env.block.time_ms {
            return Err(ExecError::Invariant("a DELIVERY_JOB_END before its due time"));
        }
        crate::jobs::run_job_end(s, it, &env.params.rules)?;
        return Ok(());
    }
    let (p, now) = (env.params, env.block.time_ms);
    run_item_in(s, it, now, &p.currency_asset, p.rules.identity_extras, p.rules.devices())
}

fn end_grant(s: &mut dyn StateWrite, grant_id: &B32, now: u64, devices: bool) -> Result<(), ExecError> {
    let gk = keys::capability(grant_id);
    if !records::exists(&*s, &gk)? {
        return Ok(());
    }
    let g = typed::get::<Capability, _>(&*s, &gk)?;
    if g.expires_at > now {
        return Ok(());
    }
    let pk = keys::principal(&g.grantor);
    let mut principal = typed::get::<Principal, _>(&*s, &pk)?;
    let live = g.status == Capability::ACTIVE;
    if live {
        principal.grants =
            principal.grants.checked_sub(1).ok_or(ExecError::Invariant("a grantor's grants below zero"))?;
    }
    let floor = principal.nonce_floor;
    let skk = keys::session_key(&g.grantor, &g.grantee);
    if records::exists(&*s, &skk)? {
        let k = typed::get::<SessionKey, _>(&*s, &skk)?;
        if k.grant_id == *grant_id {
            if live && k.status == SessionKey::ACTIVE {
                principal.session_keys = principal
                    .session_keys
                    .checked_sub(1)
                    .ok_or(ExecError::Invariant("a principal's session keys below zero"))?;
            }
            // Ruling (spec lane, 2026-11-08): GRANT_END folds the key's lanes
            // before it deletes the key, so no Nonce record outlives it.
            fold_lanes(s, &g.grantor, &g.grantee, k.lanes_used, &mut principal)?;
            records::remove(s, &skk)?;
            // Messaging devices: the key's device record ends with it.
            if devices {
                crate::handlers::devices::end_with_key(s, &g.grantor, &g.grantee)?;
            }
        }
    }
    if live || principal.nonce_floor != floor {
        typed::put(s, &pk, &principal)?;
    }
    records::remove(s, &gk)?;
    Ok(())
}

fn end_cooldown(s: &mut dyn StateWrite, it: &Item, extras: bool) -> Result<(), ExecError> {
    let handle =
        core::str::from_utf8(&it.data).map_err(|_| ExecError::Invariant("a cooldown item's data is not a handle"))?;
    let hk = handle_key(handle)?;
    let h = typed::get::<Handle, _>(&*s, &hk)?;
    // Under the identity extras whatever its holder: zero for a
    // reservation after a take-back, the identity for a HANDLE_RELEASE's or
    // a rename's (E7). Before them only holder zero, as rule versions 1 to
    // 9 ran it. A handle claimed or reserved again since is not this
    // item's.
    let holder_ok = extras || h.principal_id == ZERO32;
    if h.status == Handle::RESERVED && holder_ok && h.reserved_until == it.due_time {
        records::remove(s, &hk)?;
        // E15: the holder's right to take it back ends with it.
        if extras && h.principal_id != ZERO32 {
            let tk = keys::handle_take_back(&h.principal_id);
            if typed::get::<HandleTakeBack, _>(&*s, &tk)?.handle == handle {
                records::remove(s, &tk)?;
            }
        }
    }
    Ok(())
}

fn clean_namespaces(s: &mut dyn StateWrite, it: &Item) -> Result<(), ExecError> {
    if it.data.len() != 64 {
        return Err(ExecError::Invariant("a cleanup item's data is not a principal and a key"));
    }
    let p: B32 = it.data[..32].try_into().expect("32 bytes");
    let key_id: B32 = it.data[32..].try_into().expect("32 bytes");
    let skk = keys::session_key(&p, &key_id);
    let k = typed::get::<SessionKey, _>(&*s, &skk)?;
    if k.status != SessionKey::REVOKED || k.grant_id != it.object_ref {
        return Ok(());
    }
    let pk = keys::principal(&p);
    let mut principal = typed::get::<Principal, _>(&*s, &pk)?;
    let floor = principal.nonce_floor;
    fold_lanes(s, &p, &key_id, k.lanes_used, &mut principal)?;
    if principal.nonce_floor != floor {
        typed::put(s, &pk, &principal)?;
    }
    records::remove(s, &skk)?;
    Ok(())
}

/// Folds a session key's namespaces into its principal's floor: for each
/// lane in `lanes_used`, `nonceFloor` rises to that lane's next if higher,
/// and the Nonce record is deleted. The caller writes `principal`.
fn fold_lanes(
    s: &mut dyn StateWrite,
    p: &B32,
    key_id: &B32,
    lanes_used: u16,
    principal: &mut Principal,
) -> Result<(), ExecError> {
    for lane in (0..LANES).filter(|l| lanes_used & (1 << l) != 0) {
        principal.nonce_floor = principal.nonce_floor.max(nonce::expected(&*s, p, key_id, lane)?);
        records::remove(s, &keys::nonce(p, key_id, lane))?;
    }
    Ok(())
}

/// An item's work: its kind's, for PROPOSAL_PURGE 3,000 more per approver
/// its `data` names, and for KEEP_DUE its most over the 16 wallets a
/// principal can hold, so the item tells its cost before it runs.
pub fn item_cost(it: &Item) -> u64 {
    match it.kind {
        sponsor::SPONSOR_END => sponsor::end_price(it),
        chain_tx::holds::HOLD_END => chain_tx::holds::HOLD_END_RU,
        chain_tx::approvals::APPROVAL_PROVEN_END => chain_tx::approvals::PROVEN_END_RU,
        proposal::PROPOSAL_PURGE => proposal::purge_work(it),
        KEEP_DUE => held::keep_due_work(),
        escrow::ESCROW_END => escrow::end_price(it),
        ai_channels::AI_CHANNEL_SETTLE => ai_channels::settle_price(),
        kind => work::item_work(kind),
    }
}

/// `item_cost` at a rule set's item prices (`prices::Prices::items`), which
/// `run_queue` charges: rule version 6's GRANT_END, NAMESPACE_CLEANUP and
/// HANDLE_COOLDOWN_END are its own (P61 1.14), and every price rule
/// version 1's and rule set L's tables give is `item_cost`'s.
pub fn item_cost_at(it: &Item, p: &crate::prices::ItemPrices) -> u64 {
    match it.kind {
        sponsor::SPONSOR_END => sponsor::end_price(it),
        // Rule version 17's HOLD_END: HeldPayments present and 5,000 of
        // compute, which its HOLD prepaid.
        chain_tx::holds::HOLD_END => chain_tx::holds::HOLD_END_RU,
        // Rule version 18's APPROVAL_PROVEN_END: its record and 5,000 of
        // compute, from the system budget.
        chain_tx::approvals::APPROVAL_PROVEN_END => chain_tx::approvals::PROVEN_END_RU,
        proposal::PROPOSAL_PURGE => proposal::purge_work_at(it, p.purge_base(), p.purge_per_approver()),
        proposal::PROPOSAL_END => p.proposal_end(),
        KEEP_DUE => held::keep_due_work(),
        escrow::ESCROW_END => escrow::end_price(it),
        ai_channels::AI_CHANNEL_SETTLE => ai_channels::settle_price(),
        kind => work::item_work_at(kind, p),
    }
}

/// The queue's item costs under a rule set, from the system budget
/// (`run_queue`): each kind at the rule set's item prices (`item_cost_at`);
/// a poll's close at its own (5.4, rule version 7's prices: 14,800); the
/// 6529 NFT's RECEIPT_END at the rule set's read prices; a control change's
/// due item at its read price (`control::due_work`); ETH_PROOF_END (P61
/// rule version 13) at the most its key's record can cost, priced before it
/// runs; OUTBOX_END (P61 1.25, rule version 18) by its class alone
/// (`outbox::fit_cost`); under held transfers PENDING_EXPIRE re-priced (P61
/// "Held transfers", 5.4); under the identity extras HANDLE_COOLDOWN_END one
/// present read more, the holder's HandleTakeBack (E15), counted present
/// whatever the record; ORDER_END (rule version 14's market) at its reads,
/// its prepay's base; and under a rule set with messaging devices
/// (`Rules::devices`) GRANT_END one present read more, for the key's
/// MlsDevice it reads (75,300 to 79,000).
pub struct ItemCosts {
    standing_expiry: bool,
    currency_expiry: bool,
    payment_expiry: bool,
    delivery_expiry: bool,
    retiring_posts: bool,
    retiring_audits: bool,
    direct_allowances: bool,
    draft: bool,
    combined: bool,
    catalogue_market: bool,
    items: crate::prices::ItemPrices,
    poll_close: u64,
    receipt_end: u64,
    control_due: u64,
    held: Option<u64>,
    take_back: u64,
    device_read: u64,
    #[cfg(feature = "test-clock")]
    personal_expiry: bool,
    payment_channels: bool,
    bridge: u64,
    prices: &'static chain_tx::work::Prices,
}

impl ItemCosts {
    /// The costs under `p`'s rule set.
    pub fn of(p: &crate::params::Params) -> ItemCosts {
        let r = p.rules.prices();
        let receipt_end = chain_tx::work::nft::receipt_end(r);
        let combined = on_combined(p);
        let receipt_end = receipt_end + u64::from(combined) * chain_tx::work::nft::DATED_RECEIPT_END;
        ItemCosts {
            standing_expiry: chain_tx::standing::enabled(&p.rules),
            currency_expiry: p.rules.joint_19() && p.rules.runs(0x0b06, 1),
            payment_expiry: chain_tx::ai_payments::extended(&p.rules),
            delivery_expiry: combined || retiring_jobs(&p.rules),
            retiring_posts: request::retiring(&p.rules),
            retiring_audits: ai_audit::retiring(&p.rules),
            direct_allowances: p.rules.direct_allowances(),
            draft: p.rules.private_full_19(),
            combined,
            catalogue_market: chain_tx::work::market::catalogue::active(&p.rules),
            items: crate::prices::Prices::of(&p.rules).items(),
            poll_close: r.poll_close(),
            receipt_end,
            control_due: crate::control::due_work(r),
            held: p.held_transfers.then(|| chain_tx::work::held_expire(r)),
            take_back: if p.rules.identity_extras { r.read() } else { 0 },
            prices: r,
            #[cfg(feature = "test-clock")]
            personal_expiry: chain_tx::r19_bridge::delivery_profile(&p.rules),
            bridge: if chain_tx::ai_payments::extended(&p.rules) {
                let handoff = r.read()
                    + chain_tx::work::ai_channels::PUSH
                    + chain_tx::work::ai_channels::PUSH_BYTES * u64::from(p.rules.state_ru_per_byte)
                    + if p.joint_version() == 19 { crate::handlers::ai_payments::legacy::worst(&p.rules) } else { 0 };
                r.read() + handoff.max(chain_tx::work::ai_channels::payment_settle())
            } else {
                0
            },
            payment_channels: chain_tx::ai_payments::preview(&p.rules)
                || chain_tx::ai_payments::index_enabled(&p.rules),
            device_read: if p.rules.devices() { r.read() } else { 0 },
        }
    }

    /// Item `it`'s work, before it runs.
    pub fn cost(&self, it: &Item) -> u64 {
        if self.catalogue_market {
            if let Some(work) = chain_tx::work::market::catalogue::expiry(it.kind, &it.data) {
                return work;
            }
        }
        if self.currency_expiry && it.kind == chain_tx::r19_bridge::HASHLOCK_END {
            if it.data.as_slice() == [1] {
                return chain_tx::work::TrialQuotes::W1.lock_end;
            }
            return crate::handlers::r19_bridge::item_cost(it);
        }
        if self.draft
            || (self.combined && combined_item(it.kind))
            || (self.retiring_posts && it.kind == request::EXPIRY)
            || (self.retiring_audits && it.kind == ai_audit::ROUND)
            || (self.standing_expiry && matches!(it.kind, 0x0f48 | 0x0f49))
            || (self.direct_allowances && it.kind == 0x0f46)
            || (self.payment_expiry && matches!(it.kind, 0x0f3a | 0x0f3b | 0x0f53))
        {
            #[cfg(feature = "test-clock")]
            if self.personal_expiry && it.kind == chain_tx::r19_bridge::HASHLOCK_END {
                return chain_tx::work::TrialQuotes::W1.lock_end;
            }
            if let Some((_, _, cost)) = draft_item(it.kind) {
                return cost(it);
            }
        }
        match (it.kind, self.held) {
            (polls::OCCURRENCE, _) => self.poll_close,
            (ETH_PROOF_END, _) => crate::eth::proof_end::fit_cost(it),
            (OUTBOX_END, _) => crate::outbox::fit_cost(it),
            (queue::DELIVERY_JOB_END, _) if self.delivery_expiry => crate::jobs::fit_cost(it),
            (RECEIPT_END, _) => self.receipt_end,
            (crate::control::CONTROL_DUE, _) => self.control_due,
            (crate::policy::due::POLICY_DUE, _) => crate::policy::due::cost(it, self.prices),
            (PENDING_EXPIRE, Some(expire)) => expire,
            (HANDLE_COOLDOWN_END, _) => item_cost_at(it, &self.items) + self.take_back,
            (GRANT_END, _) => item_cost_at(it, &self.items) + self.device_read,
            (ai_channels::AI_CHANNEL_SETTLE, _) if self.payment_channels => {
                // A legacy item can need one last enrollment and a live queue push.
                if self.bridge > 0 {
                    self.bridge
                } else {
                    chain_tx::work::ai_channels::payment_settle()
                }
            }
            (crate::handlers::market::ORDER_END, _) => chain_tx::work::market::ORDER_END_RUN,
            _ => item_cost_at(it, &self.items),
        }
    }
}

/// What a block's run of a queue did: the items run, by (bucket, seq), and
/// the work they cost the system budget.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueueRun {
    pub ran: Vec<(u64, u64)>,
    pub work: u64,
}

/// Runs the expiry queue at the block `env` gives: at most `max_items` items
/// (systemChunkItems) within `work_budget`, the first always (§4.4), as
/// chain-state's `queue::run` drives it: each item runs before the queue
/// counts it done, so an item it adds lands in its own bucket or the
/// head's (CHAIN-SPEC 1.12, §4.4).
pub fn run_queue(
    s: &mut dyn StateWrite,
    env: &Env<'_>,
    max_items: u64,
    work_budget: u64,
) -> Result<QueueRun, ExecError> {
    run_queue_of(s, EXPIRY, env, max_items, work_budget)
}

/// From rule version 14, the MARKET queue (queue 4, the market's ORDER_END
/// items), by the same rules: the last of system work, from what every
/// other step left, so its items can delay only each other (P61, "6529 NFT
/// market: rule version 14"). Before rule version 14 it isn't run.
pub fn run_market_queue(
    s: &mut dyn StateWrite,
    env: &Env<'_>,
    max_items: u64,
    work_budget: u64,
) -> Result<QueueRun, ExecError> {
    match env.params.market() {
        true => run_queue_of(s, queue::MARKET, env, max_items, work_budget),
        false => Ok(QueueRun::default()),
    }
}

/// Queue `queue_id`'s run at the block `env` gives.
fn run_queue_of(
    s: &mut dyn StateWrite,
    queue_id: u8,
    env: &Env<'_>,
    max_items: u64,
    work_budget: u64,
) -> Result<QueueRun, ExecError> {
    let mut work: u64 = 0;
    let now = env.block.time_ms;
    // ETH_PROOF_END (P61 rule version 13) is judged before it runs at the
    // most its key's record can cost (`ItemCosts`), and charged its case's
    // price.
    let rules = &env.params.rules;
    let costs = ItemCosts::of(env.params);
    let cost = |it: &Item| costs.cost(it);
    let ran = queue::run(s, queue_id, now, max_items, work_budget, cost, |s, it| {
        if it.kind == ETH_PROOF_END {
            let case = crate::eth::proof_end::run(s, &it, now, rules)?;
            work = work.saturating_add(crate::eth::proof_end::case_cost(case));
            return Ok(());
        }
        work = work.saturating_add(cost(&it));
        run_item_at(s, &it, env)
    })?;
    Ok(QueueRun { ran, work })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::params::Block;

    /// The test block at time `t`.
    fn at(t: u64) -> Env<'static> {
        Env { block: Block { height: BLOCK.height, time_ms: t }, ..env() }
    }
    use crate::typed::Nonce;
    use chain_state::{Overlay, State, StateView};

    fn principal_of<V: StateView>(v: &V) -> Principal {
        typed::get::<Principal, _>(v, &keys::principal(&P)).unwrap()
    }

    fn ended_state() -> State {
        // The grant ended at `END`; the queue holds its GRANT_END.
        let mut s = state();
        let end = BLOCK.time_ms;
        typed::put(&mut s, &keys::capability(&GRANT), &Capability { expires_at: end, ..live_grant() }).unwrap();
        s
    }

    #[test]
    fn grant_end_reclaims_an_ended_grant_and_its_key() {
        let s = ended_state();
        let mut o = Overlay::new(&s);
        run_item(&mut o, &grant_end(&GRANT, BLOCK.time_ms), BLOCK.time_ms, &chain_tx::ids::asset_fake6529()).unwrap();
        assert!(!records::exists(&o, &keys::capability(&GRANT)).unwrap());
        assert!(!records::exists(&o, &keys::session_key(&P, &KEY)).unwrap());
        let pr = principal_of(&o);
        assert_eq!((pr.session_keys, pr.grants), (0, 0));
    }

    #[test]
    fn grant_end_folds_the_keys_lanes_before_it_deletes_the_key() {
        // A key with two used lanes expires: both Nonce records go, and the
        // floor is the higher next.
        let mut s = ended_state();
        let used = SessionKey { lanes_used: (1 << 2) | (1 << 9), ..session_key() };
        typed::put(&mut s, &keys::session_key(&P, &KEY), &used).unwrap();
        typed::put(&mut s, &keys::principal(&P), &Principal { nonce_floor: 3, ..principal() }).unwrap();
        typed::put(&mut s, &keys::nonce(&P, &KEY, 2), &Nonce { next: 40 }).unwrap();
        typed::put(&mut s, &keys::nonce(&P, &KEY, 9), &Nonce { next: 17 }).unwrap();
        let mut o = Overlay::new(&s);
        run_item(&mut o, &grant_end(&GRANT, BLOCK.time_ms), BLOCK.time_ms, &chain_tx::ids::asset_fake6529()).unwrap();
        assert!(!records::exists(&o, &keys::nonce(&P, &KEY, 2)).unwrap());
        assert!(!records::exists(&o, &keys::nonce(&P, &KEY, 9)).unwrap());
        assert!(!records::exists(&o, &keys::session_key(&P, &KEY)).unwrap());
        let pr = principal_of(&o);
        assert_eq!((pr.nonce_floor, pr.session_keys, pr.grants), (40, 0, 0));
        // A revoked grant's key, not yet cleaned up, is folded the same way,
        // and the counts stay where the revocation left them.
        let mut s = ended_state();
        let revoked = Capability { status: Capability::REVOKED, expires_at: BLOCK.time_ms, ..live_grant() };
        typed::put(&mut s, &keys::capability(&GRANT), &revoked).unwrap();
        let k = SessionKey { status: SessionKey::REVOKED, lanes_used: 1 << 2, ..session_key() };
        typed::put(&mut s, &keys::session_key(&P, &KEY), &k).unwrap();
        typed::put(&mut s, &keys::principal(&P), &Principal { session_keys: 0, grants: 0, ..principal() }).unwrap();
        typed::put(&mut s, &keys::nonce(&P, &KEY, 2), &Nonce { next: 8 }).unwrap();
        let mut o = Overlay::new(&s);
        run_item(&mut o, &grant_end(&GRANT, BLOCK.time_ms), BLOCK.time_ms, &chain_tx::ids::asset_fake6529()).unwrap();
        assert!(!records::exists(&o, &keys::nonce(&P, &KEY, 2)).unwrap());
        let pr = principal_of(&o);
        assert_eq!((pr.nonce_floor, pr.session_keys, pr.grants), (8, 0, 0));
    }

    /// Messaging devices through the queue itself (`run_queue`;
    /// the draft rules): under a rule
    /// set with devices the ended grant's GRANT_END also deletes its key's
    /// MlsDevice record and costs 79,000 from the system budget; under the
    /// same rule set without devices the record stays and the item costs
    /// 75,300.
    #[test]
    fn the_queue_ends_a_device_record_with_its_key_under_devices() {
        use crate::params::Params;
        let mut s = ended_state();
        let device = crate::typed::MlsDevice { version: 1, status: 1, ..crate::typed::MlsDevice::default() };
        typed::put(&mut s, &keys::mls_device(&P, &KEY), &device).unwrap();
        queue::add(&mut s, EXPIRY, BLOCK.time_ms, grant_end(&GRANT, BLOCK.time_ms)).unwrap();
        let end = (BLOCK.time_ms / queue::BUCKET_MS + 1) * queue::BUCKET_MS;
        let run = |params: &Params| {
            let mut o = Overlay::new(&s);
            let env = Env { block: Block { height: BLOCK.height, time_ms: end }, params, ..env() };
            let r = run_queue(&mut o, &env, 1_024, 1_000_000).unwrap();
            let present = records::exists(&o, &keys::mls_device(&P, &KEY)).unwrap();
            (r.ran.len(), r.work, present, records::exists(&o, &keys::session_key(&P, &KEY)).unwrap())
        };
        let ptdh = chain_tx::rules::Rules::ptdh_preview([0; 32]);
        let with = Params::new(chain_tx::mls_devices::opened(ptdh.clone()));
        let without = Params::new(ptdh);
        assert!(with.rules.devices() && !without.rules.devices());
        assert_eq!(run(&with), (1, 79_000, false, false));
        assert_eq!(run(&without), (1, 75_300, true, false));
        // A key enrolled again under a later grant keeps its new record.
        let mut again = ended_state();
        typed::put(&mut again, &keys::mls_device(&P, &KEY), &device).unwrap();
        typed::put(&mut again, &keys::session_key(&P, &KEY), &SessionKey { grant_id: [0x6b; 32], ..session_key() })
            .unwrap();
        let mut o = Overlay::new(&again);
        run_item_in(&mut o, &grant_end(&GRANT, 0), BLOCK.time_ms, &chain_tx::ids::asset_fake6529(), false, true)
            .unwrap();
        assert!(records::exists(&o, &keys::mls_device(&P, &KEY)).unwrap());
    }

    #[test]
    fn grant_end_guards() {
        // Not yet ended: the record's own expiresAt decides, not the item's.
        let s = state();
        let mut o = Overlay::new(&s);
        run_item(&mut o, &grant_end(&GRANT, 0), BLOCK.time_ms, &chain_tx::ids::asset_fake6529()).unwrap();
        assert!(o.diff().is_empty());
        // Gone already.
        let mut o = Overlay::new(&s);
        run_item(&mut o, &grant_end(&[9; 32], 0), BLOCK.time_ms, &chain_tx::ids::asset_fake6529()).unwrap();
        assert!(o.diff().is_empty());
        // A revoked grant: deleted, counts already fell at the revocation.
        let mut s = ended_state();
        let revoked = Capability { status: Capability::REVOKED, expires_at: BLOCK.time_ms, ..live_grant() };
        typed::put(&mut s, &keys::capability(&GRANT), &revoked).unwrap();
        typed::put(&mut s, &keys::principal(&P), &Principal { session_keys: 0, grants: 0, ..principal() }).unwrap();
        let mut o = Overlay::new(&s);
        run_item(&mut o, &grant_end(&GRANT, 0), BLOCK.time_ms, &chain_tx::ids::asset_fake6529()).unwrap();
        assert!(!records::exists(&o, &keys::capability(&GRANT)).unwrap());
        assert_eq!(principal_of(&o).grants, 0);
        // The key moved on to a newer grant: the key stays, the count of
        // keys too.
        let mut s = ended_state();
        typed::put(&mut s, &keys::session_key(&P, &KEY), &SessionKey { grant_id: [0x6b; 32], ..session_key() })
            .unwrap();
        let mut o = Overlay::new(&s);
        run_item(&mut o, &grant_end(&GRANT, 0), BLOCK.time_ms, &chain_tx::ids::asset_fake6529()).unwrap();
        assert!(records::exists(&o, &keys::session_key(&P, &KEY)).unwrap());
        let pr = principal_of(&o);
        assert_eq!((pr.session_keys, pr.grants), (1, 0));
    }

    #[test]
    fn cooldown_end_deletes_only_the_reservation_it_was_queued_for() {
        let until = BLOCK.time_ms;
        let reserved = Handle { principal_id: ZERO32, status: Handle::RESERVED, since: 1, reserved_until: until };
        let cases = [
            (reserved.clone(), true),
            (Handle { reserved_until: until + 1, ..reserved.clone() }, false),
            (Handle { status: Handle::CLAIMED, principal_id: P, reserved_until: 0, ..reserved.clone() }, false),
        ];
        for (i, (h, deleted)) in cases.into_iter().enumerate() {
            for extras in [false, true] {
                let mut s = State::new();
                typed::put(&mut s, &keys::handle("alice_1"), &h).unwrap();
                let mut o = Overlay::new(&s);
                let cur = chain_tx::ids::asset_fake6529();
                run_item_with(&mut o, &cooldown_end("alice_1", until), until, &cur, extras).unwrap();
                assert_eq!(!records::exists(&o, &keys::handle("alice_1")).unwrap(), deleted, "case {i}");
            }
        }
        // A reservation held for identity P, with P's take-back record
        // naming it: before the identity extras the item leaves both (it
        // ended only holder zero's), under them it deletes both (E7, E15).
        let held = Handle { principal_id: P, ..reserved };
        let right = HandleTakeBack { handle: "alice_1".into() };
        for (extras, deleted) in [(false, false), (true, true)] {
            let mut s = State::new();
            typed::put(&mut s, &keys::handle("alice_1"), &held).unwrap();
            typed::put(&mut s, &keys::handle_take_back(&P), &right).unwrap();
            let mut o = Overlay::new(&s);
            let cur = chain_tx::ids::asset_fake6529();
            run_item_with(&mut o, &cooldown_end("alice_1", until), until, &cur, extras).unwrap();
            assert_eq!(!records::exists(&o, &keys::handle("alice_1")).unwrap(), deleted, "extras {extras}");
            assert_eq!(!records::exists(&o, &keys::handle_take_back(&P)).unwrap(), deleted, "extras {extras}");
            if !extras {
                assert!(o.diff().is_empty(), "before the identity extras nothing is written");
            }
        }
        // `run_item` is the rule set without the identity extras.
        let mut s = State::new();
        typed::put(&mut s, &keys::handle("alice_1"), &held).unwrap();
        let mut o = Overlay::new(&s);
        run_item(&mut o, &cooldown_end("alice_1", until), until, &chain_tx::ids::asset_fake6529()).unwrap();
        assert!(o.diff().is_empty());
        // Not due yet: nothing.
        let mut s = State::new();
        let h = Handle { principal_id: ZERO32, status: Handle::RESERVED, since: 1, reserved_until: until };
        typed::put(&mut s, &keys::handle("alice_1"), &h).unwrap();
        let mut o = Overlay::new(&s);
        run_item(&mut o, &cooldown_end("alice_1", until), until - 1, &chain_tx::ids::asset_fake6529()).unwrap();
        assert!(o.diff().is_empty());
        // Data that is no handle stops the block.
        let mut o = Overlay::new(&s);
        let bad = Item { data: vec![0xff], ..cooldown_end("x", 0) };
        assert!(matches!(
            run_item(&mut o, &bad, until, &chain_tx::ids::asset_fake6529()),
            Err(ExecError::Invariant(_))
        ));
    }

    #[test]
    fn namespace_cleanup_folds_every_used_lane_into_the_floor() {
        let mut s = state();
        let revoked = SessionKey { status: SessionKey::REVOKED, lanes_used: (1 << 0) | (1 << 7), ..session_key() };
        typed::put(&mut s, &keys::session_key(&P, &KEY), &revoked).unwrap();
        typed::put(&mut s, &keys::principal(&P), &Principal { nonce_floor: 10, ..principal() }).unwrap();
        typed::put(&mut s, &keys::nonce(&P, &KEY, 0), &Nonce { next: 4 }).unwrap();
        typed::put(&mut s, &keys::nonce(&P, &KEY, 7), &Nonce { next: 25 }).unwrap();
        // A lane the bits don't name stays.
        typed::put(&mut s, &keys::nonce(&P, &KEY, 9), &Nonce { next: 99 }).unwrap();
        let mut o = Overlay::new(&s);
        run_item(&mut o, &namespace_cleanup(&GRANT, &P, &KEY, 0), 0, &chain_tx::ids::asset_fake6529()).unwrap();
        assert_eq!(principal_of(&o).nonce_floor, 25);
        assert!(!records::exists(&o, &keys::nonce(&P, &KEY, 0)).unwrap());
        assert!(!records::exists(&o, &keys::nonce(&P, &KEY, 7)).unwrap());
        assert!(records::exists(&o, &keys::nonce(&P, &KEY, 9)).unwrap());
        assert!(!records::exists(&o, &keys::session_key(&P, &KEY)).unwrap());
        // A lower next leaves the floor.
        typed::put(&mut s, &keys::principal(&P), &Principal { nonce_floor: 30, ..principal() }).unwrap();
        let mut o = Overlay::new(&s);
        run_item(&mut o, &namespace_cleanup(&GRANT, &P, &KEY, 0), 0, &chain_tx::ids::asset_fake6529()).unwrap();
        assert_eq!(principal_of(&o).nonce_floor, 30);
        assert!(!o.diff().contains_key(&keys::principal(&P)));
    }

    #[test]
    fn namespace_cleanup_guards() {
        // ACTIVE again, or REVOKED under another grant: nothing.
        for k in [session_key(), SessionKey { status: SessionKey::REVOKED, grant_id: [0x6b; 32], ..session_key() }] {
            let mut s = state();
            typed::put(&mut s, &keys::session_key(&P, &KEY), &k).unwrap();
            let mut o = Overlay::new(&s);
            run_item(&mut o, &namespace_cleanup(&GRANT, &P, &KEY, 0), 0, &chain_tx::ids::asset_fake6529()).unwrap();
            assert!(o.diff().is_empty());
        }
        // Data that is not 64 bytes stops the block.
        let s = state();
        let mut o = Overlay::new(&s);
        let bad = Item { data: vec![1; 63], ..namespace_cleanup(&GRANT, &P, &KEY, 0) };
        assert!(matches!(run_item(&mut o, &bad, 0, &chain_tx::ids::asset_fake6529()), Err(ExecError::Invariant(_))));
    }

    #[test]
    fn first_chain_job_handlers_and_expiries_use_the_complete_definition() {
        use crate::{handlers, jobs, params::Params};
        use chain_tx::{actions, delivery, ids, ops::Op, versions, work::nft, Rules};

        // Apply the installed rows without choosing an activation day.
        let mut prior = Rules::v1(ids::NETWORK_ID_CHAIN_1);
        let apply = |r: &mut Rules, version| {
            r.version = version;
            r.define(versions::definition(version).unwrap());
            if let Some(params) = versions::entry_params(version) {
                r.apply_params(&params).unwrap();
            }
        };
        for version in 1..=19 {
            apply(&mut prior, version);
        }
        let mut current = prior.clone();
        apply(&mut current, 20);
        let mut altered = current.clone();
        // Same version, network, operation count and timer producers.
        *altered.ops.iter_mut().find(|op| **op == (actions::FOLLOW, 1)).unwrap() = (0x1033, 1);
        let mut closed = current.clone();
        closed.delivery_open = 0;

        let now = delivery::JOBS_LAG_MS + 1000;
        let jobs = jobs::jobs_item(1, 1);
        let claim = jobs::claim_end_item(&P, now);
        let request = Item { kind: 0x0f54, due_time: now, object_ref: P, data: vec![] };
        let mut state = State::new();
        let before = state.roots();
        for (rules, enabled, starts) in
            [(prior, false, false), (current, true, true), (closed, true, false), (altered, false, false)]
        {
            let params = Params::new(rules);
            let env = Env { params: &params, ..at(now) };
            let costs = ItemCosts::of(&params);
            for (op, available) in [
                (Op::DecisionExport(Default::default()), starts),
                (Op::DeliveryJobFund(Default::default()), starts),
                (Op::DeliveryFeeClaim(Default::default()), enabled),
                (Op::DeliveryJobSettle(Default::default()), enabled),
                (Op::OrderFill2(Default::default(), 1), enabled),
            ] {
                assert_eq!(handlers::supports_in(&op, &params), available, "{:04x}", op.code());
            }
            let prior_cost = nft::receipt_end(params.prices());
            let extra = if enabled { nft::DATED_RECEIPT_END } else { 0 };
            assert_eq!(costs.cost(&receipt_end(&P, now)), prior_cost + extra);
            for (item, price) in [(&jobs, 63_200), (&claim, 19_500), (&request, 80_000)] {
                assert_eq!(item.due_time, now);
                let result = run_item_at(&mut state, item, &env);
                if enabled {
                    assert_eq!(costs.cost(item), price);
                    result.unwrap();
                } else {
                    assert!(matches!(result, Err(ExecError::Unsupported { code, .. }) if code == item.kind));
                }
                // No matching job or request exists. A stale timer changes nothing.
                assert_eq!(state.roots(), before);
            }
        }
    }

    #[test]
    fn other_kinds_are_not_run() {
        let s = state();
        let mut o = Overlay::new(&s);
        // 0x0F43, a kind of a reserved row no section assigns.
        let other = Item { kind: 0x0F43, due_time: 0, object_ref: [1; 32], data: vec![] };
        assert_eq!(
            run_item(&mut o, &other, 0, &chain_tx::ids::asset_fake6529()),
            Err(ExecError::Unsupported { what: "a queue item kind without an effect here", code: 0x0F43 })
        );
    }

    #[test]
    fn pending_expire_returns_an_open_item_when_its_bucket_runs() {
        use crate::money::{self, Credited};
        use crate::params::Params;
        use chain_state::keys::HolderKind;
        let mut s = state();
        let p = Params::with_later_ops();
        let one = p.min_pending_amount;
        money::credit(&mut s, HolderKind::Principal, &P, &chain_tx::ids::asset_fake6529(), 3 * one).unwrap();
        // Two credits from P to an address that never signed; the first is
        // claimed before they expire.
        let mut o = Overlay::new(&s);
        let to = [0xd0; 20];
        let ids: Vec<B32> = (0..2)
            .map(|_| match money::credit_address(&mut o, &to, one, &P, &BLOCK, &p).unwrap() {
                Credited::Pending(id) => id,
                other => panic!("{other:?}"),
            })
            .collect();
        money::debit(&mut o, HolderKind::Principal, &P, &chain_tx::ids::asset_fake6529(), 2 * one).unwrap();
        money::claim(&mut o, &to, &chain_tx::ids::asset_fake6529(), &ids[..1], BLOCK.height).unwrap();
        let diff = o.into_diff();
        s.apply(&diff).unwrap();
        // The item's bucket ends a day after its expiry's day starts.
        let due = BLOCK.time_ms + p.pending_expiry_ms;
        let bucket = due / queue::BUCKET_MS;
        let end = (bucket + 1) * queue::BUCKET_MS;
        let mut o = Overlay::new(&s);
        let r = run_queue(&mut o, &at(end), 1_024, 250_000).unwrap();
        // Both items run at 5,000 each; the claimed one does nothing.
        assert_eq!(r, QueueRun { ran: vec![(bucket, 0), (bucket, 1)], work: 10_000 });
        assert_eq!(money::balance(&o, HolderKind::Principal, &P, &chain_tx::ids::asset_fake6529()), Ok(2 * one));
        assert!(!records::exists(&o, &keys::pending(&ids[1])).unwrap());
        assert_eq!(
            money::balance(
                &o,
                HolderKind::Address,
                &chain_tx::hash::address_word(&to),
                &chain_tx::ids::asset_fake6529()
            ),
            Ok(one)
        );
        // An item run early, outside the queue, does nothing.
        let mut o = Overlay::new(&s);
        run_item(&mut o, &pending_expire(&ids[1], due), due - 1, &chain_tx::ids::asset_fake6529()).unwrap();
        assert!(o.diff().is_empty());
    }

    #[test]
    fn a_blocks_run_counts_work_and_keeps_the_limits() {
        // Two items in one bucket: a cleanup and a grant end, 20,000 each
        // (draft A), run the next day.
        let mut s = ended_state();
        let revoked = SessionKey { status: SessionKey::REVOKED, ..session_key() };
        typed::put(&mut s, &keys::session_key(&P, &[0x5c; 32]), &revoked).unwrap();
        let day = BLOCK.time_ms / queue::BUCKET_MS;
        queue::add(&mut s, EXPIRY, BLOCK.time_ms, namespace_cleanup(&GRANT, &P, &[0x5c; 32], BLOCK.time_ms)).unwrap();
        queue::add(&mut s, EXPIRY, BLOCK.time_ms, grant_end(&GRANT, BLOCK.time_ms)).unwrap();
        let next_day = (day + 1) * queue::BUCKET_MS;
        // A budget below the first item: the first still runs, alone.
        let mut o = Overlay::new(&s);
        let r = run_queue(&mut o, &at(next_day), 1_024, 1_000).unwrap();
        assert_eq!(r, QueueRun { ran: vec![(day, 0)], work: 20_000 });
        // One short of room for both: the grant end waits.
        let mut o = Overlay::new(&s);
        let r = run_queue(&mut o, &at(next_day), 1_024, 39_999).unwrap();
        assert_eq!(r, QueueRun { ran: vec![(day, 0)], work: 20_000 });
        // Room for both.
        let mut o = Overlay::new(&s);
        let r = run_queue(&mut o, &at(next_day), 1_024, 40_000).unwrap();
        assert_eq!(r, QueueRun { ran: vec![(day, 0), (day, 1)], work: 40_000 });
        assert!(!records::exists(&o, &keys::capability(&GRANT)).unwrap());
        assert_eq!(queue::head(&o, EXPIRY).unwrap(), queue::Head::default());
        // Before the bucket ends, nothing runs.
        let mut o = Overlay::new(&s);
        assert_eq!(run_queue(&mut o, &at(next_day - 1), 1_024, 25_000).unwrap(), QueueRun::default());
    }

    #[test]
    fn the_market_queue_runs_its_own_items_from_rule_version_14() {
        use crate::handlers::market::order_end_item;
        use chain_tx::work::market::ORDER_END_RUN;
        // Two ORDER_END items of orders already gone (20,300 each) and an
        // EXPIRY item, due the same day.
        let mut s = ended_state();
        let day = BLOCK.time_ms / queue::BUCKET_MS;
        queue::add(&mut s, EXPIRY, BLOCK.time_ms, grant_end(&GRANT, BLOCK.time_ms)).unwrap();
        for i in 0..2 {
            queue::add(&mut s, queue::MARKET, BLOCK.time_ms, order_end_item(&[0x70 + i; 32], BLOCK.time_ms)).unwrap();
        }
        let next_day = (day + 1) * queue::BUCKET_MS;
        let market = crate::params::Params::new(chain_tx::rules::Rules::market_preview([0; 32]));
        let at14 = |t: u64| Env { block: Block { height: BLOCK.height, time_ms: t }, params: &market, ..env() };
        // Room for both: the MARKET queue alone, EXPIRY's item untouched.
        let mut o = Overlay::new(&s);
        let r = run_market_queue(&mut o, &at14(next_day), 1_024, 2 * ORDER_END_RUN).unwrap();
        assert_eq!(r, QueueRun { ran: vec![(day, 0), (day, 1)], work: 2 * ORDER_END_RUN });
        assert_eq!(queue::head(&o, queue::MARKET).unwrap(), queue::Head::default());
        assert_eq!(queue::head(&o, EXPIRY).unwrap().pending, 1);
        // No budget left: its first item still runs, the second waits.
        let mut o = Overlay::new(&s);
        let r = run_market_queue(&mut o, &at14(next_day), 1_024, 0).unwrap();
        assert_eq!(r, QueueRun { ran: vec![(day, 0)], work: ORDER_END_RUN });
        assert_eq!(queue::head(&o, queue::MARKET).unwrap().pending, 1);
        // Before rule version 14 it isn't run.
        let mut o = Overlay::new(&s);
        assert_eq!(run_market_queue(&mut o, &at(next_day), 1_024, 1_000_000).unwrap(), QueueRun::default());
        assert_eq!(queue::head(&o, queue::MARKET).unwrap().pending, 2);
    }

    /// Rule version `last`'s rule set as the first chain's table makes it:
    /// entry 0 and each row's entry, a day apart.
    fn table_rules(last: u32) -> chain_tx::rules::Rules {
        use chain_tx::schedule::{rule_entry, Entry, Schedule};
        let net = chain_tx::ids::NETWORK_ID_VALIDATOR_2;
        let n0: u32 = 20_770;
        let first = chain_tx::rules::Rules::v1(net);
        let start = u64::from(n0) * chain_tx::rules::DAY_MS;
        let mut es = vec![Entry::new(1, first.params(), 0, start)];
        for v in 2..=last {
            es.push(rule_entry(&Schedule::new(es.clone(), net), v, Some(n0 + v - 1)).unwrap());
        }
        let i = es.len() - 1;
        Schedule::new(es, net).rules(i).unwrap().clone()
    }

    /// What `run_queue` charges the system budget for one item, alone in
    /// the queue, under `rules`, in the first block after its bucket (due at
    /// 0, bucket 0) has ended. Every item here finds nothing to act on, and
    /// the charge is its kind's price whatever it does.
    fn charge(rules: &chain_tx::rules::Rules, it: Item) -> u64 {
        let params = crate::params::Params::new(rules.clone());
        let block = Block { height: 12, time_ms: queue::BUCKET_MS };
        let env = Env { block, params: &params, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
        let mut s = state();
        queue::add(&mut s, EXPIRY, 0, it).unwrap();
        let mut o = Overlay::new(&s);
        let r = run_queue(&mut o, &env, 1_024, u64::MAX).unwrap();
        assert_eq!(r.ran.len(), 1);
        r.work
    }

    /// The queue's prices under rule version 10's definition, as `run_queue`
    /// charges them (P61 1.36, 1.39, 1.16, 1.14; 5.4), pinned so a later
    /// change can't move them unnoticed: they bound 3.2's commit rule's
    /// queue part, the most records a block's run writes. Row 9's cooldown,
    /// before the identity extras read the holder's HandleTakeBack, beside
    /// them. PENDING_EXPIRE and KEEP_DUE are left out: no first-chain row
    /// runs pending credits or IDENTITY_KEEP (rule set L's alone), so
    /// neither is ever queued.
    #[test]
    fn rule_version_10s_queue_prices_are_pinned() {
        let ten = table_rules(10);
        assert_eq!(ten.version, 10);
        assert_eq!(&chain_tx::versions::Definition::of(&ten), chain_tx::versions::definition(10).unwrap());
        assert!(ten.identity_extras);
        let purge = |n: u8| Item { kind: proposal::PROPOSAL_PURGE, due_time: 0, object_ref: [8; 32], data: vec![n] };
        // HANDLE_COOLDOWN_END: its Handle's read and 5,000, and the take-back's read (1.39): 12,400.
        assert_eq!(charge(&ten, cooldown_end("gone", 0)), 12_400);
        // OCCURRENCE: a poll's close at rule version 7's prices (1.16): 14,800.
        assert_eq!(charge(&ten, polls::occurrence(&[7; 32], 0)), 14_800);
        // PROPOSAL_END (1.36): 27,200.
        let end = Item { kind: proposal::PROPOSAL_END, due_time: 0, object_ref: [8; 32], data: Vec::new() };
        assert_eq!(charge(&ten, end), 27_200);
        // PROPOSAL_PURGE (1.36): 16,100 and 14,100 an approver.
        assert_eq!(charge(&ten, purge(1)), 16_100 + 14_100);
        assert_eq!(charge(&ten, purge(16)), 16_100 + 16 * 14_100);
        // GRANT_END and NAMESPACE_CLEANUP (1.14): 19 reads and 5,000: 75,300.
        assert_eq!(charge(&ten, grant_end(&[9; 32], 0)), 75_300);
        assert_eq!(charge(&ten, namespace_cleanup(&[9; 32], &[3; 32], &[4; 32], 0)), 75_300);
        // Row 9: no take-back read, 8,700; the poll's close the same.
        let nine = table_rules(9);
        assert!(!nine.identity_extras);
        assert_eq!(charge(&nine, cooldown_end("gone", 0)), 8_700);
        assert_eq!(charge(&nine, polls::occurrence(&[7; 32], 0)), 14_800);
    }

    /// P61 1.25: the queue hands an OUTBOX_END over at its due time and
    /// never before. One run early stops the node rather than be consumed
    /// without its CHECK, and writes nothing.
    #[test]
    fn an_outbox_end_before_its_due_time_stops_the_node() {
        let mut s = State::new();
        for data in [vec![1, 1], vec![2]] {
            let it = Item { kind: OUTBOX_END, due_time: 2_000, object_ref: [0; 32], data };
            let out = run_item_at(&mut s, &it, &at(1_999));
            assert_eq!(out, Err(ExecError::Invariant("an OUTBOX_END before its due time")));
        }
        assert_eq!(s.range_counted(&[], 0), Ok(Vec::new()), "nothing written");
    }
}
