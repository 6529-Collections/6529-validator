//! The fee sponsors' two handlers and their queue item (P61 "Fee sponsors:
//! rule version 11 (Sat 5 Dec)", the reference
//! draft A). A sponsor pays fees only and can never move the sponsored
//! person's money: an allowance's balance, held at its id (`held_money`),
//! pays the fees its terms admit (`fees`, fee mode 1) and otherwise only
//! goes back to the sponsor's address.
//!
//! | Operation | Check, in order | On failure |
//! | --- | --- | --- |
//! | FEE_SPONSOR_SET | `expiresAt` after the block's time | 0x100E, field 9 |
//! | FEE_SPONSOR_SET | each PRINCIPAL beneficiary, in set order, exists, PERSON or SHARED, ACTIVE or HELD | 0x100F, field 1 and its item |
//! | FEE_SPONSOR_SET | `Balance[ADDRESS a]` after the reservation covers `totalCap` | 0x1007, field 5 |
//! | FEE_SPONSOR_REVOKE | the allowance exists | 0x1002, field 1 |
//! | FEE_SPONSOR_REVOKE | `a` is its sponsor | 0x1004 |
//!
//! Work (`chain_tx::work::sponsor`): the set starts at 57,400 and adds a
//! read for each PRINCIPAL beneficiary before its test; the revoke starts
//! at 48,800 and adds the credit (or the burn) when the allowance's
//! balance is not 0, and a read for each slot's SponsorUse. SPONSOR_END
//! (0x0F34) costs 53,100 flat from the system budget.

use chain_state::keys::{self, HolderKind};
use chain_state::queue::{self, Item};
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{address_word, B32};
use chain_tx::ids;
use chain_tx::sponsor::{member, FeeSponsorRevoke, FeeSponsorSet};
use chain_tx::work::sponsor as price;

use super::Cx;
use crate::error::{ExecError, Fail};
use crate::held_money;
use crate::money;
use crate::params::Env;
use crate::signer::Signer;
use crate::typed::{self, Principal, SponsorAllowance};

/// SPONSOR_END's kind (P61 "Fee sponsors: rule version 11", 5.8).
pub use chain_state::queue::SPONSOR_END;

/// SPONSOR_END for allowance `id`, due at its `expiresAt`, with no
/// `data`: an allowanceId is never used twice, so the id alone is enough.
pub fn end_item(id: &B32, due: u64) -> Item {
    Item { kind: SPONSOR_END, due_time: due, object_ref: *id, data: Vec::new() }
}

/// SPONSOR_END's flat price, whatever the allowance lists (4.4).
pub fn end_price(_: &Item) -> u64 {
    price::SPONSOR_END
}

/// The signing wallet's address: entry 0's, a wallet's at any principal.
/// Step 5 refuses a session key (wallet-only), so one here stops the block.
fn signer_address(cx: &Cx<'_>) -> Result<[u8; 20], Fail> {
    match cx.signer {
        Signer::PreIdentity { address } | Signer::Wallet { address } | Signer::Member { address } => Ok(*address),
        Signer::SessionKey { .. } => Err(Fail::Stop(ExecError::Invariant("a session key signs no sponsor operation"))),
        // Step 5 holds a group's epoch key (key type 4) to KEY_EPOCH_COMMIT
        // and KEY_EPOCH_PROPOSAL (P61 "Private groups").
        Signer::EpochKey { .. } => {
            Err(Fail::Stop(ExecError::Invariant("a group's epoch key signs no sponsor operation")))
        }
    }
}

/// FEE_SPONSOR_SET (0x0A01): the sponsor, the address that signs, sets
/// an allowance aside and funds it whole.
pub fn set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &FeeSponsorSet) -> Result<(), Fail> {
    let a = signer_address(cx)?;
    let cur = cx.params.currency_asset;
    if o.expires_at <= cx.block.time_ms {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 9));
    }
    // A PRINCIPAL beneficiary is an account that can sign; an ADDRESS one
    // is not read, signed or not.
    for (i, m) in o.beneficiaries.iter().enumerate() {
        if m.kind != member::PRINCIPAL {
            continue;
        }
        cx.meter.add(price::read(cx.params.prices()))?;
        let k = keys::principal(&m.value);
        let ok = records::exists(&*s, &k)? && {
            let p = typed::get::<Principal, _>(&*s, &k)?;
            matches!(p.kind, Principal::PERSON | Principal::SHARED) && p.counts_as_active()
        };
        if !ok {
            return Err(Fail::Rule(Reject::field(codes::TARGET_INACTIVE, 1, i as u32 + 1)));
        }
    }
    if money::balance(&*s, HolderKind::Address, &address_word(&a), &cur)? < o.total_cap {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 5));
    }
    let id = ids::allowance_id(cx.tx_id);
    let al = SponsorAllowance {
        sponsor: a,
        asset_id: cur,
        beneficiaries: o.beneficiaries.clone(),
        ops: o.ops.clone(),
        per_action_cap: o.per_action_cap,
        per_beneficiary_cap: o.per_beneficiary_cap,
        total_cap: o.total_cap,
        per_beneficiary_day_cap: o.per_beneficiary_day_cap,
        per_beneficiary_day_fail_cap: o.per_beneficiary_day_fail_cap,
        flags: o.flags,
        expires_at: o.expires_at,
    };
    typed::put(s, &keys::sponsor_allowance(&id), &al)?;
    held_money::hold(s, cx.params, &a, &id, &cur, o.total_cap)?;
    // The set pays its SPONSOR_END's system work as it queues the item, so
    // fees stay the spam control.
    cx.meter.add(price::SPONSOR_END)?;
    queue::add(s, queue::EXPIRY, cx.block.time_ms, end_item(&id, o.expires_at))?;
    Ok(())
}

/// FEE_SPONSOR_REVOKE (0x0A02): the sponsor ends an allowance at once and
/// takes its money back. An allowance past its `expiresAt` whose
/// SPONSOR_END has not run may be revoked. P40's 0x2A01 is never returned.
pub fn revoke(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &FeeSponsorRevoke) -> Result<(), Fail> {
    let a = signer_address(cx)?;
    let id = o.allowance_id;
    let k = keys::sponsor_allowance(&id);
    if !records::exists(&*s, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let al = typed::get::<SponsorAllowance, _>(&*s, &k)?;
    if al.sponsor != a {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
    }
    let p = cx.params.prices();
    if held_money::held(&*s, &id, &al.asset_id)? > 0 {
        cx.meter.add(price::credit(p))?;
    }
    cx.meter.add(price::read(p) * al.beneficiaries.len() as u64)?;
    end_allowance(s, &id, &al, &cx.params.currency_asset, cx.block.height)?;
    Ok(())
}

/// A revoke's and SPONSOR_END's effects: the allowance's balance to the sponsor's
/// address at once, never pending, or, when the allowance's asset is not
/// the currency `cur` (retired at the switch, 3.6), deleted into that
/// asset's `burned`; then each slot's SponsorUse and the allowance deleted
/// by exact key.
fn end_allowance(
    s: &mut dyn StateWrite,
    id: &B32,
    al: &SponsorAllowance,
    cur: &B32,
    height: u64,
) -> Result<(), ExecError> {
    if al.asset_id == *cur {
        let x = held_money::held(&*s, id, &al.asset_id)?;
        held_money::pay_out(s, id, &al.asset_id, &al.sponsor, x, height)?;
    } else {
        held_money::drop_retired(s, id, &al.asset_id, cur)?;
    }
    for slot in 0..al.beneficiaries.len() {
        records::remove(s, &keys::sponsor_use(id, slot as u8))?;
    }
    records::remove(s, &keys::sponsor_allowance(id))?;
    Ok(())
}

/// SPONSOR_END (0x0F34), when its bucket runs: if the allowance still
/// exists, it ends as a revoke ends it; otherwise nothing.
pub fn end(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    let id = it.object_ref;
    let k = keys::sponsor_allowance(&id);
    if !records::exists(&*s, &k)? {
        return Ok(());
    }
    let al = typed::get::<SponsorAllowance, _>(&*s, &k)?;
    end_allowance(s, &id, &al, &env.params.currency_asset, env.block.height)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
