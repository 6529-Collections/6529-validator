//! Rule version 12's created assets (the catalogue's F.1, with rule version
//! 7's money model): ASSET_CREATE (0x1401), ASSET_MINT (0x1402), ASSET_BURN
//! (0x1403), and BALANCE_TRANSFER of a created asset (`transfer`).
//!
//! A created asset's balances sit at addresses (`HOLDER`), never at a
//! principal: `Balance[(2, address word, assetId)]`. ASSET_CREATE and
//! ASSET_MINT are an identity's: a wallet bound to the header's principal p
//! signs, p is the creator and, for a CAPPED asset, the controller.
//! ASSET_BURN and the transfer are the holding wallet's own, at principal
//! zero. Rule version 12 has no merges, so the catalogue's `heir(x)` is x.
//!
//! | Operation | Check, in order | Code | Detail |
//! | --- | --- | --- | --- |
//! | ASSET_CREATE | the signing wallet's balance in the currency, after the fee reservation, covers `assetCreateFee` (rule F; skipped at 0) | 0x1007 | 0 |
//! | ASSET_MINT | `Asset[assetId]` exists | 0x1002 | 1 `assetId` |
//! | ASSET_MINT | its kind is 2, a created asset | 0x3401 | 1 `assetId` |
//! | ASSET_MINT | it is no test asset (rule X) | 0x340E | 1 `assetId` |
//! | ASSET_MINT | p is its controller (zero for FIXED) | 0x1004 | 1 `assetId` |
//! | ASSET_MINT | `issued + amount` at most the cap | 0x3402 | 2 `amount` |
//! | ASSET_BURN | `Asset[assetId]` exists | 0x1002 | 1 `assetId` |
//! | ASSET_BURN | its kind is 2 | 0x3401 | 1 `assetId` |
//! | ASSET_BURN | the signer's balance covers `amount` | 0x1007 | 2 `amount` |
//! | BALANCE_TRANSFER | `Asset[assetId]` exists | 0x1002 | 1 `assetId` |
//! | BALANCE_TRANSFER | it is no test asset (rule X) | 0x290D | 1 `assetId` |
//! | BALANCE_TRANSFER | the recipient is not the signer's own address | 0x2901 | 4 `recipient` |
//! | BALANCE_TRANSFER | the signer's balance covers `amount` | 0x1007 | 2 `amount` |
//!
//! **Effects.** ASSET_CREATE moves the create fee from the signing wallet
//! to FEE_POOL and `FeeShares.unassigned` (`fees::pool_add`); writes
//! `Asset = (2, decimals, cap, issued initialSupply, burned 0, controller
//! p for CAPPED or zero for FIXED, symbol)` and `AssetMeta = (creator p,
//! pendingController zero, createdMs the block's time, metadataCid)` at
//! `assetId = ObjectId(txId, 0, 0x0902)`; gives it the next ASSET number;
//! and credits `initialSupply`, when above 0, to the signing wallet.
//! ASSET_MINT raises `issued` and credits the recipient. ASSET_BURN debits
//! the signer and raises `burned`. The transfer moves the amount from the
//! signer to the recipient. An address's first credit of any asset gives
//! it an ADDRESS number, as a currency credit does (`money::credit_unbound`).
//! For every asset the sum of its balances stays `issued - burned`.
//!
//! **Rule X.** An asset of kind 2 or 4 is a test asset once $6529 has its
//! ASSET number and the asset's number is below it: from the switch slot
//! every asset created in the $fake6529 period is one, for good. Before the
//! switch $6529 has no number, so none is. A test asset can be burned and
//! nothing else.
//!
//! **Work.** Each operation's opWork holds every read its handler makes
//! (chain-tx `work::asset`), so these handlers add nothing to the meter, but
//! a created asset's transfer, which adds `transfer_extra_at` the rule set's
//! prices before its first read. Each handler's new state is within its admission bound.

use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::asset_ops::{self as ao, AssetBurn, AssetCreate, AssetMint};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::ids;
use chain_tx::ops::{code, BalanceTransfer, RECIPIENT_ADDRESS};

use super::Cx;
use crate::error::{ExecError, Fail};
use crate::heirs;
use crate::money;
use crate::numbers;
use crate::signer::Signer;
use crate::typed::{self, Asset, AssetMeta};

/// The one holder kind of a created asset's balance: an address word.
/// Who holds created assets is decided here alone.
pub const HOLDER: HolderKind = HolderKind::Address;

/// `Balance[(2, w, asset)]`: what wallet `w` holds of `asset`.
pub fn balance<V: StateView + ?Sized>(view: &V, w: &[u8; 20], asset: &B32) -> Result<u128, ExecError> {
    money::balance(view, HOLDER, &address_word(w), asset)
}

/// Credits wallet `w` with `amount` of `asset`; its first credit gives it
/// an ADDRESS number at `height`.
fn credit(s: &mut dyn StateWrite, w: &[u8; 20], asset: &B32, amount: u128, height: u64) -> Result<(), ExecError> {
    money::credit_unbound(s, w, asset, amount, height)
}

/// Debits wallet `w` by `amount` of `asset`; the caller has checked it.
fn debit(s: &mut dyn StateWrite, w: &[u8; 20], asset: &B32, amount: u128) -> Result<(), ExecError> {
    money::debit(s, HOLDER, &address_word(w), asset, amount)
}

/// Rule X (catalogue F.0): whether `a`, the Asset record of `asset_id`, is
/// a test asset. Only kinds 2 and 4 can be; the test reads $6529's ASSET
/// number, absent before the switch, and the asset's own.
pub fn is_test_asset<V: StateView + ?Sized>(view: &V, asset_id: &B32, a: &Asset) -> Result<bool, ExecError> {
    if !matches!(a.kind, ao::kind::TEMPLATE | ao::kind::LP) {
        return Ok(false);
    }
    let Some(switch) = numbers::number_of(view, numbers::kind::ASSET, &ZERO32, &ids::asset_6529())? else {
        return Ok(false);
    };
    let born = numbers::number_of(view, numbers::kind::ASSET, &ZERO32, asset_id)?
        .ok_or(ExecError::Invariant("a created asset with no ASSET number"))?;
    Ok(born < switch)
}

/// `Asset[asset_id]`, or 0x1002 naming field 1 when there is none.
fn existing<V: StateView + ?Sized>(view: &V, asset_id: &B32) -> Result<Asset, Fail> {
    let k = keys::asset(asset_id);
    if !records::exists(view, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    Ok(typed::get::<Asset, _>(view, &k)?)
}

/// A signer step 5 or 9 refuses for this operation, which stops the block.
fn unexpected(op: u16) -> Fail {
    Fail::Stop(ExecError::Unsupported {
        what: "a signer step 5 or step 9 refuses for a created asset's operation",
        code: op,
    })
}

/// ASSET_CREATE.
pub fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &AssetCreate) -> Result<(), Fail> {
    let Signer::Wallet { address: w } = cx.signer else {
        return Err(unexpected(code::ASSET_CREATE));
    };
    let p = cx.header.principal;
    let cur = &cx.params.currency_asset;
    let fee = cx.params.asset_create_fee;
    // Rule F: the handler's one check, before any write. The fee
    // reservation has already left whichever balance paid it.
    if fee > 0 && balance(&*s, w, cur)? < fee {
        return Err(Fail::Rule(Reject::new(codes::INSUFFICIENT_BALANCE)));
    }
    if fee > 0 {
        debit(s, w, cur, fee)?;
        crate::fees::pool_add(s, cur, fee)?;
    }
    let id = ids::object_id(cx.tx_id, 0, ids::kind::ASSET);
    let controller = if o.supply_mode == ao::supply::CAPPED { p } else { ZERO32 };
    let asset = Asset {
        kind: ao::kind::TEMPLATE,
        decimals: o.decimals,
        cap: o.cap,
        issued: o.initial_supply,
        burned: 0,
        controller,
        symbol: o.symbol.clone(),
    };
    typed::put(s, &keys::asset(&id), &asset)?;
    let meta = AssetMeta {
        creator: p,
        pending_controller: ZERO32,
        created_ms: cx.block.time_ms,
        metadata_cid: o.metadata_cid.clone(),
    };
    typed::put(s, &keys::asset_meta(&id), &meta)?;
    numbers::assign(s, numbers::kind::ASSET, &ZERO32, &id, cx.block.height)?;
    if o.initial_supply > 0 {
        credit(s, w, &id, o.initial_supply, cx.block.height)?;
    }
    Ok(())
}

/// ASSET_MINT.
pub fn mint(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &AssetMint) -> Result<(), Fail> {
    if !matches!(cx.signer, Signer::Wallet { .. }) {
        return Err(unexpected(code::ASSET_MINT));
    }
    let a = existing(&*s, &o.asset_id)?;
    if a.kind != ao::kind::TEMPLATE {
        return Err(Fail::field(codes::ASSET_KIND, 1));
    }
    if is_test_asset(&*s, &o.asset_id, &a)? {
        return Err(Fail::field(codes::TEST_ASSET, 1));
    }
    // A FIXED asset's controller is zero, which no principal is; under the
    // heir rule p also acts for a controller merged into it.
    if !heirs::acts_for(&*s, cx.params, &cx.header.principal, &a.controller)? {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    // Both terms are at most 2.1e28, below 2^95 (rule A).
    let issued = a.issued.checked_add(o.amount).ok_or(ExecError::Invariant("an asset's issued past 2^128"))?;
    if issued > a.cap {
        return Err(Fail::field(codes::SUPPLY_CAP, 2));
    }
    let to = (o.recipient_kind == RECIPIENT_ADDRESS)
        .then(|| word_address(&o.recipient))
        .flatten()
        .ok_or(Fail::Stop(ExecError::Invariant("a mint recipient step 6 refuses")))?;
    typed::put(s, &keys::asset(&o.asset_id), &Asset { issued, ..a })?;
    credit(s, &to, &o.asset_id, o.amount, cx.block.height)?;
    Ok(())
}

/// ASSET_BURN.
pub fn burn(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &AssetBurn) -> Result<(), Fail> {
    let Signer::PreIdentity { address: w } = cx.signer else {
        return Err(unexpected(code::ASSET_BURN));
    };
    let a = existing(&*s, &o.asset_id)?;
    if a.kind != ao::kind::TEMPLATE {
        return Err(Fail::field(codes::ASSET_KIND, 1));
    }
    if balance(&*s, w, &o.asset_id)? < o.amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2));
    }
    debit(s, w, &o.asset_id, o.amount)?;
    let burned = a.burned.checked_add(o.amount).ok_or(ExecError::Invariant("an asset's burned past 2^128"))?;
    typed::put(s, &keys::asset(&o.asset_id), &Asset { burned, ..a })?;
    Ok(())
}

/// BALANCE_TRANSFER of an asset other than the currency in force, from
/// address account `w` (principal zero; step 6 refuses it with a
/// principal, `asset_ops::check_transfer_asset`). The extra opWork first,
/// then the checks, then the move.
pub fn transfer(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &[u8; 20], o: &BalanceTransfer) -> Result<(), Fail> {
    cx.meter.add(chain_tx::work::asset::transfer_extra_at(cx.params.prices()))?;
    let a = existing(&*s, &o.asset_id)?;
    if is_test_asset(&*s, &o.asset_id, &a)? {
        return Err(Fail::field(codes::TEST_ASSET_TRANSFER, 1));
    }
    let to = (o.recipient_kind == RECIPIENT_ADDRESS)
        .then(|| word_address(&o.recipient))
        .flatten()
        .ok_or(Fail::Stop(ExecError::Invariant("a transfer recipient step 6 refuses")))?;
    if to == *w {
        return Err(Fail::field(codes::SELF_TRANSFER, 4));
    }
    if balance(&*s, w, &o.asset_id)? < o.amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2));
    }
    debit(s, w, &o.asset_id, o.amount)?;
    credit(s, &to, &o.asset_id, o.amount, cx.block.height)?;
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod vectors;
