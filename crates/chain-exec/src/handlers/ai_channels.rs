//! 6529 AI's paid channels (P61 "6529 AI's paid channels: rule version 15",
//! 6529 AI's stage 1 page): CHANNEL_OPEN (0x1010), CHANNEL_CLAIM
//! (0x1012), CHANNEL_CLOSE_COOP (0x1013) and the queue item
//! AI_CHANNEL_SETTLE (0x0F38). The wallet of an address account signs
//! each, principal zero; the signer is that account, its address word the
//! header's `keyId`. Step 6 has checked the bodies (chain-tx
//! `ai_channels`).
//!
//! | Operation | # | Check, in order | On failure |
//! | --- | ---: | --- | --- |
//! | CHANNEL_OPEN | 1 | `t + CH_MIN_LIFETIME <= expiresAt <= t + CH_MAX_LIFETIME` | 0x3016, field 3 |
//! | CHANNEL_OPEN | 2 | a Provider record for `provider` | 0x1002, field 1 |
//! | CHANNEL_OPEN | 3 | the provider ACTIVE | 0x100F, field 1 |
//! | CHANNEL_OPEN | 4 | bit 0 of its `offers`, INFERENCE | 0x3028, field 1 |
//! | CHANNEL_OPEN | 5 | its `keys` not empty | 0x3008, field 1 |
//! | CHANNEL_OPEN | 6 | the voucher key not the provider's own: its address word, or a key its ServingKeyOwner names | 0x3029, field 5 |
//! | CHANNEL_OPEN | 7 | the buyer's Balance, after the fee's reservation, covers `amount` | 0x1007, field 2 |
//! | CHANNEL_CLAIM | 1 | the channel exists | 0x1002, field 1 |
//! | CHANNEL_CLAIM | 2 | the signer is its provider | 0x1004, field 1 |
//! | CHANNEL_CLAIM | 3 | `t < settleAt` | 0x3021, field 1 |
//! | CHANNEL_CLAIM | 4 | `issuedAt <= t` | 0x3027, field 6 |
//! | CHANNEL_CLAIM | 5 | `cumulative <= deposited` | 0x3023, field 2 |
//! | CHANNEL_CLAIM | 6 | the signature, of the length the key type takes, verifies under the channel's key over the AiVoucher | 0x3022, field 7 |
//! | CHANNEL_CLAIM | 7 | `cumulative > paid` | 0x100C, 0 |
//! | CHANNEL_CLOSE_COOP | 1 | the channel exists | 0x1002, field 1 |
//! | CHANNEL_CLOSE_COOP | 2 | the signer is its payer or its provider | 0x1004, field 1 |
//! | CHANNEL_CLOSE_COOP | 3 | `t < settleAt` | 0x3021, field 1 |
//! | CHANNEL_CLOSE_COOP | 4 | `t < validUntil` | 0x100E, field 5 |
//! | CHANNEL_CLOSE_COOP | 5 | `paid <= finalPaid <= deposited` | 0x3023, field 2 |
//! | CHANNEL_CLOSE_COOP | 6 | an empty `payerSig` needs the payer as signer, else it verifies under the channel's key over the AiChannelClose | 0x3022, field 3 |
//! | CHANNEL_CLOSE_COOP | 7 | an empty `providerSig` needs the provider as signer, else it recovers by secp256k1 to the provider's address | 0x3022, field 4 |
//!
//! **Effects.** CHANNEL_OPEN: `Channel[channelId]` = (the signer's address
//! word, `provider`, the currency in force, `amount`, 0, `keyType`, `key`,
//! the block's time, `expiresAt`, `expiresAt + CH_GRACE`); `amount` moves
//! from the buyer's address to `Balance[CHANNEL, channelId, assetId]`; an
//! AI_CHANNEL_SETTLE item joins queue 1, due at `settleAt`. CHANNEL_CLAIM:
//! `cumulative - paid` from the channel's Balance to the provider's
//! address, `paid = cumulative`. CHANNEL_CLOSE_COOP: `finalPaid - paid` to
//! the provider's address, `deposited - finalPaid` to the buyer's, the
//! channel and its Balance deleted; its settle item stays and finds
//! nothing. AI_CHANNEL_SETTLE: nothing for a channel gone; else the rest,
//! `deposited - paid`, back to the buyer's address, the channel and its
//! Balance deleted. Every payment and refund is in the channel's own asset
//! and lands at once at the address: both addresses have their numbers
//! from the credits that first funded them, so none is written.
//!
//! **Work** (`chain_tx::work::ai_channels`): each operation's opWork from
//! its body is added whole as its handler starts (`tx`), but CHANNEL_OPEN's
//! push, 7,400, which it adds as it queues the item. The settle item is
//! 23,500 RU from the system budget, flat (`settle_price`).
//!
//! **Fails closed.** A sum or difference past its type, a channel's
//! Balance short of what it pays, or a channel that already exists under a
//! new id, stops the block (`ExecError::Invariant`), never a panic.

use chain_state::keys::{self, HolderKind};
use chain_state::queue::{self, Item};
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::ai_channels::{self as ac, ChannelClaim, ChannelCloseCoop, ChannelOpen};
use chain_tx::ai_ops::{offer, status};
use chain_tx::codes;
use chain_tx::hash::{word_address, B32};
use chain_tx::sig::Native;
use chain_tx::work::ai_channels as price;

use super::ai_payments::legacy::{original_channel, original_open, Change};
use super::Cx;
use crate::error::{ExecError, Fail};
use crate::money;
use crate::params::Env;
use crate::typed::{self, Channel, Provider, ServingKeyOwner};

/// AI_CHANNEL_SETTLE's kind, in queue 1.
pub use chain_state::queue::AI_CHANNEL_SETTLE;

/// AI_CHANNEL_SETTLE for channel `id`, due at its `settleAt`, `data` empty.
pub fn settle_item(id: &B32, settle_at: u64) -> Item {
    Item { kind: AI_CHANNEL_SETTLE, due_time: settle_at, object_ref: *id, data: Vec::new() }
}

/// AI_CHANNEL_SETTLE's price from the system budget, flat, whatever it finds.
pub fn settle_price() -> u64 {
    price::SETTLE_PRICE
}

/// The address word's address; a word that is no address stops the block,
/// since step 5 and step 6 admit only address words where this reads one.
fn address(w: &B32) -> Result<[u8; 20], ExecError> {
    word_address(w).ok_or(ExecError::Invariant("a channel's address word that is no address"))
}

/// The Channel `id` names, or 0x1002 naming field 1.
fn load(s: &dyn StateWrite, id: &B32) -> Result<Channel, Fail> {
    let k = keys::channel(id);
    if !records::exists(s, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    Ok(typed::get::<Channel, _>(s, &k)?)
}

/// `amount` of the channel's asset from its Balance to `to`'s address, at
/// once; nothing for 0. Both addresses have their ADDRESS numbers from the
/// credits that first funded them, so no credit here writes one. A Balance
/// short of it stops the block.
fn pay(s: &mut dyn StateWrite, id: &B32, ch: &Channel, to: &B32, amount: u128) -> Result<(), ExecError> {
    if amount == 0 {
        return Ok(());
    }
    address(to)?;
    money::debit(s, HolderKind::Channel, id, &ch.asset_id, amount)?;
    money::credit(s, HolderKind::Address, to, &ch.asset_id, amount)
}

/// The channel's end: `deposited - paid` back to the payer's address, then
/// the channel deleted. Its Balance, emptied by the last payment, is
/// deleted with it, as a Balance of 0 is never stored; one left over
/// `deposited - paid` stops the block.
pub(super) fn end(s: &mut dyn StateWrite, id: &B32, ch: &Channel) -> Result<(), ExecError> {
    let rest = ch.deposited.checked_sub(ch.paid).ok_or(ExecError::Invariant("a channel's paid above deposited"))?;
    pay(s, id, ch, &ch.payer, rest)?;
    if records::exists(&*s, &keys::channel_balance(id, &ch.asset_id))? {
        return Err(ExecError::Invariant("a channel's Balance not deposited - paid"));
    }
    records::remove(s, &keys::channel(id))?;
    Ok(())
}

/// Whether `key` of `key_type` is the provider's own: its address word, or
/// an Ed25519 key its ServingKeyOwner names.
fn owns_key(s: &dyn StateWrite, provider: &B32, key_type: u8, key: &B32) -> Result<bool, Fail> {
    if key_type == ac::KEY_SECP256K1 {
        return Ok(key == provider);
    }
    let k = keys::serving_key_owner(key);
    Ok(records::exists(s, &k)? && typed::get::<ServingKeyOwner, _>(s, &k)?.provider == *provider)
}

/// CHANNEL_OPEN: checks 1 to 7 in order, then the channel, its money and
/// its settle item. The buyer is the header's `keyId`.
pub fn open(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ChannelOpen) -> Result<(), Fail> {
    let r = &cx.params.rules;
    if r.joint_19() && !chain_tx::ai_payments::index_enabled(r) {
        return Err(Fail::field(codes::STATUS, 0));
    }
    super::ai_payments::legacy::funding(s, cx)?;
    let (t, r) = (cx.block.time_ms, &cx.params.rules);
    // Check 1: the end date within the lifetimes, read as the time from
    // the block's, so no sum can pass 64 bits.
    let life = o.expires_at.checked_sub(t);
    if life.is_none_or(|l| !(r.ch_min_lifetime..=r.ch_max_lifetime).contains(&l)) {
        return Err(Fail::field(codes::BAD_EXPIRY, 3));
    }
    // Checks 2 to 5: the provider.
    let pk = keys::provider(&o.provider);
    if !records::exists(&*s, &pk)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let p = typed::get::<Provider, _>(&*s, &pk)?;
    if p.status != status::ACTIVE {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    if p.offers & offer::INFERENCE == 0 {
        return Err(Fail::field(codes::OFFER_NOT_MADE, 1));
    }
    if p.keys.is_empty() {
        return Err(Fail::field(codes::SERVING_KEY, 1));
    }
    // Check 6: the voucher key not the provider's own.
    if owns_key(&*s, &o.provider, o.key_type, &o.key)? {
        return Err(Fail::field(codes::PAY_KEY_OF_PROVIDER, 5));
    }
    // Check 7: the buyer's balance, after the fee's reservation.
    let payer = cx.header.key_id;
    let cur = cx.params.currency_asset;
    if money::balance(&*s, HolderKind::Address, &payer, &cur)? < o.amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2));
    }
    let id = ac::channel_id(cx.tx_id);
    let ck = keys::channel(&id);
    if records::exists(&*s, &ck)? {
        return Err(Fail::Stop(ExecError::Invariant("a channel already under a new channelId")));
    }
    // Nor its Balance: channelId comes from this txId, and only this open credits holder kind 7 under it.
    let live = crate::halt_clock::live_at(s, cx)?;
    let settle_at = (o.expires_at - (t - live))
        .checked_add(r.ch_grace)
        .ok_or(ExecError::Invariant("a channel's settleAt past 64 bits"))?;
    let ch = Channel {
        payer,
        provider: o.provider,
        asset_id: cur,
        deposited: o.amount,
        paid: 0,
        key_type: o.key_type,
        key: o.key,
        opened_at: t,
        expires_at: o.expires_at,
        settle_at,
    };
    if chain_tx::ai_payments::accounting(&cx.params.rules) {
        cx.meter.add(chain_tx::work::TrialQuotes::W1.payment_reads)?;
        super::ai_payments::deposits::opened(s, &id, &ch)?;
    } else if chain_tx::ai_payments::channel_cap(&cx.params.rules) {
        cx.meter.add(2 * cx.params.rules.prices().read())?;
        original_open(s, &id, &ch)?;
    }
    money::debit(s, HolderKind::Address, &payer, &cur, o.amount)?;
    money::credit(s, HolderKind::Channel, &id, &cur, o.amount)?;
    typed::put(s, &ck, &ch)?;
    // The push's reads, as it queues the item; the item itself is the
    // system budget's.
    cx.meter.add(price::PUSH)?;
    queue::add(s, crate::halt_clock::lane(cx), live, settle_item(&id, settle_at))?;
    Ok(())
}

fn signs(
    live: u64,
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    ch: &Channel,
    digest: &B32,
    sig: &[u8],
) -> Result<bool, Fail> {
    if chain_tx::ai_payments::accounting(&cx.params.rules) {
        return super::ai_payments::deposits::verifies(live, s, cx, id, ch, digest, sig);
    }
    let _ = (s, cx, id);
    Ok(ac::voucher_key_verifies(&Native, ch.key_type, &ch.key, digest, sig))
}

/// CHANNEL_CLAIM: checks 1 to 7 in order, then `cumulative - paid` to the
/// provider's address and `paid = cumulative`.
pub fn claim(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ChannelClaim) -> Result<(), Fail> {
    let t = cx.block.time_ms;
    let id = o.channel_id;
    let mut ch = load(&*s, &id)?;
    if (chain_tx::ai_payments::accounting(&cx.params.rules)
        || (cx.params.rules.joint_version() == 20 && cx.params.rules.joint_19()))
        && ch.asset_id != cx.params.currency_asset
    {
        return Err(Fail::field(codes::CHANNEL_STATE, 1));
    }
    if ch.provider != cx.header.key_id {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    let live = crate::halt_clock::live_at(s, cx)?;
    if live >= ch.settle_at {
        return Err(Fail::field(codes::CHANNEL_STATE, 1));
    }
    if o.issued_at > t {
        return Err(Fail::field(codes::VOUCHER_EARLY, 6));
    }
    if o.cumulative > ch.deposited {
        return Err(Fail::field(codes::OVER_DEPOSIT, 2));
    }
    let digest = ac::voucher_digest(&cx.params.network_id, &ch.provider, o)
        .ok_or(ExecError::Invariant("an admitted voucher over its type's maxima"))?;
    if !signs(live, s, cx, &id, &ch, &digest, &o.signature)? {
        return Err(Fail::field(codes::BAD_VOUCHER_SIG, 7));
    }
    if o.cumulative <= ch.paid {
        return Err(Fail::field(codes::NO_CHANGE, 0));
    }
    let due = o.cumulative.checked_sub(ch.paid).ok_or(ExecError::Invariant("a claim below paid"))?;
    let provider = ch.provider;
    pay(s, &id, &ch, &provider, due)?;
    if chain_tx::ai_payments::accounting(&cx.params.rules) {
        cx.meter.add(chain_tx::work::TrialQuotes::W1.payment_reads)?;
        super::ai_payments::deposits::account(s, &id, &ch, due, false)?;
    } else if chain_tx::ai_payments::channel_cap(&cx.params.rules) {
        cx.meter.add(2 * cx.params.rules.prices().read())?;
        original_channel(s, &id, &ch, Change::Pay(due))?;
    }
    ch.paid = o.cumulative;
    typed::put(s, &keys::channel(&id), &ch)?;
    Ok(())
}

/// CHANNEL_CLOSE_COOP: checks 1 to 7 in order, then `finalPaid - paid` to
/// the provider's address, the rest to the payer's, and the channel and its
/// Balance deleted.
pub fn close(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ChannelCloseCoop) -> Result<(), Fail> {
    let t = cx.block.time_ms;
    let a = cx.header.key_id;
    let id = o.channel_id;
    let mut ch = load(&*s, &id)?;
    if (chain_tx::ai_payments::accounting(&cx.params.rules)
        || (cx.params.rules.joint_version() == 20 && cx.params.rules.joint_19()))
        && ch.asset_id != cx.params.currency_asset
    {
        return Err(Fail::field(codes::CHANNEL_STATE, 1));
    }
    if a != ch.payer && a != ch.provider {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    let live = crate::halt_clock::live_at(s, cx)?;
    if live >= ch.settle_at {
        return Err(Fail::field(codes::CHANNEL_STATE, 1));
    }
    if t >= o.valid_until {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 5));
    }
    if !(ch.paid..=ch.deposited).contains(&o.final_paid) {
        return Err(Fail::field(codes::OVER_DEPOSIT, 2));
    }
    let digest = ac::close_digest(&cx.params.network_id, &ch.provider, o)
        .ok_or(ExecError::Invariant("an admitted close over its type's maxima"))?;
    // The buyer's side.
    let payer_ok = match o.payer_sig.is_empty() {
        true => a == ch.payer,
        false => signs(live, s, cx, &id, &ch, &digest, &o.payer_sig)?,
    };
    if !payer_ok {
        return Err(Fail::field(codes::BAD_VOUCHER_SIG, 3));
    }
    // The provider's side: its wallet alone, never a serving key. The one
    // way to sign (rule version 18, whatever the gate): its signature is
    // its wallet's key's, so a provider that signs by approval fails it. A
    // voucher key is no address acting for itself, and is not read.
    let provider_ok = match o.provider_sig.is_empty() {
        true => a == ch.provider,
        false => {
            !crate::approvals::key_refused(&*s, &cx.params.rules, &address(&ch.provider)?)?
                && ac::provider_sig_verifies(&Native, &ch.provider, &digest, &o.provider_sig)
        }
    };
    if !provider_ok {
        return Err(Fail::field(codes::BAD_VOUCHER_SIG, 4));
    }
    let due = o.final_paid.checked_sub(ch.paid).ok_or(ExecError::Invariant("a close below paid"))?;
    let provider = ch.provider;
    pay(s, &id, &ch, &provider, due)?;
    if chain_tx::ai_payments::accounting(&cx.params.rules) {
        cx.meter.add(chain_tx::work::TrialQuotes::W1.payment_reads)?;
        super::ai_payments::deposits::account(s, &id, &ch, due, true)?;
    } else if chain_tx::ai_payments::channel_cap(&cx.params.rules) {
        cx.meter.add(2 * cx.params.rules.prices().read())?;
        original_channel(s, &id, &ch, Change::End)?;
    }
    ch.paid = o.final_paid;
    end(s, &id, &ch)?;
    Ok(())
}

/// AI_CHANNEL_SETTLE, at the block `env` gives, past the item's due time:
/// the first case that holds. 1, the channel is gone: nothing. 2, otherwise
/// `deposited - paid` back to the payer's address and the channel and its
/// Balance deleted. Returns the case. The queue runs an item only after its
/// bucket ends, so one run before its channel's `settleAt` is a broken
/// queue and stops the block.
pub fn settle(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<u8, ExecError> {
    let now = env.block.time_ms;
    let live = if chain_tx::ai_payments::extended(&env.params.rules) {
        crate::halt_clock::Clock::read(s, now)?.live(now)?
    } else {
        now
    };
    settle_checked(s, it, env, live)
}
pub(crate) fn settle_checked(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>, live: u64) -> Result<u8, ExecError> {
    if it.kind != AI_CHANNEL_SETTLE || !it.data.is_empty() {
        return Err(ExecError::Invariant("an AI_CHANNEL_SETTLE item of another shape"));
    }
    let id = it.object_ref;
    let k = keys::channel(&id);
    if !records::exists(&*s, &k)? {
        return Ok(1);
    }
    let ch = typed::get::<Channel, _>(&*s, &k)?;
    if chain_tx::ai_payments::accounting(&env.params.rules) && it.due_time != ch.settle_at {
        return Ok(1);
    }
    if live < ch.settle_at || it.due_time != ch.settle_at {
        return Err(ExecError::Invariant("an AI_CHANNEL_SETTLE run before its channel's settleAt"));
    }
    let accounting = chain_tx::ai_payments::accounting(&env.params.rules);
    if !accounting
        && chain_tx::ai_payments::index_enabled(&env.params.rules)
        && ch.asset_id == chain_tx::ids::asset_fake6529()
    {
        original_channel(s, &id, &ch, Change::End)?;
    }
    if accounting || (env.params.rules.joint_version() == 20 && env.params.rules.joint_19()) {
        // P61 3.6. The settlement item is the end of a retired channel.
        // Its remainder burns here, never at a new-currency address.
        if ch.asset_id != env.params.currency_asset {
            if (ch.asset_id, env.params.currency_asset)
                != (chain_tx::ids::asset_fake6529(), chain_tx::ids::asset_6529())
            {
                return Err(ExecError::Invariant("unknown channel retirement"));
            }
            let amount =
                ch.deposited.checked_sub(ch.paid).ok_or(ExecError::Invariant("a channel's paid above deposited"))?;
            if money::balance(s, HolderKind::Channel, &id, &ch.asset_id)? != amount {
                return Err(ExecError::Invariant("a retired channel's Balance not deposited - paid"));
            }
            money::debit(s, HolderKind::Channel, &id, &ch.asset_id, amount)?;
            crate::switch::burn(s, &ch.asset_id, amount)?;
            records::remove(s, &k)?;
            return Ok(2);
        }
        if accounting {
            super::ai_payments::deposits::account(s, &id, &ch, 0, true)?;
        }
    }
    end(s, &id, &ch)?;
    Ok(2)
}

#[cfg(test)]
mod tests;
