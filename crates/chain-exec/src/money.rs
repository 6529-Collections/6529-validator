//! Money between holders (P40 §10.1, CHAIN-SPEC 1.10): balances, a credit
//! to an address, and the pending credits an address claims or the queue
//! returns.
//!
//! ```text
//! Receivable[address]                         (presence)
//! Pending[pendingId]                        = (address recipient, bytes32 sender, uint64 expiresMs)
//! the held amount                           = Balance[(15 PENDING, pendingId, assetId)]
//! PendingCount[(uint8 side, bytes32 party)] = (uint32 open, uint64 nextSeq)
//!                                             side 1 SENDER (a principal under rule set L, an address
//!                                             word under held transfers), 2 RECIPIENT (an address word)
//! pendingId                                 = DerivedId(sender, nextSeq of the sender, 0x0905)
//! ```
//!
//! A credit of x to address a from sender s:
//! 1. a bound: its principal is credited;
//! 2. else a proven (a Receivable record): `Balance[ADDRESS a]` is
//!    credited, and a's first such credit assigns its ADDRESS number;
//! 3. else the credit pends. Below `minPendingAmount` it fails 0x2906;
//!    when s has `maxPendingPerSender` open items or a has
//!    `maxPendingPerRecipient`, 0x2902. Otherwise the item is written with
//!    `expiresMs` = block time + `pendingExpiryMs`, x moves to its balance,
//!    both counts and s's `nextSeq` rise by one, and PENDING_EXPIRE is
//!    queued at `expiresMs`. A pending credit assigns no number.
//!
//! A claim closes its items and credits their total to a's holder: its
//! principal when bound, else `Balance[ADDRESS a]`. PENDING_EXPIRE closes
//! an item still open and returns its balance to the sender's principal.
//! Closing an item deletes it and its balance and takes one from both
//! counts. Every move keeps the sum of balances.
//!
//! **Held transfers** (P61 "Held transfers from addresses: rule version
//! 11"), under a rule set that holds transfers (`Rules::held_transfers`):
//! a transfer from an address account to an address with no Receivable is
//! held with the sender's address word as Pending's sender and as the
//! SENDER side's party (`credit_from_address`); a transfer from an identity
//! lands at once; a claim credits `Balance[ADDRESS a]`, never through a
//! binding (`claim_reserving`'s `through_binding` false); an expiry returns
//! the amount to the sender's address (`expire_to_address`). A transfer
//! signed for a rule version below heldFromRuleVersion whose credit would
//! now be held is refused at step 9 (`signed_before_check`, 0x290E).
//!
//! Every amount is in the currency, `currencyAsset` in force at the block
//! (1.6, 3.6): $fake6529 from genesis, $6529 from the switch. The caller
//! names it (`cur`), so no money path reads another asset. While the
//! switch's deletion runs, an item that closes also takes its retired
//! balance with it (`close`, 1.10).

use chain_state::keys::{self, HolderKind};
use chain_state::queue;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes;
use chain_tx::hash::{address_word, Abi, B32, ZERO32};
use chain_tx::ids;

use crate::error::{ExecError, Fail};
use crate::items;
use crate::numbers;
use crate::params::{Block, Params};
use crate::typed::{self, AddressBinding, Balance, Pending, PendingCount};

/// `Balance[kind, holder, asset]`, 0 when it has no record.
pub fn balance<V: StateView + ?Sized>(
    view: &V,
    kind: HolderKind,
    holder: &B32,
    asset: &B32,
) -> Result<u128, ExecError> {
    Ok(typed::get::<Balance, _>(view, &keys::balance(kind, holder, asset))?.amount)
}

/// Adds `amount` of `asset` to a holder's balance.
pub fn credit(
    s: &mut dyn StateWrite,
    kind: HolderKind,
    holder: &B32,
    asset: &B32,
    amount: u128,
) -> Result<(), ExecError> {
    let k = keys::balance(kind, holder, asset);
    let had = typed::get::<Balance, _>(&*s, &k)?.amount;
    let amount = had.checked_add(amount).ok_or(ExecError::Invariant("a balance past u128"))?;
    typed::put(s, &k, &Balance { amount })
}

/// Takes `amount` of `asset` from a holder's balance; the caller has
/// checked it is there.
pub fn debit(
    s: &mut dyn StateWrite,
    kind: HolderKind,
    holder: &B32,
    asset: &B32,
    amount: u128,
) -> Result<(), ExecError> {
    let k = keys::balance(kind, holder, asset);
    let had = typed::get::<Balance, _>(&*s, &k)?.amount;
    let amount = had.checked_sub(amount).ok_or(ExecError::Invariant("a debit past the balance"))?;
    typed::put(s, &k, &Balance { amount })
}

/// The principal an address is bound to, if any. Rule version 1 has no
/// holder's markers, so any binding counts.
pub fn bound_to<V: StateView + ?Sized>(view: &V, a: &[u8; 20]) -> Result<Option<B32>, ExecError> {
    let b = typed::get::<AddressBinding, _>(view, &keys::address_binding(a))?;
    Ok((b.principal_id != ZERO32).then_some(b.principal_id))
}

/// Whether an address is proven: it has shown it can sign on this chain.
pub fn proven<V: StateView + ?Sized>(view: &V, a: &[u8; 20]) -> Result<bool, ExecError> {
    Ok(records::exists(view, &keys::receivable(a))?)
}

/// Where a credit to an address went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Credited {
    /// To the principal the address is bound to.
    Principal(B32),
    /// To `Balance[ADDRESS a]`.
    Address,
    /// Into a pending credit, by its id.
    Pending(B32),
}

/// Credits an unbound address's own balance in the currency `cur`; its
/// first credit assigns its ADDRESS number at `height`.
pub fn credit_unbound(
    s: &mut dyn StateWrite,
    a: &[u8; 20],
    cur: &B32,
    amount: u128,
    height: u64,
) -> Result<(), ExecError> {
    let w = address_word(a);
    credit(s, HolderKind::Address, &w, cur, amount)?;
    numbers::assign(s, numbers::kind::ADDRESS, &ZERO32, &w, height)?;
    Ok(())
}

/// A credit of `amount` to address `a` from principal `sender`, in
/// `block`, in the currency of `params`. Fails 0x2906 below
/// `minPendingAmount` and 0x2902 over a pending bound, with no detail
/// (CHAIN-SPEC 5.5), and only when the credit would pend.
///
/// Under native membership (1.14, rule version 6, no pending credits) the
/// binding is never read and nothing pends: the credit goes to
/// `Balance[ADDRESS a]` at once, bound or not, signed or not. Rule
/// versions 1 to 5 never reach here on a chain (their one transfer is an
/// address account's, `transfer::from_address`); the vectors' logs that do
/// keep 1.10's rule set L reading (PLUMBING 6). Under held transfers every
/// credit that reaches here lands at once too: only an address account's
/// transfer is held (`credit_from_address`), and fee refunds, awards and an
/// identity's transfers never are (P61 "Held transfers", "The credit").
pub fn credit_address(
    s: &mut dyn StateWrite,
    a: &[u8; 20],
    amount: u128,
    sender: &B32,
    block: &Block,
    params: &Params,
) -> Result<Credited, Fail> {
    let cur = &params.currency_asset;
    if params.held_transfers || (params.native_membership() && !params.pending_credits) {
        credit_unbound(s, a, cur, amount, block.height)?;
        return Ok(Credited::Address);
    }
    if let Some(p) = bound_to(&*s, a)? {
        credit(s, HolderKind::Principal, &p, cur, amount)?;
        return Ok(Credited::Principal(p));
    }
    if proven(&*s, a)? {
        credit_unbound(s, a, cur, amount, block.height)?;
        return Ok(Credited::Address);
    }
    if amount < params.min_pending_amount {
        return Err(Fail::field(codes::PENDING_TOO_SMALL, 0));
    }
    // Rule set L meters its pending credit after it pends (`work::TRANSFER_PENDS`).
    hold(s, a, amount, sender, block, params, || Ok(()))
}

/// The held credit of `amount` to address `a` from sender `sender` (a
/// principal under rule set L, an address word under held transfers):
/// 0x2902 at a bound, else `before_write` (held transfers meter the rest of
/// the credit there), then the item, its balance, both counts and the
/// sender's `nextSeq`, and its PENDING_EXPIRE queued (1.10).
fn hold(
    s: &mut dyn StateWrite,
    a: &[u8; 20],
    amount: u128,
    sender: &B32,
    block: &Block,
    params: &Params,
    before_write: impl FnOnce() -> Result<(), Fail>,
) -> Result<Credited, Fail> {
    let cur = &params.currency_asset;
    let w = address_word(a);
    let (sk, rk) =
        (keys::pending_count(PendingCount::SENDER, sender), keys::pending_count(PendingCount::RECIPIENT, &w));
    let (sc, rc) = (typed::get::<PendingCount, _>(&*s, &sk)?, typed::get::<PendingCount, _>(&*s, &rk)?);
    if sc.open >= u32::from(params.max_pending_per_sender) || rc.open >= u32::from(params.max_pending_per_recipient) {
        return Err(Fail::field(codes::PENDING_LIMIT, 0));
    }
    before_write()?;
    let id = ids::pending_id(sender, sc.next_seq);
    let expires_ms =
        block.time_ms.checked_add(params.pending_expiry_ms).ok_or(ExecError::Invariant("an expiry past 2^64"))?;
    typed::put(s, &keys::pending(&id), &Pending { recipient: *a, sender: *sender, expires_ms })?;
    credit(s, HolderKind::Pending, &id, cur, amount)?;
    let next_seq = sc.next_seq.checked_add(1).ok_or(ExecError::Invariant("a sender's nextSeq past 2^64"))?;
    typed::put(s, &sk, &PendingCount { open: sc.open + 1, next_seq })?;
    typed::put(s, &rk, &PendingCount { open: rc.open + 1, ..rc })?;
    queue::add(s, queue::EXPIRY, block.time_ms, items::pending_expire(&id, expires_ms))?;
    Ok(Credited::Pending(id))
}

/// Whether a credit of `amount` from an address account to address `b`
/// lands at once under a rule set that holds transfers: `b` is proven, or
/// the amount is below `minPendingAmount` (proposed to the owner, 29
/// November: a small send, such as the gateway's drip, needs no claim,
/// and dust still fills no slot; 1.10 fails it 0x2906).
pub fn lands_at_once<V: StateView + ?Sized>(
    view: &V,
    b: &[u8; 20],
    amount: u128,
    params: &Params,
) -> Result<bool, ExecError> {
    Ok(amount < params.min_pending_amount || proven(view, b)?)
}

/// A credit of `amount` from address account `sender` to address `b` under
/// a rule set that holds transfers (P61 "Held transfers", "The credit"):
/// at once when it lands at once (`lands_at_once`: proven, or below
/// `minPendingAmount`), numbering `b` on its first credit; else held, its sender
/// `sender`'s address word, 0x2902 at a bound. The binding of `b` is never
/// read. A credit that would be held adds `work::held_counts` to `meter`
/// before it reads the two counts, so 0x2902 pays for them, and
/// `work::held_write` once 0x2902 has passed, before the item is written:
/// `work::held_extra` in all (P61 5.4).
pub fn credit_from_address(
    s: &mut dyn StateWrite,
    sender: &[u8; 20],
    b: &[u8; 20],
    amount: u128,
    block: &Block,
    params: &Params,
    meter: &crate::meter::Meter,
) -> Result<Credited, Fail> {
    if lands_at_once(&*s, b, amount, params)? {
        credit_unbound(s, b, &params.currency_asset, amount, block.height)?;
        return Ok(Credited::Address);
    }
    let prices = params.rules.prices();
    meter.add(chain_tx::work::held_counts(prices))?;
    hold(s, b, amount, &address_word(sender), block, params, || meter.add(chain_tx::work::held_write(prices)))
}

/// Step 9's check of a BALANCE_TRANSFER signed before held transfers (P61
/// "Held transfers", 1.5's exception), after the nonce: under a rule set
/// that holds transfers, a transfer whose header names a rule version below
/// heldFromRuleVersion, at principal zero, to an ADDRESS whose credit would
/// not land at once, fails 0x290E SIGNED_BEFORE_HOLD naming header field 1:
/// inadmissible, free. A rule set that doesn't register heldFromRuleVersion
/// holds 0 there, so it gates nothing. A transfer to the signer's own
/// address passes, so its handler's check 3 refuses it (0x2901), as it
/// would have: the envelope proves the signer only after step 9. It reads
/// at most one record, the recipient's Receivable (`lands_at_once`), and
/// only for such a transfer; step 9 is not metered, so that bound is its
/// price.
pub fn signed_before_check<V: StateView + ?Sized>(
    view: &V,
    h: &chain_tx::header::TxHeader,
    o: &chain_tx::ops::BalanceTransfer,
    params: &Params,
) -> Result<(), Fail> {
    if !params.held_transfers
        || h.rule_version >= params.held_from_rule_version
        || h.principal != ZERO32
        || o.recipient_kind != chain_tx::ops::RECIPIENT_ADDRESS
    {
        return Ok(());
    }
    let Some(b) = chain_tx::hash::word_address(&o.recipient) else { return Ok(()) };
    if chain_tx::hash::word_address(&h.key_id) == Some(b) || lands_at_once(view, &b, o.amount, params)? {
        return Ok(());
    }
    Err(Fail::Rule(chain_tx::codes::Reject::header(codes::SIGNED_BEFORE_HOLD, 1)))
}

/// Closes an open item: deletes it and its balance in the currency `cur`,
/// takes one from both counts, and returns the amount it held. While the
/// switch's deletion runs, the item's balance of the retired asset goes
/// too, added to that asset's `burned` and returned to no one (1.10,
/// 3.6): a claim never meets one, its items holding the currency (step
/// 9's 0x2903), but an expiry can.
fn close(s: &mut dyn StateWrite, id: &B32, pen: &Pending, cur: &B32) -> Result<u128, ExecError> {
    for k in [
        keys::pending_count(PendingCount::SENDER, &pen.sender),
        keys::pending_count(PendingCount::RECIPIENT, &address_word(&pen.recipient)),
    ] {
        let c = typed::get::<PendingCount, _>(&*s, &k)?;
        let open = c.open.checked_sub(1).ok_or(ExecError::Invariant("an open count below zero"))?;
        typed::put(s, &k, &PendingCount { open, ..c })?;
    }
    records::remove(s, &keys::pending(id))?;
    let amount = balance(&*s, HolderKind::Pending, id, cur)?;
    typed::put(s, &keys::balance(HolderKind::Pending, id, cur), &Balance { amount: 0 })?;
    crate::switch::delete_retired(s, HolderKind::Pending, id)?;
    Ok(amount)
}

/// PENDING_CLAIM's effect for address `a` at `height`, in the currency
/// `cur`: `a` is proven, its items close, and their total goes to its
/// holder. Returns the total. Step 9 has checked that each item is open,
/// `a`'s, not yet expired and holding the currency
/// (`handlers::pending::admit`).
pub fn claim(
    s: &mut dyn StateWrite,
    a: &[u8; 20],
    cur: &B32,
    pending_ids: &[B32],
    height: u64,
) -> Result<u128, ExecError> {
    claim_reserving(s, a, cur, pending_ids, height, 0, true).map(|(total, _)| total)
}

/// `claim`, holding back `reservation` of the claimed total, at most the
/// total, for section 6's fee (1.10, 5.1): the rest goes to the address's
/// holder, its principal when `through_binding` and it is bound (1.10),
/// else `Balance[ADDRESS a]`, as under held transfers, which never credit
/// an identity. Returns the total and the part held back.
pub fn claim_reserving(
    s: &mut dyn StateWrite,
    a: &[u8; 20],
    cur: &B32,
    pending_ids: &[B32],
    height: u64,
    reservation: u128,
    through_binding: bool,
) -> Result<(u128, u128), ExecError> {
    let r = claim_each(s, a, cur, pending_ids, height, reservation, through_binding, false, &mut || Ok(()));
    r.map_err(|f| match f {
        Fail::Stop(e) => e,
        Fail::Rule(_) => ExecError::Invariant("a claim's item refused with nothing to meter"),
    })
}

/// `claim_reserving`, with `before_close` run for each item in list order
/// before the item is read and closed: the claim's handler adds the
/// item's work there, as 5.4 charges it ("each item's ... as it closes
/// that item"). From rule version 17 (`from_17`, founder-run champions)
/// the claimant's proof writes only where no Receivable is
/// (`champions::prove_claimant`); `claim_reserving` writes it as before.
#[allow(clippy::too_many_arguments)]
pub fn claim_each(
    s: &mut dyn StateWrite,
    a: &[u8; 20],
    cur: &B32,
    pending_ids: &[B32],
    height: u64,
    reservation: u128,
    through_binding: bool,
    from_17: bool,
    before_close: &mut dyn FnMut() -> Result<(), Fail>,
) -> Result<(u128, u128), Fail> {
    let mut items = Vec::with_capacity(pending_ids.len());
    for id in pending_ids {
        // Each item's work before its reads, as the text and the reference
        // charge it.
        before_close()?;
        let k = keys::pending(id);
        let pen = typed::get::<Pending, _>(&*s, &k)?;
        if !records::exists(&*s, &k)? || pen.recipient != *a {
            return Err(ExecError::Invariant("a claimed item step 9 did not admit").into());
        }
        items.push((id, pen));
    }
    // The claimant's proof: from rule version 17 only where no Receivable
    // is, keeping a champion's wallet's version 2; below 17 written whole,
    // as before (`champions::prove_claimant`).
    crate::champions::prove_claimant(s, a, from_17)?;
    let mut total: u128 = 0;
    for (id, pen) in &items {
        let amount = close(s, id, pen, cur)?;
        total = total.checked_add(amount).ok_or(ExecError::Invariant("a claim past u128"))?;
    }
    // Section 6 reserves the claim's fee here, from `total` alone; the
    // unused part returns to the same holder after step 5 (`fees::pay`).
    let held = reservation.min(total);
    let rest = total - held;
    let bound = match through_binding {
        true => bound_to(&*s, a)?,
        false => None,
    };
    match bound {
        Some(p) => credit(s, HolderKind::Principal, &p, cur, rest)?,
        // draft A (1.6, 1.10): an unbound address gets its ADDRESS number
        // here even when nothing is left to credit, so the refund after
        // the handler, which is not metered, assigns none.
        None => {
            if rest > 0 {
                credit(s, HolderKind::Address, &address_word(a), cur, rest)?;
            }
            numbers::assign(s, numbers::kind::ADDRESS, &ZERO32, &address_word(a), height)?;
        }
    }
    Ok((total, held))
}

/// PENDING_EXPIRE's effect at `now`, in the currency `cur`: an item still
/// open and due goes back to its sender's principal. Returns the amount
/// returned, 0 when the item is gone. An item made before the switch holds
/// nothing in $6529 and returns nothing (`close`).
pub fn expire(s: &mut dyn StateWrite, id: &B32, cur: &B32, now: u64) -> Result<u128, ExecError> {
    let k = keys::pending(id);
    if !records::exists(&*s, &k)? {
        return Ok(0);
    }
    let pen = typed::get::<Pending, _>(&*s, &k)?;
    if pen.expires_ms > now {
        return Ok(0);
    }
    // A held credit's sender is an address word with no Principal record:
    // its expiry is `expire_to_address`'s, which `items::run_item_at` runs
    // under held transfers. Reaching here would credit a principal that
    // doesn't exist, so the block stops instead. Rule set L's sender is a
    // principal, which has its record.
    let address_sender = chain_tx::hash::word_address(&pen.sender).is_some();
    if address_sender && !records::exists(&*s, &keys::principal(&pen.sender))? {
        return Err(ExecError::Invariant("a held credit's expiry on rule set L's path (items::run_item_at runs it)"));
    }
    let amount = close(s, id, &pen, cur)?;
    // CHAIN-SPEC 5.7: a credit to a MERGING or MERGED sender goes to the
    // principal it merged into.
    let to = crate::bindings::merge::credit_holder(&*s, &pen.sender)?;
    credit(s, HolderKind::Principal, &to, cur, amount)?;
    Ok(amount)
}

/// PENDING_EXPIRE under a rule set that holds transfers, at `now` and
/// `height`, in the currency `cur`: an item still open and due goes back to
/// its sender's `Balance[ADDRESS]`, numbering the sender if it has none;
/// never to a principal. An item whose balance the switch's deletion burned
/// returns 0 (`close`), which credits nothing and numbers no one, as
/// AWARD_CLAIM's rest of 0 makes no credit. Returns the amount returned, 0
/// when the item is gone or not due.
pub fn expire_to_address(
    s: &mut dyn StateWrite,
    id: &B32,
    cur: &B32,
    now: u64,
    height: u64,
) -> Result<u128, ExecError> {
    let k = keys::pending(id);
    if !records::exists(&*s, &k)? {
        return Ok(0);
    }
    let pen = typed::get::<Pending, _>(&*s, &k)?;
    if pen.expires_ms > now {
        return Ok(0);
    }
    let a = chain_tx::hash::word_address(&pen.sender)
        .ok_or(ExecError::Invariant("a held credit whose sender is not an address word"))?;
    let amount = close(s, id, &pen, cur)?;
    if amount > 0 {
        credit_unbound(s, &a, cur, amount, height)?;
    }
    Ok(amount)
}

/// The holder of a validator key's own award and fee bucket (CHAIN-SPEC
/// 1.11, section 7): `H("6529.KeyBucket.v1", account, keyId)`.
pub fn key_bucket(account: &B32, key_id: &B32) -> B32 {
    Abi::tagged("6529.KeyBucket.v1").bytes32(account).bytes32(key_id).hash()
}

#[cfg(test)]
mod merged_tests {
    use super::*;
    use crate::typed::Principal;
    use chain_state::State;

    fn asset() -> B32 {
        ids::asset_fake6529()
    }

    #[test]
    fn a_pending_credits_return_to_a_merged_sender_goes_where_it_merged() {
        // CHAIN-SPEC 5.7: credits the chain makes to q, a pending credit's
        // return included, go to its mergedInto.
        let (q, p) = ([0x0a; 32], [0x0b; 32]);
        let mut s = State::new();
        let pr = Principal { kind: 1, status: Principal::MERGED, merged_into: p, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&q), &pr).unwrap();
        // The mergedInto is on record, as a merge leaves it.
        typed::put(&mut s, &keys::principal(&p), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        let id = [0x1d; 32];
        typed::put(&mut s, &keys::pending(&id), &Pending { recipient: [0xd0; 20], sender: q, expires_ms: 5 }).unwrap();
        for side in [(PendingCount::SENDER, q), (PendingCount::RECIPIENT, address_word(&[0xd0; 20]))] {
            typed::put(&mut s, &keys::pending_count(side.0, &side.1), &PendingCount { open: 1, next_seq: 1 }).unwrap();
        }
        credit(&mut s, HolderKind::Pending, &id, &asset(), 7).unwrap();
        assert_eq!(expire(&mut s, &id, &asset(), 5), Ok(7));
        assert_eq!(balance(&s, HolderKind::Principal, &p, &asset()), Ok(7));
        assert_eq!(balance(&s, HolderKind::Principal, &q, &asset()), Ok(0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meter::UNMETERED;
    use crate::typed::Pending;
    use chain_state::queue::Item;
    use chain_state::{Overlay, State};
    use chain_tx::hash::unhex32;

    fn asset() -> B32 {
        ids::asset_fake6529()
    }

    const S: B32 = [0x51; 32];
    const Q: B32 = [0x52; 32];
    const BOUND: [u8; 20] = [0xb0; 20];
    const PROVEN: [u8; 20] = [0xc0; 20];
    const FRESH: [u8; 20] = [0xd0; 20];
    const ONE: u128 = 1_000_000_000_000_000_000;
    const BLOCK: Block = Block { height: 7, time_ms: 1_800_000_000_000 };

    fn state() -> State {
        let mut s = State::new();
        let b = AddressBinding { principal_id: Q, via: 1, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&BOUND), &b).unwrap();
        records::write(&mut s, &keys::receivable(&PROVEN), vec![]).unwrap();
        credit(&mut s, HolderKind::Principal, &S, &asset(), 100 * ONE).unwrap();
        s
    }

    fn count<V: StateView>(v: &V, side: u8, party: &B32) -> PendingCount {
        typed::get::<PendingCount, _>(v, &keys::pending_count(side, party)).unwrap()
    }

    fn total<V: StateView>(v: &V, holders: &[(HolderKind, B32)]) -> u128 {
        holders.iter().map(|(k, h)| balance(v, *k, h, &asset()).unwrap()).sum()
    }

    #[test]
    fn a_bound_address_credits_its_principal() {
        let s = state();
        let mut o = Overlay::new(&s);
        let p = Params::with_later_ops();
        assert_eq!(credit_address(&mut o, &BOUND, 5, &S, &BLOCK, &p), Ok(Credited::Principal(Q)));
        // 1.14: under native membership, with no pending credits, the
        // bound address and the fresh one are credited at once, to the
        // address; nothing pends.
        let native = Params::new(chain_tx::rules::Rules::row6_preview([0; 32]));
        let mut n = Overlay::new(&s);
        assert_eq!(credit_address(&mut n, &BOUND, 5, &S, &BLOCK, &native), Ok(Credited::Address));
        assert_eq!(credit_address(&mut n, &FRESH, 1, &S, &BLOCK, &native), Ok(Credited::Address));
        assert_eq!(credit_address(&mut n, &PROVEN, 2, &S, &BLOCK, &native), Ok(Credited::Address));
        for (a, x) in [(BOUND, 5), (FRESH, 1)] {
            assert_eq!(balance(&n, HolderKind::Address, &address_word(&a), &native.currency_asset), Ok(x));
        }
        assert!(!records::exists(&n, &keys::pending_count(PendingCount::SENDER, &S)).unwrap(), "nothing pends");
        assert_eq!(balance(&o, HolderKind::Principal, &Q, &asset()), Ok(5));
        // Below minPendingAmount is no matter when it doesn't pend; no
        // number either.
        assert_eq!(numbers::next(&o, numbers::kind::ADDRESS, &ZERO32), Ok(1));
    }

    #[test]
    fn a_proven_address_is_credited_and_numbered_once() {
        let s = state();
        let mut o = Overlay::new(&s);
        let p = Params::with_later_ops();
        assert_eq!(credit_address(&mut o, &PROVEN, 2, &S, &BLOCK, &p), Ok(Credited::Address));
        assert_eq!(credit_address(&mut o, &PROVEN, 3, &S, &BLOCK, &p), Ok(Credited::Address));
        assert_eq!(balance(&o, HolderKind::Address, &address_word(&PROVEN), &asset()), Ok(5));
        let w = address_word(&PROVEN);
        assert_eq!(numbers::number_of(&o, numbers::kind::ADDRESS, &ZERO32, &w), Ok(Some(1)));
        assert_eq!(numbers::next(&o, numbers::kind::ADDRESS, &ZERO32), Ok(2));
    }

    #[test]
    fn a_credit_to_an_address_that_never_signed_pends() {
        let s = state();
        let mut o = Overlay::new(&s);
        let p = Params::with_later_ops();
        let got = credit_address(&mut o, &FRESH, ONE, &S, &BLOCK, &p).unwrap();
        let id = ids::pending_id(&S, 0);
        assert_eq!(got, Credited::Pending(id));
        let pen = typed::get::<Pending, _>(&o, &keys::pending(&id)).unwrap();
        assert_eq!(pen, Pending { recipient: FRESH, sender: S, expires_ms: BLOCK.time_ms + 30 * 86_400_000 });
        assert_eq!(balance(&o, HolderKind::Pending, &id, &asset()), Ok(ONE));
        assert_eq!(count(&o, PendingCount::SENDER, &S), PendingCount { open: 1, next_seq: 1 });
        assert_eq!(count(&o, PendingCount::RECIPIENT, &address_word(&FRESH)), PendingCount { open: 1, next_seq: 0 });
        // PENDING_EXPIRE is queued at expiresMs with the item's id.
        let bucket = pen.expires_ms / queue::BUCKET_MS;
        let it = queue::item(&o, queue::EXPIRY, bucket, 0).unwrap();
        assert_eq!(it, Item { kind: items::PENDING_EXPIRE, due_time: pen.expires_ms, object_ref: id, data: vec![] });
        // No number for a pending credit, and the address is not proven.
        assert_eq!(numbers::next(&o, numbers::kind::ADDRESS, &ZERO32), Ok(1));
        assert_eq!(proven(&o, &FRESH), Ok(false));
        // The next credit from S takes the next sequence number.
        assert_eq!(credit_address(&mut o, &FRESH, ONE, &S, &BLOCK, &p), Ok(Credited::Pending(ids::pending_id(&S, 1))));
        assert_eq!(count(&o, PendingCount::RECIPIENT, &address_word(&FRESH)).open, 2);
    }

    #[test]
    fn below_the_minimum_a_credit_never_pends() {
        let s = state();
        let mut o = Overlay::new(&s);
        let p = Params::with_later_ops();
        assert_eq!(
            credit_address(&mut o, &FRESH, ONE - 1, &S, &BLOCK, &p),
            Err(Fail::field(codes::PENDING_TOO_SMALL, 0))
        );
        assert!(o.diff().is_empty());
        // At the minimum it pends.
        assert!(matches!(credit_address(&mut o, &FRESH, ONE, &S, &BLOCK, &p), Ok(Credited::Pending(_))));
    }

    #[test]
    fn either_bound_stops_a_credit_from_pending() {
        let s = state();
        let p = Params::new(chain_tx::rules::Rules {
            max_pending_per_sender: 2,
            max_pending_per_recipient: 3,
            ..chain_tx::rules::Rules::with_later_ops([0; 32])
        });
        let mut o = Overlay::new(&s);
        let to = |i: u8| [0xe0 + i; 20];
        // The sender's bound: two open items, a third to anyone fails.
        for i in 0..2 {
            assert!(matches!(credit_address(&mut o, &to(i), ONE, &S, &BLOCK, &p), Ok(Credited::Pending(_))));
        }
        let before = o.diff().clone();
        assert_eq!(credit_address(&mut o, &to(2), ONE, &S, &BLOCK, &p), Err(Fail::field(codes::PENDING_LIMIT, 0)));
        assert_eq!(o.diff(), &before);
        // Below the minimum is checked first.
        assert_eq!(credit_address(&mut o, &to(2), 1, &S, &BLOCK, &p), Err(Fail::field(codes::PENDING_TOO_SMALL, 0)));
        // A bound or proven address is still credited at once.
        assert_eq!(credit_address(&mut o, &PROVEN, 1, &S, &BLOCK, &p), Ok(Credited::Address));
        // The recipient's bound: three open items to FRESH from three
        // senders, a fourth from another fails.
        let mut o = Overlay::new(&s);
        for i in 0..3u8 {
            let from = [0x60 + i; 32];
            assert!(matches!(credit_address(&mut o, &FRESH, ONE, &from, &BLOCK, &p), Ok(Credited::Pending(_))));
        }
        let r = credit_address(&mut o, &FRESH, ONE, &[0x63; 32], &BLOCK, &p);
        assert_eq!(r, Err(Fail::field(codes::PENDING_LIMIT, 0)));
    }

    #[test]
    fn a_claim_closes_its_items_and_proves_the_address() {
        let s = state();
        let p = Params::with_later_ops();
        let mut o = Overlay::new(&s);
        let a = credit_address(&mut o, &FRESH, 2 * ONE, &S, &BLOCK, &p).unwrap();
        let b = credit_address(&mut o, &FRESH, 3 * ONE, &S, &BLOCK, &p).unwrap();
        let (Credited::Pending(a), Credited::Pending(b)) = (a, b) else { panic!("both pend") };
        debit(&mut o, HolderKind::Principal, &S, &asset(), 5 * ONE).unwrap();
        let holders = [
            (HolderKind::Principal, S),
            (HolderKind::Pending, a),
            (HolderKind::Pending, b),
            (HolderKind::Address, address_word(&FRESH)),
        ];
        assert_eq!(total(&o, &holders), 100 * ONE);
        // The first only.
        assert_eq!(claim(&mut o, &FRESH, &asset(), &[a], BLOCK.height), Ok(2 * ONE));
        assert!(proven(&o, &FRESH).unwrap());
        assert!(!records::exists(&o, &keys::pending(&a)).unwrap());
        assert!(!records::exists(&o, &keys::balance(HolderKind::Pending, &a, &asset())).unwrap());
        assert_eq!(balance(&o, HolderKind::Address, &address_word(&FRESH), &asset()), Ok(2 * ONE));
        assert_eq!(count(&o, PendingCount::SENDER, &S), PendingCount { open: 1, next_seq: 2 });
        assert_eq!(count(&o, PendingCount::RECIPIENT, &address_word(&FRESH)).open, 1);
        // Its claim credited a proven unbound address: it has a number.
        let w = address_word(&FRESH);
        assert_eq!(numbers::number_of(&o, numbers::kind::ADDRESS, &ZERO32, &w), Ok(Some(1)));
        assert_eq!(total(&o, &holders), 100 * ONE);
        // Now bound: the second goes to its principal, and the recipient's
        // count, back to all zero, is deleted.
        let bnd = AddressBinding { principal_id: Q, via: 1, ..Default::default() };
        typed::put(&mut o, &keys::address_binding(&FRESH), &bnd).unwrap();
        assert_eq!(claim(&mut o, &FRESH, &asset(), &[b], BLOCK.height), Ok(3 * ONE));
        assert_eq!(balance(&o, HolderKind::Principal, &Q, &asset()), Ok(3 * ONE));
        assert!(!records::exists(&o, &keys::pending_count(PendingCount::RECIPIENT, &w)).unwrap());
        // The sender's record keeps its nextSeq.
        assert_eq!(count(&o, PendingCount::SENDER, &S), PendingCount { open: 0, next_seq: 2 });
    }

    #[test]
    fn a_claim_whose_reservation_takes_it_all_still_numbers_the_address() {
        // draft A: the handler credits the rest of the claimed total after
        // section 6's reservation; with nothing left an unbound address
        // gets no credit but still gets its ADDRESS number, so the refund
        // after the charge, the fee's own write (`fees::pay`), assigns
        // none.
        let s = state();
        let mut o = Overlay::new(&s);
        let Ok(Credited::Pending(id)) = credit_address(&mut o, &FRESH, 2 * ONE, &S, &BLOCK, &Params::with_later_ops())
        else {
            panic!("it pends")
        };
        assert_eq!(
            claim_reserving(&mut o, &FRESH, &asset(), &[id], BLOCK.height, 3 * ONE, true),
            Ok((2 * ONE, 2 * ONE))
        );
        let w = address_word(&FRESH);
        assert_eq!(balance(&o, HolderKind::Address, &w, &asset()), Ok(0));
        assert!(!records::exists(&o, &keys::balance(HolderKind::Address, &w, &asset())).unwrap(), "no credit");
        assert_eq!(numbers::number_of(&o, numbers::kind::ADDRESS, &ZERO32, &w), Ok(Some(1)));
        assert!(proven(&o, &FRESH).unwrap(), "the claim still proves the address");
        // One unit left: credited, with its number.
        let mut o = Overlay::new(&s);
        let Ok(Credited::Pending(id)) = credit_address(&mut o, &FRESH, 2 * ONE, &S, &BLOCK, &Params::with_later_ops())
        else {
            panic!("it pends")
        };
        assert_eq!(
            claim_reserving(&mut o, &FRESH, &asset(), &[id], BLOCK.height, 2 * ONE - 1, true),
            Ok((2 * ONE, 2 * ONE - 1))
        );
        assert_eq!(balance(&o, HolderKind::Address, &w, &asset()), Ok(1));
        assert_eq!(numbers::number_of(&o, numbers::kind::ADDRESS, &ZERO32, &w), Ok(Some(1)));
    }

    /// PENDING_CLAIM's proof of the claimant (1.10). From rule version 17
    /// the presence record is written only where no Receivable is: a
    /// champion's wallet keeps its version 2, and an address already proven
    /// is not written again. Below 17 it is written whole, as before, over
    /// whatever is there, so earlier blocks replay byte for byte.
    #[test]
    fn a_claims_proof_from_17_writes_only_where_none_is() {
        let s = state();
        let p = Params::with_later_ops();
        let rk = keys::receivable(&FRESH);
        let v1 = records::encode_value(keys::family::RECEIVABLE, vec![]).unwrap();
        let v2 = vec![0x09, 0x04, 0x00, 0x02, 0x01];
        // (from rule version 17, the Receivable before the claim, what the
        // claim writes there)
        let cases = [
            (false, None, Some(&v1)),
            (false, Some(&v1), Some(&v1)),
            (true, None, Some(&v1)),
            (true, Some(&v1), None),
            (true, Some(&v2), None),
        ];
        for (from_17, before, written) in cases {
            let mut pended = Overlay::new(&s);
            let Ok(Credited::Pending(id)) = credit_address(&mut pended, &FRESH, 2 * ONE, &S, &BLOCK, &p) else {
                panic!("it pends")
            };
            if let Some(b) = before {
                chain_state::state::StateWrite::set(&mut pended, &rk, b.clone()).unwrap();
            }
            let mut o = Overlay::new(&pended);
            let got = claim_each(&mut o, &FRESH, &asset(), &[id], BLOCK.height, 0, true, from_17, &mut || Ok(()));
            assert_eq!(got.map(|(total, _)| total), Ok(2 * ONE), "from 17: {from_17}, before: {before:?}");
            let wrote = o.diff().get(&rk).cloned().flatten();
            assert_eq!(wrote.as_ref(), written, "from 17: {from_17}, before: {before:?}");
        }
    }

    #[test]
    fn a_claim_of_an_item_step_9_would_refuse_stops() {
        let s = state();
        let p = Params::with_later_ops();
        let mut o = Overlay::new(&s);
        let Credited::Pending(a) = credit_address(&mut o, &FRESH, ONE, &S, &BLOCK, &p).unwrap() else { panic!() };
        assert!(matches!(claim(&mut o, &[0xee; 20], &asset(), &[a], 1), Err(ExecError::Invariant(_))));
        assert!(matches!(claim(&mut o, &FRESH, &asset(), &[[9; 32]], 1), Err(ExecError::Invariant(_))));
    }

    #[test]
    fn an_item_expires_back_to_its_sender_once() {
        let s = state();
        let p = Params::with_later_ops();
        let mut o = Overlay::new(&s);
        let Credited::Pending(a) = credit_address(&mut o, &FRESH, 4 * ONE, &S, &BLOCK, &p).unwrap() else { panic!() };
        debit(&mut o, HolderKind::Principal, &S, &asset(), 4 * ONE).unwrap();
        let at = BLOCK.time_ms + p.pending_expiry_ms;
        // Not yet due: nothing.
        assert_eq!(expire(&mut o, &a, &asset(), at - 1), Ok(0));
        assert!(records::exists(&o, &keys::pending(&a)).unwrap());
        assert_eq!(expire(&mut o, &a, &asset(), at), Ok(4 * ONE));
        assert_eq!(balance(&o, HolderKind::Principal, &S, &asset()), Ok(100 * ONE));
        assert!(!records::exists(&o, &keys::pending(&a)).unwrap());
        assert_eq!(count(&o, PendingCount::SENDER, &S), PendingCount { open: 0, next_seq: 1 });
        // Gone: nothing more, nothing written.
        let before = o.diff().clone();
        assert_eq!(expire(&mut o, &a, &asset(), at + 1), Ok(0));
        assert_eq!(o.diff(), &before);
    }

    #[test]
    fn a_claimed_item_does_not_expire() {
        let s = state();
        let p = Params::with_later_ops();
        let mut o = Overlay::new(&s);
        let Credited::Pending(a) = credit_address(&mut o, &FRESH, ONE, &S, &BLOCK, &p).unwrap() else { panic!() };
        claim(&mut o, &FRESH, &asset(), &[a], 1).unwrap();
        assert_eq!(expire(&mut o, &a, &asset(), u64::MAX), Ok(0));
        assert_eq!(balance(&o, HolderKind::Address, &address_word(&FRESH), &asset()), Ok(ONE));
    }

    #[test]
    fn a_key_bucket_is_its_tagged_hash() {
        // The reference's H("6529.KeyBucket.v1", [(bytes32, account),
        // (bytes32, keyId)]), computed apart from this crate.
        let key = {
            let mut k = [0u8; 32];
            k[0] = 0x4b;
            k[31] = 1;
            k
        };
        let want = unhex32("0x536bfb74addc120842fd24ec24a94f0bfdd84d19ac9f8fb437446e6fa10bdeaf").unwrap();
        assert_eq!(key_bucket(&[0xa1; 32], &key), want);
        assert_ne!(key_bucket(&key, &[0xa1; 32]), want);
    }

    /// Held transfers over rule version 7's rule set, by `opened`.
    fn held() -> Params {
        Params::new(chain_tx::held_transfers::opened(chain_tx::rules::Rules::row7_preview([0; 32]), 11))
    }

    #[test]
    fn a_held_credit_returns_to_its_senders_address() {
        let (a, b) = ([0xa7; 20], [0xb7; 20]);
        let p = held();
        let mut s = State::new();
        let mut o = Overlay::new(&s);
        let Ok(Credited::Pending(id)) = credit_from_address(&mut o, &a, &b, 3 * ONE, &BLOCK, &p, &UNMETERED) else {
            panic!("held")
        };
        let d = o.into_diff();
        s.apply(&d).unwrap();
        // Not yet due: nothing.
        let due = BLOCK.time_ms + p.pending_expiry_ms;
        let mut o = Overlay::new(&s);
        assert_eq!(expire_to_address(&mut o, &id, &asset(), due - 1, 20), Ok(0));
        assert!(o.diff().is_empty());
        assert_eq!(expire_to_address(&mut o, &id, &asset(), due, 20), Ok(3 * ONE));
        assert_eq!(balance(&o, HolderKind::Address, &address_word(&a), &asset()), Ok(3 * ONE));
        assert!(!records::exists(&o, &keys::pending(&id)).unwrap());
        let n = numbers::number_of(&o, numbers::kind::ADDRESS, &ZERO32, &address_word(&a)).unwrap();
        assert!(n.is_some(), "the sender is numbered if it had no number");
        for side in [(PendingCount::SENDER, address_word(&a)), (PendingCount::RECIPIENT, address_word(&b))] {
            assert_eq!(typed::get::<PendingCount, _>(&o, &keys::pending_count(side.0, &side.1)).unwrap().open, 0);
        }
        // Gone: nothing.
        assert_eq!(expire_to_address(&mut o, &id, &asset(), due, 20), Ok(0));
    }

    #[test]
    fn rule_set_ls_expiry_refuses_a_held_credit() {
        // items::run_item is rule set L's: under held transfers
        // run_item_at returns a held credit to its sender's address.
        let (a, b) = ([0xaa; 20], [0xba; 20]);
        let p = held();
        let mut s = State::new();
        let mut o = Overlay::new(&s);
        let Ok(Credited::Pending(id)) = credit_from_address(&mut o, &a, &b, 3 * ONE, &BLOCK, &p, &UNMETERED) else {
            panic!("held")
        };
        let d = o.into_diff();
        s.apply(&d).unwrap();
        let due = BLOCK.time_ms + p.pending_expiry_ms;
        let mut o = Overlay::new(&s);
        let it = crate::items::pending_expire(&id, due);
        assert!(matches!(crate::items::run_item(&mut o, &it, due, &asset()), Err(ExecError::Invariant(_))));
    }

    #[test]
    fn a_held_credit_whose_balance_was_burned_credits_nothing() {
        // The switch's deletion took the item's balance of the retired
        // asset (`close`): the item closes, and the sender, which has no
        // number, gets neither a credit nor a number.
        let (a, b) = ([0xa9; 20], [0xb9; 20]);
        let p = held();
        let mut s = State::new();
        let mut o = Overlay::new(&s);
        let Ok(Credited::Pending(id)) = credit_from_address(&mut o, &a, &b, 3 * ONE, &BLOCK, &p, &UNMETERED) else {
            panic!("held")
        };
        let d = o.into_diff();
        s.apply(&d).unwrap();
        let due = BLOCK.time_ms + p.pending_expiry_ms;
        let mut o = Overlay::new(&s);
        // As the deletion leaves it: the item's balance gone, burned.
        records::remove(&mut o, &keys::balance(HolderKind::Pending, &id, &asset())).unwrap();
        assert_eq!(expire_to_address(&mut o, &id, &asset(), due, 20), Ok(0));
        assert!(!records::exists(&o, &keys::pending(&id)).unwrap(), "the item is closed");
        assert!(!records::exists(&o, &keys::balance(HolderKind::Address, &address_word(&a), &asset())).unwrap());
        let n = numbers::number_of(&o, numbers::kind::ADDRESS, &ZERO32, &address_word(&a)).unwrap();
        assert_eq!(n, None, "a return of 0 numbers no one");
    }

    #[test]
    fn a_claim_under_held_transfers_never_credits_an_identity() {
        let (a, b) = ([0xa8; 20], [0xb8; 20]);
        let p = held();
        let mut s = State::new();
        let mut o = Overlay::new(&s);
        let Ok(Credited::Pending(id)) = credit_from_address(&mut o, &a, &b, 3 * ONE, &BLOCK, &p, &UNMETERED) else {
            panic!("held")
        };
        let d = o.into_diff();
        s.apply(&d).unwrap();
        let bound = crate::typed::AddressBinding { principal_id: [0x71; 32], via: 1, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&b), &bound).unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(claim_reserving(&mut o, &b, &asset(), &[id], BLOCK.height, ONE, false), Ok((3 * ONE, ONE)));
        assert_eq!(balance(&o, HolderKind::Address, &address_word(&b), &asset()), Ok(2 * ONE));
        assert_eq!(balance(&o, HolderKind::Principal, &[0x71; 32], &asset()), Ok(0));
        assert!(proven(&o, &b).unwrap());
    }

    #[test]
    fn a_transfer_signed_before_the_row_is_refused_only_where_it_would_be_held() {
        use chain_tx::header::TxHeader;
        use chain_tx::ops::{BalanceTransfer, RECIPIENT_ADDRESS};
        let p = held();
        let (fresh, proven_a) = ([0xc1; 20], [0xc2; 20]);
        let mut s = State::new();
        records::write(&mut s, &keys::receivable(&proven_a), vec![]).unwrap();
        let t = |to: [u8; 20], amount| BalanceTransfer {
            asset_id: asset(),
            amount,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&to),
            memo: ZERO32,
        };
        let at = |v: u32| TxHeader { rule_version: v, principal: ZERO32, ..TxHeader::default() };
        let refused = Err(Fail::Rule(chain_tx::codes::Reject::header(codes::SIGNED_BEFORE_HOLD, 1)));
        assert_eq!(signed_before_check(&s, &at(10), &t(fresh, ONE), &p), refused);
        assert_eq!(
            signed_before_check(&s, &at(10), &t(fresh, ONE - 1), &p),
            Ok(()),
            "below the minimum: at once, as before"
        );
        assert_eq!(signed_before_check(&s, &at(10), &t(proven_a, ONE), &p), Ok(()));
        assert_eq!(signed_before_check(&s, &at(11), &t(fresh, ONE), &p), Ok(()));
        // An identity's transfer lands at once: nothing to refuse.
        let id = TxHeader { principal: [0x71; 32], ..at(10) };
        assert_eq!(signed_before_check(&s, &id, &t(fresh, ONE), &p), Ok(()));
        // A transfer to the signer's own address, which never signed,
        // passes: its handler's check 3 refuses it, 0x2901.
        let own = TxHeader { key_id: address_word(&fresh), ..at(10) };
        assert_eq!(signed_before_check(&s, &own, &t(fresh, ONE), &p), Ok(()));
        // A rule set that doesn't hold transfers gates nothing.
        let r7 = Params::new(chain_tx::rules::Rules::row7_preview([0; 32]));
        assert_eq!(signed_before_check(&s, &at(1), &t(fresh, ONE), &r7), Ok(()));
    }

    #[test]
    fn under_held_transfers_every_other_credit_lands_at_once() {
        // credit_address: awards, refunds and an identity's transfers.
        let p = held();
        let mut s = State::new();
        let b = [0xb9; 20];
        let bound = crate::typed::AddressBinding { principal_id: [0x72; 32], via: 1, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&b), &bound).unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(credit_address(&mut o, &b, ONE, &[0x73; 32], &BLOCK, &p), Ok(Credited::Address));
        assert_eq!(balance(&o, HolderKind::Address, &address_word(&b), &asset()), Ok(ONE));
    }
}
