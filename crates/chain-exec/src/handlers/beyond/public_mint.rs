//! WINDOW purchases and claims on settled native decisions.
//! The caller checks authority and the common issue
//! rules. All effects share the mint transaction's overlay.
use super::{court, fund, Cx};
use crate::{
    decisions::{entry_status, NATIVE, RESULT_DECIDED, STAGE_FINAL},
    error::{ExecError, Fail},
    heirs, money,
    typed::{self, Entry, NftClass, Principal, ResultRecord, Split},
};
use chain_econ::arith::mul_div;
use chain_state::{
    keys::{self, HolderKind, KeyBuilder},
    records::{self, AccessError},
    state::{StateView, StateWrite},
};
use chain_tx::{
    codes::{self, Reject},
    hash::{word_address, B32, ZERO32},
    ids,
    nft_ops::{recipient, split, supply, NftMint},
};

const AWARD_MINT: u16 = 0x1718;

pub fn award_id(o: &NftMint, class: &NftClass) -> B32 {
    let result = ids::result_id(&class.decision_id, o.result_time);
    ids::derived_id(&result, u64::from(o.award_index), 0x0680)
}

fn award_key(o: &NftMint, class: &NftClass) -> Vec<u8> {
    KeyBuilder::new(AWARD_MINT).b32(&o.work_id).u8(o.class_index).b32(&award_id(o, class)).build()
}

// A native count stores winners in rank order. MINT takes awardIndex
// as the zero-based position. Both the result and the entry carry the
// corresponding one-based rank. Neither a poll nor an import grants units.
fn winner(s: &dyn StateView, cx: &Cx<'_>, o: &NftMint, class: &NftClass) -> Result<B32, Fail> {
    let d = &class.decision_id;
    let r: ResultRecord = typed::get(s, &keys::result(d, o.result_time))?;
    if r.origin != NATIVE
        || r.status != RESULT_DECIDED
        || r.stage != STAGE_FINAL
        || r.settled_height == 0
        || r.settled_height > cx.block.height
        || o.result_time > cx.block.time_ms
    {
        return Err(Fail::field(codes::MINT_NOT_AUTHORIZED, 5));
    }
    let bad = || Fail::field(codes::MINT_NOT_AUTHORIZED, 6);
    let w = r.winners.get(o.award_index as usize).ok_or_else(bad)?;
    let e: Entry = typed::get(s, &keys::entry(&w.entry_id))?;
    if u64::from(w.rank) != u64::from(o.award_index) + 1
        || e.origin != NATIVE
        || e.decision_id != *d
        || e.result_time != o.result_time
        || e.rank != w.rank
        || e.status != entry_status::WINNER
        || e.author == ZERO32
    {
        return Err(bad());
    }
    Ok(e.author)
}

/// Supply-specific checks at step 5, before resolving the recipient.
pub fn check(s: &dyn StateView, cx: &Cx<'_>, o: &NftMint, class: &NftClass) -> Result<(), Fail> {
    let due = match class.supply_rule {
        supply::WINDOW => {
            if !(class.start_ms..class.end_ms).contains(&cx.block.time_ms) {
                return Err(Fail::field(0x3415, 2));
            }
            let [m] = o.mints.as_slice() else { return Err(Fail::field(codes::CLASS_RULE, 3)) };
            if m.quantity > u64::from(class.per_mint_max) {
                return Err(Fail::field(codes::LIMIT, 3));
            }
            class.price.checked_mul(u128::from(m.quantity)).ok_or(Fail::field(codes::ARITHMETIC, 4))?
        }
        supply::DECISION => {
            // Result, winning entry and the class-specific award marker.
            cx.meter.add(3_000)?;
            court::network_guard(s, &o.work_id, o.class_index, &class.decision_id, cx.block.time_ms)?;
            let author = winner(s, cx, o, class)?;
            if records::exists(s, &award_key(o, class))? {
                return Err(Fail::field(codes::ALREADY_EXISTS, 6));
            }
            if !heirs::acts_for(s, cx.params, &cx.header.principal, &author)?
                || !matches!(o.mints.as_slice(), [m] if m.quantity == class.units_per_award)
            {
                return Err(Fail::field(codes::CLASS_RULE, 3));
            }
            0
        }
        _ => return Err(Fail::field(codes::MINT_NOT_AUTHORIZED, 2)),
    };
    if o.pay != due {
        return Err(Fail::field(codes::PRICE_MISMATCH, 4));
    }
    Ok(())
}

/// At step 7 only a wallet bound to the payer can receive an open issue.
pub fn recipient(s: &dyn StateView, cx: &Cx<'_>, wallet: &B32) -> Result<(), Fail> {
    let unbound = || Reject::field(0x3403, 3, 1);
    let address = word_address(wallet).ok_or_else(unbound)?;
    cx.meter.add(cx.params.prices().read())?;
    let p = money::bound_to(s, &address)?.ok_or_else(unbound)?;
    cx.meter.add(cx.params.prices().read())?;
    let pr: Principal = typed::get(s, &keys::principal(&p))?;
    if !matches!(pr.kind, Principal::PERSON | Principal::SHARED)
        || !matches!(pr.status, Principal::ACTIVE | Principal::HELD)
    {
        return Err(Reject::field(codes::TARGET_INACTIVE, 3, 1).into());
    }
    if p != cx.header.principal {
        return Err(Fail::field(codes::CLASS_RULE, 3));
    }
    Ok(())
}

// Pay in the declared order. The first recipient receives what remains
// after flooring the other shares, including all indivisible units.
fn primary(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &NftMint) -> Result<(), Fail> {
    let asset = &cx.params.currency_asset;
    cx.meter.add(cx.params.prices().read())?;
    let split: Split = typed::get_present(s, &keys::split(&o.work_id, split::PRIMARY), "missing primary split")?;
    // Even a share rounded to zero counts in the declared split.
    cx.meter.add(1_500 * split.shares.len() as u64)?;
    if split.shares.iter().map(|row| u32::from(row.bps)).sum::<u32>() != 10_000 {
        return Err(ExecError::Invariant("invalid primary split").into());
    }
    let mut first = o.pay;
    let share = |bps: u16| mul_div(o.pay, bps.into(), 10_000).ok_or(Fail::field(codes::ARITHMETIC, 4));
    for row in split.shares.iter().skip(1) {
        first -= share(row.bps)?;
    }
    money::debit(s, HolderKind::Principal, &cx.header.principal, asset, o.pay)?;
    for (i, row) in split.shares.iter().enumerate() {
        let part = if i == 0 { first } else { share(row.bps)? };
        if part == 0 {
            continue;
        }
        match row.recipient_kind {
            recipient::ADDRESS => {
                let address = word_address(&row.recipient).ok_or(ExecError::Invariant("invalid split address"))?;
                money::credit_unbound(s, &address, asset, part, cx.block.height)?;
            }
            recipient::PRINCIPAL => {
                let (dest, _) = heirs::heir(s, &row.recipient)?;
                money::credit(s, HolderKind::Principal, &dest, asset, part)?;
            }
            _ => return Err(ExecError::Invariant("invalid primary split recipient").into()),
        }
    }
    Ok(())
}

/// Step 9 and the first effects. The caller writes the class together
/// with its new supply. A failed issue cannot consume an award or money.
pub fn commit(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &NftMint, class: &mut NftClass) -> Result<(), Fail> {
    if class.supply_rule == supply::DECISION {
        let key = award_key(o, class);
        s.set(&key, [AWARD_MINT.to_be_bytes(), 1u16.to_be_bytes()].concat()).map_err(AccessError::State)?;
        return Ok(());
    }
    let asset = &cx.params.currency_asset;
    if o.pay > 0 {
        cx.meter.add(cx.params.prices().read())?;
        if money::balance(s, HolderKind::Principal, &cx.header.principal, asset)? < o.pay {
            return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 4));
        }
    }
    let [mint] = o.mints.as_slice() else { return Err(Fail::field(codes::CLASS_RULE, 3)) };
    cx.meter.add(cx.params.prices().read())?;
    let directed = fund::mint_proceeds(s, cx, &o.work_id, o.class_index, mint.quantity, asset, o.pay)?;
    if o.pay > 0 {
        if !directed {
            primary(s, cx, o)?;
        }
        class.last_price = class.price;
        class.high_price = class.high_price.max(class.price);
        class.low_price = if class.low_price == 0 { class.price } else { class.low_price.min(class.price) };
        class.sale_count = class.sale_count.saturating_add(mint.quantity);
        class.volume = class.volume.saturating_add(o.pay);
    }
    Ok(())
}
