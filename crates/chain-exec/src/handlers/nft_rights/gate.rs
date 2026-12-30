//! NF4.4. A gate names an immutable version of a public list. Read the
//! current recipient at acquisition, including for an older stored offer.
//! A refund, forced return or final auction settlement needs no membership.
//!
//! CLASS_ADD v3 carries the new fields. Version 2 keeps 41 fields.
//! Group versions are retained under chain-spec 4296–99.
//! NF4 60917–26 requires fail-closed reads. NFS 84634 keeps non-list
//! clauses closed. Neither the possible TDH exception nor the future
//! feature-13 check (77283) authorizes a clause here.
//!
//! Only static numbered editions with free gifts. Pooled placement defers
//! the NF1/NF4 counter conflict (43243–46 and 63255–65). No step, release
//! or cap. NF4 61029–46 fixes the acquisition points. NF8 75860–88 and
//! NF9 80345–53, 81328 cover recovery, lenders and subscriptions.
use super::{Cx, Fail, NftClass, StateView};
use crate::{
    money,
    typed::{self, BoundAt, Group, GroupDef, Principal},
};
use chain_state::{keys, records};
use chain_tx::{
    beyond::classes::GATED,
    codes,
    hash::{address_word, word_address, B32, ZERO32},
    nft_ops as no,
    rules::Rules,
    wave_ops::{group, Member},
};

pub(in crate::handlers) fn enabled(c: &NftClass, rules: &Rules) -> bool {
    chain_tx::actions::active(rules)
        && c.binding == GATED
        && c.numbering == no::numbering::AT_MINT
        && c.role == no::role::EDITION
        && c.variation == no::variation::IDENTICAL
        && c.gift_rule == no::gift::FREE
        && c.gift_fee == 0
        && c.schedule_steps == 0
        && matches!(c.supply_rule, no::supply::FIXED | no::supply::WINDOW | no::supply::DECISION)
        && c.binding_ref != ZERO32
        && (1..=u64::from(u32::MAX)).contains(&c.binding_arg)
}

fn fixed(d: &GroupDef) -> bool {
    // NF4.9 and NFS keep every clause closed, including a TDH minimum.
    d.predicate_mode == group::LIST_ONLY && d.clauses.is_empty()
}

pub(in crate::handlers) fn declare(s: &dyn StateView, cx: &Cx<'_>, c: &NftClass) -> Result<(), Fail> {
    if c.binding != GATED {
        return Ok(());
    }
    cx.meter.add(3_000)?;
    let g = &c.binding_ref;
    let v = c.binding_arg as u32;
    let group: Group = typed::get(s, &keys::group(g))?;
    let k = keys::group_def(g, v);
    if !enabled(c, &cx.params.rules)
        || group.visibility != group::PUBLIC
        || group.version < v
        || !records::exists(s, &k)?
    {
        return Err(Fail::field(codes::GROUP_NOT_FOUND, 22));
    }
    if !fixed(&typed::get(s, &k)?) {
        return Err(Fail::field(0x348f, 22));
    }
    Ok(())
}

/// P40 exclude before include. C.2 (tx-catalog 17892–17912) and NF4
/// (60891–98) also give the heir its merged principals' places. Read
/// both lists from the recipient's side, never by scanning group members.
fn member(s: &dyn StateView, c: &NftClass, p: &B32) -> Result<bool, Fail> {
    let g = &c.binding_ref;
    let v = c.binding_arg as u32;
    let d: GroupDef = typed::get(s, &keys::group_def(g, v))?;
    if !fixed(&d) || *p == ZERO32 {
        return Ok(false);
    }
    let pr: Principal = typed::get(s, &keys::principal(p))?;
    if !pr.counts_as_active()
        || !matches!(pr.kind, Principal::PERSON | Principal::SHARED)
        || pr.wallets > 16
        || pr.merged_from.len() > 8
    {
        return Ok(false);
    }
    // At most 16 bound addresses and 9 principal ids. Each imported
    // list needs at most one presence read per id and address.
    let mut entries = vec![(group::PRINCIPAL, *p)];
    entries.extend(pr.merged_from.into_iter().map(|id| (group::PRINCIPAL, id)));
    for i in 0..pr.wallets {
        let at = typed::get_present::<BoundAt, _>(s, &keys::bound_at(p, i), "gate recipient's bound wallet")?;
        entries.push((group::ADDRESS, address_word(&at.address)));
    }
    let matches = |list: u8, inline: &[Member], stored: u32| -> Result<bool, Fail> {
        if inline.iter().any(|m| entries.contains(&(m.kind, m.value))) {
            return Ok(true);
        }
        if stored != 0 {
            for (kind, value) in &entries {
                if records::exists(s, &keys::group_member(g, v, list, *kind, value))? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    };
    if matches(group::EXCLUDE, &d.excludes, d.stored_excludes)? {
        return Ok(false);
    }
    matches(group::INCLUDE, &d.includes, d.stored_includes)
}

/// NF8 and NF9 count the signer test up front in the operation price for
/// recovery (including each kept child) and subscription. A direct mint
/// adds its own signer test once, however many entries it contains.
pub(in crate::handlers) fn prepaid_signer(
    s: &dyn StateView,
    cx: &Cx<'_>,
    c: &NftClass,
    field: u32,
) -> Result<(), Fail> {
    if c.binding == GATED && (!enabled(c, &cx.params.rules) || !member(s, c, &cx.header.principal)?) {
        return Err(Fail::field(0x3479, field));
    }
    Ok(())
}

/// Resolve the actual recipient's binding on this call. A seller filling
/// an offer, or the sender of a sealed opening, need not be the buyer.
pub(in crate::handlers) fn wallet(
    s: &dyn StateView,
    cx: &Cx<'_>,
    c: &NftClass,
    to: &B32,
    field: u32,
) -> Result<(), Fail> {
    if c.binding != GATED || !chain_tx::actions::active(cx.params) {
        return Ok(());
    }
    // NF4.13: binding and signer test, or another party's test.
    let gates = chain_tx::work::NftQuotes::W1;
    cx.meter.add(if *to == cx.header.key_id { gates.gate_signer } else { gates.gate_other })?;
    let denied = || Fail::field(0x3479, field);
    let address = word_address(to).ok_or_else(denied)?;
    let p = money::bound_to(s, &address)?.ok_or_else(denied)?;
    if !enabled(c, &cx.params.rules) || !member(s, c, &p)? {
        return Err(denied());
    }
    Ok(())
}
