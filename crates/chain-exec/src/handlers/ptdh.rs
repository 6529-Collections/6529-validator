//! PTDH_GRANT (0x0801), PTDH_REVOKE (0x0802) and PTDH_END_SET (0x0803):
//! the pTDH row's operations on grants (P65 sections 4, 10 and 12 at
//! the reference draft A). PTDH_RATE (0x0804) is the
//! integration lane's `ptdh::rate`.
//!
//! **PTDH_GRANT**, signed by a bound wallet of the grantor g (wallet-only):
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | PtdhReduce does not name g; under P69's lent-cut queue, phase 3 has not taken g's entry | 0x280F, 0 |
//! | 2 | `endDay` from N + 2 to N + 366 (owner rule R2, `ptdh::r2`; never 0) | 0x280C, field 2 |
//! | 3 | Each scope item names what it may: a category that exists; a wave of `repWaves` that exists; an OPEN wave; a decision with creditSource 1, neither ENDED nor ARCHIVED | 0x2809, field 1 and the item |
//! | 4 | No decision of a listed wave | 0x280A, field 1 and the decision's item |
//! | 5 | Each grantee: not g nor a wallet bound to g; a PRINCIPAL grantee exists, is kind 1 (never a SHARED account) and is ACTIVE or HELD | 0x280D, 0x280E, field 3 and the item |
//! | 6 | `grantsOut` and the new grants within `maxGrantsPerGrantor`; `narrowKeys` and the new narrow keys within `maxNarrowScopes` | 0x280B, 0 |
//! | 7 | The caps: REP, NIC and wave REP over C, then each decision the scope reaches over Td | 0x2812, 0x2813, 0x2814, 0; 0x2801, field 1 and the key's item (0 for UNLIMITED and DECISIONS) |
//!
//! N is `Meta.tdhCycleCurrent`. C is `cap(g)` over g's bound wallets, T
//! the same over the wallets P69 reads, and Td is T while P69's factor is
//! 10,000 and 0 below it (`t_and_factor`, through `ptdh::signer`). Until a
//! rule version defines P69's `SignerChange` record, T is C and the factor
//! 10,000, and nothing is read for them (P65 section 1, "P69").
//!
//! **PTDH_REVOKE**, by the grant's grantor or grantee: each id's checks in
//! order, 0x2802 no such grant, 0x2808 not a party, 0x2807 ENDED, each
//! naming field 1 and the item; then each grant ends
//! (`ptdh::end::end_as_revoke`, which a MERGE or CLOSE calls too).
//!
//! **PTDH_END_SET**, by either party but never a session key: 0x2802,
//! 0x2808, 0x2807, 0x2805 its day has come (field 1); 0x2808 a grantee
//! lengthening it (field 1); 0x280C a day before N + 1, and under owner
//! rule R2 0 or past N + 366 (field 2; `ptdh::r2`). The same day passes and
//! writes nothing; another joins that day's LAPSE list, and the old entry
//! is skipped where it lies.
//!
//! **Work** (P65 12; the figures are `chain_tx::work::ptdh`'s). The base
//! opWork is the envelope and the handler's starting compute. Each handler
//! runs over `ptdh::once::Once`, which charges every record once, the
//! first time the transaction reads it or writes it unread; cap(g)'s
//! wallets are charged at the cap's price. PTDH_GRANT adds each item's,
//! grantee's, list entry's and walked entry's compute where the price
//! table puts it. Each operation pays at once for the system work it
//! queues, and prepays the new state that work writes, as POLL_CREATE
//! prepays its close.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::ids;
use chain_tx::ops::{MATTER_NIC, MATTER_REP};
use chain_tx::ptdh_ops::{self as po, ScopeList};
use chain_tx::wave_ops::{decision, wave};
use chain_tx::work::ptdh::{self as price, GrantShape};

use super::Cx;
use crate::decisions::CREDIT_TDH;
use crate::error::{ExecError, Fail};
use crate::import::waves::MATTER_WAVE_REP;
use crate::ptdh::narrow::{self, NarrowKey};
use crate::ptdh::once::Once;
use crate::ptdh::{book, holder, key, list, scope, signer, status, FULL_FACTOR};
use crate::ratings::cap;
use crate::signer::Signer;
use crate::typed::{
    self, AddressBinding, Decision, LentCut, LentCutAt, Meta, Principal, PtdhGrant, PtdhGrantAt, PtdhGrantorAt,
    PtdhHolder, PtdhNarrowAt, PtdhOut, PtdhReduce, PtdhScan, PtdhScope, RaterBudget, Wave,
};

fn rule(code: u16, field: u32, item: u32) -> Fail {
    Fail::Rule(Reject::field(code, field, item))
}

/// N, `Meta.tdhCycleCurrent`, read where a check or an effect first needs
/// it, so a transaction that never needs it doesn't pay for it.
fn today(s: &Once<'_>) -> Result<u32, Fail> {
    Ok(typed::get::<Meta, _>(s, &keys::meta())?.tdh_cycle_current)
}

/// `x + a` as a stored amount: a sum past 2^64 - 1 fails 0x1008, a derived
/// value naming no field. The caps hold every amount within g's TDH, so no
/// grant that passes them reaches it.
fn add_u64(x: u64, a: u128) -> Result<u64, Fail> {
    u64::try_from(u128::from(x) + a).map_err(|_| rule(codes::ARITHMETIC, 0, 0))
}

/// The new state one grant's queued units write, prepaid at
/// `stateRuPerByte` (section 12): with a decision family, the activation's
/// PtdhIn per narrow key, the grantee's PtdhHolder and a wallet grantee's
/// identity's; with an end day as well, the SETTLE entry and count its
/// lapse can write. The holders are prepaid whether or not they exist now,
/// since one can be deleted and written again before the unit runs.
fn queued_bytes(shape: &GrantShape, wallet: bool) -> u64 {
    if !shape.decision {
        return 0;
    }
    let holders = if wallet { 2 } else { 1 };
    let lapse_settle = if shape.end_day { price::LIST_BYTES + price::LIST_COUNT_BYTES } else { 0 };
    shape.narrow * price::IN_BYTES + holders * price::HOLDER_BYTES + lapse_settle
}

/// T and the factor for grantor `g` on day N, given C over `wallets`, g's
/// bound wallets (P65 sections 4 and 9; P69 5.7): `SignerChange[g]`, read
/// right after `cap(g)` and only under a rule set that defines it, gives
/// the factor and the wallets P69 doesn't read, from which T is taken.
/// Under any other rule set, T is C and the factor 10,000, and nothing is
/// read; no rule version defines the record yet.
fn t_and_factor(s: &Once<'_>, cx: &Cx<'_>, g: &B32, wallets: &[[u8; 20]], c: u128) -> Result<(u128, u32), Fail> {
    if !signer::defined(&cx.params.rules) {
        return Ok((c, FULL_FACTOR));
    }
    let n_day = today(s)?;
    // Under a test's injected answers `signer::read` reads P69's stand-in
    // record through `s`, so the read is charged where P69's will be.
    let read = signer::read(s, g, n_day)?;
    Ok((signer::t(s.priced_apart(), cx.tdh, wallets, read.unread_mask, c)?, read.factor))
}

/// Whether phase 3 has taken `g`'s lent-cut entry: PtdhScan's `lentNext`
/// set, and the queue's head naming g. LentCut and the head entry are read
/// only while an entry is taken.
fn lent_cut_taken(s: &Once<'_>, g: &B32) -> Result<bool, Fail> {
    let scan = typed::get_present::<PtdhScan, _>(s, &keys::ptdh_scan(), "PtdhScan, which activation writes")?;
    if scan.lent_next == crate::ptdh::LENT_NEXT_NONE {
        return Ok(false);
    }
    let head = typed::get::<LentCut, _>(s, &keys::lent_cut())?.head;
    Ok(typed::get_present::<LentCutAt, _>(s, &keys::lent_cut_at(head), "the lent-cut entry phase 3 has taken")?.p == *g)
}

/// One scope key of the grant, with what the checks read of it.
struct ScopeKey {
    kind: u8,
    id: B32,
    /// Its flat item, for 0x2801's detail.
    item: u32,
    /// Whether g holds its Out already.
    present: bool,
    out: PtdhOut,
    /// A DECISION key's wave, from its Decision record.
    wave: B32,
    /// A DECISION key's wave's live `Out[WAVE]`, as the cap counted it.
    wave_live: u128,
}

/// PTDH_GRANT (section 10).
pub fn grant(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &po::PtdhGrant) -> Result<(), Fail> {
    let s = &mut Once::new(s, cx);
    let g = cx.header.principal;
    let r = &cx.params.rules;
    let sc = &o.scope;
    // 1. A cut of g's grants under way: the grant scan's reduction, or,
    // where P69's lent-cut queue is defined, g's entry taken by phase 3,
    // whose walk goes down from the grantsOut it started at and would miss
    // a grant appended above its cursor.
    if typed::get::<PtdhReduce, _>(&*s, &keys::ptdh_reduce())?.grantor == g
        || (signer::defined(r) && lent_cut_taken(s, &g)?)
    {
        return Err(rule(codes::PTDH_REDUCTION_UNDER_WAY, 0, 0));
    }
    // 2. A whole day to become ACTIVE, and (owner rule R2) an end within
    // 366 days: no grant without one.
    let n_day = today(s)?;
    s.work_left()?;
    if !crate::ptdh::r2::end_day_ok(o.end_day, n_day, true) {
        return Err(rule(codes::PTDH_END_DAY, 2, 0));
    }
    // 3. What each item names, in flat order. A decision's wave is kept for
    // check 4 and its key.
    let mut decision_waves: Vec<B32> = Vec::with_capacity(sc.decisions.len());
    for (item, which, id) in sc.items() {
        cx.meter.add(price::GRANT_ITEM_COMPUTE)?;
        let ok = match which {
            ScopeList::Categories => records::exists(&*s, &keys::category(id))?,
            ScopeList::RepWaves => records::exists(&*s, &keys::wave(id))?,
            ScopeList::Waves => typed::get::<Wave, _>(&*s, &keys::wave(id))?.status == wave::OPEN,
            ScopeList::Decisions => {
                let d = typed::get::<Decision, _>(&*s, &keys::decision(id))?;
                decision_waves.push(d.wave_id);
                d.config.credit_source == CREDIT_TDH && !matches!(d.status, decision::ENDED | decision::ARCHIVED)
            }
        };
        s.work_left()?;
        if !ok {
            return Err(rule(codes::PTDH_SCOPE_TARGET, 1, item));
        }
    }
    // 4. A decision would count twice under its wave's key.
    if let Some(k) = decision_waves.iter().position(|w| sc.waves.binary_search(w).is_ok()) {
        return Err(rule(codes::PTDH_SCOPE_OVERLAP, 1, sc.decision_item(k)));
    }
    // 5. Each grantee. A SHARED account can neither vote nor rate, so a
    // grant to one would only lock g's TDH.
    for (k, gr) in o.grantees.iter().enumerate() {
        let item = k as u32 + 1;
        cx.meter.add(price::GRANT_GRANTEE_COMPUTE)?;
        match gr.kind {
            holder::PRINCIPAL => {
                if gr.id == g {
                    return Err(rule(codes::PTDH_SELF_GRANT, 3, item));
                }
                let p = typed::get::<Principal, _>(&*s, &keys::principal(&gr.id))?;
                s.work_left()?;
                if p.kind != Principal::PERSON || !p.counts_as_active() {
                    return Err(rule(codes::PTDH_GRANTEE_KIND, 3, item));
                }
            }
            _ => {
                let a = word_address(&gr.id).ok_or(ExecError::Invariant("an ADDRESS grantee step 6 let through"))?;
                let bound_to = typed::get::<AddressBinding, _>(&*s, &keys::address_binding(&a))?.principal_id;
                s.work_left()?;
                if bound_to == g {
                    return Err(rule(codes::PTDH_SELF_GRANT, 3, item));
                }
            }
        }
    }
    // 6. Room: the grants, and the narrow keys g does not hold yet.
    let mut h = typed::get::<PtdhHolder, _>(&*s, &keys::ptdh_holder(holder::PRINCIPAL, &g))?;
    let mut scope_keys: Vec<ScopeKey> = Vec::new();
    let mut decisions_seen = 0;
    for (kind, id) in sc.vote_keys() {
        if kind != key::WAVE && kind != key::DECISION {
            continue;
        }
        let out_key = keys::ptdh_out(&g, kind, &id);
        let present = records::exists(&*s, &out_key)?;
        let out = typed::get::<PtdhOut, _>(&*s, &out_key)?;
        let (item, wave) = match kind {
            key::WAVE => {
                let k = sc.waves.binary_search(&id).map_err(|_| ExecError::Invariant("a WAVE key off the list"))?;
                (sc.wave_item(k), id)
            }
            _ => {
                let k = decisions_seen;
                decisions_seen += 1;
                (sc.decision_item(k), decision_waves[k])
            }
        };
        scope_keys.push(ScopeKey { kind, id, item, present, out, wave, wave_live: 0 });
    }
    s.work_left()?;
    let n = o.grantees.len() as u64;
    let new_keys = scope_keys.iter().filter(|k| !k.present).count() as u64;
    if u64::from(h.grants_out) + n > u64::from(r.max_grants_per_grantor)
        || u64::from(h.narrow_keys) + new_keys > u64::from(r.max_narrow_scopes)
    {
        return Err(rule(codes::PTDH_TOO_MANY, 0, 0));
    }
    // 7. The caps, A the transaction's amounts together, in the order the
    // vectors pin: cap(g)'s records, SignerChange[g] (only for a scope
    // with a decision family), then the budget families' RaterBudget.
    // cap(g)'s wallets are charged at the cap's price, so no later read of
    // them is charged again.
    let fam = sc.families();
    let a = o.total();
    let wallet_count = cap::wallets_read(s.priced_apart(), &g)?;
    cx.meter.add(r.prices().cap_wallet() * wallet_count)?;
    for i in 0..wallet_count {
        s.read_apart(&keys::bound_at(&g, i as u8));
    }
    let wallets = cap::bound_wallets(s.priced_apart(), &g)?;
    let c = cap::cap_wallets(s.priced_apart(), cx.tdh, &wallets)?;
    let (t, factor) = match fam.decisions {
        true => t_and_factor(s, cx, &g, &wallets, c)?,
        false => (c, FULL_FACTOR),
    };
    let budgets = [
        (fam.rep, MATTER_REP, h.out_rep, h.used_rep, codes::PTDH_CAP_REP),
        (fam.nic, MATTER_NIC, h.out_nic, h.used_nic, codes::PTDH_CAP_NIC),
        (fam.wave_rep, MATTER_WAVE_REP, h.out_wave_rep, h.used_wave_rep, codes::PTDH_CAP_WAVE_REP),
    ];
    for (on, matter, out, used, code) in budgets {
        if !on {
            continue;
        }
        let spent = typed::get::<RaterBudget, _>(&*s, &keys::rater_budget(&g, matter))?.spent;
        s.work_left()?;
        // You grant only the REP you have not given yourself: `used` is
        // part of `spent`.
        let given_yourself = u128::from(spent).saturating_sub(u128::from(used));
        if given_yourself + u128::from(out) + a > c {
            return Err(rule(code, 0, 0));
        }
    }
    // The decision side: held counts, so the same TDH can't be granted
    // again before its settle.
    let mut walked: Option<Vec<NarrowKey>> = None;
    if fam.decisions {
        let td = if factor == FULL_FACTOR { t } else { 0 };
        let base = [h.out_u, h.held_u, h.out_a, h.held_a].iter().map(|x| u128::from(*x)).sum::<u128>();
        let wide = sc.flags & (scope::UNLIMITED | scope::DECISIONS) != 0;
        if wide || !sc.waves.is_empty() {
            cx.meter.add(price::WALK_ENTRY_COMPUTE * u64::from(h.narrow_keys))?;
            walked = Some(narrow::walk(&*s, &g, h.narrow_keys)?);
            s.work_left()?;
        }
        let keys_now = walked.as_deref().unwrap_or(&[]);
        if wide {
            if base + narrow::largest_total(keys_now, true) + a > td {
                return Err(rule(codes::PTDH_CAP, 1, 0));
            }
        } else {
            for k in &mut scope_keys {
                let with_grant = u128::from(k.out.amount) + u128::from(k.out.held) + a;
                let contest = match k.kind {
                    // A wave's grants count in every decision of it, beside
                    // the largest DECISION key g holds there. No DECISION key
                    // of a listed wave is in the scope (check 4).
                    key::WAVE => with_grant + narrow::largest_decision_in(keys_now, &k.id, true),
                    // A decision's, beside its wave's key, whose amount the
                    // scope does not raise (check 4). A walk has read every
                    // Out g holds, the wave's among it if g holds one, dead
                    // or not; without one, the wave's Out is read here, and
                    // charged once however many decisions of it the scope
                    // lists.
                    _ => {
                        let (counted, live) = match walked.as_deref() {
                            Some(all) => all
                                .iter()
                                .find(|n| n.kind == key::WAVE && n.id == k.wave)
                                .map_or((0, 0), |n| (n.amount(true), n.amount(false))),
                            None => {
                                let wo = typed::get::<PtdhOut, _>(&*s, &keys::ptdh_out(&g, key::WAVE, &k.wave))?;
                                s.work_left()?;
                                (u128::from(wo.amount) + u128::from(wo.held), u128::from(wo.amount))
                            }
                        };
                        k.wave_live = live;
                        with_grant + counted
                    }
                };
                if base + contest > td {
                    return Err(rule(codes::PTDH_CAP, 1, k.item));
                }
            }
        }
    }

    // The effects. D is the same for every grant of the transaction, from
    // VoteScan, and only for a grant that takes a SETTLE entry.
    let d = match fam.decisions {
        true => book::settle_day(&*s, today(s)?)?,
        false => 0,
    };
    let entries = u64::from(fam.decisions) + u64::from(o.end_day != 0);
    let shape = GrantShape::of(o);
    let scope_id = sc.scope_id();
    let first = h.grants_out;
    for (i, gr) in o.grantees.iter().enumerate() {
        s.work_left()?;
        let id = ids::object_id(cx.tx_id, i as u32, ids::kind::PTDH_GRANT);
        let gk = keys::ptdh_grant(&id);
        if records::exists(&*s, &gk)? {
            return Err(ExecError::Invariant("a grant id taken").into());
        }
        let place = first + i as u32;
        let g_rec = PtdhGrant {
            grantor: g,
            grantee_kind: gr.kind,
            grantee: gr.id,
            scope_id,
            amount: o.amount(i),
            end_day: o.end_day,
            status: if fam.decisions { status::PENDING } else { status::ACTIVE },
            settle_day: d,
            list_index: place,
            ..PtdhGrant::default()
        };
        typed::put(s, &gk, &g_rec)?;
        typed::put(s, &keys::ptdh_grant_at(&g, place), &PtdhGrantAt { grant_id: id })?;
        records::write(s, &keys::ptdh_by_grantee(gr.kind, &gr.id, &id), vec![])?;
        if fam.decisions {
            book::append(s, list::SETTLE, d, &id)?;
        }
        if o.end_day != 0 {
            book::append(s, list::LAPSE, o.end_day, &id)?;
        }
        // The grant's system work, its activation, lapse and release as it
        // has them, paid now with the new state they write.
        let wallet = gr.kind == holder::ADDRESS;
        cx.meter.add(entries * price::GRANT_ENTRY_COMPUTE + shape.prepaid(r.prices(), wallet))?;
        cx.meter.prepay(queued_bytes(&shape, wallet))?;
    }
    // The scope, shared by every grant naming it.
    let sk = keys::ptdh_scope(&scope_id);
    let mut stored = typed::get::<PtdhScope, _>(&*s, &sk)?;
    if stored.refs == 0 {
        stored.scope = sc.clone();
    }
    stored.refs = u32::try_from(u64::from(stored.refs) + n).map_err(|_| rule(codes::ARITHMETIC, 0, 0))?;
    typed::put(s, &sk, &stored)?;
    // The live amounts, at once: the narrow keys, the wide keys and the
    // budget families.
    let grants = u32::try_from(n).map_err(|_| ExecError::Invariant("grantees past u32"))?;
    for k in &mut scope_keys {
        k.out.amount = add_u64(k.out.amount, a)?;
        k.out.grants += grants;
        if !k.present {
            k.out.narrow_index = h.narrow_keys;
            if k.kind == key::DECISION {
                k.out.wave_id = k.wave;
            }
            typed::put(s, &keys::ptdh_narrow_at(&g, h.narrow_keys), &PtdhNarrowAt { kind: k.kind, id: k.id })?;
            h.narrow_keys += 1;
        }
        typed::put(s, &keys::ptdh_out(&g, k.kind, &k.id), &k.out)?;
    }
    if sc.flags & scope::UNLIMITED != 0 {
        h.out_u = add_u64(h.out_u, a)?;
    } else if sc.flags & scope::DECISIONS != 0 {
        h.out_a = add_u64(h.out_a, a)?;
    }
    if fam.rep {
        h.out_rep = add_u64(h.out_rep, a)?;
    }
    if fam.nic {
        h.out_nic = add_u64(h.out_nic, a)?;
    }
    if fam.wave_rep {
        h.out_wave_rep = add_u64(h.out_wave_rep, a)?;
    }
    h.dec_peak = h.dec_peak.max(dec_peak_after(&scope_keys, walked.as_deref())?);
    // A new grantor joins the grant scan's list. The pTDH row's activation
    // wrote PtdhScan, so it is there.
    if h.grants_out == 0 {
        let mut scan = typed::get_present::<PtdhScan, _>(&*s, &keys::ptdh_scan(), "PtdhScan, which activation writes")?;
        h.grantor_at = scan.grantors;
        typed::put(s, &keys::ptdh_grantor_at(scan.grantors), &PtdhGrantorAt { grantor: g })?;
        scan.grantors += 1;
        typed::put(s, &keys::ptdh_scan(), &scan)?;
    }
    h.grants_out += grants;
    crate::ptdh::put_holder(s, holder::PRINCIPAL, &g, &h)?;
    s.work_left()
}

/// P, the largest narrow total over the scope's narrow keys after the
/// grant, live amounts only (section 3): a DECISION key's with its wave's
/// key, a WAVE key's with the largest live DECISION key of its wave. 0 for
/// a scope with no narrow key, which leaves `decPeak` as it was.
/// `keys_after` hold the scope's keys with the grant added; `walked` is the
/// walk the cap made, whose DECISION keys of a listed wave are none of the
/// scope's (check 4).
fn dec_peak_after(keys_after: &[ScopeKey], walked: Option<&[NarrowKey]>) -> Result<u64, Fail> {
    let mut p: u128 = 0;
    for k in keys_after {
        let total = match k.kind {
            key::WAVE => {
                let all = walked.ok_or(ExecError::Invariant("a WAVE key with no walk"))?;
                u128::from(k.out.amount) + narrow::largest_decision_in(all, &k.id, false)
            }
            _ => k.wave_live + u128::from(k.out.amount),
        };
        p = p.max(total);
    }
    u64::try_from(p).map_err(|_| rule(codes::ARITHMETIC, 0, 0))
}

/// Whether the signer may act on grant `gr` as a party (section 10,
/// PTDH_REVOKE's check 2): its grantor's or its grantee identity's signer;
/// a wallet grantee signing as itself with principal zero; or a bound
/// wallet, not a session key, of the identity an ADDRESS grantee is bound
/// to.
fn is_party(s: &Once<'_>, cx: &Cx<'_>, gr: &PtdhGrant) -> Result<bool, Fail> {
    let p = cx.header.principal;
    if p != ZERO32 {
        if gr.grantor == p || (gr.grantee_kind == holder::PRINCIPAL && gr.grantee == p) {
            return Ok(true);
        }
        if gr.grantee_kind == holder::ADDRESS && matches!(cx.signer, Signer::Wallet { .. }) {
            let a = word_address(&gr.grantee).ok_or(ExecError::Invariant("an ADDRESS grantee that is no address"))?;
            return Ok(typed::get::<AddressBinding, _>(s, &keys::address_binding(&a))?.principal_id == p);
        }
        return Ok(false);
    }
    Ok(match cx.signer {
        Signer::PreIdentity { address } => gr.grantee_kind == holder::ADDRESS && gr.grantee == address_word(address),
        _ => false,
    })
}

/// A grant that must be there: its record, or 0x2802 naming `item` of
/// field 1 (0 for PTDH_END_SET's one id).
fn the_grant(s: &Once<'_>, id: &B32, item: u32) -> Result<PtdhGrant, Fail> {
    let k = keys::ptdh_grant(id);
    if !records::exists(s, &k)? {
        return Err(rule(codes::PTDH_GRANT_ABSENT, 1, item));
    }
    Ok(typed::get::<PtdhGrant, _>(s, &k)?)
}

/// PTDH_REVOKE (section 10): every id's checks in order, then each grant's
/// effects, as the reference has them.
pub fn revoke(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &po::PtdhRevoke) -> Result<(), Fail> {
    let s = &mut Once::new(s, cx);
    for (k, id) in o.grant_ids.iter().enumerate() {
        let item = k as u32 + 1;
        let gr = the_grant(s, id, item)?;
        let party = is_party(s, cx, &gr)?;
        s.work_left()?;
        if !party {
            return Err(rule(codes::PTDH_NOT_PARTY, 1, item));
        }
        if gr.status == status::ENDED {
            return Err(rule(codes::PTDH_NOT_LIVE, 1, item));
        }
    }
    let p = cx.params.rules.prices();
    for id in &o.grant_ids {
        // The effects every path that ends a grant as a revoke shares
        // (`ptdh::end`, which the unified design's MERGE and CLOSE call too).
        // A grant whose decision side moved to held took a SETTLE entry,
        // raising its settleDay: its release is paid now.
        let r = crate::ptdh::end::end_as_revoke(s, id)?;
        if r.release_queued {
            cx.meter.add(price::release(r.narrow_keys).price(p))?;
        }
        s.work_left()?;
    }
    Ok(())
}

/// PTDH_END_SET (section 10).
pub fn end_set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &po::PtdhEndSet) -> Result<(), Fail> {
    let s = &mut Once::new(s, cx);
    let mut gr = the_grant(s, &o.grant_id, 0)?;
    let party = is_party(s, cx, &gr)?;
    s.work_left()?;
    if !party {
        return Err(rule(codes::PTDH_NOT_PARTY, 1, 0));
    }
    if gr.status == status::ENDED {
        return Err(rule(codes::PTDH_NOT_LIVE, 1, 0));
    }
    // N, for check 4 and check 6.
    let n_day = today(s)?;
    s.work_left()?;
    // A grant whose day has come stays lapsed, even before the grant scan
    // reaches it.
    if gr.end_day != 0 && gr.end_day <= n_day {
        return Err(rule(codes::PTDH_LAPSED, 1, 0));
    }
    // Only the grantor lengthens a grant: a later day, or none for one
    // that had a day.
    let lengthens = gr.end_day != 0 && (o.end_day == 0 || o.end_day > gr.end_day);
    if lengthens && (cx.header.principal == ZERO32 || cx.header.principal != gr.grantor) {
        return Err(rule(codes::PTDH_NOT_PARTY, 1, 0));
    }
    // From N + 1, and under R2 never 0 and at most N + 366.
    if !crate::ptdh::r2::end_day_ok(o.end_day, n_day, false) {
        return Err(rule(codes::PTDH_END_DAY, 2, 0));
    }
    if o.end_day == gr.end_day {
        return Ok(());
    }
    // The system work the change queues, paid now (section 12): a new
    // day's lapse, a decision grant's release after it with the SETTLE
    // entry and count that lapse can write, and the old day's entry, which
    // the grant scan skips. PTDH_END_SET reads no scope (section 10's
    // reads), so the units are priced at a scope's most narrow keys, as
    // admission prices them. A grant has a decision family exactly when it
    // was given a settle day: D is M or M + 1 and at least 1, and a grant
    // with none keeps 0.
    let (k, wallet) = (price::SCOPE_ITEMS_CEILING, gr.grantee_kind == holder::ADDRESS);
    let p = cx.params.rules.prices();
    let mut queued = 0;
    if o.end_day != 0 {
        queued += price::end(k, wallet).price(p);
        if gr.settle_day != 0 {
            queued += price::release(k).price(p);
            cx.meter.prepay(price::LIST_BYTES + price::LIST_COUNT_BYTES)?;
        }
    }
    if gr.end_day != 0 {
        queued += price::skip().price(p);
    }
    cx.meter.add(queued)?;
    gr.end_day = o.end_day;
    typed::put(s, &keys::ptdh_grant(&o.grant_id), &gr)?;
    if o.end_day != 0 {
        book::append(s, list::LAPSE, o.end_day, &o.grant_id)?;
    }
    s.work_left()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::numbers;
    use crate::params::Params;
    use crate::ptdh::once;
    use crate::tdh::{HeldLists, TdhLeaf};
    use crate::typed::{AddressBinding, Category, PtdhList, PtdhListCount, TdhDay, VoteScan};
    use chain_state::{Overlay, State, StateView};
    use chain_tx::header::TxHeader;
    use chain_tx::ptdh_ops::{GrantScope, PtdhGrantee};
    use chain_tx::rules::Rules;
    use chain_tx::wave_ops::DecisionConfig;

    /// The photo contest's wave, its two decisions, the Memes wave and its
    /// decision, a CLOSED wave and an ENDED decision.
    const W: B32 = [0x31; 32];
    const D1: B32 = [0x41; 32];
    const D2: B32 = [0x42; 32];
    const MEMES: B32 = [0x32; 32];
    const DM: B32 = [0x43; 32];
    const CLOSED: B32 = [0x33; 32];
    const DEAD: B32 = [0x44; 32];
    const CAT: B32 = [0xca; 32];
    /// Meta.tdhCycleCurrent.
    const N: u32 = 9;
    /// A wallet bound to P beside ADDR, and an unbound one.
    const P_WALLET: [u8; 20] = [0xa2; 20];
    const LOOSE: [u8; 20] = [0xee; 20];

    fn q(i: u32) -> B32 {
        let mut b = [0xbb; 32];
        b[28..].copy_from_slice(&i.to_be_bytes());
        b
    }

    fn params() -> Params {
        Params::new(Rules::ptdh_preview([0; 32]))
    }

    /// P holds `tdh` through ADDR on day N; the waves, decisions and a
    /// category exist; 120 ACTIVE identities can receive; the grant scan
    /// and the vote scan are at their activation's values, so D is N.
    fn world(tdh: u64) -> (State, HeldLists) {
        let mut s = state();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: N }).unwrap();
        numbers::assign(&mut s, numbers::kind::BOUND_ADDRESS, &P, &address_word(&ADDR), 1).unwrap();
        let mut lists = HeldLists::new();
        let leaf = TdhLeaf { wallet: ADDR, cid: [0xc1; 32], identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 };
        let (wallet_root, changes_root) = lists.insert(N, vec![leaf], vec![]).unwrap();
        typed::put(
            &mut s,
            &keys::tdh_day(N),
            &TdhDay { wallet_root, wallet_count: 1, changes_root, ..TdhDay::default() },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::address_binding(&P_WALLET),
            &AddressBinding { principal_id: P, index: 1, ..Default::default() },
        )
        .unwrap();
        for (id, status) in [(W, wave::OPEN), (MEMES, wave::OPEN), (CLOSED, wave::CLOSED)] {
            typed::put(&mut s, &keys::wave(&id), &Wave { version: 1, wave_type: 1, status, ..Wave::default() })
                .unwrap();
        }
        let config = DecisionConfig { kind: 1, credit_source: 1, ..DecisionConfig::default() };
        for (id, w, status) in [(D1, W, 2), (D2, W, 2), (DM, MEMES, 2), (DEAD, W, decision::ENDED)] {
            let d = Decision { wave_id: w, config_version: 1, status, config: config.clone(), ..Decision::default() };
            typed::put(&mut s, &keys::decision(&id), &d).unwrap();
        }
        typed::put(&mut s, &keys::category(&CAT), &Category { name: "Art".into(), created_height: 1 }).unwrap();
        for i in 1..=120 {
            typed::put(&mut s, &keys::principal(&q(i)), &Principal { kind: 1, status: 1, ..Principal::default() })
                .unwrap();
        }
        let scan = PtdhScan {
            finished_day: N,
            lapse_day: N,
            settle_cursor: N,
            lent_next: crate::ptdh::LENT_NEXT_NONE,
            group_tail: crate::ptdh::GROUP_TAIL_NONE,
            ..PtdhScan::default()
        };
        typed::put(&mut s, &keys::ptdh_scan(), &scan).unwrap();
        typed::put(&mut s, &keys::vote_scan(), &VoteScan { finished_day: N - 1, ..VoteScan::default() }).unwrap();
        (s, lists)
    }

    fn scope(flags: u8, categories: &[B32], rep_waves: &[B32], waves: &[B32], decisions: &[B32]) -> GrantScope {
        GrantScope {
            flags,
            categories: categories.to_vec(),
            rep_waves: rep_waves.to_vec(),
            waves: waves.to_vec(),
            decisions: decisions.to_vec(),
        }
    }

    fn to(ids: &[u32]) -> Vec<PtdhGrantee> {
        ids.iter().map(|i| PtdhGrantee { kind: holder::PRINCIPAL, id: q(*i) }).collect()
    }

    /// A grant's end day under owner rule R2: within N + 2 to N + 366.
    const END: u32 = N + 30;

    /// A grant's body, with the end day rule R2 requires of every grant.
    fn body(sc: GrantScope, grantees: Vec<PtdhGrantee>, amounts: Vec<u64>) -> po::PtdhGrant {
        po::PtdhGrant { scope: sc, end_day: END, grantees, amounts }
    }

    fn run_as(
        s: &mut dyn StateWrite,
        lists: &HeldLists,
        h: &TxHeader,
        signer: &Signer,
        f: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
    ) -> Result<(), Fail> {
        let p = params();
        let c = Cx { tdh: lists, ..cx(h, signer, &p) };
        f(s, &c)
    }

    static NEXT_TX: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

    /// A transaction id no other test transaction has, so its grant ids are
    /// new.
    fn fresh_tx() -> B32 {
        let n = NEXT_TX.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut b = [0x7e; 32];
        b[28..].copy_from_slice(&n.to_be_bytes());
        b
    }

    fn give_at(s: &mut dyn StateWrite, lists: &HeldLists, tx: &B32, o: &po::PtdhGrant) -> Result<(), Fail> {
        let (p, h, w) = (params(), wallet_header(), wallet());
        let c = Cx { tdh: lists, tx_id: tx, ..cx(&h, &w, &p) };
        grant(s, &c, o)
    }

    fn give(s: &mut dyn StateWrite, lists: &HeldLists, o: &po::PtdhGrant) -> Result<(), Fail> {
        give_at(s, lists, &fresh_tx(), o)
    }

    fn holder_of(v: &dyn StateView, g: &B32) -> PtdhHolder {
        typed::get::<PtdhHolder, _>(v, &keys::ptdh_holder(holder::PRINCIPAL, g)).unwrap()
    }

    fn out_of(v: &dyn StateView, kind: u8, id: &B32) -> PtdhOut {
        typed::get::<PtdhOut, _>(v, &keys::ptdh_out(&P, kind, id)).unwrap()
    }

    fn grant_id(i: u32) -> B32 {
        ids::object_id(&TX_ID, i, ids::kind::PTDH_GRANT)
    }

    fn err(code: u16, field: u32, item: u32) -> Result<(), Fail> {
        Err(rule(code, field, item))
    }

    /// The price of reads as `Once` charged them: a present record at the
    /// read price, an absent one at the absent price.
    fn read_ru(reads: &[(Vec<u8>, bool)]) -> u64 {
        let p = params();
        reads.iter().map(|(_, present)| if *present { p.prices().read() } else { p.prices().absent() }).sum()
    }

    /// The owner's case (P65 section 5): 100 photographers at 10,000 each
    /// on a contest's wave, in as few transactions as `maxGranteesPerTx`
    /// allows, before the day's vote scan, from a grantor of 1,000,000; its
    /// Memes weight untouched.
    #[test]
    fn the_photographers() {
        let (s, lists) = world(1_000_000);
        let mut o = Overlay::new(&s);
        let sc = scope(0, &[], &[], &[W], &[]);
        let per_tx = usize::from(params().max_grantees_per_tx);
        let photographers: Vec<u32> = (1..=100).collect();
        let mut txs = Vec::new();
        let p = params();
        let rpb = u64::from(p.rules.state_ru_per_byte);
        for chunk in photographers.chunks(per_tx) {
            let tx = fresh_tx();
            let b = body(sc.clone(), to(chunk), vec![10_000]);
            // Metered as a block meters it, the grant stays within what
            // admission counted for its shape (P65 12): opWork from its
            // start, and the state it writes and prepays.
            let m = crate::meter::Meter::unlimited();
            let mut inner = Overlay::new(&o);
            let (h, w) = (wallet_header(), wallet());
            let c = Cx { tdh: &lists, tx_id: &tx, meter: &m, ..cx(&h, &w, &p) };
            grant(&mut crate::meter::Metered::new(&mut inner, &o, &m), &c, &b).unwrap();
            let diff = inner.into_diff();
            o.absorb(diff);
            let start = chain_tx::work::ptdh_op_work(chain_tx::ops::code::PTDH_GRANT, p.prices()).unwrap();
            let (adm_work, adm_bytes) = GrantShape::of(&b).admission(p.prices(), rpb);
            let used = start + m.op_work() + rpb * m.handler_bytes();
            assert!(used <= adm_work + rpb * adm_bytes, "{} grantees", chunk.len());
            txs.push(tx);
        }
        let id_of = |i: u32| ids::object_id(&txs[i as usize / per_tx], i % per_tx as u32, ids::kind::PTDH_GRANT);
        // What they write, in all: 1 scope and 100 grants, 100 PtdhGrantAt
        // and 100 PtdhByGrantee entries, 100 SETTLE entries of one day D
        // and its count, 1 PtdhOut and 1 PtdhNarrowAt, g's PtdhHolder, its
        // PtdhGrantorAt entry and PtdhScan's `grantors`.
        let stored = typed::get::<PtdhScope, _>(&o, &keys::ptdh_scope(&sc.scope_id())).unwrap();
        assert_eq!((stored.refs, stored.scope), (100, sc.clone()));
        for i in 0..100u32 {
            let id = id_of(i);
            let g = typed::get::<PtdhGrant, _>(&o, &keys::ptdh_grant(&id)).unwrap();
            assert_eq!(
                g,
                PtdhGrant {
                    grantor: P,
                    grantee_kind: holder::PRINCIPAL,
                    grantee: q(i + 1),
                    scope_id: sc.scope_id(),
                    amount: 10_000,
                    status: status::PENDING,
                    end_day: END,
                    settle_day: N,
                    list_index: i,
                    ..PtdhGrant::default()
                }
            );
            assert_eq!(typed::get::<PtdhGrantAt, _>(&o, &keys::ptdh_grant_at(&P, i)).unwrap().grant_id, id);
            assert!(records::exists(&o, &keys::ptdh_by_grantee(holder::PRINCIPAL, &q(i + 1), &id)).unwrap());
            // No `in` until the settle.
            assert!(!records::exists(&o, &keys::ptdh_holder(holder::PRINCIPAL, &q(i + 1))).unwrap());
        }
        let settles = typed::get::<PtdhListCount, _>(&o, &keys::ptdh_list_count(list::SETTLE, N)).unwrap();
        assert_eq!(settles.count, 100);
        for i in [0, 1, 99] {
            let entry = typed::get::<PtdhList, _>(&o, &keys::ptdh_list(list::SETTLE, N, i)).unwrap();
            assert_eq!(entry.grant_id, id_of(i), "the entries follow the grantee lists' order");
        }
        assert_eq!(typed::get::<PtdhListCount, _>(&o, &keys::ptdh_list_count(list::LAPSE, END)).unwrap().count, 100);
        assert_eq!(
            out_of(&o, key::WAVE, &W),
            PtdhOut { amount: 1_000_000, grants: 100, narrow_index: 0, ..PtdhOut::default() }
        );
        assert_eq!(
            typed::get::<PtdhNarrowAt, _>(&o, &keys::ptdh_narrow_at(&P, 0)).unwrap(),
            PtdhNarrowAt { kind: key::WAVE, id: W }
        );
        let h = holder_of(&o, &P);
        assert_eq!(
            h,
            PtdhHolder { grants_out: 100, narrow_keys: 1, dec_peak: 1_000_000, grantor_at: 0, ..PtdhHolder::default() }
        );
        assert_eq!(typed::get::<PtdhGrantorAt, _>(&o, &keys::ptdh_grantor_at(0)).unwrap().grantor, P);
        assert_eq!(typed::get::<PtdhScan, _>(&o, &keys::ptdh_scan()).unwrap().grantors, 1);
        // The WAVE cap is full: one more unit for the contest fails, naming
        // its key's item.
        let more = body(scope(0, &[], &[], &[W], &[]), to(&[101]), vec![1]);
        assert_eq!(give(&mut o, &lists, &more), err(codes::PTDH_CAP, 1, 1));
        let more_d = body(scope(0, &[], &[], &[], &[D1]), to(&[101]), vec![1]);
        assert_eq!(give(&mut o, &lists, &more_d), err(codes::PTDH_CAP, 1, 1));
        let all = body(scope(scope::DECISIONS, &[], &[], &[], &[]), to(&[101]), vec![1]);
        assert_eq!(give(&mut o, &lists, &all), err(codes::PTDH_CAP, 1, 0));
        // The Memes decision is another contest: the whole TDH again.
        give(&mut o, &lists, &body(scope(0, &[], &[], &[], &[DM]), to(&[101]), vec![1_000_000])).unwrap();
        assert_eq!(out_of(&o, key::DECISION, &DM).amount, 1_000_000);
        assert_eq!(out_of(&o, key::DECISION, &DM).wave_id, MEMES);
        // And REP is a family of its own.
        let tx = fresh_tx();
        give_at(&mut o, &lists, &tx, &body(scope(scope::REP, &[], &[], &[], &[]), to(&[102]), vec![1_000_000]))
            .unwrap();
        let rep =
            typed::get::<PtdhGrant, _>(&o, &keys::ptdh_grant(&ids::object_id(&tx, 0, ids::kind::PTDH_GRANT))).unwrap();
        assert_eq!((rep.status, rep.settle_day), (status::ACTIVE, 0), "a ratings-only grant is ACTIVE at once");
        assert_eq!(holder_of(&o, &P).out_rep, 1_000_000);
    }

    /// The owner's case with an amount each, at `maxGranteesPerTx`.
    #[test]
    fn an_amount_each() {
        let (s, lists) = world(1_000_000);
        let mut o = Overlay::new(&s);
        let n = u32::from(params().max_grantees_per_tx);
        let amounts: Vec<u64> = (1..=u64::from(n)).map(|i| i * 100).collect();
        let who: Vec<u32> = (1..=n).collect();
        give_at(&mut o, &lists, &TX_ID, &body(scope(0, &[], &[], &[W], &[]), to(&who), amounts.clone())).unwrap();
        for i in 0..n {
            let g = typed::get::<PtdhGrant, _>(&o, &keys::ptdh_grant(&grant_id(i))).unwrap();
            assert_eq!(g.amount, amounts[i as usize]);
        }
        assert_eq!(out_of(&o, key::WAVE, &W).amount, amounts.iter().sum::<u64>());
    }

    /// Checks 1 to 6 in P65's order, each code with its detail (the
    /// `ptdhCodes` list for PTDH_GRANT).
    #[test]
    fn the_grant_checks_in_order() {
        let (s, lists) = world(1_000);
        let ok = body(scope(scope::NIC, &[], &[], &[], &[]), to(&[1]), vec![10]);
        let try_grant = |o: &po::PtdhGrant, f: &dyn Fn(&mut dyn StateWrite)| {
            let mut ov = Overlay::new(&s);
            f(&mut ov);
            give(&mut ov, &lists, o)
        };
        let none = |_: &mut dyn StateWrite| {};
        assert_eq!(try_grant(&ok, &none), Ok(()));
        // 1. A cut of g's grants under way; another grantor's is no bar.
        let cutting = |ov: &mut dyn StateWrite| {
            typed::put(ov, &keys::ptdh_reduce(), &PtdhReduce { grantor: P, day: N, ..PtdhReduce::default() }).unwrap()
        };
        assert_eq!(try_grant(&ok, &cutting), err(codes::PTDH_REDUCTION_UNDER_WAY, 0, 0));
        let other = |ov: &mut dyn StateWrite| {
            typed::put(ov, &keys::ptdh_reduce(), &PtdhReduce { grantor: q(7), day: N, ..PtdhReduce::default() })
                .unwrap()
        };
        assert_eq!(try_grant(&ok, &other), Ok(()));
        // 2. The end day: from N + 2 to N + 366, never 0 (owner rule R2).
        for (end, want) in [
            (0, err(codes::PTDH_END_DAY, 2, 0)),
            (N + 2, Ok(())),
            (N + 366, Ok(())),
            (N + 367, err(codes::PTDH_END_DAY, 2, 0)),
            (N + 1, err(codes::PTDH_END_DAY, 2, 0)),
            (N, err(codes::PTDH_END_DAY, 2, 0)),
            (1, err(codes::PTDH_END_DAY, 2, 0)),
        ] {
            assert_eq!(try_grant(&po::PtdhGrant { end_day: end, ..ok.clone() }, &none), want, "end day {end}");
        }
        // 1 before 2.
        assert_eq!(
            try_grant(&po::PtdhGrant { end_day: 1, ..ok.clone() }, &cutting),
            err(codes::PTDH_REDUCTION_UNDER_WAY, 0, 0)
        );
        // 3. Each item, in flat order.
        let with = |sc: GrantScope| body(sc, to(&[1]), vec![10]);
        let target = |item| err(codes::PTDH_SCOPE_TARGET, 1, item);
        assert_eq!(try_grant(&with(scope(0, &[[0xcb; 32]], &[], &[], &[])), &none), target(1), "no such category");
        assert_eq!(
            try_grant(&with(scope(0, &[CAT], &[[0x39; 32]], &[], &[])), &none),
            target(2),
            "no such wave for wave REP"
        );
        assert_eq!(try_grant(&with(scope(0, &[], &[CLOSED], &[], &[])), &none), Ok(()), "a CLOSED wave can be rated");
        assert_eq!(
            try_grant(&with(scope(0, &[], &[], &[CLOSED], &[])), &none),
            target(1),
            "a CLOSED wave takes no votes"
        );
        assert_eq!(try_grant(&with(scope(0, &[], &[], &[[0x39; 32]], &[])), &none), target(1));
        assert_eq!(try_grant(&with(scope(0, &[CAT], &[], &[MEMES], &[DEAD])), &none), target(3), "an ENDED decision");
        assert_eq!(try_grant(&with(scope(0, &[], &[], &[], &[[0x49; 32]])), &none), target(1), "no such decision");
        let archived = |ov: &mut dyn StateWrite| {
            let mut d = typed::get::<Decision, _>(&*ov, &keys::decision(&D2)).unwrap();
            d.status = decision::ARCHIVED;
            typed::put(ov, &keys::decision(&D2), &d).unwrap();
        };
        assert_eq!(try_grant(&with(scope(0, &[], &[], &[], &[D2])), &archived), target(1));
        let source4 = |ov: &mut dyn StateWrite| {
            let mut d = typed::get::<Decision, _>(&*ov, &keys::decision(&D2)).unwrap();
            d.config.credit_source = 4;
            typed::put(ov, &keys::decision(&D2), &d).unwrap();
        };
        assert_eq!(try_grant(&with(scope(0, &[], &[], &[], &[D2])), &source4), target(1), "a REP-credited decision");
        // Source 3 is reserved from rule version 7 (step 6 and the import
        // refuse it), so no decision holds it; one written here is refused
        // as any source but 1 is (P65 section 2).
        let source3 = |ov: &mut dyn StateWrite| {
            let mut d = typed::get::<Decision, _>(&*ov, &keys::decision(&D2)).unwrap();
            d.config.credit_source = 3;
            typed::put(ov, &keys::decision(&D2), &d).unwrap();
        };
        assert_eq!(try_grant(&with(scope(0, &[], &[], &[], &[D2])), &source3), target(1), "a reserved source");
        // 4. A wave and one of its decisions; a wave in both lists is fine.
        assert_eq!(try_grant(&with(scope(0, &[], &[], &[W], &[D1, DM])), &none), err(codes::PTDH_SCOPE_OVERLAP, 1, 2));
        assert_eq!(try_grant(&with(scope(0, &[], &[W], &[W], &[DM])), &none), Ok(()));
        // 3 before 4.
        assert_eq!(try_grant(&with(scope(0, &[], &[], &[W], &[D1, DEAD])), &none), target(3));
        // 5. Each grantee: itself, a wallet of its own, an identity not
        // there or not ACTIVE or HELD.
        let gs = |g: Vec<PtdhGrantee>| body(scope(scope::NIC, &[], &[], &[], &[]), g, vec![10]);
        let p = PtdhGrantee { kind: holder::PRINCIPAL, id: P };
        let own = PtdhGrantee { kind: holder::ADDRESS, id: address_word(&P_WALLET) };
        let loose = PtdhGrantee { kind: holder::ADDRESS, id: address_word(&LOOSE) };
        let nobody = PtdhGrantee { kind: holder::PRINCIPAL, id: q(500) };
        assert_eq!(try_grant(&gs(vec![to(&[1])[0], p]), &none), err(codes::PTDH_SELF_GRANT, 3, 2));
        assert_eq!(try_grant(&gs(vec![own]), &none), err(codes::PTDH_SELF_GRANT, 3, 1));
        assert_eq!(try_grant(&gs(vec![loose, nobody]), &none), err(codes::PTDH_GRANTEE_KIND, 3, 2));
        assert_eq!(try_grant(&gs(vec![loose]), &none), Ok(()), "any wallet, bound or not");
        let held = |ov: &mut dyn StateWrite| {
            typed::put(
                ov,
                &keys::principal(&q(1)),
                &Principal { kind: 1, status: Principal::HELD, ..Principal::default() },
            )
            .unwrap()
        };
        assert_eq!(try_grant(&gs(to(&[1])), &held), Ok(()));
        let merged = |ov: &mut dyn StateWrite| {
            typed::put(
                ov,
                &keys::principal(&q(1)),
                &Principal { kind: 1, status: Principal::MERGED, ..Principal::default() },
            )
            .unwrap()
        };
        assert_eq!(try_grant(&gs(to(&[1])), &merged), err(codes::PTDH_GRANTEE_KIND, 3, 1));
        // A SHARED account (kind 2), ACTIVE or not, is never a grantee.
        let shared = |ov: &mut dyn StateWrite| {
            typed::put(
                ov,
                &keys::principal(&q(1)),
                &Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() },
            )
            .unwrap()
        };
        assert_eq!(try_grant(&gs(to(&[2, 1])), &shared), err(codes::PTDH_GRANTEE_KIND, 3, 2));
        // 6. Room for the grants and the narrow keys.
        let full = |ov: &mut dyn StateWrite| {
            let h = PtdhHolder { grants_out: 4_096, ..PtdhHolder::default() };
            typed::put(ov, &keys::ptdh_holder(holder::PRINCIPAL, &P), &h).unwrap()
        };
        assert_eq!(try_grant(&ok, &full), err(codes::PTDH_TOO_MANY, 0, 0));
        let almost = |ov: &mut dyn StateWrite| {
            let h = PtdhHolder { grants_out: 4_095, ..PtdhHolder::default() };
            typed::put(ov, &keys::ptdh_holder(holder::PRINCIPAL, &P), &h).unwrap()
        };
        assert_eq!(try_grant(&ok, &almost), Ok(()));
        assert_eq!(
            try_grant(&body(scope(scope::NIC, &[], &[], &[], &[]), to(&[1, 2]), vec![1]), &almost),
            err(codes::PTDH_TOO_MANY, 0, 0)
        );
        let narrow_full = |ov: &mut dyn StateWrite| {
            let h = PtdhHolder { narrow_keys: 64, grants_out: 1, ..PtdhHolder::default() };
            typed::put(ov, &keys::ptdh_holder(holder::PRINCIPAL, &P), &h).unwrap()
        };
        assert_eq!(try_grant(&with(scope(0, &[], &[], &[W], &[])), &narrow_full), err(codes::PTDH_TOO_MANY, 0, 0));
        // A scope with no new narrow key passes check 6 at the limit. (The
        // holder here names 64 keys it has no records of, so the scope
        // must also be one no cap walks: NIC.)
        assert_eq!(try_grant(&with(scope(scope::NIC, &[], &[], &[], &[])), &narrow_full), Ok(()), "no narrow key");
    }

    /// Check 7's caps (`ptdhCaps`): REP, NIC and wave REP over C with the
    /// grantor's own ratings; held amounts in the decision cap; the cap's
    /// order and details.
    #[test]
    fn the_caps() {
        let (s, lists) = world(1_000);
        let grant_of = |sc: GrantScope, a: u64| body(sc, to(&[1]), vec![a]);
        let at = |o: &po::PtdhGrant, h: PtdhHolder, spent: [u64; 3]| {
            let mut ov = Overlay::new(&s);
            typed::put(&mut ov, &keys::ptdh_holder(holder::PRINCIPAL, &P), &h).unwrap();
            for (m, x) in [(1u8, spent[0]), (2, spent[1]), (3, spent[2])] {
                typed::put(&mut ov, &keys::rater_budget(&P, m), &RaterBudget { spent: x, count: 1, rater_index: 0 })
                    .unwrap();
            }
            give(&mut ov, &lists, o)
        };
        let h0 = PtdhHolder::default();
        // REP: (spent - used) + outRep + A <= C.
        let rep = grant_of(scope(scope::REP, &[], &[], &[], &[]), 400);
        assert_eq!(at(&rep, h0.clone(), [600, 0, 0]), Ok(()));
        assert_eq!(at(&rep, h0.clone(), [601, 0, 0]), err(codes::PTDH_CAP_REP, 0, 0));
        let used = PtdhHolder { used_rep: 1, ..h0.clone() };
        assert_eq!(at(&rep, used, [601, 0, 0]), Ok(()), "a grantee's ratings are not the grantor's own");
        let out = PtdhHolder { out_rep: 1, ..h0.clone() };
        assert_eq!(at(&rep, out, [600, 0, 0]), err(codes::PTDH_CAP_REP, 0, 0));
        // A category counts in REP too.
        let cat = grant_of(scope(0, &[CAT], &[], &[], &[]), 400);
        assert_eq!(at(&cat, h0.clone(), [601, 0, 0]), err(codes::PTDH_CAP_REP, 0, 0));
        // NIC, and wave REP with matter 3.
        let nic = grant_of(scope(scope::NIC, &[], &[], &[], &[]), 400);
        assert_eq!(at(&nic, h0.clone(), [1_000, 601, 1_000]), err(codes::PTDH_CAP_NIC, 0, 0));
        let wrep = grant_of(scope(scope::WAVE_REP, &[], &[], &[], &[]), 400);
        assert_eq!(at(&wrep, h0.clone(), [1_000, 1_000, 601]), err(codes::PTDH_CAP_WAVE_REP, 0, 0));
        let wrep2 = grant_of(scope(0, &[], &[W], &[], &[]), 400);
        assert_eq!(at(&wrep2, h0.clone(), [0, 0, 600]), Ok(()));
        // UNLIMITED counts everywhere: REP fails first, then NIC, then wave
        // REP, then the decision cap.
        let all = grant_of(scope(scope::UNLIMITED, &[], &[], &[], &[]), 400);
        assert_eq!(at(&all, h0.clone(), [601, 601, 601]), err(codes::PTDH_CAP_REP, 0, 0));
        assert_eq!(at(&all, h0.clone(), [0, 601, 601]), err(codes::PTDH_CAP_NIC, 0, 0));
        assert_eq!(at(&all, h0.clone(), [0, 0, 601]), err(codes::PTDH_CAP_WAVE_REP, 0, 0));
        let busy = PtdhHolder { out_a: 601, ..h0.clone() };
        assert_eq!(at(&all, busy, [0, 0, 0]), err(codes::PTDH_CAP, 1, 0));
        // Held amounts count: a revoked grant's TDH can't be granted again
        // before its settle.
        let dec = grant_of(scope(0, &[], &[], &[], &[D1]), 400);
        for held in [
            PtdhHolder { held_u: 601, ..h0.clone() },
            PtdhHolder { held_a: 601, ..h0.clone() },
            PtdhHolder { out_u: 300, held_a: 301, ..h0.clone() },
        ] {
            assert_eq!(at(&dec, held, [0, 0, 0]), err(codes::PTDH_CAP, 1, 1));
        }
        assert_eq!(at(&dec, PtdhHolder { held_u: 600, ..h0.clone() }, [0, 0, 0]), Ok(()));
    }

    /// The narrow totals in the decision cap (`ptdhCaps`): UNLIMITED and
    /// ALL_DECISIONS read the largest contest, WAVE the wave's key and its
    /// largest DECISION key, DECISION its wave's key and its own, live and
    /// held, dead keys 0; and `decPeak` raised from live amounts.
    #[test]
    fn narrow_totals_and_dec_peak() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        // D1 at 300 and W at 200: contest D1 holds 500, D2 holds 200.
        give(&mut o, &lists, &body(scope(0, &[], &[], &[], &[D1]), to(&[1]), vec![300])).unwrap();
        assert_eq!(holder_of(&o, &P).dec_peak, 300);
        give(&mut o, &lists, &body(scope(0, &[], &[], &[W], &[]), to(&[2]), vec![200])).unwrap();
        assert_eq!(holder_of(&o, &P).dec_peak, 500, "W's key and its largest DECISION key");
        // D2 can take 800 (200 + 800), D1 only 500 (500 + 500).
        let d = |id: B32, a: u64| body(scope(0, &[], &[], &[], &[id]), to(&[3]), vec![a]);
        let mut o2 = Overlay::new(&o);
        assert_eq!(give(&mut o2, &lists, &d(D1, 501)), err(codes::PTDH_CAP, 1, 1));
        assert_eq!(give(&mut o2, &lists, &d(D2, 801)), err(codes::PTDH_CAP, 1, 1));
        give(&mut o2, &lists, &d(D2, 800)).unwrap();
        assert_eq!(holder_of(&o2, &P).dec_peak, 1_000);
        // A wave key sees its largest decision: W takes 500 more at most.
        let w = |a: u64| body(scope(0, &[], &[], &[W], &[]), to(&[4]), vec![a]);
        let mut o3 = Overlay::new(&o);
        assert_eq!(give(&mut o3, &lists, &w(501)), err(codes::PTDH_CAP, 1, 1));
        give(&mut o3, &lists, &w(500)).unwrap();
        // UNLIMITED and ALL_DECISIONS read the busiest contest, 500.
        let wide = |flags: u8, a: u64| body(scope(flags, &[], &[], &[], &[]), to(&[5]), vec![a]);
        let mut o4 = Overlay::new(&o);
        assert_eq!(give(&mut o4, &lists, &wide(scope::DECISIONS, 501)), err(codes::PTDH_CAP, 1, 0));
        give(&mut o4, &lists, &wide(scope::DECISIONS, 500)).unwrap();
        assert_eq!(holder_of(&o4, &P).out_a, 500);
        assert_eq!(holder_of(&o4, &P).dec_peak, 500, "a wide grant leaves decPeak");
        // UNLIMITED reads the same contest, and counts in outU.
        let mut o4 = Overlay::new(&o);
        assert_eq!(give(&mut o4, &lists, &wide(scope::UNLIMITED, 501)), err(codes::PTDH_CAP, 1, 0));
        give(&mut o4, &lists, &wide(scope::UNLIMITED, 500)).unwrap();
        assert_eq!(holder_of(&o4, &P).out_u, 500);
        // Held amounts count in the narrow totals.
        let mut o5 = Overlay::new(&o);
        let mut d1 = out_of(&o5, key::DECISION, &D1);
        d1.held = 100;
        typed::put(&mut o5, &keys::ptdh_out(&P, key::DECISION, &D1), &d1).unwrap();
        assert_eq!(give(&mut o5, &lists, &d(D1, 401)), err(codes::PTDH_CAP, 1, 1));
        assert_eq!(give(&mut o5, &lists, &wide(scope::DECISIONS, 401)), err(codes::PTDH_CAP, 1, 0));
        // A dead key counts 0: D1 ENDED, so the busiest live contest is
        // W's own 200.
        let mut o6 = Overlay::new(&o);
        let mut ended = typed::get::<Decision, _>(&o6, &keys::decision(&D1)).unwrap();
        ended.status = decision::ENDED;
        typed::put(&mut o6, &keys::decision(&D1), &ended).unwrap();
        give(&mut o6, &lists, &wide(scope::DECISIONS, 800)).unwrap();
        // Several keys: each is checked after A is added to every key the
        // scope lists; the first that fails names its item.
        let two = body(scope(0, &[], &[], &[MEMES], &[D2]), to(&[6]), vec![600]);
        let mut o7 = Overlay::new(&o);
        assert_eq!(give(&mut o7, &lists, &two), Ok(()), "MEMES 600, D2 200 + 600");
        let two = body(scope(0, &[], &[], &[MEMES], &[D1]), to(&[6]), vec![600]);
        assert_eq!(give(&mut Overlay::new(&o), &lists, &two), err(codes::PTDH_CAP, 1, 2), "D1's 500 + 600");
    }

    fn revoke_as(
        s: &mut dyn StateWrite,
        lists: &HeldLists,
        h: &TxHeader,
        signer: &Signer,
        ids: &[B32],
    ) -> Result<(), Fail> {
        let o = po::PtdhRevoke { grant_ids: ids.to_vec() };
        run_as(s, lists, h, signer, |s, c| revoke(s, c, &o))
    }

    fn end_as(
        s: &mut dyn StateWrite,
        lists: &HeldLists,
        h: &TxHeader,
        signer: &Signer,
        id: B32,
        end_day: u32,
    ) -> Result<(), Fail> {
        let o = po::PtdhEndSet { grant_id: id, end_day };
        run_as(s, lists, h, signer, |s, c| end_set(s, c, &o))
    }

    /// The grantee identity's own wallet, a wallet grantee as itself with
    /// principal zero, and the identity a wallet grantee is bound to.
    fn grantee_header(p: B32, wallet: [u8; 20]) -> (TxHeader, Signer) {
        let h = TxHeader { principal: p, key_type: 1, key_id: address_word(&wallet), ..TxHeader::default() };
        let signer =
            if p == ZERO32 { Signer::PreIdentity { address: wallet } } else { Signer::Wallet { address: wallet } };
        (h, signer)
    }

    /// PTDH_REVOKE's checks (`ptdhCodes`, `ptdhSigners`): each id in order,
    /// absent, not a party, ENDED, with field 1 and the item; who may
    /// revoke.
    #[test]
    fn revoke_checks_and_parties() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        // Grant 0 to identity q(1); grant 1 to a loose wallet; grant 2 to
        // a wallet bound to q(2).
        let bound = [0xd2; 20];
        typed::put(
            &mut o,
            &keys::address_binding(&bound),
            &AddressBinding { principal_id: q(2), ..Default::default() },
        )
        .unwrap();
        let gs = vec![
            PtdhGrantee { kind: holder::PRINCIPAL, id: q(1) },
            PtdhGrantee { kind: holder::ADDRESS, id: address_word(&LOOSE) },
            PtdhGrantee { kind: holder::ADDRESS, id: address_word(&bound) },
        ];
        give_at(&mut o, &lists, &TX_ID, &body(scope(scope::NIC, &[], &[], &[], &[]), gs, vec![10])).unwrap();
        let (g0, g1, g2) = (grant_id(0), grant_id(1), grant_id(2));
        // Absent: the item of the id.
        let missing = [0x01; 32];
        assert_eq!(
            revoke_as(&mut Overlay::new(&o), &lists, &wallet_header(), &wallet(), &[missing]),
            err(codes::PTDH_GRANT_ABSENT, 1, 1)
        );
        // Who may revoke which.
        let cases: [(TxHeader, Signer, B32, bool); 8] = {
            let (h_q1, s_q1) = grantee_header(q(1), [0xd1; 20]);
            let (h_loose, s_loose) = grantee_header(ZERO32, LOOSE);
            let (h_q2, s_q2) = grantee_header(q(2), [0xd3; 20]);
            let (h_bound0, s_bound0) = grantee_header(ZERO32, bound);
            [
                (wallet_header(), wallet(), g0, true),
                (h_q1.clone(), s_q1.clone(), g0, true),
                (h_q1, s_q1, g1, false),
                (h_loose.clone(), s_loose.clone(), g1, true),
                (h_loose, s_loose, g0, false),
                (h_q2.clone(), s_q2.clone(), g2, true),
                (h_q2, session(live_grant()), g2, false),
                (h_bound0, s_bound0, g2, true),
            ]
        };
        for (i, (h, signer, id, ok)) in cases.into_iter().enumerate() {
            let got = revoke_as(&mut Overlay::new(&o), &lists, &h, &signer, &[id]);
            let want = if ok { Ok(()) } else { err(codes::PTDH_NOT_PARTY, 1, 1) };
            assert_eq!(got, want, "case {i}");
        }
        // Each id in order: the second's fault names item 2.
        let (h_q1, s_q1) = grantee_header(q(1), [0xd1; 20]);
        let pair = if g0 < g1 { [g0, g1] } else { [g1, g0] };
        let want_item = if g0 < g1 { 2 } else { 1 };
        assert_eq!(
            revoke_as(&mut Overlay::new(&o), &lists, &h_q1, &s_q1, &pair),
            err(codes::PTDH_NOT_PARTY, 1, want_item)
        );
        // A ratings-only grant leaves state at once.
        let mut o2 = Overlay::new(&o);
        revoke_as(&mut o2, &lists, &wallet_header(), &wallet(), &[g0]).unwrap();
        assert!(!records::exists(&o2, &keys::ptdh_grant(&g0)).unwrap());
        assert_eq!(revoke_as(&mut o2, &lists, &wallet_header(), &wallet(), &[g0]), err(codes::PTDH_GRANT_ABSENT, 1, 1));
    }

    /// PTDH_END_SET (`ptdhTiming`): earlier and later by the grantor, never 0;
    /// a grantee shortening, and failing to lengthen (0x2808); a grant
    /// whose day has come (0x2805); the day's own rule (0x280C).
    #[test]
    fn end_set_moves_the_day() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        let b = po::PtdhGrant { end_day: N + 5, ..body(scope(scope::NIC, &[], &[], &[], &[]), to(&[1]), vec![10]) };
        give_at(&mut o, &lists, &TX_ID, &b).unwrap();
        let g0 = grant_id(0);
        let day_of = |v: &dyn StateView| typed::get::<PtdhGrant, _>(v, &keys::ptdh_grant(&g0)).unwrap().end_day;
        let lapses = |v: &dyn StateView, day: u32| {
            typed::get::<PtdhListCount, _>(v, &keys::ptdh_list_count(list::LAPSE, day)).unwrap().count
        };
        assert_eq!(lapses(&o, N + 5), 1);
        let (h_q1, s_q1) = grantee_header(q(1), [0xd1; 20]);
        let (hg, sg) = (wallet_header(), wallet());
        // The grantor: later, earlier, never to 0.
        let mut a = Overlay::new(&o);
        end_as(&mut a, &lists, &hg, &sg, g0, N + 9).unwrap();
        assert_eq!(
            (day_of(&a), lapses(&a, N + 9), lapses(&a, N + 5)),
            (N + 9, 1, 1),
            "the old entry is skipped where it lies"
        );
        end_as(&mut a, &lists, &hg, &sg, g0, N + 1).unwrap();
        assert_eq!(day_of(&a), N + 1);
        assert_eq!(end_as(&mut a, &lists, &hg, &sg, g0, 0), err(codes::PTDH_END_DAY, 2, 0));
        assert_eq!(day_of(&a), N + 1);
        // The same day writes nothing.
        let mut same = Overlay::new(&o);
        end_as(&mut same, &lists, &hg, &sg, g0, N + 5).unwrap();
        assert_eq!(lapses(&same, N + 5), 1);
        // The grantee shortens, never lengthens.
        let mut q1 = Overlay::new(&o);
        end_as(&mut q1, &lists, &h_q1, &s_q1, g0, N + 3).unwrap();
        assert_eq!(end_as(&mut q1, &lists, &h_q1, &s_q1, g0, N + 4), err(codes::PTDH_NOT_PARTY, 1, 0));
        assert_eq!(end_as(&mut q1, &lists, &h_q1, &s_q1, g0, 0), err(codes::PTDH_NOT_PARTY, 1, 0));
        // A day before N + 1.
        assert_eq!(end_as(&mut Overlay::new(&o), &lists, &hg, &sg, g0, N), err(codes::PTDH_END_DAY, 2, 0));
        end_as(&mut Overlay::new(&o), &lists, &hg, &sg, g0, N + 1).unwrap();
        // Not a party, absent.
        let (h_q2, s_q2) = grantee_header(q(2), [0xd3; 20]);
        assert_eq!(end_as(&mut Overlay::new(&o), &lists, &h_q2, &s_q2, g0, N + 3), err(codes::PTDH_NOT_PARTY, 1, 0));
        assert_eq!(end_as(&mut Overlay::new(&o), &lists, &hg, &sg, [3; 32], 0), err(codes::PTDH_GRANT_ABSENT, 1, 0));
        // Its day has come, before the grant scan reaches it: it stays
        // lapsed.
        let mut late = Overlay::new(&o);
        typed::put(&mut late, &keys::meta(), &Meta { tdh_cycle_current: N + 5 }).unwrap();
        assert_eq!(end_as(&mut late, &lists, &hg, &sg, g0, 0), err(codes::PTDH_LAPSED, 1, 0));
    }

    /// A grant made once the day's vote scan has started settles a day
    /// later (section 3's D): D = N + 1, its SETTLE entry on that day.
    #[test]
    fn a_grant_after_the_vote_scan_settles_a_day_later() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        typed::put(&mut o, &keys::vote_scan(), &VoteScan { finished_day: N, ..VoteScan::default() }).unwrap();
        give_at(&mut o, &lists, &TX_ID, &body(scope(0, &[], &[], &[W], &[]), to(&[1]), vec![10])).unwrap();
        let g = typed::get::<PtdhGrant, _>(&o, &keys::ptdh_grant(&grant_id(0))).unwrap();
        assert_eq!(g.settle_day, N + 1);
        let count = |day| typed::get::<PtdhListCount, _>(&o, &keys::ptdh_list_count(list::SETTLE, day)).unwrap().count;
        assert_eq!((count(N), count(N + 1)), (0, 1));
        // A scan of day N under way counts as started too.
        let mut o = Overlay::new(&s);
        let running = VoteScan { scan_day: N, scanning: 1, finished_day: N - 1, ..VoteScan::default() };
        typed::put(&mut o, &keys::vote_scan(), &running).unwrap();
        give_at(&mut o, &lists, &TX_ID, &body(scope(0, &[], &[], &[W], &[]), to(&[1]), vec![10])).unwrap();
        assert_eq!(typed::get::<PtdhGrant, _>(&o, &keys::ptdh_grant(&grant_id(0))).unwrap().settle_day, N + 1);
    }

    /// A CLOSED wave's key is dead and counts 0 in the walk (section 3):
    /// an ALL_DECISIONS grant then has the whole of T.
    #[test]
    fn a_dead_wave_key_counts_nothing() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        // g holds 900 on CLOSED's key, written before the wave closed.
        typed::put(&mut o, &keys::ptdh_narrow_at(&P, 0), &PtdhNarrowAt { kind: key::WAVE, id: CLOSED }).unwrap();
        typed::put(
            &mut o,
            &keys::ptdh_out(&P, key::WAVE, &CLOSED),
            &PtdhOut { amount: 900, grants: 1, ..PtdhOut::default() },
        )
        .unwrap();
        let h = PtdhHolder { narrow_keys: 1, grants_out: 1, ..PtdhHolder::default() };
        typed::put(&mut o, &keys::ptdh_holder(holder::PRINCIPAL, &P), &h).unwrap();
        let all = body(scope(scope::DECISIONS, &[], &[], &[], &[]), to(&[1]), vec![1_000]);
        give(&mut Overlay::new(&o), &lists, &all).unwrap();
        // Open again, it counts: 900 + 101 is past T.
        let mut open = typed::get::<Wave, _>(&o, &keys::wave(&CLOSED)).unwrap();
        open.status = wave::OPEN;
        typed::put(&mut o, &keys::wave(&CLOSED), &open).unwrap();
        let more = body(scope(scope::DECISIONS, &[], &[], &[], &[]), to(&[1]), vec![101]);
        assert_eq!(give(&mut Overlay::new(&o), &lists, &more), err(codes::PTDH_CAP, 1, 0));
    }

    /// A revoke's effects, through the scan lane's `book::end` (P65 10): a
    /// PENDING decision grant leaves state at once; an ACTIVE one becomes
    /// ENDED with its amount held, settled after the vote scan; a grant
    /// whose decision side a lent cut ended keeps its `held` until its
    /// settle. VoteScan is read, and charged, only for the ACTIVE one.
    #[test]
    fn revoke_effects() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        // Grant 0: WAVE(W) 100 to q(1); grant 1: WAVE(W) and NIC 50 to q(2).
        give_at(&mut o, &lists, &TX_ID, &body(scope(0, &[], &[], &[W], &[]), to(&[1]), vec![100])).unwrap();
        let mixed_tx = [0x7f; 32];
        give_at(&mut o, &lists, &mixed_tx, &body(scope(scope::NIC, &[], &[], &[W], &[]), to(&[2]), vec![50])).unwrap();
        let (g0, g1) = (grant_id(0), ids::object_id(&mixed_tx, 0, ids::kind::PTDH_GRANT));
        let grant_of = |v: &dyn StateView, id: &B32| typed::get::<PtdhGrant, _>(v, &keys::ptdh_grant(id)).unwrap();
        let metered = |v: &mut dyn StateWrite, id: B32| {
            let m = crate::meter::Meter::unlimited();
            let (p, h, w) = (params(), wallet_header(), wallet());
            let c = Cx { tdh: &lists, meter: &m, ..cx(&h, &w, &p) };
            once::charged();
            revoke(v, &c, &po::PtdhRevoke { grant_ids: vec![id] }).map(|()| (m.op_work(), once::charged()))
        };
        // PENDING: gone at once, its out with it.
        let mut a = Overlay::new(&o);
        let (pending_work, pending_reads) = metered(&mut a, g0).unwrap();
        assert!(!records::exists(&a, &keys::ptdh_grant(&g0)).unwrap());
        assert_eq!(out_of(&a, key::WAVE, &W).amount, 50);
        // ACTIVE, after its settle: ENDED, its amount held until the next
        // settle; the vote scan has run, so D is N + 1.
        let mut b = Overlay::new(&o);
        book::activate(&mut b, &g0).unwrap();
        typed::put(&mut b, &keys::vote_scan(), &VoteScan { finished_day: N, ..VoteScan::default() }).unwrap();
        let (active_work, active_reads) = metered(&mut b, g0).unwrap();
        let ended = grant_of(&b, &g0);
        assert_eq!((ended.status, ended.amount, ended.held, ended.settle_day), (status::ENDED, 0, 100, N + 1));
        let settle = |day| typed::get::<PtdhListCount, _>(&b, &keys::ptdh_list_count(list::SETTLE, day)).unwrap().count;
        assert_eq!(settle(N + 1), 1);
        assert_eq!((out_of(&b, key::WAVE, &W).amount, out_of(&b, key::WAVE, &W).held), (50, 100));
        // The ACTIVE grant's decision side moves to held with a SETTLE
        // entry, and its release is paid now; the PENDING grant queues
        // nothing.
        let release = price::release(1).price(params().prices());
        assert_eq!(pending_work, read_ru(&pending_reads));
        assert_eq!(active_work, read_ru(&active_reads) + release);
        // Revoked twice: ENDED (0x2807, the item).
        assert_eq!(revoke_as(&mut b, &lists, &wallet_header(), &wallet(), &[g0]), err(codes::PTDH_NOT_LIVE, 1, 1));
        // A lent cut ended the mixed grant's decision side, its amount held:
        // a revoke returns its budget side and leaves it ENDED until its
        // settle deletes it.
        let mut c = Overlay::new(&o);
        book::activate(&mut c, &g1).unwrap();
        book::end_votes(&mut c, &g1, N).unwrap();
        assert_eq!((grant_of(&c, &g1).votes_ended, grant_of(&c, &g1).held), (1, 50));
        revoke_as(&mut c, &lists, &wallet_header(), &wallet(), &[g1]).unwrap();
        let g = grant_of(&c, &g1);
        assert_eq!((g.status, g.amount, g.held), (status::ENDED, 0, 50));
        assert_eq!(holder_of(&c, &P).out_nic, 0, "the budget side returns at once");
    }

    /// PTDH_END_SET on an ENDED grant (0x2807, field 1).
    #[test]
    fn end_set_on_an_ended_grant() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        give_at(&mut o, &lists, &TX_ID, &body(scope(0, &[], &[], &[W], &[]), to(&[1]), vec![100])).unwrap();
        book::activate(&mut o, &grant_id(0)).unwrap();
        revoke_as(&mut o, &lists, &wallet_header(), &wallet(), &[grant_id(0)]).unwrap();
        assert_eq!(
            end_as(&mut o, &lists, &wallet_header(), &wallet(), grant_id(0), 0),
            err(codes::PTDH_NOT_LIVE, 1, 0)
        );
    }

    /// P65 13's `ptdhCaps` readRu case: a DECISION-scope PTDH_GRANT whose
    /// `Out` record is read at check 6 is charged for it once, though the
    /// effects write it after; two decisions of one wave read that wave's
    /// `Out` once. Each record read, or written unread, is charged once in
    /// the order of the checks, beside the compute the price table puts at
    /// each item, grantee and list entry, and the activation, lapse and
    /// release each grant queues with the new state they write.
    #[test]
    fn a_decision_grant_reads_each_record_once() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        give_at(&mut o, &lists, &TX_ID, &body(scope(0, &[], &[], &[], &[D1]), to(&[1]), vec![100])).unwrap();
        let sc = scope(0, &[], &[], &[], &[D1, D2]);
        let o2 = body(sc.clone(), to(&[2]), vec![100]);
        let (p, h, w) = (params(), wallet_header(), wallet());
        let m = crate::meter::Meter::unlimited();
        let tx = [0x7c; 32];
        let c = Cx { tdh: &lists, tx_id: &tx, meter: &m, ..cx(&h, &w, &p) };
        once::charged();
        grant(&mut o, &c, &o2).unwrap();
        let id = ids::object_id(&tx, 0, ids::kind::PTDH_GRANT);
        let want: Vec<(Vec<u8>, bool)> = vec![
            (keys::ptdh_reduce(), false),
            // N, at check 2: the end day is checked against it (owner rule
            // R2), and D reads it again for free.
            (keys::meta(), true),
            (keys::decision(&D1), true),
            (keys::decision(&D2), true),
            (keys::principal(&q(2)), true),
            (keys::ptdh_holder(holder::PRINCIPAL, &P), true),
            (keys::ptdh_out(&P, key::DECISION, &D1), true),
            (keys::ptdh_out(&P, key::DECISION, &D2), false),
            // cap(g) is priced by its wallets; then W's Out, once for D1
            // and D2.
            (keys::ptdh_out(&P, key::WAVE, &W), false),
            (keys::vote_scan(), true),
            (keys::ptdh_grant(&id), false),
            (keys::ptdh_grant_at(&P, 1), false),
            (keys::ptdh_by_grantee(holder::PRINCIPAL, &q(2), &id), false),
            (keys::ptdh_list_count(list::SETTLE, N), true),
            (keys::ptdh_list(list::SETTLE, N, 1), false),
            // its lapse on its end day, beside the first grant's
            (keys::ptdh_list_count(list::LAPSE, END), true),
            (keys::ptdh_list(list::LAPSE, END, 1), false),
            (keys::ptdh_scope(&sc.scope_id()), false),
            (keys::ptdh_narrow_at(&P, 1), false),
        ];
        assert_eq!(once::charged(), want);
        // Two list entries, its SETTLE and its LAPSE.
        let compute = 2 * price::GRANT_ITEM_COMPUTE + price::GRANT_GRANTEE_COMPUTE + 2 * price::GRANT_ENTRY_COMPUTE;
        let wallets = cap::wallets_read(&o, &P).unwrap();
        // Its activation, lapse and release, prepaid (P65 12).
        let prepaid = GrantShape::of(&o2).prepaid(p.prices(), false);
        assert_eq!(m.op_work(), read_ru(&want) + p.prices().cap_wallet() * wallets + compute + prepaid);
        assert_eq!(
            m.handler_bytes(),
            2 * price::IN_BYTES + price::HOLDER_BYTES + price::LIST_BYTES + price::LIST_COUNT_BYTES,
            "the activation's In and holder, the lapse's SETTLE entry and count"
        );
    }

    /// PTDH_REVOKE of two ACTIVE grants of one scope: the checks read both
    /// grants before either ends; Meta and VoteScan for D, the scope, g's
    /// Out and the SETTLE count are charged once for both; and each grant's
    /// release is paid now.
    #[test]
    fn a_revoke_charges_shared_records_once() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        let sc = scope(0, &[], &[], &[W], &[]);
        give_at(&mut o, &lists, &TX_ID, &body(sc.clone(), to(&[1, 2]), vec![100])).unwrap();
        let (g0, g1) = (grant_id(0), grant_id(1));
        book::activate(&mut o, &g0).unwrap();
        book::activate(&mut o, &g1).unwrap();
        typed::put(&mut o, &keys::vote_scan(), &VoteScan { finished_day: N, ..VoteScan::default() }).unwrap();
        let m = crate::meter::Meter::unlimited();
        let (p, h, w) = (params(), wallet_header(), wallet());
        let c = Cx { tdh: &lists, meter: &m, ..cx(&h, &w, &p) };
        once::charged();
        revoke(&mut o, &c, &po::PtdhRevoke { grant_ids: vec![g0, g1] }).unwrap();
        let reads = once::charged();
        let first: Vec<&[u8]> = reads[..2].iter().map(|(k, _)| k.as_slice()).collect();
        assert_eq!(first, [&keys::ptdh_grant(&g0)[..], &keys::ptdh_grant(&g1)[..]]);
        for k in [
            keys::meta(),
            keys::vote_scan(),
            keys::ptdh_scope(&sc.scope_id()),
            keys::ptdh_out(&P, key::WAVE, &W),
            keys::ptdh_list_count(list::SETTLE, N + 1),
        ] {
            let n = reads.iter().filter(|(r, _)| *r == k).count();
            assert_eq!(n, 1, "{}", chain_tx::hash::hex(&k));
        }
        assert_eq!(m.op_work(), read_ru(&reads) + 2 * price::release(1).price(p.prices()));
        for id in [g0, g1] {
            assert_eq!(typed::get::<PtdhGrant, _>(&o, &keys::ptdh_grant(&id)).unwrap().status, status::ENDED);
        }
    }

    /// PTDH_END_SET pays now for what it queues: a new day's lapse and, for
    /// a grant with a decision family, the release after it with the
    /// SETTLE entry and count that lapse can write; and the old day's
    /// entry, which the grant scan skips. The same day queues nothing.
    #[test]
    fn end_set_pays_for_what_it_queues() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        let e = N + 5;
        let with_day = po::PtdhGrant { end_day: e, ..body(scope(0, &[], &[], &[W], &[]), to(&[1]), vec![100]) };
        give_at(&mut o, &lists, &TX_ID, &with_day).unwrap();
        let p = params();
        let pr = p.prices();
        let run = |v: &mut dyn StateWrite, day: u32| {
            let m = crate::meter::Meter::unlimited();
            let (h, w) = (wallet_header(), wallet());
            let c = Cx { tdh: &lists, meter: &m, ..cx(&h, &w, &p) };
            once::charged();
            end_set(v, &c, &po::PtdhEndSet { grant_id: grant_id(0), end_day: day }).unwrap();
            (m.op_work(), m.handler_bytes(), once::charged())
        };
        let mut later = Overlay::new(&o);
        let (work, bytes, reads) = run(&mut later, e + 1);
        let k = price::SCOPE_ITEMS_CEILING;
        let queued = price::end(k, false).price(pr) + price::release(k).price(pr) + price::skip().price(pr);
        assert_eq!((work, bytes), (read_ru(&reads) + queued, price::LIST_BYTES + price::LIST_COUNT_BYTES));
        // No day is refused (owner rule R2: 0x280C, field 2).
        let (h, w) = (wallet_header(), wallet());
        let c = Cx { tdh: &lists, ..cx(&h, &w, &p) };
        let none = end_set(&mut Overlay::new(&o), &c, &po::PtdhEndSet { grant_id: grant_id(0), end_day: 0 });
        assert_eq!(none, err(codes::PTDH_END_DAY, 2, 0));
        let mut same = Overlay::new(&o);
        let (work, bytes, reads) = run(&mut same, e);
        assert_eq!((work, bytes, reads.len()), (read_ru(&reads), 0, 2), "the grant and Meta");
        // A ratings-only grant queues a lapse alone: no release, nothing
        // prepaid for its settle.
        let nic = po::PtdhGrant { end_day: e, ..body(scope(scope::NIC, &[], &[], &[], &[]), to(&[2]), vec![10]) };
        give_at(&mut o, &lists, &[0x7b; 32], &nic).unwrap();
        let nic_id = ids::object_id(&[0x7b; 32], 0, ids::kind::PTDH_GRANT);
        assert_eq!(typed::get::<PtdhGrant, _>(&o, &keys::ptdh_grant(&nic_id)).unwrap().settle_day, 0);
        let m = crate::meter::Meter::unlimited();
        let (h, w) = (wallet_header(), wallet());
        let c = Cx { tdh: &lists, meter: &m, ..cx(&h, &w, &p) };
        once::charged();
        end_set(&mut o, &c, &po::PtdhEndSet { grant_id: nic_id, end_day: e + 1 }).unwrap();
        let reads = once::charged();
        let queued = price::end(k, false).price(pr) + price::skip().price(pr);
        assert_eq!((m.op_work(), m.handler_bytes()), (read_ru(&reads) + queued, 0));
    }

    /// P69's factor and the wallets it doesn't read (P65 sections 4 and 9),
    /// once a rule set defines its record: below full weight Td is 0, so a
    /// grant with a decision family fails 0x2801 while a NIC grant, held to
    /// C, passes; with g's one wallet unread, T is cap(g) over no wallet,
    /// 0, though C is 1,000.
    #[test]
    fn the_factor_and_t() {
        let (s, lists) = world(1_000);
        let wave = body(scope(0, &[], &[], &[W], &[]), to(&[1]), vec![1]);
        let nic = body(scope(scope::NIC, &[], &[], &[], &[]), to(&[1]), vec![1_000]);
        let decisions = body(scope(scope::DECISIONS, &[], &[], &[], &[]), to(&[1]), vec![1]);
        for read in [
            signer::SignerRead { factor: 9_999, unread_mask: 0 },
            signer::SignerRead { factor: signer::FULL, unread_mask: 1 },
        ] {
            let _p69 = signer::inject(&[(P, read)]);
            let mut o = Overlay::new(&s);
            assert_eq!(give(&mut o, &lists, &wave), err(codes::PTDH_CAP, 1, 1), "{read:?}");
            assert_eq!(give(&mut o, &lists, &decisions), err(codes::PTDH_CAP, 1, 0), "{read:?}");
            assert_eq!(give(&mut o, &lists, &nic), Ok(()), "{read:?}");
        }
        // At full weight with every wallet read, T is C.
        let _p69 = signer::inject(&[(P, signer::SignerRead::ABSENT)]);
        let mut o = Overlay::new(&s);
        assert_eq!(give(&mut o, &lists, &body(scope(0, &[], &[], &[W], &[]), to(&[1]), vec![1_000])), Ok(()));
    }

    /// A wallet grantee of a decision scope with an end day: its grant
    /// prepays its activation with the wallet's identity's holder, its
    /// lapse, and the release after it, with the SETTLE entry and count the
    /// lapse can write.
    #[test]
    fn a_wallet_grant_with_an_end_day_prepays_its_lapse_and_release() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        let loose = PtdhGrantee { kind: holder::ADDRESS, id: address_word(&LOOSE) };
        let b = po::PtdhGrant { end_day: N + 3, ..body(scope(0, &[], &[], &[W], &[]), vec![loose], vec![100]) };
        let (p, h, w) = (params(), wallet_header(), wallet());
        let m = crate::meter::Meter::unlimited();
        let c = Cx { tdh: &lists, meter: &m, ..cx(&h, &w, &p) };
        once::charged();
        grant(&mut o, &c, &b).unwrap();
        let reads = once::charged();
        let pr = p.prices();
        let queued = price::activation(1, true).price(pr) + price::end(1, true).price(pr) + price::release(1).price(pr);
        assert_eq!(GrantShape::of(&b).prepaid(pr, true), queued);
        // No narrow key yet, so the walk reads no entry.
        let compute = price::GRANT_ITEM_COMPUTE + price::GRANT_GRANTEE_COMPUTE + 2 * price::GRANT_ENTRY_COMPUTE;
        let wallets = cap::wallets_read(&o, &P).unwrap();
        assert_eq!(m.op_work(), read_ru(&reads) + pr.cap_wallet() * wallets + compute + queued);
        let bytes = price::IN_BYTES + 2 * price::HOLDER_BYTES + price::LIST_BYTES + price::LIST_COUNT_BYTES;
        assert_eq!(m.handler_bytes(), bytes, "the activation's In, both holders, the lapse's SETTLE entry and count");
    }

    /// A revoked ACTIVE grant whose settleDay is already D, as a cut of the
    /// same day leaves it, takes no new SETTLE entry and pays no release:
    /// the cut's entry releases it.
    #[test]
    fn a_revoke_after_a_cut_of_the_day_pays_no_release() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        give_at(&mut o, &lists, &TX_ID, &body(scope(0, &[], &[], &[W], &[]), to(&[1]), vec![100])).unwrap();
        let g0 = grant_id(0);
        book::activate(&mut o, &g0).unwrap();
        typed::put(&mut o, &keys::vote_scan(), &VoteScan { finished_day: N, ..VoteScan::default() }).unwrap();
        book::cut(&mut o, &g0, 10, N, N).unwrap();
        let settle_day = typed::get::<PtdhGrant, _>(&o, &keys::ptdh_grant(&g0)).unwrap().settle_day;
        assert_eq!(settle_day, N + 1, "the cut's SETTLE entry");
        let m = crate::meter::Meter::unlimited();
        let (p, h, w) = (params(), wallet_header(), wallet());
        let c = Cx { tdh: &lists, meter: &m, ..cx(&h, &w, &p) };
        once::charged();
        revoke(&mut o, &c, &po::PtdhRevoke { grant_ids: vec![g0] }).unwrap();
        let reads = once::charged();
        assert_eq!(m.op_work(), read_ru(&reads));
        let ended = typed::get::<PtdhGrant, _>(&o, &keys::ptdh_grant(&g0)).unwrap();
        assert_eq!((ended.status, ended.held, ended.settle_day), (status::ENDED, 100, N + 1));
        assert_eq!(typed::get::<PtdhListCount, _>(&o, &keys::ptdh_list_count(list::SETTLE, N + 1)).unwrap().count, 1);
    }

    /// Check 1 under P69's lent-cut queue (P65 10): while phase 3 has taken
    /// g's entry, no grant by g, a ratings-only one included; another's
    /// taken entry, or none taken, lets it pass. Check 1 reads PtdhReduce,
    /// then PtdhScan, then LentCut and the head entry only while one is
    /// taken. Without P69's records it reads PtdhReduce alone.
    #[test]
    fn a_grant_while_the_lent_cut_has_g() {
        let (s, lists) = world(1_000);
        let nic = body(scope(scope::NIC, &[], &[], &[], &[]), to(&[1]), vec![10]);
        let taken_at = |who: B32, lent_next: u32| {
            let mut o = Overlay::new(&s);
            let mut scan = typed::get::<PtdhScan, _>(&o, &keys::ptdh_scan()).unwrap();
            scan.lent_next = lent_next;
            typed::put(&mut o, &keys::ptdh_scan(), &scan).unwrap();
            typed::put(&mut o, &keys::lent_cut(), &LentCut { head: 2, tail: 3 }).unwrap();
            typed::put(&mut o, &keys::lent_cut_at(2), &LentCutAt { p: who, day: N }).unwrap();
            o
        };
        let taken = |who: B32| taken_at(who, 3);
        let keys_of = |reads: Vec<(Vec<u8>, bool)>| reads.into_iter().map(|(k, _)| k).collect::<Vec<_>>();
        let mut o = taken(P);
        once::charged();
        assert_eq!(give(&mut o, &lists, &nic), Ok(()), "no P69 records: no lent-cut test");
        assert!(!keys_of(once::charged()).contains(&keys::lent_cut()));
        let _p69 = signer::inject(&[]);
        let mut o = taken(P);
        once::charged();
        assert_eq!(give(&mut o, &lists, &nic), err(codes::PTDH_REDUCTION_UNDER_WAY, 0, 0));
        let reads = keys_of(once::charged());
        assert_eq!(reads, [keys::ptdh_reduce(), keys::ptdh_scan(), keys::lent_cut(), keys::lent_cut_at(2)]);
        // The walk at 0 has not ended the entry: still refused.
        let mut o = taken_at(P, 0);
        assert_eq!(give(&mut o, &lists, &nic), err(codes::PTDH_REDUCTION_UNDER_WAY, 0, 0), "the walk at 0");
        let mut o = taken(q(7));
        assert_eq!(give(&mut o, &lists, &nic), Ok(()), "another identity's entry");
        let mut o = Overlay::new(&s);
        once::charged();
        assert_eq!(give(&mut o, &lists, &nic), Ok(()), "no entry taken");
        let reads = keys_of(once::charged());
        assert_eq!(reads[..2], [keys::ptdh_reduce(), keys::ptdh_scan()]);
        assert!(!reads.contains(&keys::lent_cut()));
    }

    /// PTDH_END_SET at its most reads charges what admission counted for it
    /// (P65 12, `end_set_op_work` at 8 keys): a decision grant to a wallet
    /// whose identity's other bound wallet shortens its end day, so check 2
    /// reads the grantee's AddressBinding, the old day's entry is left to
    /// skip, and the new day's lapse and release are paid now. Where the
    /// new day's LAPSE count is there already its read is a present one and
    /// the charge is admission's exactly; where it is new, its read is an
    /// absent one and its bytes are new.
    #[test]
    fn end_set_within_its_admission() {
        let (s, lists) = world(1_000);
        let mut o = Overlay::new(&s);
        let (grantee_wallet, other_wallet) = (LOOSE, [0xed; 20]);
        for a in [grantee_wallet, other_wallet] {
            typed::put(
                &mut o,
                &keys::address_binding(&a),
                &AddressBinding { principal_id: q(5), ..Default::default() },
            )
            .unwrap();
        }
        let e = N + 5;
        let to_wallet = PtdhGrantee { kind: holder::ADDRESS, id: address_word(&grantee_wallet) };
        let g = po::PtdhGrant { end_day: e, ..body(scope(0, &[], &[], &[W], &[]), vec![to_wallet], vec![100]) };
        give_at(&mut o, &lists, &TX_ID, &g).unwrap();
        let p = params();
        let pr = p.prices();
        let rpb = u64::from(p.rules.state_ru_per_byte);
        let h = TxHeader { principal: q(5), key_type: 1, key_id: address_word(&other_wallet), ..TxHeader::default() };
        let signer = Signer::Wallet { address: other_wallet };
        let start = chain_tx::work::ptdh_op_work(chain_tx::ops::code::PTDH_END_SET, pr).unwrap();
        let admission = price::end_set_op_work(pr, price::SCOPE_ITEMS_CEILING);
        // Shortens grant 0 to day e - 1: the opWork charged with its start,
        // and the new state written and prepaid.
        let shorten = |v: &Overlay<'_, Overlay<'_, State>>| {
            let m = crate::meter::Meter::unlimited();
            let c = Cx { tdh: &lists, meter: &m, ..cx(&h, &signer, &p) };
            let mut inner = Overlay::new(v);
            once::charged();
            let shorter = po::PtdhEndSet { grant_id: grant_id(0), end_day: e - 1 };
            end_set(&mut crate::meter::Metered::new(&mut inner, v, &m), &c, &shorter).unwrap();
            let reads: Vec<Vec<u8>> = once::charged().into_iter().map(|(k, _)| k).collect();
            assert!(reads.contains(&keys::address_binding(&grantee_wallet)), "check 2 reads the grantee's binding");
            (start + m.op_work(), m.handler_bytes())
        };
        // The new day's count new: one absent read, and its 79 bytes.
        let new_count = Overlay::new(&o);
        let (work, bytes) = shorten(&new_count);
        assert_eq!(work, admission - (pr.read() - pr.absent()));
        assert_eq!(bytes, price::END_SET_STATE_BYTES);
        // There already, as another grant lapsing that day leaves it: the
        // charge is admission's own.
        let mut has_count = Overlay::new(&o);
        let other = po::PtdhGrant { end_day: e - 1, ..body(scope(scope::NIC, &[], &[], &[], &[]), to(&[1]), vec![1]) };
        give_at(&mut has_count, &lists, &[0x7a; 32], &other).unwrap();
        let (work, bytes) = shorten(&has_count);
        assert_eq!(work, admission);
        assert_eq!(bytes, price::LIST_BYTES + price::LIST_BYTES + price::LIST_COUNT_BYTES);
        assert!(work + rpb * bytes <= admission + rpb * price::END_SET_STATE_BYTES);
    }

    /// Owner rule R2: PTDH_GRANT's end day from N + 2 to N + 366, never 0;
    /// PTDH_END_SET's from N + 1 to N + 366, never 0, 0x280C field 2, and a
    /// grantee's 0 is still a lengthening, 0x2808 first.
    #[test]
    fn every_grant_ends_within_366_days() {
        let (s, lists) = world(1_000);
        let b = |e| po::PtdhGrant { end_day: e, ..body(scope(scope::NIC, &[], &[], &[], &[]), to(&[1]), vec![10]) };
        let bad = err(codes::PTDH_END_DAY, 2, 0);
        for (e, want) in
            [(0, bad.clone()), (N + 1, bad.clone()), (N + 2, Ok(())), (N + 366, Ok(())), (N + 367, bad.clone())]
        {
            assert_eq!(give(&mut Overlay::new(&s), &lists, &b(e)), want, "end day {e}");
        }
        let mut o = Overlay::new(&s);
        give_at(&mut o, &lists, &TX_ID, &b(N + 30)).unwrap();
        let g0 = grant_id(0);
        let (hg, sg) = (wallet_header(), wallet());
        let (h_q1, s_q1) = grantee_header(q(1), [0xd1; 20]);
        for (e, want) in [(0, bad.clone()), (N, bad.clone()), (N + 367, bad.clone())] {
            assert_eq!(end_as(&mut Overlay::new(&o), &lists, &hg, &sg, g0, e), want, "the grantor to {e}");
        }
        for e in [N + 1, N + 366] {
            end_as(&mut Overlay::new(&o), &lists, &hg, &sg, g0, e).unwrap();
        }
        assert_eq!(end_as(&mut Overlay::new(&o), &lists, &h_q1, &s_q1, g0, 0), err(codes::PTDH_NOT_PARTY, 1, 0));
        end_as(&mut Overlay::new(&o), &lists, &h_q1, &s_q1, g0, N + 1).unwrap();
        // Renewed: the grantor moves the day on, again within 366 days.
        let mut later = Overlay::new(&o);
        typed::put(&mut later, &keys::meta(), &Meta { tdh_cycle_current: N + 20 }).unwrap();
        end_as(&mut later, &lists, &hg, &sg, g0, N + 20 + 366).unwrap();
        assert_eq!(typed::get::<PtdhGrant, _>(&later, &keys::ptdh_grant(&g0)).unwrap().end_day, N + 386);
    }
}
