//! API mode's reads over one state (a fork the read tap took): identities,
//! handles, membership, delegations, ratings, TDH, any record and its
//! proof. Each takes the [`Ctx`] of the block it reads at and answers
//! JSON, or an [`ApiError`]. Lists page by an opaque cursor: the last key
//! (or address, or cid) of the page, which the next call passes as
//! `after`. A list reader gives each row with the cursor after it
//! ([`Rows`]), so the routes can end a page short by bytes as well as by
//! count (`routes::fit`).

use std::sync::Arc;

use chain_exec::consensus::roster::SeatAt;
use chain_exec::delegations::query::{self, Filter, Holder, Page as DelegPage};
use chain_exec::delegations::DelegationKey;
use chain_exec::error::ExecError;
use chain_exec::ratings::lists::{ALL, NIC, REP};
use chain_exec::tdh::{self, HeldLists, TdhLeaf};
use chain_exec::typed::{
    self, AddressBinding, Asset, AssetMeta, Balance, Category, Champion, ChampionAt, ChampionScan, Delegation, Handle,
    LegacyId, MembershipDay, MembershipLog, MergeWorkKeyed, Principal, Profile, Rating, RatingTotal, Statement, TdhDay,
};
use chain_exec::{bindings, levels};
use chain_state::keys::{self, family, HolderKind, KeyBuilder};
use chain_state::records;
use chain_state::state::StateScan;
use chain_state::{State, StateProof};
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::rules::Rules;
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::{IdentityRow, Point, Side, TdhHeld};
use chain_node::engine::daily::days::TokenRow;

/// Kind 1 targets: principals.
const TARGET_PRINCIPAL: u8 = 1;

/// A list's rows, each with the cursor that resumes after it.
pub type Rows = Vec<(J, String)>;

/// The most items one page returns, per list.
pub const MAX_IDENTITIES: usize = 500;
pub const MAX_ROWS: usize = 1_000;
pub const MAX_TDH_ROWS: usize = 5_000;
pub const MAX_MEMBERS: usize = 10_000;

/// A route's refusal: its HTTP status, a stable code and words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    /// Seconds for a `Retry-After` header: a 429's.
    pub retry_after: Option<u64>,
}

impl ApiError {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> ApiError {
        ApiError { status, code, message: message.into(), retry_after: None }
    }
    /// With `Retry-After: secs` on its answer.
    #[must_use]
    pub fn with_retry_after(mut self, secs: u64) -> ApiError {
        self.retry_after = Some(secs);
        self
    }
    pub fn bad(message: impl Into<String>) -> ApiError {
        ApiError::new(400, "bad_request", message)
    }
    pub fn not_found(message: impl Into<String>) -> ApiError {
        ApiError::new(404, "not_found", message)
    }
    pub fn unavailable(message: impl Into<String>) -> ApiError {
        ApiError::new(503, "unavailable", message)
    }
}

impl From<ExecError> for ApiError {
    fn from(e: ExecError) -> ApiError {
        ApiError::new(500, "state", format!("the state couldn't be read: {e}"))
    }
}

impl From<records::AccessError> for ApiError {
    fn from(e: records::AccessError) -> ApiError {
        ApiError::from(ExecError::State(e))
    }
}

impl From<chain_state::StateError> for ApiError {
    fn from(e: chain_state::StateError) -> ApiError {
        ApiError::new(500, "state", format!("the state couldn't be read: {e}"))
    }
}

/// What a read reads at: one block's state, its place, and the TDH lists
/// of the day that state reads now when this node holds them.
pub struct Ctx<'a> {
    pub state: &'a State,
    pub at: Point,
    pub tdh: Option<Arc<TdhHeld>>,
    /// Each imported identity's 6529.io profile id, when the route reads
    /// identities ([`legacy_ids`]).
    pub legacy: Option<Arc<LegacyIds>>,
    /// The identities file's entries by principal, when this node's chain
    /// imports one: an imported identity's [`founder`].
    pub imported: Option<&'a super::Imported>,
    /// The rule set at the read's next slot: with `at=head` the one a
    /// transaction sent now meets, by default (`at=finalized`) the one
    /// after the finalized block. Rule version 8's [`handle_claim`] and
    /// [`handle_rules`] read it, and rule version 15's [`channel_rules`].
    pub rules: Option<&'a chain_tx::rules::Rules>,
    /// The first rule set from the one in force on that runs the validator
    /// seat, and its entry's activation time: rule version 12's, in force
    /// or scheduled by this node's release, for [`seat_default`] before
    /// the switch too.
    pub seat: Option<(&'a chain_tx::rules::Rules, u64)>,
    /// The hub's feed, whose log dates a finalized block: the identity
    /// read's `createdMs`. `None` where a read has no hub.
    pub feed: Option<&'a super::feed::Feed>,
}

/// Principal id to the 6529.io profile id it was imported from: the
/// LegacyId family read backwards. Only the import writes it under native
/// membership (IDENTITY_CREATE refuses a legacy id), so the map is built
/// once per import state and kept.
pub type LegacyIds = std::collections::HashMap<B32, [u8; 16]>;

/// Every adopted LegacyId of kind PROFILE in `s`, by its principal.
pub fn legacy_ids(s: &State) -> Result<LegacyIds, ApiError> {
    let prefix = KeyBuilder::new(family::LEGACY_ID).u8(LegacyId::PROFILE).build();
    let mut out = LegacyIds::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = s.range(&prefix, after.as_deref(), 4_096)?;
        let done = page.len() < 4_096;
        for (k, v) in &page {
            let uuid: [u8; 16] =
                k.get(3..19).and_then(|b| b.try_into().ok()).ok_or_else(|| ApiError::bad("a LegacyId key"))?;
            let f = records::decode_value(family::LEGACY_ID, v).map_err(|e| ApiError::bad(e.to_string()))?;
            let l = <LegacyId as typed::Record>::from_fields(&f).ok_or_else(|| ApiError::bad("a LegacyId value"))?;
            if l.object_id != ZERO32 {
                out.insert(l.object_id, uuid);
            }
        }
        match page.last() {
            Some((k, _)) if !done => after = Some(k.clone()),
            _ => return Ok(out),
        }
    }
}

/// A UUID's text form, lowercase with dashes.
pub fn uuid_text(u: &[u8; 16]) -> String {
    let x: String = u.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &x[..8], &x[8..12], &x[12..16], &x[16..20], &x[20..])
}

fn exists(s: &State, k: &[u8]) -> Result<bool, ApiError> {
    Ok(records::exists(s, k)?)
}

fn addr(a: &[u8; 20]) -> J {
    json!(h(a))
}

// ------------------------------------------------------------ identities

/// Identity `p` as JSON, `None` when no Principal record names it.
pub fn identity(c: &Ctx<'_>, p: &B32) -> Result<Option<J>, ApiError> {
    let k = keys::principal(p);
    if !exists(c.state, &k)? {
        return Ok(None);
    }
    let pr: Principal = typed::get(c.state, &k)?;
    let wallets = bindings::bound_wallets(c.state, p)?;
    let profile = if exists(c.state, &keys::profile(p))? {
        let pf: Profile = typed::get(c.state, &keys::profile(p))?;
        json!({ "docCid": h(&pf.doc_cid), "version": pf.version, "updatedHeight": pf.updated_height })
    } else {
        J::Null
    };
    let primary = query::primary_address(c.state, p, c.at.time_ms)?;
    let rep: RatingTotal = typed::get(c.state, &keys::rating_total(TARGET_PRINCIPAL, p, REP, &ALL))?;
    let nic: RatingTotal = typed::get(c.state, &keys::rating_total(TARGET_PRINCIPAL, p, NIC, &ZERO32))?;
    let kind = match pr.kind {
        Principal::PERSON => "person",
        Principal::SHARED => "shared",
        _ => "other",
    };
    let status = match pr.status {
        Principal::ACTIVE => "active",
        Principal::HELD => "held",
        Principal::MERGING => "merging",
        Principal::MERGED => "merged",
        _ => "other",
    };
    // The identity and the regular-handle check share the same Level.
    // Rule 21 needs no second read of a wallet's TDH for handle eligibility.
    let inputs = level_inputs(c, p)?;
    let claim = handle_claim_with_level(c, p, inputs.map(|(i, _)| i.level()))?;
    let mut view = json!({
        "principalId": h32(p),
        "kind": kind,
        "status": status,
        "createdHeight": pr.created_height,
        // Its created block's time, from the feed's log: null where the
        // log doesn't hold that height (a gap, before the log's first
        // height, above the finalized one) and on a node's own hub, which
        // keeps no log.
        "createdMs": c.feed.and_then(|f| f.block_time(pr.created_height)),
        "handle": if pr.handle.is_empty() { J::Null } else { json!(pr.handle) },
        "anchor": addr(&pr.anchor),
        "founder": founder(c, p)?.map(|a| addr(&a)),
        "primary": addr(&primary),
        "primarySource": if primary == pr.anchor { "anchor" } else { "delegation" },
        "wallets": wallets.iter().map(addr).collect::<Vec<_>>(),
        "profile": profile,
        "rep": { "total": rep.sum.to_string(), "raters": rep.raters },
        "nic": { "total": nic.sum.to_string(), "raters": nic.raters },
        "level": level_json(inputs),
        "handleClaim": claim,
        "validatorSeat": validator_seat(c, p)?,
        "seatDefault": seat_default(c, p)?,
        "mergedInto": if pr.merged_into == ZERO32 { J::Null } else { json!(h32(&pr.merged_into)) },
        "merge": merge_into(c, p)?,
        "policy": if pr.kind == Principal::PERSON { policy_of(c, p)? } else { J::Null },
        "legacyId": c.legacy.as_ref().and_then(|m| m.get(p)).map(uuid_text),
        "hasPolicy": has_policy(c.state, p)?,
        // Founder-run champions (rule version 17): the Principal's flags,
        // CHAMPION and FOUNDER (`founder` above is the wallet that made p,
        // so the flag is `championFounder`), and the identities p took in,
        // which keep it from being made a champion.
        "champion": pr.is_champion(),
        "championFounder": pr.is_founder(),
        "mergedFrom": pr.merged_from.iter().map(h32).collect::<Vec<_>>(),
    });
    if let Some(tb) = take_back(c, p)? {
        view["takeBack"] = tb;
    }
    Ok(Some(view))
}

/// The identity extras' take-back (E7, E15): while p's HandleTakeBack
/// record is live, the handle it names is RESERVED with holder p after the
/// read's time, `{handle, reservedUntil}`, the name p may take back until
/// then, whoever released it (a stolen wallet's release included); `None`
/// otherwise, and before the identity extras, which write no such record.
fn take_back(c: &Ctx<'_>, p: &B32) -> Result<Option<J>, ApiError> {
    let tk = keys::handle_take_back(p);
    if !exists(c.state, &tk)? {
        return Ok(None);
    }
    let tb: typed::HandleTakeBack = typed::get(c.state, &tk)?;
    let held: Handle = typed::get(c.state, &keys::handle(&tb.handle))?;
    let live = held.status == Handle::RESERVED && held.principal_id == *p && held.reserved_until > c.at.time_ms;
    Ok(live.then(|| json!({ "handle": tb.handle, "reservedUntil": held.reserved_until })))
}

/// Whether identity `p` has a policy, in force or pending: its AccountPolicy
/// record exists. Every identity read reports it (`hasPolicy`), and the
/// airdrop answer reads p's own records alone while it holds
/// (`identity_answer_holders`), one test for both.
pub fn has_policy(s: &State, p: &B32) -> Result<bool, ApiError> {
    exists(s, &keys::account_policy(p))
}

/// Identity p's identity policy in force (CHAIN-SPEC 1.9, from rule
/// version 9), for the app's merge screen: `members`, its members'
/// wallets in member order, and `signs`, its POLICY rule from the root,
/// the rule a merge's side signs by (P61, "Who signs a merge"): `{"wallet":
/// a}` a member, `{"all": [..]}`, `{"any": [..]}` and `{"atLeast": k,
/// "of": [..]}`, the only nodes an identity's policy may have (direct mode).
/// A side signs with a set of its members that makes the rule true and
/// false without any one of them (1.9's minimal-set rule). Null when p
/// holds none; a change not yet due is not in force.
fn policy_of(c: &Ctx<'_>, p: &B32) -> Result<J, ApiError> {
    use chain_tx::shared::{class, node, PolicyNode};
    // A record that can't be read answers 422 unreadable_rules, never a 500.
    let in_force = chain_exec::policy::in_force(c.state, p, c.at.time_ms).map_err(super::wallets::read_error)?;
    let Some(f) = in_force else {
        return Ok(J::Null);
    };
    let members: Vec<Option<[u8; 20]>> = f.policy.members.iter().map(|m| word_address(&m.id)).collect();
    let Some(nodes) = chain_exec::policy::rule(&f.policy, class::POLICY) else {
        return Ok(J::Null);
    };
    // A node and its inputs, which name earlier nodes of the run; a rule is
    // at most `shared::MAX_DEPTH` deep, and the walk stops past it.
    fn tree(nodes: &[PolicyNode], i: usize, members: &[Option<[u8; 20]>], depth: usize) -> J {
        let Some(n) = nodes.get(i).filter(|_| depth <= chain_tx::shared::MAX_DEPTH) else {
            return J::Null;
        };
        let of = || n.inputs.iter().map(|&k| tree(nodes, usize::from(k), members, depth + 1)).collect::<Vec<_>>();
        match n.op {
            node::MEMBER => match n.arg.first().and_then(|&m| members.get(usize::from(m)).copied().flatten()) {
                Some(a) => json!({ "wallet": h(&a) }),
                None => J::Null,
            },
            node::ALL => json!({ "all": of() }),
            node::ANY => json!({ "any": of() }),
            node::AT_LEAST => json!({ "atLeast": n.arg.first().copied().unwrap_or(0), "of": of() }),
            _ => J::Null,
        }
    }
    Ok(json!({
        "seq": f.seq,
        "members": members.iter().map(|m| m.map_or(J::Null, |a| addr(&a))).collect::<Vec<_>>(),
        "signs": nodes.len().checked_sub(1).map_or(J::Null, |root| tree(nodes, root, &members, 0)),
    }))
}

/// The merge into identity p under way (P61, rule version 10): the
/// identity it ends (`from`), the units its reserve still covers
/// (`unitsLeft`) and what one is worth (`unitFee`), fixed at its start,
/// and the wallet that put the reserve down (`payer`), which gets back
/// what isn't used. Null when no merge goes into p; rule set L's one merge
/// is a singleton the TDH day runs, never keyed by p.
fn merge_into(c: &Ctx<'_>, p: &B32) -> Result<J, ApiError> {
    let k = keys::merge_work_of(p);
    if !exists(c.state, &k)? {
        return Ok(J::Null);
    }
    let w: MergeWorkKeyed = typed::get(c.state, &k)?;
    Ok(json!({
        "from": h32(&w.from),
        "unitsLeft": w.units_paid.to_string(),
        "unitFee": w.unit_fee.to_string(),
        "payer": addr(&w.reserve_payer),
    }))
}

/// Identity p's profile statements (D192): each slot that holds one, slot
/// ascending, with its type, whether the type is of the wallet-only class
/// (0x8000 to 0xFFFF, set by a wallet alone), its version, the document's
/// commitment and who set this version, `setBy`: `wallet` when a wallet
/// bound to the identity signed the SET, `device` when a session key did
/// (the record's setBy 1 and 2). Only the commitment is on the chain; the
/// document is the holder's to give, and a client checks it against
/// `contentHash`. One read a slot, 64 in all.
pub fn statements(c: &Ctx<'_>, p: &B32) -> Result<J, ApiError> {
    use chain_tx::statements::{is_wallet_only, statement_id, SLOTS};
    let mut rows = Vec::new();
    for slot in 1..=SLOTS {
        let st: Statement = typed::get(c.state, &keys::statement(p, &statement_id(p, slot)))?;
        // A stored statement has version 1 or more: 0 is an empty slot.
        if st.version == 0 {
            continue;
        }
        rows.push(json!({
            "slot": slot,
            "type": st.statement_type,
            "walletOnly": is_wallet_only(st.statement_type),
            "version": st.version,
            "contentHash": h32(&st.content_hash),
            "setBy": set_by(st.set_by),
        }));
    }
    Ok(json!({ "principalId": h32(p), "slots": SLOTS, "statements": rows }))
}

/// A Statement's `setBy` as the statements read names it: `wallet`,
/// `device`, or null for a value no SET writes.
fn set_by(v: u8) -> J {
    match v {
        Statement::BY_WALLET => json!("wallet"),
        Statement::BY_SESSION_KEY => json!("device"),
        _ => J::Null,
    }
}

/// The account identity p names for its cluster's validator seat (rule
/// version 12, chain-exec's `validator_seat`), with the height it
/// was set: `null` when none is named. With a policy and no seat named, the
/// roster seats none of the cluster's accounts (P61 "Identity validator
/// seat: rule version 12" fails closed: the oldest admitted authorization
/// is a rule it refused), but for the single-wallet default (`seat_default`,
/// the read's seatDefault); a seat named whose account isn't admitted
/// leaves the cluster with no seat.
fn validator_seat(c: &Ctx<'_>, p: &B32) -> Result<J, ApiError> {
    Ok(match chain_exec::validator_seat::of(c.state, p)? {
        None => J::Null,
        Some(v) => json!({
            "account": word_address(&v.account).map(|a| addr(&a)),
            "setHeight": v.set_height,
        }),
    })
}

/// Rule version 12's single-wallet default of identity p (chain-exec's
/// `roster::default_seat_of`): `{account}` when p has a policy, no seat
/// named and exactly one wallet whose validator the next roster fix would
/// take and seat as its default, its cid's verdict giving it no block;
/// `null` otherwise, and before this node's release schedules rule version
/// 12. As at the next fix under the rule, before the switch the activation
/// day's, after today's fix tomorrow's: its time for the lease and the
/// fence, and the next day's exclusions; under the scheduled rule set's
/// values, the same function the fix runs. The cid is read from the TDH
/// lists of the day the state reads, when this node holds them; with none
/// the wallet is judged alone.
fn seat_default(c: &Ctx<'_>, p: &B32) -> Result<J, ApiError> {
    Ok(match seat_default_account(c, p)? {
        None => J::Null,
        Some(a) => json!({ "account": word_address(&a).map(|w| addr(&w)) }),
    })
}

/// [`seat_default`]'s account, `None` where the read gives null: the
/// validators read's `standsFor` takes the same one.
pub(super) fn seat_default_account(c: &Ctx<'_>, p: &B32) -> Result<Option<B32>, ApiError> {
    let Some((rules, from_ms)) = c.seat else { return Ok(None) };
    let at = next_fix_at(c, rules, from_ms)?;
    let lists = tdh::current_day(c.state)?;
    let held: Option<&dyn tdh::TdhInputs> = match (&lists, &c.tdh) {
        (Some(d), Some(t)) if t.day == d.day && t.roots.wallet_root == d.wallet_root => Some(&*t.lists),
        _ => None,
    };
    chain_exec::consensus::roster::default_seat_of(c.state, held, p, at).map_err(ApiError::from)
}

/// The roster fix a read judges for under `rules`, whose entry activates
/// at `from_ms` ([`seat_default_account`], the validators read's
/// `standsFor`): the next one, today's or the activation day's, whichever
/// is later, and tomorrow's once today's has made tomorrow's Roster; its
/// time for the lease and the fence, and the next day's exclusions.
pub(super) fn next_fix_at(c: &Ctx<'_>, rules: &Rules, from_ms: u64) -> Result<SeatAt, ApiError> {
    const DAY_MS: u64 = 86_400_000;
    let today = u32::try_from((c.at.time_ms / DAY_MS).max(from_ms / DAY_MS)).unwrap_or(u32::MAX);
    let day = u64::from(chain_exec::consensus::roster::next_fix_day(c.state, today)?);
    let fix_ms = day * DAY_MS + u64::from(rules.roster_fix_ms);
    Ok(SeatAt {
        fence_ms: fix_ms,
        lease_at_ms: fix_ms,
        lease_ms: rules.lease_ms,
        roster_day: u32::try_from(day + 1).unwrap_or(u32::MAX),
    })
}

/// The wallet that made identity p, which stays when its anchor moves or
/// its handle changes: for an identity the import created, its anchor at
/// the import (the file's `primary`); else IDENTITY_CREATE's signer, the
/// wallet numbered 1 in p's BOUND_ADDRESS numbers (CHAIN-SPEC 1.6: the
/// signer first, and a number is never taken back). `None` when p has
/// neither.
pub fn founder(c: &Ctx<'_>, p: &B32) -> Result<Option<[u8; 20]>, ApiError> {
    if let Some(e) = c.imported.and_then(|m| m.get(p)) {
        return Ok(Some(e.primary));
    }
    let kind = chain_exec::numbers::kind::BOUND_ADDRESS;
    if !exists(c.state, &keys::number_to_id(kind, p, 1))? {
        return Ok(None);
    }
    Ok(word_address(&chain_exec::numbers::id_of(c.state, kind, p, 1)?))
}

/// p's level inputs at the read's TDH day: `None` when the state reads a
/// day whose lists this node hasn't copied.
pub fn level_inputs(c: &Ctx<'_>, p: &B32) -> Result<Option<(levels::LevelInputs, Option<u32>)>, ApiError> {
    let day = tdh::current_day(c.state)?;
    let inputs = match (&day, &c.tdh) {
        (None, _) => levels::inputs_on(c.state, &HeldLists::new(), None, p)?,
        (Some(d), Some(t)) if t.day == d.day && t.roots.wallet_root == d.wallet_root => {
            levels::inputs_on(c.state, &*t.lists, Some(d), p)?
        }
        _ => return Ok(None),
    };
    Ok(Some((inputs, day.map(|d| d.day))))
}

/// p's level (INTERFACES 11: REP + TDH) at the read's TDH day: `null` when the state reads a day
/// whose lists this node hasn't copied.
pub fn level(c: &Ctx<'_>, p: &B32) -> Result<J, ApiError> {
    Ok(level_json(level_inputs(c, p)?))
}

fn level_json(value: Option<(levels::LevelInputs, Option<u32>)>) -> J {
    let Some((inputs, day)) = value else { return J::Null };
    json!({
        "level": inputs.level(),
        "raw": inputs.raw().to_string(),
        "rep": inputs.rep.to_string(),
        "tdh": inputs.tdh.to_string(),
        "tdhDay": day,
    })
}

/// What `/v1/level/{p}` finds for principal `p`.
pub enum LevelOf {
    /// No Principal record names it.
    Absent,
    /// The read's state is on TDH day `day`, whose lists this node doesn't
    /// hold.
    NoLists(u32),
    /// The level and, for a champion, its freeze, pause and daily cap.
    Found(J),
}

/// p's level by the chain's own functions (`levels::inputs_on`, the cap
/// over p's bound wallets on the read's TDH day): REP, TDH, the score
/// REP + TDH and its level; and for a champion (rule version 17, its
/// Principal's flag) its Champion record as step 9 reads it at the read's
/// time: `frozen` when step 9 would refuse it as frozen, by the record or
/// by a score below zero; `paused`; the cap, the record's `outDay` and
/// `outToday`, and what is left of the cap on the read's UTC day.
/// `champion` is null for every other principal.
pub fn level_of(c: &Ctx<'_>, p: &B32) -> Result<LevelOf, ApiError> {
    let k = keys::principal(p);
    if !exists(c.state, &k)? {
        return Ok(LevelOf::Absent);
    }
    let pr: Principal = typed::get(c.state, &k)?;
    let Some((inputs, day)) = level_inputs(c, p)? else {
        let day = tdh::current_day(c.state)?.map_or(0, |d| d.day);
        return Ok(LevelOf::NoLists(day));
    };
    let ck = keys::champion(p);
    let champion = if pr.is_champion() && exists(c.state, &ck)? {
        let rec: Champion = typed::get(c.state, &ck)?;
        let t = c.at.time_ms;
        let today = chain_tx::champions::out_today(rec.out_day, rec.out_today, t);
        let below_zero = chain_tx::champions::score_negative(inputs.rep, inputs.tdh);
        json!({
            "frozen": rec.frozen_at(t) || below_zero,
            "frozenSinceMs": rec.frozen_since_ms,
            "clearAtMs": rec.clear_at_ms,
            "paused": rec.paused != 0,
            "dailyOutCap": rec.daily_out_cap.to_string(),
            "outDay": rec.out_day,
            "outToday": rec.out_today.to_string(),
            "capLeftToday": rec.daily_out_cap.saturating_sub(today).to_string(),
        })
    } else {
        J::Null
    };
    Ok(LevelOf::Found(json!({
        "principalId": h32(p),
        "rep": inputs.rep.to_string(),
        "tdh": inputs.tdh.to_string(),
        "tdhDay": day,
        "score": inputs.raw().to_string(),
        "level": inputs.level(),
        "champion": champion,
    })))
}

/// What `/v1/identities/{p}/tdh` finds for principal `p`.
pub enum TdhOf {
    /// No Principal record names it.
    Absent,
    /// The state holds no TdhDay record of the day asked.
    NoDay(u32),
    /// This node holds no lists of the day.
    NoLists(u32),
    Found(J),
}

/// p's TDH on TDH day `day`, or on the day the read's state reads when
/// `None`, and on the day before: the level's cap over the wallets bound
/// to p at the read, on each day's lists (P61 1.14). Both days use the same
/// wallets, so `change` is what the lists moved, never a binding. The day
/// before is null when the state no longer holds its TdhDay record or this
/// node holds no lists of it. Before the first day: day null and TDH 0, as
/// the level reads it.
pub fn identity_tdh(
    hub: &super::Hub,
    c: &Ctx<'_>,
    p: &B32,
    day: Option<u32>,
    breakdown: bool,
) -> Result<TdhOf, ApiError> {
    if !exists(c.state, &keys::principal(p))? {
        return Ok(TdhOf::Absent);
    }
    let found = match day {
        Some(n) => tdh::day_lists(c.state, n)?,
        None => tdh::current_day(c.state)?,
    };
    let Some(d) = found else {
        if let Some(n) = day {
            return Ok(TdhOf::NoDay(n));
        }
        let mut answer = json!({
            "principalId": h32(p),
            "day": null,
            "tdh": "0",
            "previousDay": null,
            "previousTdh": null,
            "change": null,
        });
        if breakdown {
            let wallets = bindings::bound_wallets(c.state, p)?;
            answer["breakdown"] = json!({
                "walletRoot": null, "tokenRoot": null,
                "wallets": wallets.iter().map(addr).collect::<Vec<_>>(), "parts": [],
            });
        }
        return Ok(TdhOf::Found(answer));
    };
    let mine = bindings::bound_wallets(c.state, p)?;
    let on = |d: &tdh::DayLists| -> Result<Option<u128>, ApiError> {
        let Some(t) = hub.tdh(d.day, &d.wallet_root) else { return Ok(None) };
        Ok(Some(chain_exec::ratings::cap::cap_wallets_on(&*t.lists, d, &mine)?))
    };
    let Some(held) = hub.tdh(d.day, &d.wallet_root) else { return Ok(TdhOf::NoLists(d.day)) };
    let mut explanation = None;
    let now = if breakdown {
        let applied: TdhDay = typed::get(c.state, &keys::tdh_day(d.day))?;
        let details = hub.details(d.day, &d.wallet_root, &applied.token_root);
        let mut parts = Vec::new();
        let amount = chain_exec::ratings::cap::cap_wallets_with_parts(&*held.lists, &d, &mine, |part, credited| {
            let figures = chain_node::engine::daily::cards::part_figures(&part, details.as_deref());
            parts.push(tdh_part(part, credited, &mine, figures));
        })?;
        explanation = Some(json!({
            "walletRoot": h32(&d.wallet_root), "tokenRoot": h32(&applied.token_root),
            "wallets": mine.iter().map(addr).collect::<Vec<_>>(), "parts": parts,
        }));
        amount
    } else {
        chain_exec::ratings::cap::cap_wallets_on(&*held.lists, &d, &mine)?
    };
    let before = match d.day.checked_sub(1) {
        Some(n) => tdh::day_lists(c.state, n)?,
        None => None,
    };
    let then = match &before {
        Some(b) => on(b)?.map(|t| (b.day, t)),
        None => None,
    };
    let change = then.map(|(_, t)| difference(now, t));
    let mut answer = json!({
        "principalId": h32(p),
        "day": d.day,
        "tdh": now.to_string(),
        "previousDay": then.map(|(n, _)| n),
        "previousTdh": then.map(|(_, t)| t.to_string()),
        "change": change,
    });
    if let Some(parts) = explanation {
        answer["breakdown"] = parts;
    }
    Ok(TdhOf::Found(answer))
}

/// Signed decimal difference without narrowing either unsigned amount.
pub(super) fn difference(now: u128, before: u128) -> String {
    if now >= before {
        (now - before).to_string()
    } else {
        format!("-{}", before - now)
    }
}

/// Even without the node's intermediate records, the applied leaves and
/// exact contribution are available. A split has no single profile boost.
pub(super) fn tdh_part(
    part: chain_exec::ratings::cap::CapPart<'_>,
    credited: u128,
    mine: &[[u8; 20]],
    figures: Option<&chain_node::engine::daily::details::Figures>,
) -> J {
    use chain_exec::ratings::cap::CapPart;
    let (kind, leaf, group, split) = match part {
        CapPart::Missing(w) => {
            return json!({
                "kind": "missing", "wallet": addr(w), "creditedTdh": credited.to_string(),
            })
        }
        CapPart::Wallet(l) => {
            return json!({
                "kind": "wallet", "wallet": addr(&l.wallet), "cid": h32(&l.cid),
                "walletTdh": l.wallet_tdh.to_string(), "walletCount": l.wallet_count,
                "creditedTdh": credited.to_string(), "figures": figures.map(detail_json),
            });
        }
        CapPart::Whole(l, g) => ("whole", l, g, None),
        CapPart::Split { leaf, cluster, own, all, share } => (
            "split",
            leaf,
            cluster,
            Some(json!({
                "ownWalletTdh": own.to_string(), "allWalletTdh": all.to_string(), "flooredShare": share.to_string(),
            })),
        ),
    };
    let members: Vec<_> = group
        .iter()
        .map(|l| {
            json!({
                "wallet": addr(&l.wallet), "walletTdh": l.wallet_tdh.to_string(), "bound": mine.contains(&l.wallet),
            })
        })
        .collect();
    json!({
        "kind": kind, "cid": h32(&leaf.cid), "members": members,
        "clusterTdh": leaf.identity_tdh.to_string(), "split": split,
        "creditedTdh": credited.to_string(), "figures": figures.map(detail_json),
    })
}

/// Whether p may claim a regular handle. Rule 21 reports `testEligible`
/// separately. Both names share `nextClaimAt` in Unix milliseconds. When
/// lists are missing, `level_unchecked` (formerly `tdh_unchecked`) leaves
/// the check to execution and `eligible` reflects the wait alone.
pub fn handle_claim(c: &Ctx<'_>, p: &B32) -> Result<J, ApiError> {
    let level =
        if c.rules.is_some_and(Rules::level_handles) { level_inputs(c, p)?.map(|(i, _)| i.level()) } else { None };
    handle_claim_with_level(c, p, level)
}

fn handle_claim_with_level(c: &Ctx<'_>, p: &B32, level: Option<u16>) -> Result<J, ApiError> {
    use chain_exec::handlers::handle;
    let Some(rules) = c.rules.filter(|r| r.handle_limits()) else {
        return Ok(json!({
            "eligible": true, "seasonedTdh": J::Null, "minTdh": J::Null, "nextClaimAt": J::Null,
            "shortNamesOpen": true, "reason": J::Null,
        }));
    };
    let now = c.at.time_ms;
    let next = handle::next_claim_at(c.state, rules, p)?.filter(|t| now < *t);
    if rules.level_handles() {
        let reason = match (next, level) {
            (Some(_), _) => Some("wait"),
            (None, Some(l)) if l < rules.handle_min_level => Some("level"),
            (None, None) => Some("level_unchecked"),
            _ => None,
        };
        let mut claim = level_handle_terms(rules);
        claim["level"] = json!(level);
        claim["eligible"] = json!(next.is_none() && level.is_none_or(|l| l >= rules.handle_min_level));
        claim["testEligible"] = json!(next.is_none());
        claim["nextClaimAt"] = json!(next);
        claim["reason"] = json!(reason);
        claim["seasonedTdh"] = J::Null;
        return Ok(claim);
    }
    let day = tdh::current_day(c.state)?;
    let seasoned = match (&day, &c.tdh) {
        (None, _) => Some(0),
        (Some(d), Some(t)) if t.day == d.day && t.roots.wallet_root == d.wallet_root => {
            Some(handle::seasoned_cap(c.state, rules, &*t.lists, p)?)
        }
        _ => None,
    };
    let min = u128::from(rules.handle_min_tdh);
    let reason = match (next, seasoned) {
        (Some(_), _) => Some("wait"),
        (None, Some(t)) if t < min => Some("tdh"),
        (None, None) => Some("tdh_unchecked"),
        _ => None,
    };
    Ok(json!({
        "eligible": next.is_none() && seasoned.is_none_or(|t| t >= min),
        "seasonedTdh": seasoned.map(|t| t.to_string()),
        "minTdh": min.to_string(),
        "nextClaimAt": next,
        "shortNamesOpen": handle::short_names_open(rules),
        "reason": reason,
    }))
}

/// Rule 21's limits for identity reads and the sign-up screen.
fn level_handle_terms(rules: &Rules) -> J {
    use chain_tx::text::{TEST_HANDLE_MAX_SUFFIX, TEST_HANDLE_MIN_SUFFIX, TEST_HANDLE_PREFIX};
    json!({
        "minLevel": rules.handle_min_level,
        "testPrefix": TEST_HANDLE_PREFIX,
        "testDisplayPrefix": "T-",
        "testMinSuffix": TEST_HANDLE_MIN_SUFFIX,
        "testMaxSuffix": TEST_HANDLE_MAX_SUFFIX,
        "minTdh": null,
        "claimWaitDays": rules.handle_claim_wait_ms.div_ceil(chain_tx::rules::DAY_MS),
        "shortNamesOpen": chain_exec::handlers::handle::short_names_open(rules),
    })
}

/// `GET /v1/handle-rules`: the handle limits in the rule set
/// at the read's next slot (`Ctx::rules`). Rule 21 gives the minimum
/// Level for regular names and the test namespace's prefix and lengths.
/// Earlier rows give the minimum seasoned TDH. The wait between claims is
/// in whole days rounded up. No principal is read.
pub fn handle_rules(c: &Ctx<'_>) -> J {
    use chain_exec::handlers::handle;
    use chain_tx::text::{HANDLE_MAX, HANDLE_MIN};
    const DAY_MS: u64 = 86_400_000;
    let Some(rules) = c.rules.filter(|r| r.handle_limits()) else {
        return J::Null;
    };
    let min_length =
        (HANDLE_MIN..=HANDLE_MAX).find(|&n| !handle::short_name_held(rules, &"a".repeat(n))).unwrap_or(HANDLE_MAX);
    if rules.level_handles() {
        let mut terms = level_handle_terms(rules);
        terms["seasonDays"] = json!(0);
        terms["minLength"] = json!(min_length);
        return terms;
    }
    json!({
        "minTdh": rules.handle_min_tdh.to_string(),
        "seasonDays": rules.handle_season_days,
        "claimWaitDays": rules.handle_claim_wait_ms.div_ceil(DAY_MS),
        "shortNamesOpen": handle::short_names_open(rules),
        "minLength": min_length,
    })
}

/// `GET /v1/channel-rules`: 6529 AI's paid channels' rules (P61 "6529 AI's
/// paid channels: rule version 15") in the rule set at the read's next
/// slot (`Ctx::rules`), for the screen that opens a channel. With
/// `at=head`, the read that screen makes, as with `handle-rules?at=head`,
/// they are the ones a CHANNEL_OPEN sent now meets; the default,
/// `at=finalized`, gives the rule set after the finalized block, which
/// lags the head's across a rule version's switch. It gives `minDeposit`
/// and `maxDeposit`, the least and the most a channel locks, in base units
/// (CH_MIN_DEPOSIT and CH_MAX_DEPOSIT, which step 6 checks);
/// `minLifetimeMs` and `maxLifetimeMs`, the shortest and longest time from
/// the opening block's time to the channel's end date (CH_MIN_LIFETIME
/// and CH_MAX_LIFETIME, which the handler checks); and `graceMs`, the
/// time after the end date in which claims and closes still count
/// (CH_GRACE). Each is the rule set's own value, so a later rule
/// version's change shows once it is in force. The opening block's time
/// comes after the send, so a screen keeps the end date a margin inside
/// the lifetimes: an end date of exactly the send time plus
/// `minLifetimeMs` is refused (BAD_EXPIRY). `null` under a rule set that
/// doesn't run the channels, before rule version 15. No state is read.
pub fn channel_rules(c: &Ctx<'_>) -> J {
    let Some(rules) = c.rules.filter(|r| r.ai_channels()) else {
        return J::Null;
    };
    json!({
        "minDeposit": rules.ch_min_deposit.to_string(),
        "maxDeposit": rules.ch_max_deposit.to_string(),
        "minLifetimeMs": rules.ch_min_lifetime,
        "maxLifetimeMs": rules.ch_max_lifetime,
        "graceMs": rules.ch_grace,
    })
}

/// `handle_claim` for p's claim of `handle` in particular: a short name
/// held back while the currency is $fake6529 makes it ineligible, with
/// reason `"short"` (`/v1/handles/{handle}?for=p`).
pub fn handle_claim_of(c: &Ctx<'_>, p: &B32, handle: &str) -> Result<J, ApiError> {
    // No claim history and no score can mean a real Level 0 identity.
    // Check it exists before offering it a test handle under Rule 21.
    let level_rules = c.rules.filter(|r| r.level_handles());
    if level_rules.is_some() && !exists(c.state, &keys::principal(p))? {
        return Err(ApiError::not_found("no identity has that principal id"));
    }
    let mut hc = handle_claim(c, p)?;
    if let Some(rules) = level_rules {
        // A live take-back belongs to this principal alone. Like execution
        // it skips all three limits, even while the shared wait is running.
        if rules.identity_extras && take_back(c, p)?.is_some_and(|tb| tb["handle"] == handle) {
            hc["takeBack"] = json!(true);
            hc["eligible"] = json!(true);
            hc["reason"] = J::Null;
            return Ok(hc);
        }
        if chain_tx::text::is_test_handle(handle) {
            hc["minLevel"] = json!(0);
            hc["eligible"] = hc["testEligible"].clone();
            if hc["eligible"] == true {
                hc["reason"] = J::Null;
            }
            return Ok(hc);
        }
    }
    let short =
        c.rules.filter(|r| r.handle_limits()).is_some_and(|r| chain_exec::handlers::handle::short_name_held(r, handle));
    if short {
        hc["eligible"] = json!(false);
        hc["reason"] = json!("short");
    }
    Ok(hc)
}

/// One identity's place by level: `(raw, level, principal id)`.
pub type RankRow = (i128, u16, B32);

/// Every identity (PERSON, not merged) by level: `(raw, level, p)`,
/// highest raw first, then by principal id. `None` when the state reads a
/// TDH day whose lists this node hasn't copied.
pub fn ranking(c: &Ctx<'_>) -> Result<Option<Vec<RankRow>>, ApiError> {
    let prefix = family::PRINCIPAL.to_be_bytes();
    let mut rows = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = c.state.range(&prefix, after.as_deref(), 4_096)?;
        let done = page.len() < 4_096;
        for (k, v) in &page {
            let p: B32 =
                k.get(2..34).and_then(|s| s.try_into().ok()).ok_or_else(|| ApiError::bad("a Principal key"))?;
            // At the version its header names: a champion's is version 2
            // (rule version 17), every other version 1.
            let pr = typed::from_value::<Principal>(v).map_err(|_| ApiError::bad("a Principal value"))?;
            if pr.kind != Principal::PERSON || pr.status == Principal::MERGED {
                continue;
            }
            let Some((inputs, _)) = level_inputs(c, &p)? else { return Ok(None) };
            rows.push((inputs.raw(), inputs.level(), p));
        }
        match page.last() {
            Some((k, _)) if !done => after = Some(k.clone()),
            _ => break,
        }
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0).then(a.2.cmp(&b.2)));
    Ok(Some(rows))
}

/// The identity a handle shows at the read's time `now_ms`: a CLAIMED
/// handle's holder; a RESERVED one's only while that holder's
/// `HandleTakeBack` names the handle and the reservation has not ended,
/// the name it may take back (the identity extras, E7, E15), as the
/// identity view's `takeBack`; any other RESERVED handle, whatever its
/// holder, is reserved for anyone (`null`), an ended one whose cooldown
/// item has not run yet included.
fn shown_holder(s: &State, handle: &str, hd: &Handle, now_ms: u64) -> Result<J, ApiError> {
    if hd.principal_id == ZERO32 {
        return Ok(J::Null);
    }
    if hd.status == Handle::RESERVED {
        if hd.reserved_until <= now_ms {
            return Ok(J::Null);
        }
        let tk = keys::handle_take_back(&hd.principal_id);
        if !exists(s, &tk)? || typed::get::<typed::HandleTakeBack, _>(s, &tk)?.handle != handle {
            return Ok(J::Null);
        }
    }
    Ok(json!(h32(&hd.principal_id)))
}

/// Claimed and reserved handles starting with `prefix`, shortest first,
/// then ascending (Handle's key is its length, then its bytes), after
/// `after`: `{ handle, status, principalId }`, the identity as
/// `shown_holder` shows it at the read's time `now_ms`.
pub fn handles_by_prefix(
    s: &State,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
    now_ms: u64,
) -> Result<(Rows, Option<String>), ApiError> {
    let max = chain_tx::text::HANDLE_MAX;
    if prefix.len() > max || after.is_some_and(|a| a.len() > max) {
        return Ok((Vec::new(), None));
    }
    let limit = limit.clamp(1, MAX_ROWS);
    let mut out = Vec::new();
    let mut last: Option<String> = None;
    let from_len = after.map_or(prefix.len().max(1), |a| a.len().max(prefix.len()).max(1));
    for len in from_len..=max {
        // `uint32 length || bytes`: one range per length.
        let mut key_prefix = family::HANDLE.to_be_bytes().to_vec();
        key_prefix.extend_from_slice(&(len as u32).to_be_bytes());
        key_prefix.extend_from_slice(prefix.as_bytes());
        let after_key = after.filter(|a| a.len() == len).map(keys::handle);
        let page = s.range(&key_prefix, after_key.as_deref(), limit - out.len())?;
        for (k, v) in &page {
            let name = String::from_utf8_lossy(k.get(6..).unwrap_or_default()).into_owned();
            let f = records::decode_value(family::HANDLE, v).map_err(|e| ApiError::bad(e.to_string()))?;
            let hd = <Handle as typed::Record>::from_fields(&f).ok_or_else(|| ApiError::bad("a Handle value"))?;
            out.push((
                json!({
                    "handle": name,
                    "status": if hd.status == Handle::CLAIMED { "claimed" } else { "reserved" },
                    "principalId": shown_holder(s, &name, &hd, now_ms)?,
                }),
                name.clone(),
            ));
            last = Some(name);
        }
        if out.len() == limit {
            return Ok((out, last));
        }
    }
    Ok((out, None))
}

/// The principal a handle names when CLAIMED.
pub fn principal_of_handle(s: &State, handle: &str) -> Result<Option<B32>, ApiError> {
    if handle.is_empty() || handle.len() > chain_tx::text::HANDLE_MAX {
        return Ok(None);
    }
    let k = keys::handle(handle);
    if !exists(s, &k)? {
        return Ok(None);
    }
    let hd: Handle = typed::get(s, &k)?;
    Ok((hd.status == Handle::CLAIMED).then_some(hd.principal_id))
}

/// The principal a wallet is bound to.
pub fn principal_of_wallet(s: &State, a: &[u8; 20]) -> Result<Option<B32>, ApiError> {
    Ok(chain_exec::policy::bound_to(s, a)?)
}

/// The principal a 6529.io profile's legacy ID was imported to.
pub fn principal_of_legacy(s: &State, uuid: &[u8; 16]) -> Result<Option<B32>, ApiError> {
    let k = keys::legacy_id(LegacyId::PROFILE, uuid);
    if !exists(s, &k)? {
        return Ok(None);
    }
    let l: LegacyId = typed::get(s, &k)?;
    Ok((l.object_id != ZERO32).then_some(l.object_id))
}

/// A page of identities ascending by principal id, after `after`.
pub fn identities(c: &Ctx<'_>, after: Option<&B32>, limit: usize) -> Result<(Rows, Option<String>), ApiError> {
    let limit = limit.clamp(1, MAX_IDENTITIES);
    let prefix = family::PRINCIPAL.to_be_bytes();
    let after_key = after.map(keys::principal);
    let page = c.state.range(&prefix, after_key.as_deref(), limit)?;
    let mut out = Vec::with_capacity(page.len());
    let mut last = None;
    for (k, _) in &page {
        let p: B32 = k.get(2..34).and_then(|s| s.try_into().ok()).ok_or_else(|| ApiError::bad("a Principal key"))?;
        if let Some(j) = identity(c, &p)? {
            out.push((j, h32(&p)));
        }
        last = Some(p);
    }
    let next = if page.len() == limit { last.map(|p| h32(&p)) } else { None };
    Ok((out, next))
}

/// Founder-run champions (rule version 17): a page of champions in the
/// order they were made, `ChampionAt[i]` from index `after + 1` (from 0
/// with no `after`) up to ChampionScan's `count`, each row's cursor its
/// index. With `founder`, that founder's alone: a page reads at most
/// `MAX_ROWS` entries and resumes after the last it read, so it may hold
/// fewer rows than `limit`, or none, and still name a next cursor. Empty
/// before the champions, which write no ChampionScan.
pub fn champions(
    c: &Ctx<'_>,
    after: Option<u32>,
    founder: Option<&B32>,
    limit: usize,
) -> Result<(Rows, Option<String>), ApiError> {
    let limit = limit.clamp(1, MAX_IDENTITIES);
    let sk = keys::champion_scan();
    let count = if exists(c.state, &sk)? { typed::get::<ChampionScan, _>(c.state, &sk)?.count } else { 0 };
    let mut i = after.map_or(0, |a| a.saturating_add(1));
    let (mut out, mut read) = (Vec::new(), 0usize);
    while i < count && out.len() < limit && read < MAX_ROWS {
        let at: ChampionAt = typed::get(c.state, &keys::champion_at(i))?;
        let rec: Champion = typed::get(c.state, &keys::champion(&at.champion))?;
        if founder.is_none_or(|f| rec.founder == *f) {
            out.push((champion_row(c, i, &at.champion, &rec)?, i.to_string()));
        }
        read += 1;
        i += 1;
    }
    // At least one entry was read whenever one is left, so `i - 1` is the
    // last read.
    let next = (i < count).then(|| (i - 1).to_string());
    Ok((out, next))
}

/// One champion's row: its index, its Champion's founder, charter, cap and
/// pause, its identity, and its level with its freeze and daily cap as
/// step 9 reads them (`level_of`), null where this node doesn't hold the
/// read's TDH lists.
fn champion_row(c: &Ctx<'_>, i: u32, champion: &B32, rec: &Champion) -> Result<J, ApiError> {
    let level = match level_of(c, champion)? {
        LevelOf::Found(j) => j,
        LevelOf::Absent | LevelOf::NoLists(_) => J::Null,
    };
    Ok(json!({
        "index": i,
        "champion": h32(champion),
        "founder": h32(&rec.founder),
        "charterHash": h32(&rec.charter_hash),
        "dailyOutCap": rec.daily_out_cap.to_string(),
        "paused": rec.paused != 0,
        "identity": identity(c, champion)?,
        "level": level,
    }))
}

/// Whether `handle` can be taken now, and by what rule.
pub fn handle_status(c: &Ctx<'_>, handle: &str) -> Result<J, ApiError> {
    let valid =
        c.rules.map_or_else(|| chain_tx::text::is_handle(handle), |rules| chain_tx::text::is_handle_at(handle, rules));
    if !valid {
        let rule = if c.rules.is_some_and(Rules::level_handles) {
            "Use 3 to 15 characters or T- followed by 8 to 13 characters. Use a-z, 0-9 and _."
        } else {
            "3 to 15 bytes of a-z, 0-9 and _, lowercase"
        };
        return Ok(json!({
            "handle": handle,
            "valid": false,
            "available": false,
            "status": "invalid",
            "rule": rule,
        }));
    }
    let k = keys::handle(handle);
    if !exists(c.state, &k)? {
        return Ok(json!({ "handle": handle, "valid": true, "available": true, "status": "free" }));
    }
    let hd: Handle = typed::get(c.state, &k)?;
    let (status, available) = match hd.status {
        Handle::CLAIMED => ("claimed", false),
        Handle::RESERVED => ("reserved", hd.reserved_until <= c.at.time_ms),
        _ => ("other", false),
    };
    Ok(json!({
        "handle": handle,
        "valid": true,
        "available": available,
        "status": status,
        "principalId": shown_holder(c.state, handle, &hd, c.at.time_ms)?,
        "since": hd.since,
        "reservedUntil": if hd.status == Handle::RESERVED { json!(hd.reserved_until.to_string()) } else { J::Null },
    }))
}

// ------------------------------------------------------------ membership

/// MembershipLog at the read.
pub fn membership_log(s: &State) -> Result<J, ApiError> {
    let l: MembershipLog = typed::get(s, &keys::membership_log())?;
    Ok(json!({ "head": h32(&l.head), "changes": l.changes, "wallets": l.wallets }))
}

pub fn membership_day_json(day: u32, d: &MembershipDay) -> J {
    json!({ "day": day, "height": d.height, "head": h32(&d.head), "changes": d.changes, "wallets": d.wallets })
}

/// `MembershipDay[day]` at the read, `None` when absent.
pub fn membership_day(s: &State, day: u32) -> Result<Option<MembershipDay>, ApiError> {
    let k = keys::membership_day(day);
    if !exists(s, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get(s, &k)?))
}

/// An asset's kind in words: the currency, an asset a member created
/// (rule version 12), a bridged asset, or a pool's share, kind 4, which no
/// rule version opens yet.
fn asset_kind_name(kind: u8) -> &'static str {
    match kind {
        1 => "currency",
        2 => "created",
        3 => "bridged",
        4 => "share",
        _ => "other",
    }
}

/// An asset at the read (P61 4.3's Asset, and for a created asset its
/// AssetMeta, "Created assets: rule version 12"): its kind, symbol,
/// decimals, cap, what is issued and burned, its controller (null for
/// none), its creator, when it was made and its metadata's CID, its ASSET
/// number, and whether it is a test asset (rule X: made before the switch
/// to $6529, which then only burns). `None` when it has no Asset record.
pub fn asset(s: &State, id: &B32) -> Result<Option<J>, ApiError> {
    let k = keys::asset(id);
    if !exists(s, &k)? {
        return Ok(None);
    }
    let a: Asset = typed::get(s, &k)?;
    let meta = keys::asset_meta(id);
    let m: Option<AssetMeta> = if exists(s, &meta)? { Some(typed::get(s, &meta)?) } else { None };
    let number = chain_exec::numbers::number_of(s, chain_exec::numbers::kind::ASSET, &ZERO32, id)?;
    let test = chain_exec::handlers::asset::is_test_asset(s, id, &a)?;
    let opt32 = |b: &B32| if *b == ZERO32 { J::Null } else { json!(h32(b)) };
    Ok(Some(json!({
        "assetId": h32(id),
        "kind": a.kind,
        "kindName": asset_kind_name(a.kind),
        "symbol": a.symbol,
        "decimals": a.decimals,
        "cap": a.cap.to_string(),
        "issued": a.issued.to_string(),
        "burned": a.burned.to_string(),
        "supply": a.issued.saturating_sub(a.burned).to_string(),
        "controller": opt32(&a.controller),
        "creator": m.as_ref().map_or(J::Null, |m| opt32(&m.creator)),
        "createdMs": m.as_ref().map(|m| m.created_ms),
        "metadataCid": m.as_ref().filter(|m| !m.metadata_cid.is_empty()).map(|m| h(&m.metadata_cid)),
        "number": number,
        "testAsset": test,
    })))
}

/// A page of one wallet's balances of every asset it holds, ascending by
/// asset id: each asset's id, the amount in base units, and its kind,
/// symbol and decimals, so a page can write the amount.
pub fn wallet_assets(
    s: &State,
    a: &[u8; 20],
    after: Option<&B32>,
    limit: usize,
) -> Result<(Rows, Option<String>), ApiError> {
    let limit = limit.clamp(1, MAX_ROWS);
    let w = address_word(a);
    let prefix = KeyBuilder::new(family::BALANCE).u8(HolderKind::Address as u8).b32(&w).build();
    let after_key = after.map(|x| keys::balance(HolderKind::Address, &w, x));
    let page = s.range(&prefix, after_key.as_deref(), limit)?;
    let mut out = Vec::with_capacity(page.len());
    let mut last = None;
    for (k, _) in &page {
        let id = b32_at(k, prefix.len()).ok_or_else(|| ApiError::bad("a balance key"))?;
        let b: Balance = typed::get(s, k)?;
        let ak = keys::asset(&id);
        let row = if exists(s, &ak)? {
            let x: Asset = typed::get(s, &ak)?;
            json!({ "assetId": h32(&id), "amount": b.amount.to_string(), "kind": x.kind,
                    "kindName": asset_kind_name(x.kind), "symbol": x.symbol, "decimals": x.decimals })
        } else {
            json!({ "assetId": h32(&id), "amount": b.amount.to_string(), "kind": null, "kindName": null,
                    "symbol": null, "decimals": null })
        };
        out.push((row, h32(&id)));
        last = Some(id);
    }
    let next = if page.len() == limit { last.map(|x| h32(&x)) } else { None };
    Ok((out, next))
}

/// A page of the bound wallets at the read, ascending by wallet.
pub fn members(s: &State, after: Option<&[u8; 20]>, limit: usize) -> Result<(Rows, Option<String>), ApiError> {
    let limit = limit.clamp(1, MAX_MEMBERS);
    let prefix = family::ADDRESS_BINDING.to_be_bytes();
    let after_key = after.map(keys::address_binding);
    let page = s.range(&prefix, after_key.as_deref(), limit)?;
    let mut out = Vec::with_capacity(page.len());
    let mut last = None;
    for (k, v) in &page {
        let w: [u8; 20] = k.get(2..22).and_then(|s| s.try_into().ok()).ok_or_else(|| ApiError::bad("a binding key"))?;
        let f = records::decode_value(family::ADDRESS_BINDING, v).map_err(|e| ApiError::bad(e.to_string()))?;
        let ab = <AddressBinding as typed::Record>::from_fields(&f).ok_or_else(|| ApiError::bad("a binding value"))?;
        out.push((json!({ "wallet": addr(&w), "principalId": h32(&ab.principal_id), "via": ab.via }), h(&w)));
        last = Some(w);
    }
    let next = if page.len() == limit { last.map(|w| h(&w)) } else { None };
    Ok((out, next))
}

/// One wallet's membership: its identity and the identity's wallets.
pub fn wallet_membership(s: &State, a: &[u8; 20]) -> Result<J, ApiError> {
    let k = keys::address_binding(a);
    if !exists(s, &k)? {
        let left = chain_exec::membership::left(s, a)?;
        return Ok(json!({
            "wallet": addr(a),
            "principalId": J::Null,
            "leftAt": left.map(|l| json!({ "leftMs": l.left_ms, "from": h32(&l.from) })),
        }));
    }
    let ab: AddressBinding = typed::get(s, &k)?;
    let wallets = bindings::bound_wallets(s, &ab.principal_id)?;
    // The height the wallet got its number in this identity: its first
    // binding to it (a wallet that left and came back keeps the first; the
    // feed's history has each change).
    let number = chain_state::keys::id_to_number(
        chain_exec::numbers::kind::BOUND_ADDRESS,
        &ab.principal_id,
        &chain_tx::hash::address_word(a),
    );
    let first_bound = match chain_state::records::read(s, &number) {
        Ok(f) => f.get(1).and_then(chain_tx::schema::Value::as_uint).map(|h| h as u64),
        Err(_) => None,
    };
    Ok(json!({
        "wallet": addr(a),
        "principalId": h32(&ab.principal_id),
        "firstBoundHeight": first_bound,
        "via": ab.via,
        "index": ab.index,
        "boundCycle": ab.bound_cycle,
        "wallets": wallets.iter().map(addr).collect::<Vec<_>>(),
    }))
}

/// An identity's control under the identity control rule: whether the
/// rule decides for it (no policy in force), each bound wallet's standing
/// (`senior`, `probation` or `junior`, chain-exec's `control::Clock`), how
/// many senior signatures apply a change at once, and its pending control
/// changes, oldest first, each with its id (POLICY_CANCEL kind 4's
/// `proposalId`), kind, proposer, wallet and due time; and the changes that
/// lapsed when they came due, kept until p's next control change, each with
/// its reason in words and its code, and when it lapsed. `None` for a
/// principal that does not exist.
pub fn control(s: &State, p: &B32, rules: &chain_tx::rules::Rules, now_ms: u64) -> Result<Option<J>, ApiError> {
    use chain_exec::control::{lapse, lapsed_changes, pending_changes, Clock, Standing, Wallets};
    use chain_tx::envelope::{CHANGE_FIRST_POLICY, CHANGE_JOIN, CHANGE_REMOVE};
    if !exists(s, &keys::principal(p))? {
        return Ok(None);
    }
    let policy = exists(s, &keys::account_policy(p))?;
    let clock = Clock::read(s, rules, now_ms)?;
    let ws = Wallets::read(s, p, &clock)?;
    let standing = |x: Standing| match x {
        Standing::Senior => "senior",
        Standing::Probation => "probation",
        Standing::Junior => "junior",
    };
    let kind = |k: u8| match k {
        CHANGE_JOIN => "join",
        CHANGE_REMOVE => "remove",
        CHANGE_FIRST_POLICY => "firstPolicy",
        _ => "unknown",
    };
    let seniors = ws.seniors();
    let change = |id: &B32, c: &chain_exec::typed::ControlChange| {
        json!({
            "changeId": h32(id),
            "kind": kind(c.kind),
            "proposer": addr(&c.proposer),
            "wallet": (c.kind != CHANGE_FIRST_POLICY).then(|| addr(&c.wallet)),
            "policyMembers": c.policy.as_ref().map(|x| x.members.len()),
            "dueMs": c.due_ms,
        })
    };
    let pending: Vec<J> = pending_changes(s, p)?.iter().map(|(id, c)| change(id, c)).collect();
    let lapsed: Vec<J> = lapsed_changes(s, p)?
        .iter()
        .map(|(id, c)| {
            let mut v = change(id, c);
            v["lapsedMs"] = json!(c.lapsed_ms);
            v["reason"] = json!(lapse::word(c.reason));
            v["reasonCode"] = json!(c.reason);
            v
        })
        .collect();
    Ok(Some(json!({
        "principalId": h32(p),
        "controlRule": rules.control_rule(),
        "decides": rules.control_rule() && !policy,
        "policyInForce": policy,
        "tdhDay": clock.tdh_day,
        "wallets": ws.list.iter().map(|(w, x)| json!({ "wallet": addr(w), "standing": standing(*x) })).collect::<Vec<_>>(),
        "seniors": seniors,
        // With no senior wallet no change can be made: no count applies it.
        "atOnceSigners": (seniors > 0).then_some(seniors / 2 + 1),
        "memberChangeDelayMs": rules.member_change_delay_ms,
        "pending": pending,
        "lapsed": lapsed,
    })))
}

// ------------------------------------------------------------ delegations

/// A delegation as JSON, `expired` at the read's block time.
pub fn delegation_json(k: &DelegationKey, d: &Delegation, time_ms: u64) -> J {
    let holder = if k.scope == Delegation::ADDRESS {
        word_address(&k.holder).map_or_else(|| json!(h32(&k.holder)), |a| addr(&a))
    } else {
        json!(h32(&k.holder))
    };
    json!({
        "scope": if k.scope == Delegation::IDENTITY { "identity" } else { "wallet" },
        "holder": holder,
        "collection": addr(&k.collection),
        "delegate": addr(&k.delegate),
        "useCase": k.use_case,
        "allTokens": k.all_tokens == 1,
        "tokenId": h32(&k.token_id),
        "expiry": d.expiry.to_string(),
        "expired": d.expired_at(time_ms),
        "source": if d.source == Delegation::IMPORTED { "imported" } else { "set" },
        "setHeight": d.set_height,
        "ethBlock": d.eth_block,
        "logIndex": d.log_index,
        "setBy": addr(&d.set_by),
    })
}

/// Which delegation list a route reads.
#[derive(Clone, Copy, Debug)]
pub enum DelegList {
    Holder(Holder),
    Delegate([u8; 20]),
    Collection([u8; 20]),
    UseCase(u16),
}

/// A page of delegations.
pub fn delegations(
    c: &Ctx<'_>,
    list: DelegList,
    filter: &Filter,
    after: Option<&[u8]>,
    limit: usize,
) -> Result<(Rows, Option<String>), ApiError> {
    let limit = limit.clamp(1, query::MAX_PAGE);
    let page: DelegPage = match list {
        DelegList::Holder(holder) => query::by_holder(c.state, holder, filter, after, limit)?,
        DelegList::Delegate(d) => query::by_delegate(c.state, &d, filter, after, limit)?,
        DelegList::Collection(col) => query::by_collection(c.state, &col, filter, after, limit)?,
        DelegList::UseCase(u) => query::by_use_case(c.state, u, filter, after, limit)?,
    };
    // Each record's cursor: its key in the family the list walks.
    let cursor = |k: &DelegationKey| match list {
        DelegList::Holder(_) | DelegList::UseCase(_) => k.record(),
        DelegList::Delegate(_) => k.by_delegate(),
        DelegList::Collection(_) => k.by_collection(),
    };
    let rows = page.records.iter().map(|(k, d)| (delegation_json(k, d, c.at.time_ms), h(&cursor(k)))).collect();
    Ok((rows, page.next.map(|n| h(&n))))
}

/// The holders whose records cover wallet `a`: its own, then its
/// identity's.
pub fn holders(s: &State, a: &[u8; 20]) -> Result<Vec<Holder>, ApiError> {
    Ok(query::holders_of_wallet(s, a)?)
}

/// The use cases an identity with a policy answers from its own records
/// alone (E29's reader rule): every use, minting and airdrops.
pub const IDENTITY_ONLY_USE_CASES: [u64; 3] = [1, 2, 3];

/// The holders an identity's delegation answer reads here (the airdrop
/// route's one delegate): chain-exec's fold, each wallet bound to p and
/// then p (`query::holders_of_identity`), but p alone while p has an
/// identity policy, in force or pending (its AccountPolicy record). A
/// bound wallet sets its own ADDRESS records at principal zero, which p's
/// MONEY rule does not govern, so one stolen wallet could otherwise point
/// p's airdrops at the thief, newer or in an earlier tier (the safety
/// audit's E29). The identity's own records, set and revoked under MONEY,
/// decide alone. A reader rule, not consensus. With them, whether it read
/// p's own records alone (the route's `identityRecordsOnly`).
///
/// The rule covers use cases 1, 2 and 3 (`IDENTITY_ONLY_USE_CASES`). The
/// airdrop answer, this function's one caller, reads 3 and then 1
/// (`query::one_delegate`), so dropping the bound wallets is that rule. A
/// future answer route that reads another use case must filter 1, 2 and 3
/// per record, not drop the holder.
pub fn identity_answer_holders(s: &State, p: &B32) -> Result<(Vec<Holder>, bool), ApiError> {
    if has_policy(s, p)? {
        return Ok((vec![Holder::Identity(*p)], true));
    }
    Ok((query::holders_of_identity(s, p)?, false))
}

// ------------------------------------------------------------ ratings

fn matter_name(m: u8) -> &'static str {
    match m {
        REP => "rep",
        NIC => "nic",
        super::waves::MATTER_WAVE_REP => "wave",
        _ => "other",
    }
}

/// A matter from a query: `rep`, `nic`, `wave` (wave REP, rule version 7's
/// state matter 3), or none for every matter.
pub fn matter_of(s: Option<&str>) -> Result<Option<u8>, ApiError> {
    match s {
        None | Some("") => Ok(None),
        Some("rep") => Ok(Some(REP)),
        Some("nic") => Ok(Some(NIC)),
        Some("wave") => Ok(Some(super::waves::MATTER_WAVE_REP)),
        Some(o) => Err(ApiError::bad(format!("{o}: a matter is rep, nic or wave"))),
    }
}

/// A REP category as `{ id, name }`: ALL's name "ALL", zero's null.
pub fn category_json(s: &State, id: &B32) -> Result<J, ApiError> {
    if *id == ALL {
        return Ok(json!({ "id": h32(id), "name": "ALL" }));
    }
    if *id == ZERO32 {
        return Ok(json!({ "id": h32(id), "name": J::Null }));
    }
    let k = keys::category(id);
    let name = if exists(s, &k)? { json!(typed::get::<Category, _>(s, &k)?.name) } else { J::Null };
    Ok(json!({ "id": h32(id), "name": name }))
}

fn b32_at(k: &[u8], at: usize) -> Option<B32> {
    k.get(at..at + 32)?.try_into().ok()
}

/// The ratings `target` received, by matter, category, then rater.
pub fn ratings_by_target(
    s: &State,
    target: &B32,
    matter: Option<u8>,
    after: Option<&[u8]>,
    limit: usize,
) -> Result<(Rows, Option<String>), ApiError> {
    let limit = limit.clamp(1, MAX_ROWS);
    let mut prefix = KeyBuilder::new(family::RATING_BY_TARGET).u8(TARGET_PRINCIPAL).b32(target);
    if let Some(m) = matter {
        prefix = prefix.u8(m);
    }
    let page = s.range(&prefix.build(), after, limit)?;
    let mut out = Vec::with_capacity(page.len());
    for (k, _) in &page {
        // RatingByTarget[targetKind, target, matter, category, rater].
        let m = *k.get(35).ok_or_else(|| ApiError::bad("a rating key"))?;
        let (category, rater) = (b32_at(k, 36), b32_at(k, 68));
        let (Some(category), Some(rater)) = (category, rater) else { return Err(ApiError::bad("a rating key")) };
        let r: Rating = typed::get(s, &keys::rating(&rater, m, TARGET_PRINCIPAL, target, &category))?;
        out.push((
            json!({
                "rater": h32(&rater),
                "target": h32(target),
                "matter": matter_name(m),
                "category": category_json(s, &category)?,
                "value": r.value,
                "updatedHeight": r.updated_height,
                "viaGrant": if r.via_grant == ZERO32 { J::Null } else { json!(h32(&r.via_grant)) },
            }),
            h(k),
        ));
    }
    let next = if page.len() == limit { page.last().map(|(k, _)| h(k)) } else { None };
    Ok((out, next))
}

/// The ratings `rater` gave, by matter, target kind, target, category.
pub fn ratings_by_rater(
    s: &State,
    rater: &B32,
    matter: Option<u8>,
    after: Option<&[u8]>,
    limit: usize,
) -> Result<(Rows, Option<String>), ApiError> {
    let limit = limit.clamp(1, MAX_ROWS);
    let mut prefix = KeyBuilder::new(family::RATING).b32(rater);
    if let Some(m) = matter {
        prefix = prefix.u8(m);
    }
    let page = s.range(&prefix.build(), after, limit)?;
    let mut out = Vec::with_capacity(page.len());
    for (k, v) in &page {
        // Rating[rater, matter, targetKind, target, category].
        let m = *k.get(34).ok_or_else(|| ApiError::bad("a rating key"))?;
        let kind = *k.get(35).ok_or_else(|| ApiError::bad("a rating key"))?;
        let (Some(target), Some(category)) = (b32_at(k, 36), b32_at(k, 68)) else {
            return Err(ApiError::bad("a rating key"));
        };
        let f = records::decode_value(family::RATING, v).map_err(|e| ApiError::bad(e.to_string()))?;
        let r = <Rating as typed::Record>::from_fields(&f).ok_or_else(|| ApiError::bad("a rating value"))?;
        out.push((
            json!({
                "rater": h32(rater),
                "targetKind": kind,
                "target": h32(&target),
                "matter": matter_name(m),
                "category": category_json(s, &category)?,
                "value": r.value,
                "updatedHeight": r.updated_height,
                "viaGrant": if r.via_grant == ZERO32 { J::Null } else { json!(h32(&r.via_grant)) },
            }),
            h(k),
        ));
    }
    let next = if page.len() == limit { page.last().map(|(k, _)| h(k)) } else { None };
    Ok((out, next))
}

/// `target`'s totals by matter and category: REP's ALL and each category,
/// NIC's one.
pub fn rating_totals(s: &State, target: &B32, matter: Option<u8>) -> Result<Vec<J>, ApiError> {
    let mut prefix = KeyBuilder::new(family::RATING_TOTAL).u8(TARGET_PRINCIPAL).b32(target);
    if let Some(m) = matter {
        prefix = prefix.u8(m);
    }
    let prefix = prefix.build();
    let mut out = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = s.range(&prefix, after.as_deref(), MAX_ROWS)?;
        let done = page.len() < MAX_ROWS;
        for (k, v) in &page {
            // RatingTotal[targetKind, target, matter, category].
            let m = *k.get(35).ok_or_else(|| ApiError::bad("a total key"))?;
            let category = b32_at(k, 36).ok_or_else(|| ApiError::bad("a total key"))?;
            let f = records::decode_value(family::RATING_TOTAL, v).map_err(|e| ApiError::bad(e.to_string()))?;
            let t = <RatingTotal as typed::Record>::from_fields(&f).ok_or_else(|| ApiError::bad("a total value"))?;
            out.push(json!({
                "matter": matter_name(m),
                "category": category_json(s, &category)?,
                "total": t.sum.to_string(),
                "raters": t.raters,
            }));
            after = Some(k.clone());
        }
        if done || out.len() >= 10 * MAX_ROWS {
            return Ok(out);
        }
    }
}

// ------------------------------------------------------------ TDH

/// The TDH day the state reads now, with its header and roots; `None`
/// before the first day.
pub fn tdh_latest(c: &Ctx<'_>) -> Result<Option<J>, ApiError> {
    let Some(d) = tdh::current_day(c.state)? else { return Ok(None) };
    Ok(Some(tdh_day_json(c.state, d.day, c.tdh.as_deref())?))
}

/// `TdhDay[day]` as JSON, and whether this node holds its lists.
pub fn tdh_day_json(s: &State, day: u32, held: Option<&TdhHeld>) -> Result<J, ApiError> {
    let t: TdhDay = typed::get(s, &keys::tdh_day(day))?;
    let holds = held.is_some_and(|h| h.day == day && h.roots.wallet_root == t.wallet_root);
    Ok(json!({
        "day": day,
        "boundary": t.boundary,
        "tdhRuleId": h32(&t.tdh_rule_id),
        "cutoff": { "number": t.cutoff_number, "hash": h32(&t.cutoff_hash), "timestamp": t.cutoff_timestamp },
        "walletRoot": h32(&t.wallet_root),
        "walletCount": t.wallet_count,
        "identityCount": t.identity_count,
        "totalTdh": t.total_tdh.to_string(),
        "tokenRoot": h32(&t.token_root),
        "tokenCount": t.token_count,
        "changesRoot": h32(&t.changes_root),
        "changesCount": t.changes_count,
        "pairsRoot": h32(&t.pairs_root),
        "pairsCount": t.pairs_count,
        "actorsRoot": h32(&t.actors_root),
        "actorsCount": t.actors_count,
        "listsHeld": holds,
    }))
}

pub fn leaf_json(l: &TdhLeaf) -> J {
    json!({
        "wallet": addr(&l.wallet),
        "cid": h32(&l.cid),
        "identityTdh": l.identity_tdh.to_string(),
        "walletTdh": l.wallet_tdh.to_string(),
        "walletCount": l.wallet_count,
    })
}

/// A page of a day's wallet list, ascending by wallet.
pub fn tdh_wallets(t: &TdhHeld, after: Option<&[u8; 20]>, limit: usize) -> (Rows, Option<String>) {
    let limit = limit.clamp(1, MAX_TDH_ROWS);
    let leaves = t.leaves();
    let start = after.map_or(0, |a| leaves.partition_point(|l| l.wallet <= *a));
    let page = &leaves[start..leaves.len().min(start + limit)];
    let next = if start + page.len() < leaves.len() { page.last().map(|l| h(&l.wallet)) } else { None };
    (page.iter().map(|l| (leaf_json(l), h(&l.wallet))).collect(), next)
}

fn identity_row_json(r: &IdentityRow) -> J {
    json!({
        "cid": h32(&r.cid),
        "identityTdh": r.identity_tdh.to_string(),
        "wallets": r.wallets.iter().map(addr).collect::<Vec<_>>(),
    })
}

/// A token id as text: decimal when it fits 128 bits, else `0x` hex.
pub fn token_id_text(id: &[u8; 32]) -> String {
    if id[..16].iter().all(|b| *b == 0) {
        let mut low = [0u8; 16];
        low.copy_from_slice(&id[16..]);
        u128::from_be_bytes(low).to_string()
    } else {
        h(id)
    }
}

/// A token row's place in the token list: cid, contract, tokenId.
pub fn token_key(r: &TokenRow) -> Vec<u8> {
    let mut k = Vec::with_capacity(84);
    k.extend_from_slice(&r.cid);
    k.extend_from_slice(&r.contract);
    k.extend_from_slice(&r.token_id);
    k
}

/// A page of a day's token list in its order (cid, contract, tokenId),
/// after the key `after` ([`token_key`]).
pub fn tdh_tokens(rows: &[TokenRow], after: Option<&[u8]>, limit: usize) -> (Rows, Option<String>) {
    let limit = limit.clamp(1, MAX_TDH_ROWS);
    let start = after.map_or(0, |a| rows.partition_point(|r| token_key(r).as_slice() <= a));
    let page = &rows[start..rows.len().min(start + limit)];
    let next = if start + page.len() < rows.len() { page.last().map(|r| h(&token_key(r))) } else { None };
    let out = page
        .iter()
        .map(|r| {
            let row = json!({
                "cid": h32(&r.cid),
                "contract": addr(&r.contract),
                "tokenId": token_id_text(&r.token_id),
                "tokenTdh": r.token_tdh.to_string(),
            });
            (row, h(&token_key(r)))
        })
        .collect();
    (out, next)
}

/// A page of a day's clusters, ascending by cid.
pub fn tdh_identities(t: &TdhHeld, after: Option<&B32>, limit: usize) -> (Rows, Option<String>) {
    let limit = limit.clamp(1, MAX_TDH_ROWS);
    let rows = t.identities();
    let start = after.map_or(0, |a| rows.partition_point(|r| r.cid <= *a));
    let page = &rows[start..rows.len().min(start + limit)];
    let next = if start + page.len() < rows.len() { page.last().map(|r| h32(&r.cid)) } else { None };
    (page.iter().map(|r| (identity_row_json(r), h32(&r.cid))).collect(), next)
}

/// Keep the per-day calculation distinct from a change between two days.
/// All TDH amounts and fixed-point factors are decimal strings.
pub fn detail_json(f: &chain_node::engine::daily::details::Figures) -> J {
    let b = &f.boost;
    json!({
        "wallets": f.wallets.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "tokenCount": f.tokens.len(), "maxEdition": f.max_edition.to_string(),
        "balance": f.balance.to_string(), "raw": f.raw.to_string(), "base": f.base.to_string(),
        "tdh": f.final_tdh.to_string(), "rateE4": f.rate_e4.to_string(),
        "bonusTdh": difference(f.final_tdh, f.base),
        "roundingCents": difference(f.final_tdh * 100, f.base * f.beta),
        "boost": {
            "multiplierCents": f.beta.to_string(), "fullSets": b.sets.to_string(),
            "seasonIds": f.season_ids, "completeSeasons": b.complete_seasons.to_string(), "seasonsU": b.seasons_u.to_string(),
            "additionalSetsU": b.additional_sets_u.to_string(), "genesisU": b.genesis_u.to_string(),
            "nakamotoU": b.nakamoto_u.to_string(), "gradients": b.gradients.to_string(),
            "countedGradients": b.counted_gradients.to_string(), "gradientsU": b.gradients_u.to_string(),
        },
    })
}

pub fn detail_rows(
    f: &chain_node::engine::daily::details::Figures,
    start: usize,
    limit: usize,
) -> Result<(Rows, Option<String>), ApiError> {
    if start > f.tokens.len() {
        return Err(ApiError::bad("after exceeds the token count"));
    }
    let end = start.saturating_add(limit).min(f.tokens.len());
    let rows = f.tokens[start..end]
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let row = json!({
                "collection": t.collection.name(), "contract": t.contract.to_string(), "tokenId": t.id.to_string(),
                "balance": t.balance.to_string(), "positiveCopies": t.positive_copies.to_string(),
                "raw": t.raw.to_string(), "base": t.base.to_string(), "tdh": t.final_tdh.to_string(),
                "rateCents": t.rate_cents.to_string(), "rateDenominator": t.denominator.to_string(),
                "rateE4": (t.rate_cents * u128::from(t.positive_copies) * f.beta).to_string(),
            });
            (row, (start + i + 1).to_string())
        })
        .collect();
    Ok((rows, (end < f.tokens.len()).then(|| end.to_string())))
}

/// A wallet's leaf on the day, its cluster, and its identity at the read.
pub fn tdh_wallet(c: &Ctx<'_>, t: &TdhHeld, a: &[u8; 20]) -> Result<J, ApiError> {
    let leaves = t.leaves();
    let leaf = leaves.binary_search_by(|l| l.wallet.cmp(a)).ok().map(|i| leaves[i]);
    let cluster: Vec<J> = match leaf {
        Some(l) => leaves.iter().filter(|x| x.cid == l.cid).map(|x| addr(&x.wallet)).collect(),
        None => Vec::new(),
    };
    Ok(json!({
        "day": t.day,
        "wallet": addr(a),
        "leaf": leaf.as_ref().map(leaf_json),
        "cluster": cluster,
        "principalId": principal_of_wallet(c.state, a)?.map(|p| h32(&p)),
    }))
}

// ------------------------------------------------------------ records

/// Any record at the read, decoded through the family table.
pub fn state_record(s: &State, key: &[u8]) -> Result<J, ApiError> {
    chain_state::state::check_entry(key, None).map_err(|e| ApiError::bad(format!("not a state key: {e}")))?;
    let v = chain_state::state::StateView::get(s, key)?;
    Ok(super::json::record_json(key, v.as_deref()))
}

/// A key's proof at the read: a TreeProof against its tree's root, and,
/// when this node holds the block's header fields, the StateProof v1 bound
/// to the block's root (CHAIN-SPEC 4.6).
pub fn proof(side: &Side, key: &[u8]) -> Result<J, ApiError> {
    chain_state::state::check_entry(key, None).map_err(|e| ApiError::bad(format!("not a state key: {e}")))?;
    let p = side.state.prove(key)?;
    let (app, reg) = side.state.roots();
    let tree_root = if p.root == 1 { app } else { reg };
    let mut out = json!({
        "key": h(key),
        "tree": if p.root == 1 { "app" } else { "registration" },
        "treeRoot": h32(&tree_root),
        "member": p.value.is_some(),
        "record": super::json::record_json(key, p.value.as_deref()),
        "treeProof": h(&p.encode()),
        "blockRoot": h32(&side.at.root),
        "stateProof": J::Null,
    });
    if let Some(b) = &side.binding {
        let fits = b.fields.app_state_root == app && b.fields.registration_root == reg;
        if fits {
            let sp = StateProof {
                header_version: b.header_version,
                header_fields_hash: b.header_fields_hash,
                fields: b.fields.clone(),
                proof: p,
            };
            out["stateProof"] = json!(h(&sp.encode()));
            out["stateProofBlockRoot"] = json!(h32(&sp.block_root()));
        }
    }
    Ok(out)
}

/// An address's word, for a holder given as an address.
pub fn wallet_holder(a: &[u8; 20]) -> B32 {
    address_word(a)
}

// ------------------------------------------------- the 6529 NFT market

/// The most stored orders one answer lists.
pub const MAX_ORDERS: usize = 1_000;

/// Which stored orders a list keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderFilter {
    /// A wallet's own listings, by its address word.
    Maker(B32),
    /// Every listing of one work.
    Work(B32),
}

/// A stored order (rule version 14's market) as the API writes it: its
/// ID, the selling wallet, what it sells and what is left of it, its terms,
/// its price at the read's block time (a falling price moves), and the item
/// it clears in (`chain_exec::handlers::market::item_of`). Amounts and
/// counts of 64 bits or more are decimal strings; times are Unix ms.
pub fn order_json(c: &Ctx<'_>, id: &B32, o: &chain_exec::typed::Order) -> J {
    use chain_exec::handlers::market::{item_of, price_at};
    let wallet = |w: &B32| word_address(w).map_or(J::Null, |a| json!(h(&a)));
    json!({
        "order": h32(id),
        "maker": wallet(&o.maker),
        "side": if o.side == 1 { "sell" } else { "buy" },
        "workId": h32(&o.work_id),
        "classIndex": o.class_index,
        "serial": o.serial.to_string(),
        "quantity": o.quantity.to_string(),
        "filled": o.filled.to_string(),
        "left": (o.quantity - o.filled).to_string(),
        "unitPrice": o.unit_price.to_string(),
        "endUnitPrice": o.end_unit_price.to_string(),
        "priceNow": price_at(o, c.at.time_ms).unwrap_or(o.unit_price).to_string(),
        "payAsset": h32(&o.pay_asset),
        "startMs": o.start_ms,
        "expiresMs": o.expires_ms,
        "taker": if o.taker == ZERO32 { J::Null } else { wallet(&o.taker) },
        "item": h32(&item_of(id, o)),
    })
}

/// One stored order, `None` when there is none (never made, filled whole,
/// cancelled or ended).
pub fn order(c: &Ctx<'_>, id: &B32) -> Result<Option<J>, ApiError> {
    let k = keys::order(id);
    if !records::exists(c.state, &k)? {
        return Ok(None);
    }
    let o = typed::get::<chain_exec::typed::Order, _>(c.state, &k)?;
    Ok(Some(order_json(c, id, &o)))
}

/// The most Order records one list call reads, kept or not: the Order
/// family holds every open order, and nothing bounds how many there are, so
/// a list reads it a page at a time.
pub const ORDERS_SCANNED: usize = 10_000;

/// The stored orders `f` keeps, in orderId order, from the one after
/// `after`, at most `limit` of them and at most [`ORDERS_SCANNED`] read:
/// `{ orders, count, more, next }`, `next` the last orderId read when the
/// list stopped before the family's end (ask again with `?after=next`),
/// else null. The Order family holds only open orders, so the list is a
/// scan of it.
pub fn orders(c: &Ctx<'_>, f: OrderFilter, after: Option<&B32>, limit: usize) -> Result<J, ApiError> {
    let mut out = Vec::new();
    let (mut read, mut last, mut next): (usize, Option<B32>, Option<B32>) = (0, None, None);
    let start = after.map(keys::order);
    scan_from::<chain_exec::typed::Order>(c, family::ORDER, &family::ORDER.to_be_bytes(), start, |k, o| {
        let id = key_word(k, 2)?;
        let keep = match f {
            OrderFilter::Maker(m) => o.maker == m,
            OrderFilter::Work(w) => o.work_id == w,
        };
        if keep && out.len() == limit {
            next = last.or(after.copied());
            return Ok(false);
        }
        if keep {
            out.push(order_json(c, &id, &o));
        }
        read += 1;
        last = Some(id);
        if read == ORDERS_SCANNED {
            next = last;
            return Ok(false);
        }
        Ok(true)
    })?;
    let next = next.map_or(J::Null, |n| json!(h32(&n)));
    Ok(json!({ "count": out.len(), "more": !next.is_null(), "next": next, "orders": out }))
}

// Count signed positions, including gaps. A missing clearing record
// cannot tell us whether this bid was skipped or aged out of the index.
fn fill_count(tx_id: &B32, status: &J) -> Option<usize> {
    let row = &status["row"];
    let op = &row["op"];
    if status["txId"] != h32(tx_id)
        || status["opType"] != 0x1421
        || status["result"]["code"] != "0x0000"
        || !matches!(status["status"].as_str(), Some("in_block" | "final"))
        || row["id"] != status["txId"]
        || row["opType"] != status["opType"]
        || row["opVersion"] != 1
        || row["state"] != status["status"]
        || row["result"]["ok"] != true
        || row["block"]["root"] != status["block"]
        || row["block"]["height"].as_u64()? != status["height"].as_u64()?
        || row["block"]["position"].as_u64()? != status["position"].as_u64()?
        || match row.get("principal")? {
            J::Null => row["signer"]["address"].as_str()? != row["from"].as_str()?,
            p => p.as_str().and_then(chain_tx::hash::unhex32).is_none_or(|v| v == [0; 32]) || p != &row["from"],
        }
        || row["fee"].as_str()? != status["result"]["feePaid"].as_str()?
        || status["final"].as_bool()? != (status["status"] == "final")
        || row["signer"]["keyType"] != 1
        || row["signer"]["address"].as_str()?.len() != 42
    {
        return None;
    }
    let count = op["fills"].as_array()?.len();
    (1..=16).contains(&count).then_some(count)
}

#[cfg(test)]
fn single_fill_id(tx_id: &B32, status: &J) -> Option<B32> {
    (fill_count(tx_id, status)? == 1).then(|| chain_tx::ids::object_id(tx_id, 0, 0x1421))
}

#[test]
fn one_batch_fill_is_bound_to_the_successful_parent_in_the_same_block() {
    let id = [8; 32];
    let root = h32(&[2; 32]);
    let signer = h(&[9; 20]);
    let s = json!({
        "txId": h32(&id), "opType": 0x1421, "result": {"code":"0x0000","feePaid":"7"}, "status":"in_block", "final":false,
        "block": root, "height": 7, "position": 1,
        "row": {"id":h32(&id), "opType":0x1421, "opVersion":1, "state":"in_block",
            "result":{"ok":true}, "block":{"root":root, "height":7, "position":1},
            "principal":null, "from":signer, "fee":"7", "signer":{"address":signer,"keyType":1}, "op":{"fills":[{}]}}
    });
    assert_eq!(single_fill_id(&id, &s), Some(chain_tx::ids::object_id(&id, 0, 0x1421)));
    assert_eq!(single_fill_id(&[7; 32], &s), None);
    let mut person = s.clone();
    person["row"]["principal"] = json!(h32(&id));
    person["row"]["from"] = json!(h32(&id));
    assert_eq!(fill_count(&id, &person), Some(1));
    person["row"]["from"] = json!(h32(&[4; 32]));
    assert_eq!(fill_count(&id, &person), None);
    for n in 0..=17 {
        let mut batch = s.clone();
        batch["row"]["op"]["fills"] = json!(vec![json!({}); n]);
        assert_eq!(fill_count(&id, &batch), (1..=16).contains(&n).then_some(n));
    }
    let mut missing = s.clone();
    missing["row"].as_object_mut().unwrap().remove("principal");
    assert_eq!(fill_count(&id, &missing), None);
    for (path, value) in [
        ("/result/code", json!("0x1001")),
        ("/row/opVersion", json!(2)),
        ("/row/block/root", json!(h32(&[3; 32]))),
        ("/row/block/position", json!(2)),
        ("/row/signer/address", J::Null),
        ("/row/fee", json!("8")),
        ("/final", json!(true)),
        ("/row/signer/keyType", json!(3)),
        ("/row/principal", json!(h32(&[5; 32]))),
        ("/row/op/fills", json!([{}, {}])),
        ("/row", J::Null),
    ] {
        let mut bad = s.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert_eq!(single_fill_id(&id, &bad), None);
    }
}

/// A single-entry batch uses the child escrow in `fillId` when its verified
/// parent and row agree. Larger batches return fillOutcomes in signed
/// order, with null outcomes for slots without a retained clearing record.
/// A fill transaction and its outcome (`GET /v1/fills/{txId}`): the
/// transaction's status as `GET /v1/tx/{txId}` gives it, and, once a block
/// holds it, `outcome`: the units it got (0 when its bid was returned), the
/// price of each, what it paid and what its escrow returned, the order it
/// named and where its units came from. The node keeps outcomes only for
/// the blocks it executed since it last started, and only its latest
/// [`super::FILLS_KEPT`] fills: `outcome` is null outside that, and for a
/// transaction that held no fill (one refused, or not a fill).
pub fn fill(hub: &super::Hub, tx_id: &B32) -> Result<J, ApiError> {
    let mut out = super::draft::tx_status(hub, tx_id)?;
    let block = out["block"].as_str().and_then(chain_tx::hash::unhex32);
    let lookup = |id: &B32| {
        block.and_then(|root| hub.fill_outcome(id, &root)).map(|f| {
            let wallet = |w: &B32| word_address(w).map_or_else(|| json!(h32(w)), |a| json!(h(&a)));
            json!({
                "bought": f.units > 0,
                "units": f.units.to_string(),
                "price": f.price.to_string(),
                "paid": (f.price * u128::from(f.units)).to_string(),
                "back": f.back.to_string(),
                "buyer": wallet(&f.buyer),
                "order": h32(&f.order),
                "item": h32(&f.item),
                "from": f.from.iter().map(|(o, seller, n)| json!({
                    "order": h32(o),
                    "seller": wallet(seller),
                    "units": n.to_string(),
                })).collect::<Vec<J>>(),
            })
        })
    };
    out["outcome"] = J::Null;
    if let Some(count) = fill_count(tx_id, &out) {
        let mut children = Vec::with_capacity(count);
        for i in 0..count {
            let id = chain_tx::ids::object_id(tx_id, i as u32, 0x1421);
            let outcome = lookup(&id).unwrap_or(J::Null);
            if count == 1 {
                // Preserve the original single-bid response.
                out["fillId"] = json!(h32(&id));
                out["outcome"] = outcome;
            } else {
                children.push(json!({"index":i, "fillId":h32(&id), "outcome":outcome}));
            }
        }
        if count > 1 {
            out["fillOutcomes"] = J::Array(children);
        }
    } else if out["opType"] != 0x1421 {
        out["outcome"] = lookup(tx_id).unwrap_or(J::Null);
    }
    Ok(out)
}

// ------------------------------------------------- the 6529 NFT: works, holdings, units

/// Each record of family `fam` whose key starts with `prefix`, in key
/// order from the key after `start` (from the prefix's first with none),
/// given to `each` with its key until `each` answers false.
fn scan_from<R: typed::Record>(
    c: &Ctx<'_>,
    fam: u16,
    prefix: &[u8],
    start: Option<Vec<u8>>,
    mut each: impl FnMut(&[u8], R) -> Result<bool, ApiError>,
) -> Result<(), ApiError> {
    let mut after: Option<Vec<u8>> = start;
    loop {
        let page = c.state.range(prefix, after.as_deref(), 4_096)?;
        let done = page.len() < 4_096;
        for (k, v) in &page {
            let fields = records::decode_value(fam, v).map_err(|e| ApiError::bad(e.to_string()))?;
            let r = R::from_fields(&fields).ok_or_else(|| ApiError::bad(format!("a record of family 0x{fam:04x}")))?;
            if !each(k, r)? {
                return Ok(());
            }
        }
        match page.last() {
            Some((k, _)) if !done => after = Some(k.clone()),
            _ => return Ok(()),
        }
    }
}

/// The 32-byte word at `at` in a key.
fn key_word(k: &[u8], at: usize) -> Result<B32, ApiError> {
    k.get(at..at + 32).and_then(|s| s.try_into().ok()).ok_or_else(|| ApiError::bad("a key shorter than its family's"))
}

/// The most holdings one answer lists, and the most numbered units.
pub const MAX_HOLDINGS: usize = 1_000;

/// A holder word as a wallet's address when it is an address word, else
/// as the word (a principal).
fn who(w: &B32) -> J {
    word_address(w).map_or_else(|| json!(h32(w)), |a| json!(h(&a)))
}

/// An enum value as the word P61 names it; a value with no word as its
/// number.
fn named(v: u8, words: &[(u8, &str)]) -> J {
    words.iter().find(|(k, _)| *k == v).map_or_else(|| json!(v), |(_, w)| json!(w))
}

/// `classId = DerivedId(workId, classIndex, 0x1710)` (NF1.2).
pub fn nft_class_id(work_id: &B32, class_index: u8) -> B32 {
    chain_tx::ids::derived_id(work_id, u64::from(class_index), family::NFT_CLASS)
}

/// `unitId = DerivedId(classId, serial, 0x1711)` (NF1.2).
pub fn nft_unit_id(work_id: &B32, class_index: u8, serial: u64) -> B32 {
    chain_tx::ids::derived_id(&nft_class_id(work_id, class_index), serial, family::UNIT)
}

/// A class (NftClass) as the API writes it: what it is, its counts, its
/// rules as words, its resale terms (null with none) and its market
/// record. Counts and amounts are decimal strings.
fn class_json(work_id: &B32, class_index: u8, cl: &chain_exec::typed::NftClass) -> J {
    use chain_tx::nft_ops::{binding, gift, numbering, resale_base, role, supply};
    let r = &cl.resale;
    let resale = if r.base == resale_base::NONE {
        J::Null
    } else {
        json!({
            "base": named(r.base, &[(resale_base::PRICE, "PRICE"), (resale_base::GAIN, "GAIN"), (resale_base::NEW_HIGH, "NEW_HIGH")]),
            "rateBps": r.rate_bps,
            "priceRateBps": r.price_rate_bps,
            "minPerSale": r.min_per_sale.to_string(),
            "maxPerSale": r.max_per_sale.to_string(),
            "termEndMs": r.term_end_ms,
        })
    };
    json!({
        "classIndex": class_index,
        "classId": h32(&nft_class_id(work_id, class_index)),
        "role": named(cl.role, &[(role::ORIGINAL, "ORIGINAL"), (role::EDITION, "EDITION"), (role::OPEN, "OPEN"), (role::OTHER, "OTHER")]),
        "supplyRule": named(cl.supply_rule, &[(supply::FIXED, "FIXED"), (supply::WINDOW, "WINDOW"), (supply::MARKET, "MARKET"), (supply::DECISION, "DECISION"), (supply::RECIPE, "RECIPE")]),
        "cap": cl.cap.to_string(),
        "minted": cl.minted.to_string(),
        "burned": cl.burned.to_string(),
        "pendingQty": cl.pending_qty.to_string(),
        "numbering": named(cl.numbering, &[(numbering::NONE, "POOLED"), (numbering::AT_MINT, "NUMBERED"), (numbering::ON_CLAIM, "ON_CLAIM")]),
        "binding": named(cl.binding, &[(binding::FREE, "FREE"), (binding::IDENTITY, "IDENTITY"), (binding::CONSENTED, "CONSENTED")]),
        "giftRule": named(cl.gift_rule, &[(gift::FREE, "FREE"), (gift::FALLBACK, "FALLBACK"), (gift::NONE, "NONE")]),
        "resale": resale,
        "lastPrice": cl.last_price.to_string(),
        "highPrice": cl.high_price.to_string(),
        "lowPrice": cl.low_price.to_string(),
        "volume": cl.volume.to_string(),
        "saleCount": cl.sale_count.to_string(),
    })
}

/// One work, `None` when there is none: its record, whether it is retired
/// (born under another currency than `currency`, the one in force), its
/// PRIMARY and RESALE splits and each of its classes. From rule version
/// 18 (P61 "6529 NFT content changes: rule version 18"): its mode in force
/// at the read's block time, a change of mode it has sent (a freeze), its
/// latest version and each offered one, and each power's endings.
pub fn work(c: &Ctx<'_>, currency: &B32, id: &B32) -> Result<Option<J>, ApiError> {
    use chain_exec::typed::{Covenant, NftClass, Split, Work};
    use chain_tx::nft_ops::{recipient, split};
    let k = keys::work(id);
    if !records::exists(c.state, &k)? {
        return Ok(None);
    }
    let w = typed::get::<Work, _>(c.state, &k)?;
    let shares = |kind: u8| -> Result<J, ApiError> {
        let k = keys::split(id, kind);
        if !records::exists(c.state, &k)? {
            return Ok(json!([]));
        }
        let sp = typed::get::<Split, _>(c.state, &k)?;
        let row = |s: &chain_tx::nft_ops::Share| {
            let to = if s.recipient_kind == recipient::ADDRESS { who(&s.recipient) } else { json!(h32(&s.recipient)) };
            json!({ "recipient": to, "bps": s.bps })
        };
        Ok(J::Array(sp.shares.iter().map(row).collect()))
    };
    let mut classes = Vec::new();
    for i in 1..=w.class_count {
        let ck = keys::nft_class(id, i);
        if records::exists(c.state, &ck)? {
            classes.push(class_json(id, i, &typed::get::<NftClass, _>(c.state, &ck)?));
        }
    }
    let ck = keys::covenant(id);
    let covenant = if records::exists(c.state, &ck)? { Some(typed::get::<Covenant, _>(c.state, &ck)?) } else { None };
    let powers = match &covenant {
        Some(cv) => cv.powers.iter().map(|p| power_with_endings(c, id, &w, p)).collect::<Result<Vec<J>, ApiError>>()?,
        None => Vec::new(),
    };
    let (latest, versions) = content_versions(c, id)?;
    let tau = c.at.time_ms;
    let mode = chain_tx::content_ops::mode_in_force(w.mutability, w.next_mutability, w.next_mutability_ms, tau);
    let mode_change = if w.next_mutability_ms == 0 {
        J::Null
    } else {
        json!({
            "to": named(w.next_mutability, &MUTABILITIES),
            "atMs": w.next_mutability_ms,
            "pending": tau < w.next_mutability_ms,
            "by": who(&w.mode_act_by),
            "wallet": who(&w.mode_act_wallet),
        })
    };
    Ok(Some(json!({
        "workId": h32(id),
        "collectionId": h32(&w.collection_id),
        "maker": who(&w.maker),
        "controller": if w.controller == ZERO32 { J::Null } else { who(&w.controller) },
        "status": named(w.status, &[(Work::DRAFT, "DRAFT"), (Work::OPEN, "OPEN")]),
        "retired": w.birth_currency != *currency,
        "creators": w.creators.iter().map(who).collect::<Vec<J>>(),
        "accepted": w.accepted.to_string(),
        "classCount": w.class_count,
        "contentRoot": h32(&w.content_root),
        "manifestHash": h32(&w.manifest_hash),
        "contentCid": h(&w.content_cid),
        "bornMs": w.born_ms,
        // what a listing of its pooled units signs (rule M-B's workBind)
        "bind": h32(&chain_exec::handlers::market::work_bind(id, &w)),
        "primarySplit": shares(split::PRIMARY)?,
        "resaleSplit": shares(split::RESALE)?,
        "classes": classes,
        // What a creator's acceptance signs beside the manifest and the
        // class count, and what the screens say of the work: the stored
        // floor, the draft's end, the content's terms, the rights and the
        // powers its covenant lists.
        "expiresMs": w.expires_ms,
        "hasOriginal": w.has_original == 1,
        "reEditionOf": if w.re_edition_of == ZERO32 { J::Null } else { json!(h32(&w.re_edition_of)) },
        "storageGrade": named(w.storage_grade, &STORAGE_GRADES),
        "mutability": named(w.mutability, &MUTABILITIES),
        // Rule version 18: the mode at the read's block time; a change of
        // mode sent (null for none), pending until `atMs`; the latest
        // version, 1 being the content above, and each offered one from 2.
        "modeInForce": named(mode, &MUTABILITIES),
        "modeChange": mode_change,
        "latestVersion": latest,
        "versions": versions,
        "conservationTier": named(w.conservation_tier, &TIERS),
        "floor": w.floor,
        "noExport": w.no_export == 1,
        "rights": rights_json(&w.rights),
        "delayDays": covenant.as_ref().map_or(0, |cv| cv.delay_days),
        "powers": powers,
    })))
}

/// A work's mode's word.
const MUTABILITIES: [(u8, &str); 3] = {
    use chain_tx::nft_ops::mutability::*;
    [(FROZEN, "FROZEN"), (DECLARED, "DECLARED"), (PROPOSE, "PROPOSE")]
};

/// A work's latest version, `Care.offers + 1` (1 with no Care record), and
/// each offered version from 2, in order: its hashes, its Cid (null for
/// none), the note's commitment (null for none), who offered it and when.
fn content_versions(c: &Ctx<'_>, id: &B32) -> Result<(u32, Vec<J>), ApiError> {
    use chain_exec::typed::{Care, ContentVersion};
    let latest = typed::get::<Care, _>(c.state, &keys::care(id))?.offers.saturating_add(1);
    let mut versions = Vec::new();
    for n in 2..=latest {
        let k = keys::content_version(id, n);
        if !records::exists(c.state, &k)? {
            continue;
        }
        let v = typed::get::<ContentVersion, _>(c.state, &k)?;
        versions.push(json!({
            "version": n,
            "manifestHash": h32(&v.manifest_hash),
            "contentRoot": h32(&v.content_root),
            "contentCid": if v.content_cid.is_empty() { J::Null } else { json!(h(&v.content_cid)) },
            "noteHash": if v.note_hash == ZERO32 { J::Null } else { json!(h32(&v.note_hash)) },
            "offeredBy": who(&v.offered_by),
            "offeredMs": v.offered_ms,
        }));
    }
    Ok((latest, versions))
}

/// [`power_json`] with the power's endings (rule version 18): the holder's
/// own (`endsMs`, 0 for none, with who sent it and from which wallet), the
/// earliest of the creators' standing ones (`standingEndsMs`, 0 for none),
/// and each creator's that is recorded, by its index in the work's
/// creators. A power ends at the first of its endings the chain reaches.
fn power_with_endings(
    c: &Ctx<'_>,
    id: &B32,
    w: &chain_exec::typed::Work,
    p: &chain_exec::typed::Power,
) -> Result<J, ApiError> {
    use chain_exec::typed::Standing;
    let mut standing = Vec::new();
    // `standingEndsMs` is non-zero exactly while a creator's Standing record
    // of the power exists, so at zero there is none to read.
    if chain_tx::content_ops::STANDING_POWERS.contains(&p.power) && p.standing_ends_ms != 0 {
        for i in 0..w.creators.len() {
            let Ok(i) = u8::try_from(i) else { break };
            let k = keys::standing(id, p.power, i);
            if records::exists(c.state, &k)? {
                let st = typed::get::<Standing, _>(c.state, &k)?;
                standing.push(json!({ "creator": i, "endsMs": st.ends_ms, "wallet": who(&st.act_wallet) }));
            }
        }
    }
    let mut j = power_json(p);
    j["endsMs"] = json!(p.ends_ms);
    j["endedBy"] = if p.act_by == ZERO32 { J::Null } else { who(&p.act_by) };
    j["endedFrom"] = if p.act_wallet == ZERO32 { J::Null } else { who(&p.act_wallet) };
    j["standingEndsMs"] = json!(p.standing_ends_ms);
    j["standing"] = J::Array(standing);
    Ok(j)
}

/// A conservation tier's word.
const TIERS: [(u8, &str); 4] = [
    (chain_tx::nft_ops::tier::UNDECLARED, "UNDECLARED"),
    (chain_tx::nft_ops::tier::MUSEUM_GRADE, "MUSEUM_GRADE"),
    (chain_tx::nft_ops::tier::MUSEUM_GRADE_LITE, "MUSEUM_GRADE_LITE"),
    (chain_tx::nft_ops::tier::CONSERVATION_WAIVED, "CONSERVATION_WAIVED"),
];

/// A work's storage grade's word.
const STORAGE_GRADES: [(u8, &str); 3] = [
    (chain_tx::nft_ops::storage_grade::STORED, "STORED"),
    (chain_tx::nft_ops::storage_grade::EXTERNAL, "EXTERNAL"),
    (chain_tx::nft_ops::storage_grade::ON_CHAIN, "ON_CHAIN"),
];

/// A power's word (P68 4).
const POWERS: [(u8, &str); 13] = {
    use chain_tx::nft_ops::power::*;
    [
        (MINT, "MINT"),
        (ADD_CLASS, "ADD_CLASS"),
        (ADD_WORK, "ADD_WORK"),
        (EDIT, "EDIT"),
        (CONSERVE, "CONSERVE"),
        (STATE, "STATE"),
        (ROYALTY, "ROYALTY"),
        (LICENSE, "LICENSE"),
        (REVOKE, "REVOKE"),
        (FREEZE, "FREEZE"),
        (RECOVER, "RECOVER"),
        (BIND_RELEASE, "BIND_RELEASE"),
        (ATTEST_SET, "ATTEST_SET"),
    ]
};

/// One power a work's covenant lists: the power, who holds it and the
/// rule among its creators.
fn power_json(p: &chain_exec::typed::Power) -> J {
    use chain_tx::nft_ops::{holder, rule};
    json!({
        "power": named(p.power, &POWERS),
        "holder": named(p.holder, &[(holder::CREATOR, "CREATOR"), (holder::CONTROLLER, "CONTROLLER")]),
        "rule": named(p.rule, &[(rule::NONE, "NONE"), (rule::PRIMARY, "PRIMARY"), (rule::ALL, "ALL"), (rule::THRESHOLD, "THRESHOLD")]),
    })
}

/// A work's rights statement: `basis` as its word, the licensor (null for
/// none), the term (0: no end), the instrument's hash (null for none), the
/// grants' sixteen 2-bit slots and which of them may widen.
fn rights_json(r: &chain_tx::nft_ops::Rights) -> J {
    const BASES: [(u8, &str); 6] =
        [(1, "COPYRIGHT"), (2, "LICENSE"), (3, "STATUTE"), (4, "PUBLIC_DOMAIN"), (5, "CONTRACT"), (6, "UNSPECIFIED")];
    json!({
        "basis": named(r.basis, &BASES),
        "licensor": if r.licensor == ZERO32 { J::Null } else { who(&r.licensor) },
        "fromMs": r.from_ms,
        "toMs": r.to_ms,
        "instrument": if r.instrument == ZERO32 { J::Null } else { json!(h32(&r.instrument)) },
        "grants": r.grants,
        "widenMask": r.widen_mask,
    })
}

/// One collection, `None` when there is none: who controls and made it,
/// whether it is retired (as a work), its tier, its delays, the powers it
/// bans and its metadata document's CID (null for none).
pub fn collection(c: &Ctx<'_>, currency: &B32, id: &B32) -> Result<Option<J>, ApiError> {
    use chain_exec::typed::Collection;
    let k = keys::collection(id);
    if !records::exists(c.state, &k)? {
        return Ok(None);
    }
    let cl = typed::get::<Collection, _>(c.state, &k)?;
    Ok(Some(json!({
        "collectionId": h32(id),
        "controller": if cl.controller == ZERO32 { J::Null } else { who(&cl.controller) },
        "creator": who(&cl.creator),
        "retired": cl.birth_currency != *currency,
        "bornMs": cl.born_ms,
        "workCount": cl.work_count.to_string(),
        "conservationTier": named(cl.conservation_tier, &TIERS),
        "delayDays": cl.delay_days,
        "workDelayMax": cl.work_delay_max,
        "bans": cl.bans.iter().map(|b| named(b.power, &POWERS)).collect::<Vec<J>>(),
        "metadataCid": if cl.metadata_cid.is_empty() { J::Null } else { json!(h(&cl.metadata_cid)) },
    })))
}

/// The works an identity made or is a creator or the controller of, by
/// its ID: `{ count, more, next, works }`, each a summary of the work
/// (its status, maker, creators, how many accepted, its classes and its
/// draft's end), in key order from the Work key `after`, at most `limit`
/// and at most [`HOLDINGS_SCANNED`] records read; `next` as `holdings`.
/// A draft names its creators, so a creator finds the draft to accept
/// here.
pub fn works_of(c: &Ctx<'_>, p: &B32, after: Option<&[u8]>, limit: usize) -> Result<J, ApiError> {
    use chain_exec::typed::Work;
    let prefix = family::WORK.to_be_bytes();
    let rows = scan_page::<Work>(c, family::WORK, &prefix, after, limit, |k, w| {
        let mine = w.maker == *p || w.controller == *p || w.creators.contains(p);
        mine.then(|| {
            key_word(k, 2).map(|id| {
                json!({
                    "workId": h32(&id),
                    "collectionId": h32(&w.collection_id),
                    "status": named(w.status, &[(Work::DRAFT, "DRAFT"), (Work::OPEN, "OPEN")]),
                    "maker": who(&w.maker),
                    "controller": if w.controller == ZERO32 { J::Null } else { who(&w.controller) },
                    "creators": w.creators.iter().map(who).collect::<Vec<J>>(),
                    "accepted": w.accepted.to_string(),
                    "classCount": w.class_count,
                    "bornMs": w.born_ms,
                    "expiresMs": w.expires_ms,
                })
            })
        })
        .transpose()
    })?;
    Ok(rows.into_json("works"))
}

/// The collections an identity controls or made, by its ID, as
/// [`works_of`] pages them.
pub fn collections_of(c: &Ctx<'_>, p: &B32, after: Option<&[u8]>, limit: usize) -> Result<J, ApiError> {
    use chain_exec::typed::Collection;
    let prefix = family::COLLECTION.to_be_bytes();
    let rows = scan_page::<Collection>(c, family::COLLECTION, &prefix, after, limit, |k, cl| {
        (cl.controller == *p || cl.creator == *p)
            .then(|| {
                key_word(k, 2).map(|id| {
                    json!({
                        "collectionId": h32(&id),
                        "controller": if cl.controller == ZERO32 { J::Null } else { who(&cl.controller) },
                        "creator": who(&cl.creator),
                        "workCount": cl.work_count.to_string(),
                        "bornMs": cl.born_ms,
                    })
                })
            })
            .transpose()
    })?;
    Ok(rows.into_json("collections"))
}

/// A receipt as the API writes it: units that wait for `recipient`, a
/// wallet that had never signed, to take them, and go back to `sender` at
/// `expiresMs`. `serial` 0 is pooled units.
fn receipt_json(id: &B32, r: &chain_exec::typed::Receipt) -> J {
    use chain_exec::typed::Receipt;
    json!({
        "receiptId": h32(id),
        "sender": who(&r.sender),
        "recipient": who(&r.recipient),
        "workId": h32(&r.work_id),
        "classIndex": r.class_index,
        "serial": r.serial.to_string(),
        "quantity": r.quantity.to_string(),
        "origin": named(r.origin, &[(Receipt::MINT, "MINT"), (Receipt::TRANSFER, "TRANSFER")]),
        "expiresMs": r.expires_ms,
    })
}

/// One receipt by its ID, `None` when there is none (never made, taken,
/// or gone back).
pub fn receipt(c: &Ctx<'_>, id: &B32) -> Result<Option<J>, ApiError> {
    let k = keys::receipt(id);
    if !records::exists(c.state, &k)? {
        return Ok(None);
    }
    Ok(Some(receipt_json(id, &typed::get::<chain_exec::typed::Receipt, _>(c.state, &k)?)))
}

/// Which side of a receipt a wallet is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptSide {
    /// What waits for it to take.
    Recipient,
    /// What it sent or minted that waits.
    Sender,
}

/// The open receipts a wallet is on one side of, by its address word:
/// `{ count, more, next, receipts }`, in receiptId order from the Receipt
/// key `after`, as [`works_of`] pages them. A wallet has at most
/// `maxReceiptsPerRecipient` waiting for it and `maxReceiptsPerSender`
/// waiting from it.
pub fn receipts_of(c: &Ctx<'_>, w: &B32, side: ReceiptSide, after: Option<&[u8]>, limit: usize) -> Result<J, ApiError> {
    use chain_exec::typed::Receipt;
    let prefix = family::RECEIPT.to_be_bytes();
    let rows = scan_page::<Receipt>(c, family::RECEIPT, &prefix, after, limit, |k, r| {
        let party = match side {
            ReceiptSide::Recipient => &r.recipient,
            ReceiptSide::Sender => &r.sender,
        };
        (party == w).then(|| key_word(k, 2).map(|id| receipt_json(&id, &r))).transpose()
    })?;
    Ok(rows.into_json("receipts"))
}

/// A page of rows a scan kept, and where it stopped.
struct Scanned {
    rows: Vec<J>,
    next: Option<Vec<u8>>,
}

impl Scanned {
    /// `{ count, more, next, <name> }`: `next` the last key read as hex
    /// when the scan stopped before the family's end, else null.
    fn into_json(self, name: &str) -> J {
        let next = self.next.map_or(J::Null, |n| json!(h(&n)));
        let mut o = serde_json::Map::new();
        o.insert("count".into(), json!(self.rows.len()));
        o.insert("more".into(), json!(!next.is_null()));
        o.insert("next".into(), next);
        o.insert(name.into(), J::Array(self.rows));
        J::Object(o)
    }
}

/// Each record of family `fam` under `prefix` from the key after `after`,
/// kept where `keep` gives a row: at most `limit` rows and at most
/// [`HOLDINGS_SCANNED`] records read, as `holdings` pages.
fn scan_page<R: typed::Record>(
    c: &Ctx<'_>,
    fam: u16,
    prefix: &[u8],
    after: Option<&[u8]>,
    limit: usize,
    mut keep: impl FnMut(&[u8], R) -> Result<Option<J>, ApiError>,
) -> Result<Scanned, ApiError> {
    let mut rows = Vec::new();
    let (mut read, mut last, mut next): (usize, Option<Vec<u8>>, Option<Vec<u8>>) = (0, None, None);
    scan_from::<R>(c, fam, prefix, after.map(<[u8]>::to_vec), |k, r| {
        if let Some(row) = keep(k, r)? {
            if rows.len() == limit {
                next = last.clone().or_else(|| after.map(<[u8]>::to_vec));
                return Ok(false);
            }
            rows.push(row);
        }
        read += 1;
        last = Some(k.to_vec());
        if read == HOLDINGS_SCANNED {
            next = last.clone();
            return Ok(false);
        }
        Ok(true)
    })?;
    Ok(Scanned { rows, next })
}

/// A numbered unit as the API writes it. `lockRef` is the order it is
/// listed in, null when it is not locked; `bind` the bind a listing of it
/// signs (rule M-B's `unitBind`), from its work's `workBind` (`wb`), null
/// without the work; `contentVersion` the version of its work it shows
/// (rule version 18), 1 until its holder takes another.
fn unit_json(work_id: &B32, class_index: u8, serial: u64, u: &chain_exec::typed::Unit, wb: Option<&B32>) -> J {
    use chain_exec::handlers::market::unit_bind;
    use chain_exec::typed::Unit;
    json!({
        "workId": h32(work_id),
        "classIndex": class_index,
        "serial": serial.to_string(),
        "unitId": h32(&nft_unit_id(work_id, class_index, serial)),
        "holder": who(&u.holder),
        "status": named(u.status, &[(Unit::HELD, "HELD"), (Unit::PENDING, "PENDING"), (Unit::BURNED, "BURNED")]),
        "flags": u.flags,
        "lockRef": if u.lock_ref == ZERO32 { J::Null } else { json!(h32(&u.lock_ref)) },
        "basis": u.basis.to_string(),
        "acquiredMs": u.acquired_ms,
        "holderCount": u.holder_count,
        "transferCount": u.transfer_count,
        "bind": wb.map_or(J::Null, |wb| json!(h32(&unit_bind(wb, class_index, serial, u)))),
        "contentVersion": u.content_version.max(1),
    })
}

/// A work's `workBind`, `None` when the state holds no such work.
fn bind_of(c: &Ctx<'_>, work_id: &B32) -> Result<Option<B32>, ApiError> {
    let k = keys::work(work_id);
    if !records::exists(c.state, &k)? {
        return Ok(None);
    }
    let w = typed::get::<chain_exec::typed::Work, _>(c.state, &k)?;
    Ok(Some(chain_exec::handlers::market::work_bind(work_id, &w)))
}

/// One numbered unit by its work, class and serial, `None` when there is
/// none. (A unitId is a hash of the three and the state has no index from
/// it, so the read takes the three.)
pub fn unit(c: &Ctx<'_>, work_id: &B32, class_index: u8, serial: u64) -> Result<Option<J>, ApiError> {
    let k = keys::unit(work_id, class_index, serial);
    if !records::exists(c.state, &k)? {
        return Ok(None);
    }
    let u = typed::get::<chain_exec::typed::Unit, _>(c.state, &k)?;
    Ok(Some(unit_json(work_id, class_index, serial, &u, bind_of(c, work_id)?.as_ref())))
}

/// The most records one holdings or units call reads, kept or not: the
/// Holding family is keyed by work and class before the holder, and a
/// class's Units by serial, so a wallet's are found by reading past
/// others', a page at a time.
pub const HOLDINGS_SCANNED: usize = 10_000;

/// What one wallet holds, by its holder word: `{ count, more, next,
/// holdings }`, each Holding with units in it, in key order, from the
/// record after the Holding key `after`, at most `limit` of them and at
/// most [`HOLDINGS_SCANNED`] records read. `next` is the last key read, as
/// hex, when the list stopped before the family's end (ask again with
/// `?after=next`), else null. Each row says whether its class is numbered;
/// a numbered class's units are `units_held`'s. A pooled row gives the
/// version of its work its units show (rule version 18's HoldingVersion,
/// 1 when absent); a numbered row null, each unit giving its own.
pub fn holdings(c: &Ctx<'_>, holder: &B32, after: Option<&[u8]>, limit: usize) -> Result<J, ApiError> {
    use chain_exec::typed::{Holding, HoldingVersion, NftClass};
    use chain_tx::nft_ops::numbering;
    let mut rows = Vec::new();
    let (mut read, mut last, mut next): (usize, Option<Vec<u8>>, Option<Vec<u8>>) = (0, None, None);
    let prefix = family::HOLDING.to_be_bytes();
    scan_from::<Holding>(c, family::HOLDING, &prefix, after.map(<[u8]>::to_vec), |k, hd| {
        // family (2), workId (32), classIndex (1), holder (32)
        let mine = k.get(35..67) == Some(&holder[..]) && hd.quantity > 0;
        if mine && rows.len() == limit {
            next = last.clone().or_else(|| after.map(<[u8]>::to_vec));
            return Ok(false);
        }
        if mine {
            let (work_id, class_index) = (key_word(k, 2)?, k[34]);
            let ck = keys::nft_class(&work_id, class_index);
            let numbered =
                records::exists(c.state, &ck)? && typed::get::<NftClass, _>(c.state, &ck)?.numbering != numbering::NONE;
            let shown = if numbered {
                J::Null
            } else {
                let hk = keys::holding_version(&work_id, class_index, holder);
                json!(typed::get::<HoldingVersion, _>(c.state, &hk)?.version.max(1))
            };
            rows.push(json!({
                "workId": h32(&work_id),
                "classIndex": class_index,
                "numbered": numbered,
                "quantity": hd.quantity.to_string(),
                "locked": hd.locked.to_string(),
                "granted": hd.granted.to_string(),
                "primaryQty": hd.primary_qty.to_string(),
                "openReceipts": hd.open_receipts,
                "avgAcquiredMs": hd.avg_acquired_ms,
                "contentVersion": shown,
            }));
        }
        read += 1;
        last = Some(k.to_vec());
        if read == HOLDINGS_SCANNED {
            next = last.clone();
            return Ok(false);
        }
        Ok(true)
    })?;
    let next = next.map_or(J::Null, |n| json!(h(&n)));
    Ok(json!({ "count": rows.len(), "more": !next.is_null(), "next": next, "holdings": rows }))
}

/// The numbered units one wallet holds of one class, by its holder word:
/// `{ count, more, next, units }`, in serial order, from the serial after
/// `after`, at most `limit` of them and at most [`HOLDINGS_SCANNED`] Unit
/// records read; `next` the last serial read when the list stopped before
/// the class's end, else null. Each unit with the order it is listed in.
pub fn units_held(
    c: &Ctx<'_>,
    holder: &B32,
    work_id: &B32,
    class_index: u8,
    after: Option<u64>,
    limit: usize,
) -> Result<J, ApiError> {
    use chain_exec::typed::Unit;
    let wb = bind_of(c, work_id)?;
    let mut units = Vec::new();
    let (mut read, mut last, mut next): (usize, Option<u64>, Option<u64>) = (0, None, None);
    let prefix = KeyBuilder::new(family::UNIT).b32(work_id).u8(class_index).build();
    let start = after.map(|s| keys::unit(work_id, class_index, s));
    scan_from::<Unit>(c, family::UNIT, &prefix, start, |k, u| {
        // family (2), workId (32), classIndex (1), serial (8)
        let serial = k.get(35..43).and_then(|s| s.try_into().ok()).map(u64::from_be_bytes);
        let serial = serial.ok_or_else(|| ApiError::bad("a Unit key"))?;
        let mine = u.holder == *holder;
        if mine && units.len() == limit {
            next = last.or(after);
            return Ok(false);
        }
        if mine {
            units.push(unit_json(work_id, class_index, serial, &u, wb.as_ref()));
        }
        read += 1;
        last = Some(serial);
        if read == HOLDINGS_SCANNED {
            next = last;
            return Ok(false);
        }
        Ok(true)
    })?;
    let next = next.map_or(J::Null, |n| json!(n.to_string()));
    Ok(json!({ "count": units.len(), "more": !next.is_null(), "next": next, "units": units }))
}

#[cfg(test)]
mod numbered_accessories;
