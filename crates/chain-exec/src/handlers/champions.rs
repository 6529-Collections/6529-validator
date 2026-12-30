//! CHAMPION_CREATE (0x1101), CHAMPION_UPDATE (0x1135) and STORE_ROOT_SET
//! (0x1134): founder-run champions (rule version 17; 6529 AI's
//! champions page); and CHAMPION_RELEASE (0x1137) and CHAMPION_LIST
//! (0x1136): champion key creation on the chain (rule version 18,
//! proposed). The founder's bound wallet signs the first two and
//! CHAMPION_RELEASE with the founder as principal; the champion's one
//! wallet signs STORE_ROOT_SET with the champion as principal. A roster
//! account's wallet signs CHAMPION_LIST at principal zero, or a wallet or
//! session key of the identity that binds the account signs it at that
//! identity. Step 6 has checked the bodies (chain-tx `champions` and
//! `champion_keys`).
//!
//! | Operation | # | Check, in order | On failure |
//! | --- | ---: | --- | --- |
//! | CHAMPION_CREATE | 1 | `champion` has a Principal of kind 1, ACTIVE | 0x100F, field 1 |
//! | CHAMPION_CREATE | 2 | its CHAMPION flag is clear | 0x1003, field 1 |
//! | CHAMPION_CREATE | 3 | `Principal.wallets` is 1 | 0x3153, field 1 |
//! | CHAMPION_CREATE | 4 | `AccountPolicy[ADDRESS W]` and `AccountPolicy[champion]` absent, W its one wallet | 0x3143, field 1 |
//! | CHAMPION_CREATE | 4 | then `consent` recovers by keyType 1's rules over the ChampionConsent to W | 0x3143, field 4 |
//! | CHAMPION_CREATE | 5 | its `mergedFrom` empty and `MergeWork[champion]` absent | 0x3155, field 1 |
//! | CHAMPION_UPDATE | 1 | the Champion record exists | 0x100F, field 1 |
//! | CHAMPION_UPDATE | 2 | the header's principal is its `founder` | 0x3151, field 1 |
//! | STORE_ROOT_SET | 1 | the principal is a champion | 0x100F, header field 2 |
//! | STORE_ROOT_SET | 2 | with no ChampionStore for `store`: `version` 1 | 0x314B, field 3 |
//! | STORE_ROOT_SET | 3 | with one: `flags` the record's | 0x314C, field 2 |
//! | STORE_ROOT_SET | 4 | with one: `version` the record's plus 1 | 0x314B, field 3 |
//! | STORE_ROOT_SET | 5 | with one: the block's time at least `updatedMs` plus an hour | 0x314A, field 1 |
//! | CHAMPION_RELEASE | 1 | the Champion record exists | 0x100F, field 1 |
//! | CHAMPION_RELEASE | 2 | the header's principal is its `founder` | 0x3151, field 1 |
//! | CHAMPION_RELEASE | 3 | no `ChampionRelease` record for it | 0x3156, field 1 |
//! | CHAMPION_LIST | 1 | the Champion record exists | 0x100F, field 1 |
//! | CHAMPION_LIST | 1 | then its `ChampionRelease` record exists | 0x3157, field 1 |
//! | CHAMPION_LIST | 2 | `term` is c's current term, or the next from the current one's switch window, with no `ChampionTermKey` | 0x3158, field 2 |
//! | CHAMPION_LIST | 3 | `senderDay` is the block's cycle day, and its Roster record exists | 0x3159, field 9 |
//! | CHAMPION_LIST | 4 | `senderIndex` is below the record's `keys`, and the list's entry there is active and the signer's account | 0x3159, field 10 |
//! | CHAMPION_LIST | 5 | `ChampionListLast[c]` has no bit `senderIndex` for the block's window and `senderDay` | 0x315A, field 10 |
//! | CAPABILITY_GRANT, the term key's | 1 | `ChampionRelease[c]` exists | 0x3157, header field 2 |
//! | CAPABILITY_GRANT, the term key's | 2 | the start's term is c's current one, or the next from the current one's switch window, with no `ChampionTermKey` | 0x3158, field 9 |
//!
//! Check 4 refuses a wallet or an identity under a policy before the
//! consent recovers: no raw consent stands for either, as a signed grant
//! refuses the same way; the way out is a wallet with no policy, the
//! identity's policy dropped first. Check 5 keeps a champion's score to
//! one REP total, and no merge ever runs for a champion: an identity that
//! took another in, or that a merge runs into, is no champion.
//!
//! The term key's grant (`term_key`, rule version 18) is a CAPABILITY_GRANT
//! at a champion c, its principal, with `granteeKeyType` 2, after the
//! grant's own checks (`grant`). Its start is the body's `notBefore`, or
//! the block's time when that is 0, as the stored Capability's. Its term
//! is c's current one, or the next from the current one's switch window,
//! each counted from the release's time (`chain_tx::champion_keys`).
//!
//! CHAMPION_LIST's check 4 ties the roster entry to role 0: at principal
//! zero its `account` is the header's keyId, the wallet's address word; at
//! a principal p it is an address word whose `AddressBinding` names p.
//! The handler reads nothing else of the list: not its signature, seats
//! or attempt, which the nodes check. Its window is `floor(slot / 30)` for
//! the block's slot on the epoch clock (`EpochClock::slot_at`).
//!
//! **Effects.** CHAMPION_CREATE writes the Champion (`founder` the header's
//! principal, the charter's hash and the cap, the rest 0), sets the
//! champion's Principal flag CHAMPION (schemaVersion 2) and the founder's
//! FOUNDER unless it has it, never cleared, writes its wallet's
//! Receivable at schemaVersion 2 with `flags` bit 0, a wallet imported
//! that never signed included, appends `ChampionAt[count]` and adds 1 to
//! `ChampionScan.count`, the first champion making ChampionScan with
//! `finishedDay` the current TDH day; then runs the freeze rule once.
//! CHAMPION_UPDATE
//! writes the fields `fields` names, then runs the freeze rule. A new cap
//! counts from the same block against the day's `outToday`.
//! STORE_ROOT_SET writes the store in place, `updatedMs` the block's time.
//! CHAMPION_RELEASE writes `ChampionRelease[champion]`: the block's slot,
//! the epoch clock's at the block's time (`EpochClock::slot_at`, 3.4), and
//! that time, its slot's start. A block whose time has no slot on the
//! clock stops; a chain's params hold its schedule's (`EpochClock::of`).
//! The term key's grant writes `ChampionTermKey[(c, term)]`, the grantee's
//! keyId, the grant's id and the block's time, and deletes
//! `ChampionListLast[c]`, present or not. CHAMPION_LIST writes
//! `ChampionListLast[c]`: where it holds the block's window and
//! `senderDay`, bit `senderIndex` joins its bitmap; otherwise it becomes
//! that window, that day and a bitmap of `ceil(keys / 8)` bytes with that
//! bit alone.
//!
//! **Work** (`chain_tx::work::champions`): each operation's opWork, added
//! whole when it starts, holds its reads and CHAMPION_CREATE's consent
//! recovery; the founder's Principal is the envelope's read. The state
//! bytes count themselves as the records are written. The term key's
//! grant's two reads, 6,100 (`term_key_grant`), are step 9's, metered with
//! its champion checks before the handler, whatever the reads find.
//! CHAMPION_LIST's new state at the maxRosterKeys in force is in step 9's
//! bound (`admission_state`); the meter counts the bytes it writes.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::champion_keys as ck;
use chain_tx::champions::{self as ch, ChampionCreate, ChampionUpdate, StoreRootSet};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{word_address, B32, ZERO32};
use chain_tx::ops::CapabilityGrant;

use super::Cx;
use crate::error::{ExecError, Fail};
use crate::typed::{
    self, Champion, ChampionAt, ChampionListLast, ChampionRelease, ChampionScan, ChampionStore, ChampionTermKey, Meta,
    Principal, Roster,
};

/// CHAMPION_CREATE: checks 1 to 5 in order, then the records and the
/// freeze rule.
pub fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ChampionCreate) -> Result<(), Fail> {
    let c = o.champion;
    let pk = keys::principal(&c);
    // 1.
    let pr = typed::get::<Principal, _>(&*s, &pk)?;
    if !records::exists(&*s, &pk)? || pr.kind != Principal::PERSON || pr.status != Principal::ACTIVE {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    // 2.
    if pr.is_champion() {
        return Err(Fail::field(codes::ALREADY_EXISTS, 1));
    }
    // 3. One wallet.
    if pr.wallets != 1 {
        return Err(Fail::field(codes::CHAMPION_WALLET, 1));
    }
    let w = crate::champions::one_wallet(&*s, &c)?;
    // 4. No policy at the wallet or the identity, their presence alone,
    // before the recovery; then the champion's wallet's consent.
    if records::exists(&*s, &crate::wallet::key(&w))? || records::exists(&*s, &keys::account_policy(&c))? {
        return Err(Fail::field(codes::CONSENT, 1));
    }
    // The one way to sign (rule version 18, whatever the gate): the consent
    // is a key's signature, so a wallet that signs by approval fails it,
    // field 4, before the recovery.
    if crate::approvals::key_refused(&*s, &cx.params.rules, &w)? {
        return Err(Fail::field(codes::CONSENT, 4));
    }
    let founder = cx.header.principal;
    let digest = ch::consent_digest(&cx.params.rules.network_id, &c, &founder, &o.charter_hash, o.daily_out_cap)
        .ok_or(ExecError::Invariant("a ChampionConsent that doesn't fit its type"))?;
    if ch::consent_signer(&chain_tx::sig::Native, &digest, &o.consent) != Some(w) {
        return Err(Fail::field(codes::CONSENT, 4));
    }
    // 5. It took no identity in, and no merge runs into it.
    if !pr.merged_from.is_empty() || crate::merges::merging_into(&*s, &c)? {
        return Err(Fail::field(codes::CHAMPION_MERGED, 1));
    }
    // The records.
    let rec = Champion { founder, charter_hash: o.charter_hash, daily_out_cap: o.daily_out_cap, ..Champion::default() };
    let rules = &cx.params.rules;
    if rules.joint_19() && chain_tx::champion_lifecycle::registration(rules) && rules.runs(0x1106, 1) {
        super::champion_lifecycle::amendments::capture(s, &c, &rec)?;
    }
    typed::put(s, &keys::champion(&c), &rec)?;
    typed::put(s, &pk, &Principal { flags: pr.flags | ch::PRINCIPAL_CHAMPION, ..pr })?;
    // The founder, never the champion (step 6), gains FOUNDER unless it
    // has it; its Principal is the one step 9 read.
    let fk = keys::principal(&founder);
    let fpr = typed::get::<Principal, _>(&*s, &fk)?;
    if !fpr.is_founder() {
        typed::put(s, &fk, &Principal { flags: fpr.flags | ch::PRINCIPAL_FOUNDER, ..fpr })?;
    }
    crate::champions::mark_wallet(s, &w)?;
    let sk = keys::champion_scan();
    let scan = if records::exists(&*s, &sk)? {
        typed::get::<ChampionScan, _>(&*s, &sk)?
    } else {
        // The first champion: no pass for the current TDH day, which the
        // handler's own run of the freeze rule covers.
        let day = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
        ChampionScan { finished_day: day, ..ChampionScan::default() }
    };
    typed::put(s, &keys::champion_at(scan.count), &ChampionAt { champion: c })?;
    let count = scan.count.checked_add(1).ok_or(ExecError::Invariant("a champion count past 2^32 - 1"))?;
    typed::put(s, &sk, &ChampionScan { count, ..scan })?;
    // The freeze rule, once, for the score the champion has when marked.
    crate::champions::run_rule(s, cx.tdh, &c, cx.block.time_ms)?;
    Ok(())
}

/// CHAMPION_UPDATE: checks 1 and 2, the fields `fields` names, then the
/// freeze rule.
pub fn update(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ChampionUpdate) -> Result<(), Fail> {
    if cx.params.rules.runs(0x1106, 1) {
        super::champion_lifecycle::legacy_update(s, &o.champion)?;
    }
    let k = keys::champion(&o.champion);
    if !records::exists(&*s, &k)? {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    let mut rec = typed::get::<Champion, _>(&*s, &k)?;
    if rec.founder != cx.header.principal {
        return Err(Fail::field(codes::NOT_FOUNDER, 1));
    }
    if chain_tx::champion_lifecycle::registration(&cx.params.rules) {
        super::champion_lifecycle::enrol::require_founder(s, &o.champion, &cx.header.principal)?;
    }
    if o.fields & ch::UPDATE_CHARTER != 0 {
        if cx.params.rules.joint_19() && cx.params.rules.runs(0x1106, 1) {
            super::champion_lifecycle::amendments::refuse_replacement(s, &o.champion)?;
        }
        rec.charter_hash = o.charter_hash;
    }
    if o.fields & ch::UPDATE_CAP != 0 {
        rec.daily_out_cap = o.daily_out_cap;
    }
    if o.fields & ch::UPDATE_PAUSED != 0 {
        rec.paused = o.paused;
    }
    typed::put(s, &k, &rec)?;
    crate::champions::run_rule(s, cx.tdh, &o.champion, cx.block.time_ms)?;
    Ok(())
}

/// STORE_ROOT_SET: checks 1 to 5 in order, then the store in place.
pub fn store_root_set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &StoreRootSet) -> Result<(), Fail> {
    let c = cx.header.principal;
    // 1.
    if !typed::get::<Principal, _>(&*s, &keys::principal(&c))?.is_champion() {
        return Err(Fail::Rule(Reject::header(codes::TARGET_INACTIVE, 2)));
    }
    let k = keys::champion_store(&c, o.store);
    let t = cx.block.time_ms;
    if !records::exists(&*s, &k)? {
        // 2.
        if o.version != 1 {
            return Err(Fail::field(codes::STORE_VERSION, 3));
        }
    } else {
        let last = typed::get::<ChampionStore, _>(&*s, &k)?;
        // 3.
        if o.flags != last.flags {
            return Err(Fail::field(codes::STORE_FLAG, 2));
        }
        // 4.
        if last.version.checked_add(1) != Some(o.version) {
            return Err(Fail::field(codes::STORE_VERSION, 3));
        }
        // 5.
        if t < last.updated_ms.saturating_add(ch::STORE_GAP_MS) {
            return Err(Fail::field(codes::STORE_GAP, 1));
        }
    }
    let rec = ChampionStore {
        flags: o.flags,
        version: o.version,
        cid: o.cid.clone(),
        size_bytes: o.size_bytes,
        updated_ms: t,
    };
    typed::put(s, &k, &rec)?;
    Ok(())
}

/// CHAMPION_RELEASE: checks 1 to 3 in order, then `ChampionRelease[c]`,
/// the block's slot and time.
pub fn release(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ck::ChampionRelease) -> Result<(), Fail> {
    let k = keys::champion(&o.champion);
    // 1.
    if !records::exists(&*s, &k)? {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    // 2.
    if typed::get::<Champion, _>(&*s, &k)?.founder != cx.header.principal {
        return Err(Fail::field(codes::NOT_FOUNDER, 1));
    }
    if chain_tx::champion_lifecycle::registration(&cx.params.rules) {
        super::champion_lifecycle::enrol::require_founder(s, &o.champion, &cx.header.principal)?;
    } else if cx.params.rules.runs(chain_tx::champion_lifecycle::RESIGN, 1) {
        // The historical record retains the founder for provenance only.
        let life = super::champion_lifecycle::current(s, &o.champion)?;
        if life.resigned || life.dissolved {
            return Err(Fail::field(codes::NOT_FOUNDER, 1));
        }
    }
    super::champion_lifecycle::dissolution::require_open(s, &cx.params.rules, &o.champion)?;
    // 3.
    let rk = keys::champion_release(&o.champion);
    if records::exists(&*s, &rk)? {
        return Err(Fail::field(codes::CHAMPION_RELEASED, 1));
    }
    let t = cx.block.time_ms;
    let slot = cx.params.epochs.slot_at(t).ok_or(ExecError::Invariant("no slot on the clock at the block's time"))?;
    let rec = ChampionRelease { slot, time_ms: t };
    // A record of zeros would be no record (`typed::put`), and check 3
    // would pass again: never at a chain's block time.
    if rec == ChampionRelease::default() {
        return Err(Fail::Stop(ExecError::Invariant("a release at slot 0 and time 0")));
    }
    if matches!(cx.params.rules.joint_version(), 19 | 20)
        && chain_tx::champion_lifecycle::registration(&cx.params.rules)
    {
        cx.meter.add(cx.params.rules.prices().read().saturating_mul(2))?;
        super::champion_governance::authority_history::release(s, &cx.params.network_id, &o.champion, &rec)?;
    }
    typed::put(s, &rk, &rec)?;
    Ok(())
}

/// CHAMPION_LIST: checks 1 to 5 in order, then `ChampionListLast[c]`.
/// Check 4 reads the sender's entry from the day's roster list
/// (`Cx::rosters`), which the block holds proved: a list the block doesn't
/// hold, or one whose length isn't the Roster record's `keys`, stops the
/// block. Before check 5 so does a held bitmap of the block's window and
/// day whose length isn't `ceil(keys / 8)`, which no list writes, and a
/// block time with no slot on the clock.
pub fn list(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ck::ChampionList) -> Result<(), Fail> {
    let c = o.champion;
    // 1.
    if !records::exists(&*s, &keys::champion(&c))? {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    super::champion_lifecycle::dissolution::require_open(s, &cx.params.rules, &c)?;
    let rk = keys::champion_release(&c);
    if !records::exists(&*s, &rk)? {
        return Err(Fail::field(codes::NOT_RELEASED, 1));
    }
    let t0 = typed::get::<ChampionRelease, _>(&*s, &rk)?.time_ms;
    // 2.
    let tau = cx.block.time_ms;
    if !ck::in_reach(t0, tau, o.term) || records::exists(&*s, &keys::champion_term_key(&c, o.term))? {
        return Err(Fail::field(codes::TERM_CLOSED, 2));
    }
    // 3.
    let day = o.sender_day;
    let roster = keys::roster(day);
    if cx.block.cycle_day() != Some(day) || !records::exists(&*s, &roster)? {
        return Err(Fail::field(codes::LIST_SENDER, 9));
    }
    let n = typed::get::<Roster, _>(&*s, &roster)?.keys;
    // 4.
    let index = o.sender_index;
    if index >= n {
        return Err(Fail::field(codes::LIST_SENDER, 10));
    }
    if cx.rosters.len(day)? != n {
        return Err(Fail::Stop(ExecError::Invariant("a roster list whose length is not its Roster record's keys")));
    }
    let entry = cx.rosters.entry(day, index)?;
    if !entry.active || !signs_for(&*s, cx, &entry.account)? {
        return Err(Fail::field(codes::LIST_SENDER, 10));
    }
    // The held bitmap, then 5.
    let slot = cx.params.epochs.slot_at(tau).ok_or(ExecError::Invariant("no slot on the clock at the block's time"))?;
    let w = ck::list_window(slot);
    let lk = keys::champion_list_last(&c);
    let last = match records::exists(&*s, &lk)? {
        true => Some(typed::get::<ChampionListLast, _>(&*s, &lk)?),
        false => None,
    };
    let held = last.as_ref().map(|l| (l.window, l.day, l.sent.as_slice()));
    let len = n.div_ceil(8) as usize;
    if held.is_some_and(|(hw, hd, sent)| hw == w && hd == day && sent.len() != len) {
        let bad = ExecError::Invariant("a held list bitmap of the window and day not ceil(keys / 8) bytes");
        return Err(Fail::Stop(bad));
    }
    if ck::list_sent(held, w, day, index) {
        return Err(Fail::field(codes::LIST_SENT, 10));
    }
    let no_bit = ExecError::Invariant("a list bitmap that can't take its bit");
    let sent = ck::list_sent_after(held, w, day, index, n).ok_or(no_bit)?;
    typed::put(s, &lk, &ChampionListLast { window: w, day, sent })?;
    if cx.params.rules.joint_19() {
        if let Some(position) = cx.fee.and_then(|step| step.champion_position()) {
            position.check_list(cx, o);
        }
    }
    Ok(())
}

/// Whether roster account `account` is the list's signer's (CHAMPION_LIST's
/// check 4): at principal zero the role-0 wallet's address word, the
/// header's keyId; at a principal p, an address word whose address p
/// binds, its AddressBinding present with `principalId` p.
fn signs_for(s: &dyn StateWrite, cx: &Cx<'_>, account: &B32) -> Result<bool, Fail> {
    let h = cx.header;
    if h.principal == ZERO32 {
        return Ok(*account == h.key_id);
    }
    let Some(address) = word_address(account) else {
        return Ok(false);
    };
    Ok(crate::bindings::binding_of(s, &address)?.is_some_and(|b| b.principal_id == h.principal))
}

/// The term key's grant (rule version 18): a CAPABILITY_GRANT at a
/// champion c, the header's principal, with `granteeKeyType` 2, after the
/// grant's own checks (`grant::grant`). Under a rule set without champion
/// key creation, at another key type or at a principal that is no champion
/// it does nothing. Checks 1 and 2 in order, then `ChampionTermKey[(c,
/// term)]` and the delete of `ChampionListLast[c]`. The term counts from
/// the grant's start (`grant::grant_start`), the stored Capability's, never
/// the header's `notBefore`. A start the term clock can't place, before the
/// release or past its range, is check 2's refusal; nothing here stops the
/// block.
pub(super) fn term_key(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &CapabilityGrant, grant_id: &B32) -> Result<(), Fail> {
    if !cx.params.rules.champion_keys() || o.grantee_key_type != 2 {
        return Ok(());
    }
    let c = cx.header.principal;
    if !typed::get::<Principal, _>(&*s, &keys::principal(&c))?.is_champion() {
        return Ok(());
    }
    // 1.
    let rk = keys::champion_release(&c);
    if !records::exists(&*s, &rk)? {
        return Err(Fail::Rule(Reject::header(codes::NOT_RELEASED, 2)));
    }
    let t0 = typed::get::<ChampionRelease, _>(&*s, &rk)?.time_ms;
    // 2.
    let tau = cx.block.time_ms;
    let start = super::grant::grant_start(o, tau);
    let closed = || Fail::field(codes::TERM_CLOSED, 9);
    let Some(term) = ck::term_of(t0, start) else {
        return Err(closed());
    };
    if !ck::in_reach(t0, tau, term) {
        return Err(closed());
    }
    let tk = keys::champion_term_key(&c, term);
    if records::exists(&*s, &tk)? {
        return Err(closed());
    }
    typed::put(s, &tk, &ChampionTermKey { key_id: o.grantee, grant_id: *grant_id, time_ms: tau })?;
    records::remove(s, &keys::champion_list_last(&c))?;
    Ok(())
}

#[cfg(test)]
mod tests;
