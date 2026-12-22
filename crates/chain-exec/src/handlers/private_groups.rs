//! Private groups' handlers (P61, "Private groups", rule version 18):
//! PRIVATE_GROUP_CREATE (0x0510), KEY_EPOCH_COMMIT's joiner form (0x0511),
//! KEY_EPOCH_REPAIR (0x0513), PRIVATE_GROUP_RESTART (0x0514) and
//! PRIVATE_GROUP_PAYER_SET (0x0515), each signed by a bound wallet of p
//! (step 5 refuses a session key, 0x020D); and the effects of the epoch
//! key's KEY_EPOCH_COMMIT and KEY_EPOCH_PROPOSAL, which the key-epoch
//! envelope (`crate::private_groups`) runs once every check has passed at
//! admission. Step 6 has checked the bodies (chain-tx `private_groups`).
//!
//! | Operation | # | Check, in order | On failure |
//! | --- | ---: | --- | --- |
//! | CREATE | 1 | `Wave[waveId]` present; OPEN | 0x1002, 0x2501, field 1 |
//! | CREATE | 2 | `WaveGroup[waveId]` absent | 0x2512, field 1 |
//! | CREATE | 3 | p is the wave's controller | 0x1004, field 1 |
//! | CREATE | 4 | p is no champion | 0x3153, 0 |
//! | CREATE | 5 | `payUntilMs` after the block's time, at most 365 days on | 0x0109, field 8 |
//! | joiner | 1 | `PrivateGroup[g]` present; ACTIVE; RULE and PUBLIC | 0x2510, 0x2511, 0x251E, field 1 |
//! | joiner | 2 | its wave OPEN | 0x2501, field 1 |
//! | joiner | 3 | `keySource` EXPORTER | 0x251A, field 1 |
//! | joiner | 4 | `n` is the epoch | 0x2513, field 2 |
//! | joiner | 5 | `refSlot` below the block's slot, within REF_MAX_AGE, not below epoch n's | 0x2514, field 3 |
//! | joiner | 6 | after the roll, the window not full | 0x2515, 0 |
//! | joiner | 7 | a non-zero read group and `isMember(readGroup, p)` | 0x251F, field 1 |
//! | joiner | 8 | `GroupMark[(g, p)].lastJoinMs` 0 or W_FINAL old | 0x2519, 0 |
//! | REPAIR | 1 | present; ACTIVE; its wave OPEN | 0x2510, 0x2511, 0x2501, field 1 |
//! | REPAIR | 2 | the repair rule: `isManager`, or in a RULE group a non-zero read group and `isMember` | 0x2518, field 1 |
//! | REPAIR | 3 | `m <= epoch` and `epoch - m <= 24` | 0x2520, field 2 |
//! | REPAIR | 4 | `GroupMark[(g, p)].lastRepairMs` 0 or W_FINAL old | 0x2519, 0 |
//! | REPAIR | 5 | `m < epoch`: records m and m + 1 present, m + 1 PENDING and not FINAL | 0x2517, field 2 |
//! | REPAIR | 6 | `m == epoch`: `keySource` REPAIR and `exclusiveUntilMs` passed | 0x251A, field 2 |
//! | RESTART | 1 | present; ACTIVE; its wave OPEN | 0x2510, 0x2511, 0x2501, field 1 |
//! | RESTART | 2 | `isManager` | 0x1004, field 1 |
//! | RESTART | 3, 4 | `expectedEpoch`, `expectedPolicyVersion` | 0x1001, field 2, 3 |
//! | RESTART | 5 | `createdMs + T_EXCL` passed | 0x2519, 0 |
//! | RESTART | 6 | p is no champion | 0x3153, 0 |
//! | RESTART | 7 | `payUntilMs` | 0x0109, field 10 |
//! | PAYER_SET | 1 | present; ACTIVE; its wave OPEN | 0x2510, 0x2511, 0x2501, field 1 |
//! | PAYER_SET | 2 | p the payer, or `isManager`, whose cap is non-zero | 0x1004, field 1; 0x010D, field 2 |
//! | PAYER_SET | 3 | at a non-zero cap: p is no champion | 0x3153, 0 |
//! | PAYER_SET | 4 | at a non-zero cap: `payUntilMs` | 0x0109, field 3 |
//!
//! **No champion** (the section's paragraph of that name): a champion's
//! wallet is never a group's payer, so CREATE, RESTART and a PAYER_SET
//! with a non-zero cap refuse a champion p, 0x3153 CHAMPION_WALLET,
//! detail 0 (`no_champion`). A PAYER_SET at cap 0 does not check it, so a
//! payer that has since become a champion can still stop paying. The
//! check reads the CHAMPION flag of p's Principal, which step 9 read
//! already, so it costs no read.
//!
//! **Effects** as the section writes them. The payer named by CREATE,
//! RESTART and PAYER_SET is p, and its `payerWallet` the wallet that
//! signed (`Signer::Wallet`): it pays when p's leftover falls short.
//!
//! **Work** (5.4): each handler's fixed part is its base opWork
//! (`private_groups::base`); 1.15's membership reads are charged as made
//! (`waves::Reader`), and a record a list deletes or rewrites at 3,700, as
//! the section's metering puts them: a commit's clean-up, a repair's check
//! 5 and rewind, a restart's deletions.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::ids::{self, kind};
use chain_tx::ops::Op;
use chain_tx::private_groups::{
    self as pg, KeyEpochCommit, KeyEpochProposal, KeyEpochRepair, PrivateGroupCreate, PrivateGroupPayerSet,
    PrivateGroupRestart,
};

use super::groups::open_wave;
use super::Cx;
use crate::error::{ExecError, Fail};
use crate::signer::Signer;
use crate::typed::{self, GroupMark, KeyEpoch, Principal, PrivateGroup, ProposalEntry, Wave, WaveGroup};
use crate::waves::Reader;

/// The section's present-read price, which a record a list deletes or
/// rewrites is charged at, present or not (5.4).
fn read_ru(cx: &Cx<'_>) -> u64 {
    cx.params.prices().read()
}

/// The block's cycle day.
fn today(cx: &Cx<'_>) -> Result<u32, Fail> {
    cx.block.cycle_day().ok_or(Fail::Stop(ExecError::Invariant("a cycle day past 2^32")))
}

/// The wallet that signed a wallet operation of the section, of key type
/// 1, or 5 or 6 (rule version 9): the address its keyId names, which step
/// 8 proved and its AddressBinding names. Step 5 lets no session key and no
/// principal zero sign one, and step 9 lets a shared account sign only its
/// own operations (`envelope::SHARED_ACCOUNT_OPS`, else 0x0205 naming
/// header field 2), so no member reaches a handler here.
fn signing_wallet(cx: &Cx<'_>) -> Result<[u8; 20], Fail> {
    match cx.signer {
        Signer::Wallet { address } => Ok(*address),
        _ => Err(Fail::Stop(ExecError::Invariant("a private group's wallet operation signed by no wallet"))),
    }
}

/// "No champion": p, who becomes the group's payer, is no champion, else
/// 0x3153 CHAMPION_WALLET, detail 0. The CHAMPION flag of p's Principal,
/// which step 9 read already (5.7), so no read is charged.
fn no_champion<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<(), Fail> {
    if typed::get::<Principal, _>(view, &keys::principal(p))?.is_champion() {
        return Err(Fail::field(codes::CHAMPION_WALLET, 0));
    }
    Ok(())
}

/// `PrivateGroup[g]` present and ACTIVE, else 0x2510 or 0x2511 naming body
/// field `field`.
pub(crate) fn active_group<V: StateView + ?Sized>(view: &V, g: &B32, field: u32) -> Result<PrivateGroup, Fail> {
    let k = keys::private_group(g);
    if !records::exists(view, &k)? {
        return Err(Fail::field(codes::PRIVATE_GROUP_ABSENT, field));
    }
    let group: PrivateGroup = typed::get(view, &k)?;
    if group.status != pg::ACTIVE {
        return Err(Fail::field(codes::PRIVATE_GROUP_RESTARTED, field));
    }
    Ok(group)
}

/// A KeyEpoch record an invariant says is there: the current epoch's is
/// always present.
fn key_epoch_present<V: StateView + ?Sized>(view: &V, g: &B32, n: u32) -> Result<KeyEpoch, Fail> {
    let k = keys::key_epoch(g, n);
    if !records::exists(view, &k)? {
        return Err(Fail::Stop(ExecError::Invariant("a group's current KeyEpoch record absent")));
    }
    Ok(typed::get(view, &k)?)
}

/// The reference slot's rules, 0x2514 naming body field 3: `refSlot` below
/// the block's slot and within REF_MAX_AGE of it (`RefSlots`), and not
/// below epoch n's record's.
pub(crate) fn ref_checks<V: StateView + ?Sized>(
    view: &V,
    window: &pg::RefSlots,
    g: &B32,
    n: u32,
    ref_slot: u64,
) -> Result<(), Fail> {
    if !window.admits(ref_slot) {
        return Err(Fail::field(codes::REF_SLOT_STALE, 3));
    }
    if ref_slot < key_epoch_present(view, g, n)?.ref_slot {
        return Err(Fail::field(codes::REF_SLOT_STALE, 3));
    }
    Ok(())
}

/// A new group g of the wave `wave_id` at epoch 0, as PRIVATE_GROUP_CREATE
/// and PRIVATE_GROUP_RESTART write one: payer p, its `payerWallet` the
/// signing wallet, its cap in the currency in force; its KeyEpoch record of
/// epoch 0; and `WaveGroup[waveId] = g`.
#[allow(clippy::too_many_arguments)]
fn write_group(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    g: &B32,
    wave_id: &B32,
    class: u8,
    disclosure: u8,
    commit_key: &B32,
    inbox_key: &B32,
    relay: &B32,
    day_cap: u128,
    pay_until_ms: u64,
) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let group = PrivateGroup {
        wave_id: *wave_id,
        class,
        disclosure,
        epoch: 0,
        top_epoch: 0,
        commit_key: *commit_key,
        key_source: pg::EXPORTER,
        repairer: ZERO32,
        exclusive_until_ms: 0,
        inbox_key: *inbox_key,
        relay: *relay,
        payer: cx.header.principal,
        payer_wallet: signing_wallet(cx)?,
        pay_until_ms,
        cap_asset: cx.params.currency_asset,
        day_cap,
        day: today(cx)?,
        day_spent: 0,
        window_start_ms: now,
        commits_in_window: 0,
        created_ms: now,
        status: pg::ACTIVE,
        successor: ZERO32,
    };
    typed::put(s, &keys::private_group(g), &group)?;
    let first = KeyEpoch {
        entry_hash: ZERO32,
        epoch_commitment: ZERO32,
        relay: *relay,
        ref_slot: 0,
        included_ms: now,
        status: pg::PENDING,
        proposals: 0,
    };
    typed::put(s, &keys::key_epoch(g, 0), &first)?;
    typed::put(s, &keys::wave_group(wave_id), &WaveGroup { g: *g })?;
    Ok(())
}

/// PRIVATE_GROUP_CREATE's handler: a wave's group at epoch 0, its signer
/// the payer. Its base counts the Wave and WaveGroup reads.
pub fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PrivateGroupCreate) -> Result<(), Fail> {
    let w = open_wave(&*s, &o.wave_id, 1)?;
    if records::exists(&*s, &keys::wave_group(&o.wave_id))? {
        return Err(Fail::field(codes::WAVE_HAS_GROUP, 1));
    }
    if w.controller != cx.header.principal {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    no_champion(&*s, &cx.header.principal)?;
    if !pg::pay_until_ok(o.pay_until_ms, cx.block.time_ms) {
        return Err(Fail::field(codes::FIELD_BOUND, 8));
    }
    let g = ids::object_id(cx.tx_id, 0, kind::PRIVATE_GROUP);
    write_group(
        s,
        cx,
        &g,
        &o.wave_id,
        o.class,
        o.disclosure,
        &o.commit_key,
        &o.inbox_key,
        &o.relay,
        o.day_cap,
        o.pay_until_ms,
    )
}

/// Deletes `KeyEpoch[(g, n)]` when present, with its ProposalEntry rows,
/// each row charged a read as it goes: a commit's clean-up and a restart's
/// deletions.
fn delete_epoch(s: &mut dyn StateWrite, cx: &Cx<'_>, g: &B32, n: u32) -> Result<(), Fail> {
    let k = keys::key_epoch(g, n);
    if !records::exists(&*s, &k)? {
        return Ok(());
    }
    let ke: KeyEpoch = typed::get(&*s, &k)?;
    for i in 0..ke.proposals {
        cx.meter.add(read_ru(cx))?;
        records::remove(s, &keys::proposal_entry(g, n, i))?;
    }
    records::remove(s, &k)?;
    Ok(())
}

/// KEY_EPOCH_COMMIT's effects, both forms, on group `group` at g: the
/// window's roll and one more commit; `KeyEpoch[(g, n + 1)]` (PENDING,
/// replacing a REPAIRED record); epoch n + 1 and `topEpoch`; the next keys,
/// EXPORTER, no repairer. When n + 1 >= 25 the record of n + 1 - 25 goes,
/// with its rows: 3,700 for the record, present or not, and 3,700 a row.
fn commit_effects(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    g: &B32,
    group: &PrivateGroup,
    o: &KeyEpochCommit,
) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let next = o.n.checked_add(1).ok_or(Fail::field(codes::ARITHMETIC, 2))?;
    let (start, commits) = pg::window_rolled(group.window_start_ms, group.commits_in_window, now);
    let commits = commits.checked_add(1).ok_or(Fail::Stop(ExecError::Invariant("a window past 2^16 commits")))?;
    let record = KeyEpoch {
        entry_hash: o.entry_hash,
        epoch_commitment: o.epoch_commitment,
        relay: o.next_relay,
        ref_slot: o.ref_slot,
        included_ms: now,
        status: pg::PENDING,
        proposals: 0,
    };
    typed::put(s, &keys::key_epoch(g, next), &record)?;
    let moved = PrivateGroup {
        epoch: next,
        top_epoch: group.top_epoch.max(next),
        commit_key: o.next_key,
        key_source: pg::EXPORTER,
        repairer: ZERO32,
        exclusive_until_ms: 0,
        inbox_key: o.next_inbox,
        relay: o.next_relay,
        window_start_ms: start,
        commits_in_window: commits,
        ..group.clone()
    };
    typed::put(s, &keys::private_group(g), &moved)?;
    if next >= pg::KEEP {
        cx.meter.add(read_ru(cx))?;
        delete_epoch(s, cx, g, next - pg::KEEP)?;
    }
    Ok(())
}

/// KEY_EPOCH_PROPOSAL's effects: `ProposalEntry[(g, n, index)]` and one
/// more proposal of epoch n.
fn proposal_effects(s: &mut dyn StateWrite, cx: &Cx<'_>, g: &B32, o: &KeyEpochProposal) -> Result<(), Fail> {
    let entry = ProposalEntry { entry_hash: o.entry_hash, included_ms: cx.block.time_ms };
    typed::put(s, &keys::proposal_entry(g, o.n, o.index), &entry)?;
    let k = keys::key_epoch(g, o.n);
    let ke = key_epoch_present(&*s, g, o.n)?;
    let proposals = ke.proposals.checked_add(1).ok_or(Fail::Stop(ExecError::Invariant("2^16 proposals")))?;
    typed::put(s, &k, &KeyEpoch { proposals, ..ke })?;
    Ok(())
}

/// The epoch key's operation's effects, which the key-epoch envelope runs
/// once its step 9 has passed (`crate::private_groups::run_epoch`): they
/// cannot fail but on a broken invariant. g is the header's principal.
pub(crate) fn epoch_effects(s: &mut dyn StateWrite, cx: &Cx<'_>, op: &Op) -> Result<(), Fail> {
    let g = cx.header.principal;
    match op {
        Op::KeyEpochCommit(o) => {
            let group: PrivateGroup = typed::get_present(&*s, &keys::private_group(&g), "the envelope's group")?;
            commit_effects(s, cx, &g, &group, o)
        }
        Op::KeyEpochProposal(o) => proposal_effects(s, cx, &g, o),
        _ => Err(Fail::Stop(ExecError::Invariant("a key-epoch envelope for another operation"))),
    }
}

/// KEY_EPOCH_COMMIT's handler: its joiner form, a reader of a RULE,
/// PUBLIC group adding itself by an external commit, signed by a bound
/// wallet of p, who pays as usual, outside the day cap. The epoch key's
/// form never reaches a handler: its envelope runs its effects
/// (`epoch_effects`). The block's slot comes with section 6's fee step
/// (`FeeStep::ref_slots`).
pub fn commit(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &KeyEpochCommit) -> Result<(), Fail> {
    if cx.header.is_epoch_key() {
        return Err(Fail::Stop(ExecError::Invariant("an epoch key's commit outside its envelope")));
    }
    let now = cx.block.time_ms;
    let p = cx.header.principal;
    let g = o.g;
    // 1.
    let group = active_group(&*s, &g, 1)?;
    if group.class != pg::RULE || group.disclosure != pg::PUBLIC {
        return Err(Fail::field(codes::GROUP_NOT_PUBLIC, 1));
    }
    // 2.
    let w = open_wave(&*s, &group.wave_id, 1)?;
    // 3.
    if group.key_source != pg::EXPORTER {
        return Err(Fail::field(codes::KEY_SOURCE, 1));
    }
    // 4.
    if o.n != group.epoch {
        return Err(Fail::field(codes::EPOCH_MISMATCH, 2));
    }
    // 5.
    let window = cx
        .fee
        .and_then(|f| f.ref_slots())
        .ok_or(Fail::Stop(ExecError::Invariant("a joiner's commit with no block slot")))?;
    ref_checks(&*s, &window, &g, o.n, o.ref_slot)?;
    // 6.
    if pg::window_full(group.window_start_ms, group.commits_in_window, now) {
        return Err(Fail::field(codes::COMMIT_WINDOW_FULL, 0));
    }
    // 7.
    let mut r = Reader::new(cx);
    if w.read_group.is_none() || !r.is_member(&*s, &w.read_group, false)? {
        return Err(Fail::field(codes::JOINER_NOT_READER, 1));
    }
    // 8.
    let mk = keys::group_mark(&g, &p);
    let mark: GroupMark = typed::get(&*s, &mk)?;
    if !pg::mark_ok(mark.last_join_ms, now) {
        return Err(Fail::field(codes::GROUP_RATE, 0));
    }
    commit_effects(s, cx, &g, &group, o)?;
    typed::put(s, &mk, &GroupMark { last_join_ms: now, ..mark })?;
    Ok(())
}

/// The repair rule (TQ-C9, catalogue piece 4): `isManager(W, p)`; in a RULE
/// group also a reader of a non-zero read group, `isMember(readGroup, p)`.
/// 1.15's tests, unchanged, in that order.
fn repair_allowed(s: &dyn StateWrite, r: &mut Reader<'_>, group: &PrivateGroup, w: &Wave) -> Result<bool, Fail> {
    if r.is_manager(s, &group.wave_id, w)?.is_some() {
        return Ok(true);
    }
    if group.class == pg::RULE && !w.read_group.is_none() {
        return r.is_member(s, &w.read_group, false);
    }
    Ok(false)
}

/// KEY_EPOCH_REPAIR's handler: group g rewound to epoch m, its key the
/// repairer's (P35 §4.5; TQ-C8's skip). Cause changes no check.
pub fn repair(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &KeyEpochRepair) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let p = cx.header.principal;
    let (g, m) = (o.g, o.m);
    // 1.
    let group = active_group(&*s, &g, 1)?;
    let w = open_wave(&*s, &group.wave_id, 1)?;
    // 2.
    let mut r = Reader::new(cx);
    if !repair_allowed(&*s, &mut r, &group, &w)? {
        return Err(Fail::field(codes::REPAIR_NOT_ALLOWED, 1));
    }
    // 3.
    if m > group.epoch || group.epoch - m > pg::REWIND_MAX {
        return Err(Fail::field(codes::REWIND_TOO_DEEP, 2));
    }
    // 4.
    let mk = keys::group_mark(&g, &p);
    let mark: GroupMark = typed::get(&*s, &mk)?;
    if !pg::mark_ok(mark.last_repair_ms, now) {
        return Err(Fail::field(codes::GROUP_RATE, 0));
    }
    if m < group.epoch {
        // 5: records m and m + 1, 3,700 each as it reads them, whether
        // the check then passes or fails.
        cx.meter.add(read_ru(cx).saturating_mul(2))?;
        let next = m + 1;
        let here = records::exists(&*s, &keys::key_epoch(&g, m))?;
        let after = keys::key_epoch(&g, next);
        let target = match (here, records::exists(&*s, &after)?) {
            (true, true) => Some(typed::get::<KeyEpoch, _>(&*s, &after)?),
            _ => None,
        };
        if !target.is_some_and(|t| t.status == pg::PENDING && !pg::is_final(t.included_ms, now)) {
            return Err(Fail::field(codes::REPAIR_TARGET, 2));
        }
    } else if group.key_source != pg::REPAIR || now < group.exclusive_until_ms {
        // 6.
        return Err(Fail::field(codes::KEY_SOURCE, 2));
    }
    // The rewind: each record m + 1 to the epoch REPAIRED with no
    // proposals, its rows deleted; record m + 1 was charged at check 5,
    // each later one 3,700 as it is rewound, and each row 3,700. A repair
    // at the current epoch rewinds none.
    if m < group.epoch {
        for k in m + 1..=group.epoch {
            if k > m + 1 {
                cx.meter.add(read_ru(cx))?;
            }
            let kk = keys::key_epoch(&g, k);
            let ke: KeyEpoch = typed::get_present(&*s, &kk, "a record between m and the epoch")?;
            for i in 0..ke.proposals {
                cx.meter.add(read_ru(cx))?;
                records::remove(s, &keys::proposal_entry(&g, k, i))?;
            }
            typed::put(s, &kk, &KeyEpoch { status: pg::REPAIRED, proposals: 0, ..ke })?;
        }
    }
    // A full window does not cost the repairer its turn: its time counts
    // from when the window lets it commit.
    let until = if pg::window_full(group.window_start_ms, group.commits_in_window, now) {
        group.window_start_ms.checked_add(pg::HOUR_MS + pg::T_EXCL)
    } else {
        now.checked_add(pg::T_EXCL)
    }
    .ok_or(Fail::Stop(ExecError::Invariant("a time past 2^64")))?;
    let rewound = PrivateGroup {
        epoch: m,
        commit_key: o.new_key,
        key_source: pg::REPAIR,
        repairer: p,
        exclusive_until_ms: until,
        ..group
    };
    typed::put(s, &keys::private_group(&g), &rewound)?;
    typed::put(s, &mk, &GroupMark { last_repair_ms: now, ..mark })?;
    Ok(())
}

/// PRIVATE_GROUP_RESTART's handler: group g retired, pointing at its
/// successor g', which is written as PRIVATE_GROUP_CREATE writes a group,
/// with payer p. A reader's restart is refused (0x1004).
pub fn restart(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PrivateGroupRestart) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let g = o.g;
    // 1.
    let group = active_group(&*s, &g, 1)?;
    let w = open_wave(&*s, &group.wave_id, 1)?;
    // 2.
    let mut r = Reader::new(cx);
    if r.is_manager(&*s, &group.wave_id, &w)?.is_none() {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    // 3, 4.
    if o.expected_epoch != group.epoch {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if o.expected_policy_version != w.policy_version {
        return Err(Fail::field(codes::STALE_VERSION, 3));
    }
    // 5.
    if now < group.created_ms.saturating_add(pg::T_EXCL) {
        return Err(Fail::field(codes::GROUP_RATE, 0));
    }
    // 6.
    no_champion(&*s, &cx.header.principal)?;
    // 7.
    if !pg::pay_until_ok(o.pay_until_ms, now) {
        return Err(Fail::field(codes::FIELD_BOUND, 10));
    }
    let successor = ids::object_id(cx.tx_id, 0, kind::PRIVATE_GROUP);
    // Every record the group can hold, 3,700 each, with its rows.
    let first = group.top_epoch.saturating_sub(pg::KEEP - 1);
    for k in first..=group.top_epoch {
        cx.meter.add(read_ru(cx))?;
        delete_epoch(s, cx, &g, k)?;
    }
    let retired = PrivateGroup { status: pg::RESTARTED, successor, ..group.clone() };
    typed::put(s, &keys::private_group(&g), &retired)?;
    write_group(
        s,
        cx,
        &successor,
        &group.wave_id,
        o.class,
        o.disclosure,
        &o.commit_key,
        &o.inbox_key,
        &o.relay,
        o.day_cap,
        o.pay_until_ms,
    )
}

/// PRIVATE_GROUP_PAYER_SET's handler: the payer's own cap and end date, or
/// a manager's take-over with a non-zero cap. Every one records the wallet
/// that signed it and the currency in force; a new payer or currency
/// starts the day afresh, so a spend in one currency is never compared
/// with a cap in another.
pub fn payer_set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PrivateGroupPayerSet) -> Result<(), Fail> {
    let p = cx.header.principal;
    let g = o.g;
    // 1.
    let group = active_group(&*s, &g, 1)?;
    let w = open_wave(&*s, &group.wave_id, 1)?;
    // 2.
    if p != group.payer {
        let mut r = Reader::new(cx);
        if r.is_manager(&*s, &group.wave_id, &w)?.is_none() {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
        }
        if o.day_cap == 0 {
            return Err(Fail::field(codes::FIELD_RULE, 2));
        }
    }
    // 3, 4. At cap 0 neither is checked, so a stop never fails on a date
    // or on a payer that has since become a champion: it is written as
    // signed and allows nothing.
    if o.day_cap != 0 {
        no_champion(&*s, &p)?;
        if !pg::pay_until_ok(o.pay_until_ms, cx.block.time_ms) {
            return Err(Fail::field(codes::FIELD_BOUND, 3));
        }
    }
    let currency = cx.params.currency_asset;
    let fresh = p != group.payer || currency != group.cap_asset;
    let (day, day_spent) = match fresh {
        true => (today(cx)?, 0),
        false => (group.day, group.day_spent),
    };
    let set = PrivateGroup {
        payer: p,
        payer_wallet: signing_wallet(cx)?,
        day_cap: o.day_cap,
        pay_until_ms: o.pay_until_ms,
        cap_asset: currency,
        day,
        day_spent,
        ..group
    };
    typed::put(s, &keys::private_group(&g), &set)?;
    Ok(())
}
