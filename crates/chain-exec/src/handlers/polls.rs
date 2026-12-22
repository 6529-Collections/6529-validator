//! A wave's polls on the chain (P61 1.16; catalogue C.4, TQ-C10's answer
//! (a)): POLL_CREATE (0x0607) and POLL_BALLOT_SET (0x0608). A poll's
//! electorate is the TDH clusters of the day it is created, each counted
//! once, with at least the poll's `minTdh`. Its close is the OCCURRENCE
//! queue item (`decisions::polls::close`).
//!
//! | Operation | Check, in order | On failure |
//! | --- | --- | --- |
//! | POLL_CREATE | the wave exists; OPEN; `isManager(wave, p)` | 0x1002, 0x2501, 0x1004 field 1 |
//! | POLL_CREATE | `snapshotDay` is `Meta.tdhCycleCurrent` | 0x1001 field 8 |
//! | POLL_CREATE | the wave's open polls below 16 | 0x261A, 0 |
//! | POLL_BALLOT_SET | the poll exists; OPEN and tau before `closeTime` | 0x1002, 0x2617 field 1 |
//! | POLL_BALLOT_SET | `wallet` bound to p | 0x2111 field 4 |
//! | POLL_BALLOT_SET | its leaf under `walletRoot`, its cluster at least `minTdh` | 0x2619 field 4 |
//! | POLL_BALLOT_SET | `onlyPosters`: `isMember(postGroup, p)` or `isManager` | 0x260A field 1 |
//! | POLL_BALLOT_SET | `priorVersion` is the cluster's ballot's version | 0x1001 field 3 |
//! | POLL_BALLOT_SET | no bit at or above `optionCount`, at most `maxChoices` bits | 0x2618 field 2 |
//! | POLL_BALLOT_SET | the selection differs from the stored one | 0x100C, 0 |
//!
//! POLL_CREATE is wallet-only; POLL_BALLOT_SET may be signed by a session
//! key whose grant lists it, which spends only its FEE budget, so the body
//! names the wallet whose cluster answers. A ballot is replaced, never
//! withdrawn; any principal holding a wallet of the snapshot cluster may
//! replace the cluster's ballot, and the last write stands.
//!
//! Work: POLL_CREATE 63,900 plus `isManager`, and its new state counts the
//! 169-byte Result its close writes (`Meter::prepay`); POLL_BALLOT_SET
//! 55,800, plus, with `onlyPosters`, 3,700 for the Wave and the post
//! group's `isMember` and `isManager` as they read.

use chain_state::keys;
use chain_state::queue;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::decision_ops::limits::MAX_OPEN_POLLS;
use chain_tx::hash::B32;
use chain_tx::ids;
use chain_tx::wave_ops::{self as wo, PollBallotSet, PollCreate};
use std::collections::BTreeSet;

use super::Cx;
use crate::decisions::polls::{self, poll_status};
use crate::decisions::NATIVE;
use crate::error::{ExecError, Fail};
use crate::tdh;
use crate::typed::{self, AddressBinding, Meta, Poll, PollBallot, PollCount, TdhDay, Wave};
use crate::waves::Reader;

/// POLL_CREATE (0x0607), as the dispatch runs it: the membership tests from
/// state.
pub fn poll_create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::PollCreate) -> Result<(), Fail> {
    create(s, cx, o, &mut Reader::new(cx))
}

/// POLL_BALLOT_SET (0x0608), as the dispatch runs it.
pub fn poll_ballot_set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::PollBallotSet) -> Result<(), Fail> {
    ballot(s, cx, o, &mut Reader::new(cx))
}

/// POLL_CREATE (0x0607).
pub fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PollCreate, r: &mut Reader<'_>) -> Result<(), Fail> {
    let wk = keys::wave(&o.wave_id);
    if !records::exists(&*s, &wk)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let wave: Wave = typed::get(&*s, &wk)?;
    if wave.status != wo::wave::OPEN {
        return Err(Fail::field(codes::WAVE_CLOSED, 1));
    }
    if r.is_manager(&*s, &o.wave_id, &wave)?.is_none() {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    let day = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
    if o.snapshot_day != day {
        return Err(Fail::field(codes::STALE_VERSION, 8));
    }
    let ck = keys::poll_count(&o.wave_id);
    let mut count: PollCount = typed::get(&*s, &ck)?;
    if count.open >= MAX_OPEN_POLLS {
        return Err(Fail::field(codes::POLL_LIMIT, 0));
    }

    let q = ids::object_id(cx.tx_id, 0, ids::kind::POLL);
    let td: TdhDay = typed::get_present(&*s, &keys::tdh_day(day), "the TdhDay of the day in force")?;
    let poll = Poll {
        wave_id: o.wave_id,
        options_hash: o.options_hash,
        option_count: o.option_count,
        max_choices: o.max_choices,
        close_time: o.close_time,
        snapshot_day: o.snapshot_day,
        wallet_root: td.wallet_root,
        min_tdh: o.min_tdh,
        only_posters: o.only_posters,
        status: poll_status::OPEN,
        ballots: 0,
        tallies: vec![0; usize::from(o.option_count)],
        origin: NATIVE,
    };
    typed::put(s, &keys::poll(&q), &poll)?;
    count.open += 1;
    typed::put(s, &ck, &count)?;
    queue::add(s, queue::EXPIRY, cx.block.time_ms, polls::occurrence(&q, o.close_time))?;
    // The close is system work and pays no state RU: its Result's bytes
    // are paid here.
    cx.meter.prepay(polls::RESULT_BYTES)?;
    Ok(())
}

/// POLL_BALLOT_SET (0x0608).
pub fn ballot(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PollBallotSet, r: &mut Reader<'_>) -> Result<(), Fail> {
    ballot_once(s, cx, o, r, None)
}

/// A mixed request can change each snapshot cluster's ballot once per poll.
/// Resolve the cluster in the same read that establishes eligibility.
pub(super) fn ballot_once(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &PollBallotSet,
    r: &mut Reader<'_>,
    seen: Option<&mut BTreeSet<(B32, B32)>>,
) -> Result<(), Fail> {
    let p = cx.header.principal;
    let qk = keys::poll(&o.poll_id);
    // 1.
    if !records::exists(&*s, &qk)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let mut poll: Poll = typed::get(&*s, &qk)?;
    // 2.
    if poll.status != poll_status::OPEN || cx.block.time_ms >= poll.close_time {
        return Err(Fail::field(codes::POLL_CLOSED, 1));
    }
    // 3. The wallet is bound to p.
    let bk = keys::address_binding(&o.wallet);
    if !records::exists(&*s, &bk)? || typed::get::<AddressBinding, _>(&*s, &bk)?.principal_id != p {
        return Err(Fail::field(codes::NOT_IN_IDENTITY, 4));
    }
    // 4. Its leaf under the poll's wallet root, read as 5.2 reads one: a
    // leaf above 16 wallets is a cluster of its own.
    let Some(leaf) = cx.tdh.leaf_under(poll.snapshot_day, &poll.wallet_root, &o.wallet)? else {
        return Err(Fail::field(codes::POLL_NOT_ELIGIBLE, 4));
    };
    let leaf = tdh::as_read(leaf);
    if leaf.identity_tdh < poll.min_tdh {
        return Err(Fail::field(codes::POLL_NOT_ELIGIBLE, 4));
    }
    // 5.
    if poll.only_posters {
        cx.meter.add(cx.params.rules.prices().read())?;
        let wave: Wave = typed::get_present(&*s, &keys::wave(&poll.wave_id), "a poll's Wave")?;
        let poster = r.is_member(&*s, &wave.post_group, false)? || r.is_manager(&*s, &poll.wave_id, &wave)?.is_some();
        if !poster {
            return Err(Fail::field(codes::NOT_ELIGIBLE, 1));
        }
    }
    if seen.is_some_and(|targets| !targets.insert((o.poll_id, leaf.cid))) {
        // The second wallet resolves to a target reserved by an earlier child.
        // This requires a snapshot read and is a charged handler failure.
        return Err(Fail::field(codes::ALREADY_EXISTS, 4));
    }
    // 6.
    let bk = keys::poll_ballot(&o.poll_id, &leaf.cid);
    let old: PollBallot = typed::get(&*s, &bk)?;
    if o.prior_version != old.version {
        return Err(Fail::field(codes::STALE_VERSION, 3));
    }
    // 7.
    if !polls::selection_fits(o.selection, poll.option_count, poll.max_choices) {
        return Err(Fail::field(codes::POLL_CHOICES, 2));
    }
    // 8.
    if o.selection == old.selection {
        return Err(Fail::field(codes::NO_CHANGE, 0));
    }
    polls::move_tallies(&mut poll.tallies, old.selection, o.selection)?;
    if old.version == 0 {
        poll.ballots = poll.ballots.checked_add(1).ok_or(ExecError::Invariant("a poll's ballots past 2^32 - 1"))?;
    }
    typed::put(s, &qk, &poll)?;
    let version = old.version.checked_add(1).ok_or(ExecError::Invariant("a ballot's version past 2^32 - 1"))?;
    typed::put(s, &bk, &PollBallot { selection: o.selection, version })?;
    Ok(())
}
