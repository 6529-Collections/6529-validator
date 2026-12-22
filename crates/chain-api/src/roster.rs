//! `GET /api/v1/chain/roster`: the validators on the chain's roster for
//! today's UTC day (node-api `chain::ChainRoster`), `Roster[day]` and the
//! list it commits (CHAIN-SPEC 8.1), read on the driver's thread at its
//! next pass: the head's state holds the record, the store the list. The
//! day is the wall clock's where the head's state already holds its record
//! (fixed during the day before), else the head's ([`served`]).
//!
//! From rule version 5 consensus, the day's attestations and the awards
//! all read this roster, and every node that follows the chain holds the
//! same one. The daily roster a node builds itself holds only the accounts
//! whose grant it could check, so a node started late lists a fraction of
//! the network there (rc.26 field reports: 69 of about 292 validators).
//! The Network page counts and lists the validators from this route; the
//! daily members view adds what it knows of each key, by keyId.

use std::collections::BTreeSet;

use chain_exec::consensus::RosterEntry;
use chain_exec::typed::{self, Roster};
use chain_exec::ExecError;
use chain_node::read::{ChainRead, RosterRead};
use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::rules::DAY_MS;
use node_api::chain::{Amount, ChainRoster, ChainRosterKey};
use node_api::hex::h32;

use crate::chain::ChainInfo;
use crate::date::date_of;
use crate::network::{account_text, as_of, code_text};

/// The UTC day of `read`'s head.
pub fn head_day(read: &ChainRead) -> u32 {
    u32::try_from(read.head.time_ms / DAY_MS).unwrap_or(u32::MAX)
}

/// The wall clock's UTC day when the driver's pass made `read`.
pub fn clock_day(read: &ChainRead) -> u32 {
    u32::try_from(read.at_ms / DAY_MS).unwrap_or(u32::MAX)
}

/// A day's Roster record and its list, as [`held`] reads them.
pub type Held = (Roster, Vec<RosterEntry>);

/// The day the route serves, with what [`held`] read of it: the wall
/// clock's day `clock` where `view`, the head's state, already holds its
/// Roster record, else the head's day `head`. A day's roster is fixed
/// during the day before (chain-exec `points::fixed_day`), so at 00:00,
/// before the day's first block, and on a head that lags into the day
/// before, the page still gets today's.
pub fn served<V: StateView + ?Sized>(
    view: &V,
    rosters: &dyn RosterRead,
    clock: u32,
    head: u32,
) -> Result<(u32, Option<Held>), ExecError> {
    let today = if clock > head { held(view, rosters, clock)? } else { None };
    match today {
        Some(got) => Ok((clock, Some(got))),
        None => Ok((head, held(view, rosters, head)?)),
    }
}

/// Day `day`'s Roster record in `view`, the head's state, and its list as
/// `rosters` holds it: `None` without the record; the list empty when the
/// store no longer holds it.
pub fn held<V: StateView + ?Sized>(view: &V, rosters: &dyn RosterRead, day: u32) -> Result<Option<Held>, ExecError> {
    let k = keys::roster(day);
    if !chain_state::records::exists(view, &k)? {
        return Ok(None);
    }
    let rec = typed::get::<Roster, _>(view, &k)?;
    let list = rosters.list(day, &rec.roster_root).map(<[RosterEntry]>::to_vec).unwrap_or_default();
    Ok(Some((rec, list)))
}

/// The route's answer for day `day` at `read`, from what [`held`] read.
pub fn view(read: &ChainRead, info: &ChainInfo, day: u32, got: Option<Held>) -> ChainRoster {
    let (rec, list) = match got {
        Some((rec, list)) => (Some(rec), list),
        None => (None, Vec::new()),
    };
    let active: Vec<&RosterEntry> = list.iter().filter(|e| e.active).collect();
    let active_accounts: BTreeSet<_> = active.iter().map(|e| e.account).collect();
    let mut ranked: Vec<&RosterEntry> = list.iter().collect();
    ranked.sort_by(|a, b| b.weight.cmp(&a.weight).then(a.key_id.cmp(&b.key_id)));
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    ChainRoster {
        day,
        date: date_of(day),
        state: info.state,
        held: rec.is_some(),
        accounts: rec.as_ref().map_or(0, |r| r.accounts),
        validators: rec.as_ref().map_or(0, |r| r.keys),
        w: Amount(u128::from(rec.as_ref().map_or(0, |r| r.w))),
        active: count(active.len()),
        active_accounts: count(active_accounts.len()),
        keys: ranked
            .into_iter()
            .map(|e| ChainRosterKey {
                key_id: h32(&e.key_id),
                key_code: code_text(&<[u8; 4]>::try_from(&e.pubkey[44..]).unwrap_or_default()),
                account: account_text(&e.account),
                weight: Amount(u128::from(e.weight)),
                active: e.active,
                first: e.first,
            })
            .collect(),
        as_of: as_of(read),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::{Arc, RwLock};

    use chain_exec::typed::put;
    use chain_node::read::ports::Reading;
    use chain_node::read::{NoBlocks, OwnAccount, Point};
    use chain_node::store::index::Index;
    use chain_state::State;
    use chain_tx::hash::B32;
    use chain_tx::rules::Rules;
    use chain_tx::schedule::{Entry, Schedule};
    use node_api::chain::{ChainApi, ChainApiError, ChainState, Currency};

    use super::*;
    use crate::{AskFn, EngineChainApi, Mine};

    const NID: B32 = chain_tx::ids::NETWORK_ID_VALIDATOR_2;
    const N0: u32 = 20_769;
    const T0: u64 = N0 as u64 * DAY_MS;
    const SLOTS: u64 = DAY_MS / 30_000;
    /// The head's day.
    const DAY: u32 = N0 + 6;

    fn sched() -> Schedule {
        Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
    }

    /// An address account: its first 12 bytes zero.
    fn address(n: u8) -> B32 {
        let mut a = [0; 32];
        a[12..].fill(n);
        a
    }

    fn entry(key: u8, account: B32, weight: u64, active: bool) -> RosterEntry {
        let mut pubkey = [0u8; 48];
        pubkey[44..].copy_from_slice(&[0xc0, 0xde, 0x00, key]);
        RosterEntry { key_id: [key; 32], pubkey, account, weight, first: !active, active }
    }

    /// The list a roster record's root names, ascending by keyId.
    struct Lists(B32, Vec<RosterEntry>);

    impl RosterRead for Lists {
        fn list(&self, _day: u32, root: &B32) -> Option<&[RosterEntry]> {
            (*root == self.0).then_some(self.1.as_slice())
        }
    }

    const ROOT: B32 = [0x70; 32];
    /// This computer's account: the only one its own grants hold.
    const OWN: u8 = 0xa1;

    /// The network's roster: five accounts, six keys, one account with
    /// two; one account on its first roster day, so not active.
    fn list() -> Vec<RosterEntry> {
        let mut l = vec![
            entry(0x11, address(OWN), 400, true),
            entry(0x12, address(0xa2), 300, true),
            entry(0x13, address(0xa3), 120, true),
            entry(0x14, address(0xa3), 80, true),
            entry(0x15, [0x3f; 32], 60, true),
            entry(0x16, address(0xa5), 40, false),
        ];
        l.sort_by_key(|e| e.key_id);
        l
    }

    fn state(record: bool) -> State {
        state_of(if record { &[DAY] } else { &[] })
    }

    /// A head's state holding the Roster records of `days`, each told
    /// apart by its W: 1,000 for `DAY`, 100 less for each day before.
    fn state_of(days: &[u32]) -> State {
        let mut s = State::new();
        for &d in days {
            let w = 1_000 - 100 * u64::from(DAY - d);
            let r = Roster { roster_root: ROOT, keys: 6, accounts: 5, w, x: w - 40, f: 40, ..Roster::default() };
            put(&mut s, &keys::roster(d), &r).unwrap();
        }
        s
    }

    /// The first slot of day `d`.
    fn first_slot(d: u32) -> u64 {
        u64::from(d - N0) * SLOTS
    }

    fn info(state: ChainState) -> ChainInfo {
        ChainInfo {
            state,
            reason: None,
            off_detail: None,
            proposes: true,
            proposes_why: None,
            network_id: Some(NID),
            registry_domain: [0x77; 32],
            start_day: Some(N0),
            start_ms: Some(T0),
            currency: Currency { symbol: "$fake6529".into(), asset_id: "0x00".into(), decimals: 18, test: true },
            switch: None,
            catch_up: None,
            schedule: Some(Arc::new(sched())),
            sync: None,
            own_turns: Vec::new(),
            own_turns_day: None,
            refetch: None,
            tdh_days: None,
        }
    }

    /// The routes over a head in `DAY`, its state with the day's record or
    /// without, the chain in state `chain`; this computer's own account and
    /// grant are [`OWN`]'s alone.
    fn api(record: bool, chain: ChainState) -> EngineChainApi {
        let slot = first_slot(DAY) + 40;
        api_at(state(record), slot, T0 + slot * 30_000, chain)
    }

    /// The routes over a head at `slot` whose state is `head`, the driver's
    /// pass made at `at_ms` on the wall clock.
    fn api_at(head: State, slot: u64, at_ms: u64, chain: ChainState) -> EngineChainApi {
        let s = Arc::new(sched());
        let p = Point { root: [1; 32], slot, height: slot, time_ms: T0 + slot * 30_000 };
        let read = Arc::new(ChainRead {
            head: p,
            finalized: p,
            finalized_epoch: 0,
            finalized_tdh_day: 0,
            safe: p,
            safe_epoch: 0,
            above_final: BTreeSet::new(),
            base_fees: Vec::new(),
            schedule: Arc::clone(&s),
            own: Arc::new(vec![OwnAccount { account: address(OWN), address: Some([OWN; 20]), keys: Vec::new() }]),
            accounts: Vec::new(),
            day: None,
            state_records: 0,
            index: Arc::new(RwLock::new(Index::in_memory())),
            at_ms,
            days: Default::default(),
        });
        let head = Arc::new(head);
        let lists = Arc::new(Lists(ROOT, list()));
        let ask: AskFn = Arc::new(move |q| {
            q(&Reading {
                head: &*head,
                head_root: [1; 32],
                finalized: &*head,
                finalized_root: [1; 32],
                schedule: &s,
                rosters: &*lists,
                blocks: &NoBlocks,
                tdh: None,
            });
            true
        });
        let mine = Arc::new(|| Mine { keys: vec![([0x11; 32], [0; 48])], grant: Some([OWN; 20]) });
        EngineChainApi::new(Arc::new(move || Some(Arc::clone(&read))), Arc::new(move || info(chain)))
            .with_ask(ask)
            .with_mine(mine)
    }

    /// The field report of rc.26: a node whose own grants hold one account
    /// still serves the chain's five accounts and six validators, each key
    /// with its account, code and weight, heaviest first.
    #[test]
    fn the_roster_is_the_chains_whatever_grants_this_computer_holds() {
        let r = api(true, ChainState::Live).roster().unwrap();
        assert_eq!((r.day, r.date.as_str(), r.state, r.held), (DAY, "2026-11-18", ChainState::Live, true));
        assert_eq!((r.accounts, r.validators, r.w), (5, 6, Amount(1_000)));
        assert_eq!((r.active, r.active_accounts), (5, 4), "the first-day account isn't active");
        let keys: Vec<(&str, &str, u128)> =
            r.keys.iter().map(|k| (k.key_code.as_str(), k.account.as_str(), k.weight.0)).collect();
        assert_eq!(
            keys,
            vec![
                ("c0de0011", "0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", 400),
                ("c0de0012", "0xa2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2", 300),
                ("c0de0013", "0xa3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3", 120),
                ("c0de0014", "0xa3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3", 80),
                ("c0de0015", "0x3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f", 60),
                ("c0de0016", "0xa5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", 40),
            ]
        );
        assert_eq!(r.keys[0].key_id, h32(&[0x11; 32]));
        assert!(r.keys[..5].iter().all(|k| k.active && !k.first) && !r.keys[5].active && r.keys[5].first);
        // More accounts than this computer's own: never cut to its grants.
        let accounts: BTreeSet<&str> = r.keys.iter().map(|k| k.account.as_str()).collect();
        assert_eq!(accounts.len(), 5);
        // The JSON a page reads: weights as decimal strings, the state's name.
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!((v["w"].clone(), v["state"].clone()), ("1000".into(), "live".into()));
        assert_eq!(v["keys"][0]["weight"], "400");
    }

    /// Before the day's roster is fixed, nothing is counted; a chain
    /// catching up says so, and the page shows no count from it.
    #[test]
    fn without_the_days_record_nothing_is_counted_and_the_state_is_said() {
        let r = api(false, ChainState::CatchingUp).roster().unwrap();
        assert_eq!((r.held, r.accounts, r.validators, r.active, r.keys.len()), (false, 0, 0, 0, 0));
        assert_eq!(r.state, ChainState::CatchingUp);
        // No driver to ask: the engine isn't answering yet.
        let s = Arc::new(sched());
        let p = Point { root: [1; 32], slot: 40, height: 40, time_ms: T0 + 40 * 30_000 };
        let read = Arc::new(ChainRead {
            head: p,
            finalized: p,
            finalized_epoch: 0,
            finalized_tdh_day: 0,
            safe: p,
            safe_epoch: 0,
            above_final: BTreeSet::new(),
            base_fees: Vec::new(),
            schedule: s,
            own: Arc::new(Vec::new()),
            accounts: Vec::new(),
            day: None,
            state_records: 0,
            index: Arc::new(RwLock::new(Index::in_memory())),
            at_ms: p.time_ms,
            days: Default::default(),
        });
        let bare = EngineChainApi::new(Arc::new(move || Some(Arc::clone(&read))), Arc::new(|| info(ChainState::Live)));
        assert_eq!(bare.roster(), Err(ChainApiError::Unavailable));
    }

    /// At 00:00, before the day's first block, the head is the day
    /// before's last block, and its state already holds today's record
    /// (fixed during the day before): today's roster is served, not
    /// yesterday's. Without today's record yet, the head's day's, as before.
    #[test]
    fn at_midnight_before_the_days_first_block_todays_roster_is_served() {
        let last = first_slot(DAY) - 1;
        let midnight = u64::from(DAY) * DAY_MS + 5_000;
        let r = api_at(state_of(&[DAY - 1, DAY]), last, midnight, ChainState::Live).roster().unwrap();
        assert_eq!((r.day, r.date.as_str(), r.held, r.validators, r.w), (DAY, "2026-11-18", true, 6, Amount(1_000)));
        assert_eq!(r.keys.len(), 6, "its list with it");
        assert_eq!(r.as_of.height, last, "as of the head that holds it");
        let r = api_at(state_of(&[DAY - 1]), last, midnight, ChainState::Live).roster().unwrap();
        assert_eq!((r.day, r.held, r.w), (DAY - 1, true, Amount(900)));
    }

    /// A head that lags into the day before serves today's record it holds;
    /// one two days behind holds none of today's, so the head's own day is
    /// served (the page says the chain is behind). A wall clock behind the
    /// head never serves a day before the head's.
    #[test]
    fn a_lagging_head_serves_todays_roster_where_its_state_holds_it() {
        let noon = u64::from(DAY) * DAY_MS + DAY_MS / 2;
        let evening = first_slot(DAY - 1) + SLOTS * 3 / 4;
        let r = api_at(state_of(&[DAY - 1, DAY]), evening, noon, ChainState::CatchingUp).roster().unwrap();
        assert_eq!((r.day, r.held, r.validators, r.state), (DAY, true, 6, ChainState::CatchingUp));
        let far = first_slot(DAY - 2) + 100;
        let r = api_at(state_of(&[DAY - 2, DAY - 1]), far, noon, ChainState::CatchingUp).roster().unwrap();
        assert_eq!((r.day, r.held, r.w), (DAY - 2, true, Amount(800)));
        let (slot, early) = (first_slot(DAY) + 40, u64::from(DAY - 1) * DAY_MS);
        let r = api_at(state_of(&[DAY - 1, DAY]), slot, early, ChainState::Live).roster().unwrap();
        assert_eq!((r.day, r.w), (DAY, Amount(1_000)));
    }
}
