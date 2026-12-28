//! The bounded all-active committee uses the day of the block and the term
//! measured from release. A switch window lets validators prepare a key.
//! It leaves the current term in force until the next term begins.

#[cfg(test)]
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
use crate::{
    consensus::roster::verify_list,
    error::{ExecError, Fail},
    handlers::{
        champion_governance::barred,
        champion_lifecycle::{active_role, current},
        network, Cx,
    },
    policy,
    typed::{self, ChampionRelease, Principal, Roster},
};
#[cfg(test)]
use chain_state::{keys, records, state::StateWrite};
use chain_tx::hash::B32;
#[cfg(test)]
use chain_tx::{
    champion_keys::term_of,
    champion_lifecycle::{RUNNER, WATCHER},
    codes,
    hash::{word_address, ZERO32},
};

#[cfg(test)]
const MAX_KEYS: usize = 64;
#[cfg(test)]
const MIN_MEMBERS: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Seat {
    pub validator: B32,
    pub account: B32,
    pub operator: B32,
    /// All active roster weight of this identity, including its other keys.
    pub weight: u64,
}

#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Selection {
    pub day: u32,
    pub term: u32,
    /// The full day's roster root. The request must also bind the selected
    /// members since identity and role changes can leave this root intact.
    pub root: B32,
    pub members: Vec<Seat>,
}

#[cfg(test)]
fn refused() -> Fail {
    Fail::field(codes::LIST_SENDER, 0)
}

#[cfg(test)]
fn active(s: &dyn StateWrite, owner: &B32) -> Result<(), Fail> {
    if *owner == ZERO32 || typed::get::<Principal, _>(s, &keys::principal(owner))?.status != Principal::ACTIVE {
        return Err(refused());
    }
    Ok(())
}

/// Resolve a previously selected list for recusal in validator order.
/// The caller separately compares the complete live selection. This
/// check alone supplies no membership, term or operating authority.
#[cfg(test)]
pub(crate) fn owners(s: &dyn StateWrite, selection: &Selection) -> Result<Vec<B32>, Fail> {
    if selection.root == ZERO32 || !(MIN_MEMBERS..=MAX_KEYS).contains(&selection.members.len()) {
        return Err(refused());
    }
    let mut seen = BTreeSet::new();
    let mut accounts = BTreeSet::new();
    let mut previous = ZERO32;
    let mut resolved = Vec::with_capacity(selection.members.len());
    let mut total = 0u64;
    for seat in &selection.members {
        if seat.validator <= previous || seat.account == ZERO32 || seat.weight == 0 || !accounts.insert(seat.account) {
            return Err(refused());
        }
        total = total.checked_add(seat.weight).ok_or_else(refused)?;
        let owner = network::owner(s, &seat.account)?;
        if owner != seat.operator || !seen.insert(owner) {
            return Err(refused());
        }
        active(s, &owner)?;
        previous = seat.validator;
        resolved.push(owner);
    }
    Ok(resolved)
}

#[cfg(test)]
#[derive(Default)]
struct Identity {
    seat: Option<Seat>,
    aliases: BTreeSet<B32>,
}

#[cfg(test)]
impl Identity {
    /// A conflict on another key of this identity applies to every key.
    /// A role may still be recorded under an earlier, merged principal.
    fn eligible(&self, s: &dyn StateWrite, id: &B32, day: u32) -> Result<bool, Fail> {
        let mut recused = false;
        for who in &self.aliases {
            if who == id {
                recused = true;
                continue;
            }
            // Keep both carried checks. New runners and auditors opt in
            // under the same role. A source watcher is a distinct role.
            // Read every row even after a conflict to surface invalid state.
            recused |= active_role(s, id, who, RUNNER, day.into())?;
            recused |= active_role(s, id, who, WATCHER, day.into())?;
            recused |= crate::handlers::champion_lifecycle::service::enrolled(s, id, who, RUNNER, day.into())?;
        }
        if recused {
            return Ok(false);
        }
        // A runner finding does not establish how far a committee ban
        // reaches. Hold the selection if it would depend on that question.
        for who in &self.aliases {
            if barred(s, who)? {
                return Err(refused());
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
fn clock(s: &dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<(u32, u32), Fail> {
    if !matches!(cx.params.rules.joint_version(), 19 | 20)
        || cx.header.rule_version != cx.params.rules.version
        || !cx.params.network()
        || !cx.params.rules.champion_keys()
    {
        return Err(Fail::field(codes::UNKNOWN_VERSION, 0));
    }
    let principal = typed::get::<Principal, _>(s, &keys::principal(id))?;
    if *id == ZERO32 || !principal.is_champion() || principal.status != Principal::ACTIVE || current(s, id)?.dissolved {
        return Err(Fail::field(codes::TARGET_INACTIVE, 0));
    }
    let key = keys::champion_release(id);
    if !records::exists(s, &key)? {
        return Err(Fail::field(codes::NOT_RELEASED, 0));
    }
    let release = typed::get::<ChampionRelease, _>(s, &key)?.time_ms;
    let day = cx.block.cycle_day().ok_or_else(refused)?;
    let term = term_of(release, cx.block.time_ms).ok_or_else(|| Fail::field(codes::TERM_CLOSED, 0))?;
    Ok((day, term))
}

/// Each active Network identity gets one seat. Its representative is the
/// lowest active validator ID. The representative carries the sum of the
/// committed weights for all active keys of that identity.
#[cfg(test)]
pub(crate) fn select(s: &dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<Selection, Fail> {
    let (day, term) = clock(s, cx, id)?;
    let key = keys::roster(day);
    if !records::exists(s, &key)? {
        return Err(refused());
    }
    let roster = typed::get::<Roster, _>(s, &key)?;
    if roster.keys == 0 || roster.keys > MAX_KEYS as u32 {
        return Err(Fail::field(codes::LIMIT, 0));
    }
    if cx.rosters.len(day)? != roster.keys {
        return Err(ExecError::Invariant("the roster list length differs from the committed count").into());
    }
    let entries = (0..roster.keys).map(|i| cx.rosters.entry(day, i)).collect::<Result<Vec<_>, _>>()?;
    verify_list(day, &roster, &entries)?;
    if roster.roster_root == ZERO32 {
        return Err(refused());
    }

    // The committed list is already in strict validator ID order. The
    // first active key wins within its group. Retain later aliases for
    // recusal even when their key would never take the seat.
    let mut groups = BTreeMap::<B32, Identity>::new();
    for entry in entries {
        if entry.account == ZERO32 || entry.key_id == ZERO32 || entry.weight == 0 {
            return Err(refused());
        }
        let owner = network::owner(s, &entry.account)?;
        let origin = match word_address(&entry.account) {
            Some(address) => policy::bound_to(s, &address)?.unwrap_or(entry.account),
            None => entry.account,
        };
        let group = groups.entry(owner).or_default();
        group.aliases.insert(owner);
        group.aliases.insert(origin);
        if entry.active {
            let seat = group.seat.get_or_insert(Seat {
                validator: entry.key_id,
                account: entry.account,
                operator: owner,
                weight: 0,
            });
            seat.weight = seat
                .weight
                .checked_add(entry.weight)
                .ok_or(ExecError::Invariant("an identity's active weight exceeds the roster sum"))?;
        }
    }
    let mut members = Vec::new();
    for group in groups.into_values() {
        let Some(seat) = group.seat else { continue };
        if group.eligible(s, id, day)? {
            active(s, &seat.operator)?;
            members.push(seat);
        }
    }
    if members.len() < MIN_MEMBERS {
        return Err(refused());
    }
    members.sort_unstable_by_key(|seat| seat.validator);
    Ok(Selection { day, term, root: roster.roster_root, members })
}

#[cfg(test)]
pub(crate) fn fixture(
    s: &mut dyn StateWrite,
    day: u32,
    accounts: &[B32],
) -> impl crate::consensus::RosterLists + 'static {
    let list = tests::List::new(day, accounts);
    list.commit(s);
    list
}

#[cfg(test)]
pub(crate) fn fixture_select(s: &dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<Selection, Fail> {
    select(s, cx, id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        consensus::{
            roster::{root, top_of},
            RosterEntry, RosterLists,
        },
        meter::Meter,
        params::Params,
        signer::Signer,
        tdh::HeldLists,
        typed::AddressBinding,
        Block, EntryOrdinal,
    };
    use chain_state::State;
    use chain_tx::{
        champion_keys::{switch_opens, term_start, CHAMPION_TERM_MS},
        champion_lifecycle::Charter,
        champions::{DAY_MS, PRINCIPAL_CHAMPION},
        consensus::validator_key_id,
        hash::address_word,
        header::TxHeader,
        ids,
        rules::Rules,
        versions,
    };

    const ID: B32 = [0xec; 32];
    const DAY: u32 = 20800;
    const START: u64 = DAY as u64 * DAY_MS + 51_000;
    const NOW: u64 = START + 1;

    #[derive(Clone)]
    pub(super) struct List {
        day: u32,
        entries: Vec<RosterEntry>,
    }

    impl RosterLists for List {
        fn len(&self, day: u32) -> Result<u32, ExecError> {
            if day != self.day {
                return Err(ExecError::Invariant("unexpected roster day"));
            }
            Ok(self.entries.len() as u32)
        }
        fn entry(&self, day: u32, index: u32) -> Result<RosterEntry, ExecError> {
            if day != self.day {
                return Err(ExecError::Invariant("wrong day for roster entry"));
            }
            self.entries.get(index as usize).copied().ok_or(ExecError::Invariant("missing roster entry"))
        }
    }

    impl List {
        pub(super) fn new(day: u32, accounts: &[B32]) -> Self {
            let mut entries: Vec<_> = (1..=accounts.len())
                .map(|i| {
                    let pubkey = [u8::try_from(i).unwrap(); 48];
                    RosterEntry {
                        key_id: validator_key_id(&pubkey),
                        pubkey,
                        account: ZERO32,
                        weight: 1,
                        active: true,
                        first: false,
                    }
                })
                .collect();
            entries.sort_unstable_by_key(|e| e.key_id);
            for (e, a) in entries.iter_mut().zip(accounts) {
                e.account = *a;
            }
            Self { day, entries }
        }
        fn record(&self) -> Roster {
            let keys = self.entries.len() as u32;
            let accounts = self.entries.iter().map(|e| e.account).collect::<BTreeSet<_>>().len() as u32;
            let w = self.entries.iter().map(|e| e.weight).sum();
            let f = self.entries.iter().filter(|e| e.first).map(|e| e.weight).sum();
            let x = self.entries.iter().filter(|e| e.active).map(|e| e.weight).sum();
            let top = top_of(&self.entries).unwrap();
            Roster { keys, accounts, w, x, f, top, roster_root: root(self.day, keys, &top, w, x, f), flags: 0 }
        }
        pub(super) fn commit(&self, s: &mut dyn StateWrite) {
            typed::put(s, &keys::roster(self.day), &self.record()).unwrap();
        }
    }

    fn profile(v: u32) -> Params {
        let mut rules = Rules::v1(ids::NETWORK_ID_CHAIN_1);
        for n in 1..=v {
            rules.version = n;
            rules.define(versions::definition(n).unwrap());
            if let Some(params) = versions::entry_params(n) {
                rules.apply_params(&params).unwrap();
            }
        }
        if v == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            rules.currency_asset = ids::asset_6529();
            rules.issuance_start_day = 20810;
            rules.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        }
        Params::new(rules)
    }

    fn context<T>(p: &Params, now: u64, list: &dyn RosterLists, f: impl FnOnce(&Cx<'_>) -> T) -> T {
        let h = TxHeader { rule_version: p.rules.version, ..Default::default() };
        f(&Cx {
            header: &h,
            tx_id: &[85; 32],
            signer: &Signer::Wallet { address: [91; 20] },
            block: &Block { height: 501, time_ms: now },
            params: p,
            tdh: &HeldLists::new(),
            rosters: list,
            meter: &Meter::unlimited(),
            fee: None,
            entry_ordinal: &EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        })
    }

    fn principal() -> Principal {
        Principal { kind: 1, status: Principal::ACTIVE, ..Default::default() }
    }
    fn put(s: &mut State, who: B32, p: Principal) {
        typed::put(s, &keys::principal(&who), &p).unwrap();
    }
    fn merged(s: &mut State, from: B32, into: B32) {
        put(s, from, Principal { status: Principal::MERGED, merged_into: into, ..principal() });
    }
    fn bind(s: &mut State, w: [u8; 20], p: B32) {
        let b = AddressBinding { principal_id: p, via: 1, ..Default::default() };
        typed::put(s, &keys::address_binding(&w), &b).unwrap();
    }
    fn setup(n: u8) -> (State, List) {
        let mut s = State::new();
        let accounts: Vec<_> = (1..=n).map(|i| [i; 32]).collect();
        for a in &accounts {
            put(&mut s, *a, principal());
        }
        put(&mut s, ID, Principal { flags: PRINCIPAL_CHAMPION, ..principal() });
        typed::put(&mut s, &keys::champion_release(&ID), &ChampionRelease { time_ms: START, slot: 9 }).unwrap();
        let list = List::new(DAY, &accounts);
        list.commit(&mut s);
        (s, list)
    }
    fn life(s: &mut State, dissolved: bool) {
        let charter = Charter {
            document: [1; 32],
            constitution: [2; 32],
            recipient: [3; 32],
            destination: [4; 32],
            elector: [5; 32],
            kind: 1,
            dissolve_at: u64::MAX,
            ..Default::default()
        };
        let mut v = vec![0xe1, 0x50, 0, 1];
        v.extend(1u32.to_be_bytes());
        v.extend([0, u8::from(dissolved)]);
        v.extend(charter.bytes());
        s.set(&[&[0xe1, 0x50][..], &ID].concat(), v).unwrap();
    }
    fn role(s: &mut State, who: B32, code: u16, epoch: u32, before: bool, after: bool) {
        let key = [&[0xe1, 0x51][..], &ID, &code.to_be_bytes(), &who].concat();
        let mut v = vec![0xe1, 0x51, 0, 1];
        v.extend(1u32.to_be_bytes());
        v.extend(u64::from(epoch).to_be_bytes());
        v.extend([u8::from(before), u8::from(after)]);
        s.set(&key, v).unwrap();
    }
    fn at(s: &State, list: &List, time: u64) -> Result<Selection, Fail> {
        context(&profile(19), time, list, |cx| fixture_select(s, cx, &ID))
    }
    fn what<T>(result: Result<T, Fail>, code: u16) {
        match result {
            Err(Fail::Rule(r)) => assert_eq!(r.code, code),
            Err(Fail::Stop(e)) => panic!("unexpected state error {e:?}"),
            Ok(_) => panic!("unexpected selection"),
        }
    }
    fn refused_list<T>(result: Result<T, Fail>) {
        what(result, codes::LIST_SENDER)
    }

    #[test]
    fn both_schedules_use_the_exact_roster_root_and_keep_validator_order() {
        let (mut s, list) = setup(4);
        let accounts = [[4; 32], [1; 32], [3; 32], [2; 32]];
        let stored = fixture(&mut s, DAY, &accounts);
        let record = typed::get::<Roster, _>(&s, &keys::roster(DAY)).unwrap();
        let roots = s.roots();
        for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            context(&profile(v), NOW, &stored, |cx| {
                let result = fixture_select(&s, cx, &ID).unwrap();
                assert_eq!((result.day, result.term, result.root), (DAY, 0, record.roster_root));
                assert_ne!(result.root, record.top);
                assert_eq!(owners(&s, &result).unwrap(), accounts);
                for (i, seat) in result.members.iter().enumerate() {
                    assert_eq!(
                        *seat,
                        Seat {
                            validator: list.entries[i].key_id,
                            account: accounts[i],
                            operator: accounts[i],
                            weight: 1
                        }
                    );
                }
                assert_eq!(result, fixture_select(&s, cx, &ID).unwrap());
            });
        }
        assert_eq!(s.roots(), roots);
    }

    #[test]
    fn test_fixture_and_native_selection_use_the_same_producer() {
        let (s, list) = setup(3);
        context(&profile(19), NOW, &list, |cx| {
            assert_eq!(fixture_select(&s, cx, &ID).unwrap().members.len(), 3);
            assert_eq!(fixture_select(&s, cx, &ID).unwrap(), select(&s, cx, &ID).unwrap());
        });
    }

    #[test]
    fn bound_applies_to_the_whole_committed_roster_before_filtering() {
        for n in [3, 64] {
            let (s, list) = setup(n);
            assert_eq!(at(&s, &list, NOW).unwrap().members.len(), n as usize);
        }
        let (mut s, mut list) = setup(65);
        list.entries[0].active = false;
        list.commit(&mut s);
        what(at(&s, &list, NOW), codes::LIMIT);
        let (s, list) = setup(0);
        what(at(&s, &list, NOW), codes::LIMIT);
        let (mut s, mut list) = setup(3);
        list.entries[1].active = false;
        list.commit(&mut s);
        refused_list(at(&s, &list, NOW));
    }

    #[test]
    fn term_changes_at_release_anniversary_and_never_at_switch_open() {
        let (mut s, mut list) = setup(3);
        let next = term_start(START, 1).unwrap();
        let switch = switch_opens(START, 0).unwrap();
        assert_eq!(next - START, CHAMPION_TERM_MS);
        assert!(!chain_tx::champion_keys::in_reach(START, switch - 1, 1));
        assert!(chain_tx::champion_keys::in_reach(START, switch, 1));
        assert!(chain_tx::champion_keys::in_reach(START, next - 1, 1));
        assert!(!chain_tx::champion_keys::in_reach(START, next, 0));
        what(at(&s, &list, START - 1), codes::TERM_CLOSED);
        for (now, term) in [
            (START, 0),
            (switch - 1, 0),
            (switch, 0),
            (switch + 1, 0),
            (next - 1, 0),
            (next, 1),
            (next + 1, 1),
            (next + CHAMPION_TERM_MS, 2),
        ] {
            list.day = (now / DAY_MS) as u32;
            list.commit(&mut s);
            let selection = at(&s, &list, now).unwrap();
            assert_eq!((selection.day, selection.term), (list.day, term));
        }
    }

    #[test]
    fn midnight_selects_a_new_day_without_advancing_the_term() {
        let (mut s, mut list) = setup(4);
        let t = u64::from(DAY + 1) * DAY_MS;
        let old = at(&s, &list, t - 1).unwrap();
        refused_list(at(&s, &list, t));
        list.day += 1;
        list.commit(&mut s);
        let new = at(&s, &list, t).unwrap();
        assert_eq!((old.day, old.term, new.day, new.term), (DAY, 0, DAY + 1, 0));
        assert_ne!(old.root, new.root);
        assert_eq!(old.members, new.members);
        refused_list(at(&s, &list, u64::MAX));
    }

    #[test]
    fn no_release_inactive_dissolved_or_other_rule_never_supplies_a_term() {
        let (mut s, list) = setup(3);
        let p = profile(19);
        context(&p, NOW, &list, |cx| {
            let h = TxHeader { rule_version: 18, ..Default::default() };
            what(fixture_select(&s, &Cx { header: &h, ..*cx }, &ID), codes::UNKNOWN_VERSION);
            what(fixture_select(&s, cx, &[1; 32]), codes::TARGET_INACTIVE);
        });
        life(&mut s, true);
        what(at(&s, &list, NOW), codes::TARGET_INACTIVE);
        life(&mut s, false);
        put(&mut s, ID, Principal { flags: PRINCIPAL_CHAMPION, status: 0, ..principal() });
        what(at(&s, &list, NOW), codes::TARGET_INACTIVE);
        put(&mut s, ID, Principal { flags: PRINCIPAL_CHAMPION, ..principal() });
        records::remove(&mut s, &keys::champion_release(&ID)).unwrap();
        what(at(&s, &list, NOW), codes::NOT_RELEASED);
    }

    #[test]
    fn corrupt_or_partial_lists_stop_execution_instead_of_shrinking_quorum() {
        let (s, base) = setup(4);
        for change in 0..7 {
            let mut list = base.clone();
            match change {
                0 => {
                    list.entries.pop();
                }
                1 => list.entries.swap(0, 1),
                2 => list.entries[1].pubkey[7] ^= 1,
                3 => list.entries[3].account[0] ^= 1,
                4 => list.entries[1].active = false,
                5 => list.entries[1].weight += 1,
                _ => list.entries[1] = list.entries[0],
            }
            assert!(matches!(at(&s, &list, NOW), Err(Fail::Stop(_))));
        }
    }

    #[test]
    fn wrong_roster_root_or_aggregate_is_a_state_error() {
        let (mut s, list) = setup(4);
        for change in 0..6 {
            let mut bad = list.record();
            match change {
                0 => bad.roster_root[4] ^= 1,
                1 => bad.top[4] ^= 1,
                2 => bad.w += 3,
                3 => bad.x -= 1,
                4 => bad.f += 1,
                _ => bad.accounts -= 1,
            }
            typed::put(&mut s, &keys::roster(DAY), &bad).unwrap();
            assert!(matches!(at(&s, &list, NOW), Err(Fail::Stop(_))));
        }
    }

    #[test]
    fn one_identity_takes_its_lowest_active_key_even_across_aliases() {
        let (mut s, mut list) = setup(6);
        list.entries[0].active = false;
        list.entries[0].first = true;
        list.entries[1].account = [1; 32];
        list.entries[2].account = [1; 32];
        merged(&mut s, [4; 32], [1; 32]);
        list.commit(&mut s);
        let result = at(&s, &list, NOW).unwrap();
        assert_eq!(owners(&s, &result).unwrap(), vec![[1; 32], [5; 32], [6; 32]]);
        assert_eq!(result.members[0].validator, list.entries[1].key_id);
        merged(&mut s, [6; 32], [5; 32]);
        refused_list(at(&s, &list, NOW));
    }

    #[test]
    fn runner_and_watcher_changes_take_effect_for_the_whole_day() {
        let (mut s, mut list) = setup(7);
        life(&mut s, false);
        list.entries[0].account = ID;
        list.commit(&mut s);
        role(&mut s, [2; 32], RUNNER, DAY, true, true);
        role(&mut s, [3; 32], WATCHER, DAY + 1, false, true);
        role(&mut s, [4; 32], RUNNER, DAY + 1, true, false);
        let midnight = u64::from(DAY + 1) * DAY_MS;
        let old = at(&s, &list, midnight - 1).unwrap();
        assert_eq!(owners(&s, &old).unwrap(), vec![[3; 32], [5; 32], [6; 32], [7; 32]]);
        list.day += 1;
        list.commit(&mut s);
        let new = at(&s, &list, midnight).unwrap();
        assert_eq!(owners(&s, &new).unwrap(), vec![[4; 32], [5; 32], [6; 32], [7; 32]]);
        assert_eq!(old.term, new.term);
    }

    #[test]
    fn an_alias_with_a_role_recuses_the_entire_identity() {
        let (mut s, mut list) = setup(5);
        life(&mut s, false);
        let alias = [7; 32];
        merged(&mut s, alias, [1; 32]);
        let wallet = [99; 20];
        bind(&mut s, wallet, alias);
        list.entries[4].account = address_word(&wallet);
        list.commit(&mut s);
        let before = at(&s, &list, NOW).unwrap();
        assert_eq!(before.members[0].operator, [1; 32]);
        role(&mut s, alias, WATCHER, DAY, false, true);
        let after = at(&s, &list, NOW).unwrap();
        assert_eq!(owners(&s, &after).unwrap(), vec![[2; 32], [3; 32], [4; 32]]);
        assert_eq!(before.root, after.root);
        assert_ne!(after, before);
    }

    #[test]
    fn wallet_rebinding_invalidates_an_old_seat_without_changing_the_roster_root() {
        let (mut s, mut list) = setup(4);
        let wallet = [41; 20];
        let raw = address_word(&wallet);
        list.entries[0].account = raw;
        list.commit(&mut s);
        refused_list(at(&s, &list, NOW));
        bind(&mut s, wallet, [1; 32]);
        let first = at(&s, &list, NOW).unwrap();
        assert_eq!((first.members[0].account, first.members[0].operator), (raw, [1; 32]));
        bind(&mut s, wallet, [2; 32]);
        let later = at(&s, &list, NOW).unwrap();
        assert_eq!(later.root, first.root);
        assert_ne!(later, first);
        refused_list(owners(&s, &first));
        assert_eq!(owners(&s, &later).unwrap(), vec![[2; 32], [3; 32], [4; 32]]);
    }

    #[test]
    fn unknown_or_inactive_owners_cannot_supply_the_last_place() {
        let (mut s, mut list) = setup(3);
        let before = at(&s, &list, NOW).unwrap();
        put(&mut s, [3; 32], Principal { status: 0, ..principal() });
        refused_list(owners(&s, &before));
        refused_list(at(&s, &list, NOW));
        for bad in [ZERO32, [123; 32]] {
            list.entries[2].account = bad;
            list.commit(&mut s);
            refused_list(at(&s, &list, NOW));
        }
    }

    #[test]
    fn stale_or_duplicate_owner_lists_have_no_recusal_authority() {
        let (s, list) = setup(4);
        let selected = at(&s, &list, NOW).unwrap();
        for change in 0..8 {
            let mut wrong = selected.clone();
            match change {
                0 => wrong.root = ZERO32,
                1 => wrong.members.swap(1, 2),
                2 => wrong.members[2].validator = wrong.members[1].validator,
                3 => wrong.members[2].account = wrong.members[1].account,
                4 => wrong.members[2].operator = wrong.members[1].operator,
                5 => wrong.members[0].validator = ZERO32,
                6 => wrong.members[0].operator = ZERO32,
                _ => wrong.members.truncate(2),
            }
            refused_list(owners(&s, &wrong));
        }
    }

    #[test]
    fn ambiguous_runner_finding_holds_and_malformed_state_stops() {
        let (mut s, list) = setup(4);
        let key = [&[0xe1, 0x67][..], &[4; 32]].concat();
        let mut v = vec![0xe1, 0x67, 0, 1];
        v.extend([42; 32]);
        s.set(&key, v).unwrap();
        refused_list(at(&s, &list, NOW));
        s.set(&key, vec![0xe1, 0x67, 0, 1, 0]).unwrap();
        assert!(matches!(at(&s, &list, NOW), Err(Fail::Stop(_))));
    }

    #[test]
    fn all_active_weight_is_preserved_and_never_transferred_from_an_ineligible_key() {
        let (mut s, mut list) = setup(7);
        life(&mut s, false);
        for (entry, n) in list.entries.iter_mut().zip([5, 6, 7, 11, 13, 17, 19]) {
            entry.weight = n;
        }
        list.entries[5].account = [1; 32];
        list.entries[2].active = false;
        list.entries[2].first = true;
        role(&mut s, [4; 32], RUNNER, DAY, false, true);
        merged(&mut s, [7; 32], [2; 32]);
        list.commit(&mut s);
        let chosen = at(&s, &list, NOW).unwrap();
        let selected: Vec<_> = chosen.members.iter().map(|m| (m.operator, m.weight)).collect();
        assert_eq!(selected, vec![([1; 32], 22), ([2; 32], 25), ([5; 32], 13)]);
        assert_eq!(chosen.members[0].validator, list.entries[0].key_id);
        assert_eq!(chosen.members[1].validator, list.entries[1].key_id);
        let sum = chosen.members.iter().map(|m| m.weight).sum::<u64>();
        assert_eq!(sum + 11, list.record().x);
        assert_eq!(sum + 11 + 7, list.record().w);
    }

    #[test]
    fn maximum_weight_is_exact_and_one_more_stops_the_block() {
        let (mut s, mut list) = setup(4);
        list.entries[0].weight = u64::MAX - 3;
        list.entries[3].account = [1; 32];
        list.commit(&mut s);
        let mut selected = at(&s, &list, NOW).unwrap();
        assert_eq!(selected.members[0].weight, u64::MAX - 2);
        assert_eq!(owners(&s, &selected).unwrap().len(), 3);
        selected.members[0].weight += 1;
        refused_list(owners(&s, &selected));
        selected.members[0].weight = 0;
        refused_list(owners(&s, &selected));
        list.entries[0].weight += 1;
        assert!(matches!(at(&s, &list, NOW), Err(Fail::Stop(_))));
    }

    #[test]
    fn aliases_can_change_a_weight_even_when_every_representative_is_unchanged() {
        let (mut s, mut list) = setup(4);
        let alias = [71; 20];
        bind(&mut s, alias, [1; 32]);
        list.entries[3].account = address_word(&alias);
        list.entries[3].weight = 101;
        list.commit(&mut s);
        let a = at(&s, &list, NOW).unwrap();
        bind(&mut s, alias, [2; 32]);
        let b = at(&s, &list, NOW).unwrap();
        assert_eq!((a.day, a.term, a.root), (b.day, b.term, b.root));
        assert_eq!(a.members.len(), b.members.len());
        for (x, y) in a.members.iter().zip(&b.members) {
            assert_eq!((x.validator, x.account, x.operator), (y.validator, y.account, y.operator));
        }
        assert_eq!((a.members[0].weight, b.members[0].weight), (102, 1));
        assert_eq!((a.members[1].weight, b.members[1].weight), (1, 102));
        assert_ne!(a, b);
    }

    #[test]
    fn a_proved_first_day_entry_cannot_also_be_active() {
        let (mut s, mut list) = setup(5);
        list.entries[1].first = true;
        list.commit(&mut s);
        assert!(matches!(at(&s, &list, NOW), Err(Fail::Stop(_))));
    }

    #[test]
    fn all_sixty_four_wallets_resolve_with_one_merge_and_no_state_scan() {
        use chain_state::{
            state::{Overlay, StateView},
            Entries, StateError,
        };
        use std::cell::Cell;
        struct Reads<'a> {
            base: &'a State,
            calls: Cell<u64>,
        }
        impl StateView for Reads<'_> {
            fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
                self.calls.set(self.calls.get() + 1);
                StateView::get(self.base, key)
            }
            fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
                Err(StateError::TooLarge)
            }
        }
        let (mut s, mut list) = setup(64);
        life(&mut s, false);
        for (i, entry) in list.entries.iter_mut().enumerate() {
            let wallet = [i as u8 + 1; 20];
            let old = [i as u8 + 101; 32];
            merged(&mut s, old, entry.account);
            bind(&mut s, wallet, old);
            entry.account = address_word(&wallet);
        }
        list.commit(&mut s);
        let old = s.roots();
        let reads = Reads { base: &s, calls: Cell::new(0) };
        let overlay = Overlay::new(&reads);
        let selection = context(&profile(19), NOW, &list, |cx| select(&overlay, cx, &ID)).unwrap();
        let first = reads.calls.get();
        assert_eq!(selection.members.len(), 64);
        let resolved = owners(&overlay, &selection).unwrap();
        let extra = reads.calls.get() - first;
        for (i, owner) in resolved.into_iter().enumerate() {
            assert_eq!(owner, [i as u8 + 1; 32]);
        }
        assert_eq!(old, s.roots());
        assert!(first > 0 && extra > 0);
        println!("roster reads active=64 aliases=64 selection={first} owners={extra}");
    }

    fn enrollment(s: &mut State, who: B32, role: u16, version: u32, day: u32, before: bool, after: bool) {
        use chain_tx::schema::Value;
        let key = match role {
            RUNNER => keys::runner_opt_in(&ID, &who),
            WATCHER => keys::watcher(&ID, &who),
            _ => panic!("unsupported test role"),
        };
        records::write(
            s,
            &key,
            vec![
                Value::Uint(version.into()),
                Value::Uint(day.into()),
                Value::Uint(u128::from(before)),
                Value::Uint(u128::from(after)),
            ],
        )
        .unwrap();
    }

    #[test]
    fn joint_opt_in_and_cancellation_change_only_on_the_due_day() {
        let (mut s, mut list) = setup(6);
        life(&mut s, false);
        role(&mut s, [3; 32], RUNNER, DAY, false, true);
        enrollment(&mut s, [1; 32], RUNNER, 1, DAY + 1, false, true);
        enrollment(&mut s, [2; 32], RUNNER, 2, DAY + 1, true, false);
        let midnight = u64::from(DAY + 1) * DAY_MS;
        let prior = at(&s, &list, midnight - 1).unwrap();
        assert_eq!(owners(&s, &prior).unwrap(), vec![[1; 32], [4; 32], [5; 32], [6; 32]]);
        for days in [1, 2] {
            list.day = DAY + days;
            list.commit(&mut s);
            let after = at(&s, &list, u64::from(list.day) * DAY_MS).unwrap();
            assert_eq!(owners(&s, &after).unwrap(), vec![[2; 32], [4; 32], [5; 32], [6; 32]]);
            assert_eq!(prior.term, after.term);
        }
    }

    #[test]
    fn joint_role_of_the_bound_alias_recuses_every_key_of_the_resolved_owner() {
        let (mut s, mut list) = setup(6);
        life(&mut s, false);
        let wallet = [77; 20];
        let old = [11; 32];
        merged(&mut s, old, [1; 32]);
        bind(&mut s, wallet, old);
        list.entries[4].account = address_word(&wallet);
        list.commit(&mut s);
        let before = at(&s, &list, NOW).unwrap();
        assert_eq!((before.members[0].operator, before.members[0].weight), ([1; 32], 2));
        enrollment(&mut s, old, RUNNER, 1, DAY, false, true);
        let after = at(&s, &list, NOW).unwrap();
        assert_eq!(before.root, after.root);
        assert_eq!(owners(&s, &after).unwrap(), vec![[2; 32], [3; 32], [4; 32], [6; 32]]);
        enrollment(&mut s, old, RUNNER, 2, DAY + 1, true, false);
        assert_eq!(at(&s, &list, NOW).unwrap(), after);
        list.day += 1;
        list.commit(&mut s);
        let restored = at(&s, &list, u64::from(list.day) * DAY_MS).unwrap();
        assert_eq!(restored.members, before.members);
    }

    #[test]
    fn a_typed_source_watcher_is_not_an_auditor_and_does_not_clear_carried_recusals() {
        let (mut s, list) = setup(5);
        life(&mut s, false);
        role(&mut s, [1; 32], WATCHER, DAY, false, true);
        enrollment(&mut s, [1; 32], RUNNER, 2, DAY, true, false);
        enrollment(&mut s, [2; 32], RUNNER, 1, DAY, false, true);
        enrollment(&mut s, [4; 32], WATCHER, 1, DAY, false, true);
        for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            context(&profile(v), NOW, &list, |cx| {
                let selected = select(&s, cx, &ID).unwrap();
                assert_eq!(owners(&s, &selected).unwrap(), vec![[3; 32], [4; 32], [5; 32]]);
            });
        }
        enrollment(&mut s, [3; 32], RUNNER, 1, DAY, false, true);
        refused_list(at(&s, &list, NOW));
    }

    #[test]
    fn malformed_joint_row_surfaces_even_if_the_other_role_already_recuses() {
        let (mut s, list) = setup(4);
        life(&mut s, false);
        role(&mut s, [1; 32], RUNNER, DAY, false, true);
        enrollment(&mut s, [1; 32], RUNNER, 1, 0, false, true);
        let roots = s.roots();
        assert!(matches!(at(&s, &list, NOW), Err(Fail::Stop(_))));
        context(&profile(18), NOW, &list, |cx| {
            what(select(&s, cx, &ID), codes::UNKNOWN_VERSION);
        });
        assert_eq!(s.roots(), roots);
    }

    #[test]
    fn editing_a_pending_opt_in_twice_preserves_todays_value() {
        let (mut s, mut list) = setup(4);
        life(&mut s, false);
        let expected = at(&s, &list, NOW).unwrap();
        for (version, enabled) in [(1, true), (2, false), (3, true)] {
            enrollment(&mut s, [1; 32], RUNNER, version, DAY + 1, false, enabled);
            assert_eq!(at(&s, &list, NOW).unwrap(), expected);
        }
        list.day += 1;
        list.commit(&mut s);
        let next = at(&s, &list, u64::from(list.day) * DAY_MS).unwrap();
        assert_eq!(owners(&s, &next).unwrap(), vec![[2; 32], [3; 32], [4; 32]]);
    }
}
