//! Exercise the existing release and roster-list handlers with the full
//! draft. No private key, share or real committee participates.
use super::*;
use crate::{
    consensus::{RosterEntry, RosterLists},
    handlers::{
        champions,
        testkit::{code_of, cx, wallet, wallet_header, BLOCK, P},
    },
    params::Params,
    typed::{Champion, ChampionListLast, ChampionRelease, Roster},
};
use chain_state::State;
use chain_tx::{champion_keys as ck, rules::Rules};

struct One(B32);
impl RosterLists for One {
    fn len(&self, _: u32) -> Result<u32, ExecError> {
        Ok(1)
    }
    fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
        if i != 0 {
            return Err(ExecError::Invariant("unknown voter"));
        }
        Ok(RosterEntry { key_id: [6; 32], pubkey: [7; 48], account: self.0, weight: 10, active: true, first: false })
    }
}
#[test]
fn release_and_list_are_separate_from_the_network_gate() {
    let base = Rules::rule19_preview([9; 32]);
    let rules = ck::opened(base.clone());
    assert!(rules.champion_keys() && rules.network() && rules.pools());
    assert_eq!(rules.version, 19);
    for code in ck::OPS {
        assert!(rules.runs(code, 1));
        assert!(!rules.runs(code, 2));
    }
    let mut params = Params::new(rules);
    params.epochs = crate::params::EpochClock::new(vec![crate::params::ClockEntry {
        activation_ms: 0,
        first_slot: 0,
        first_epoch: 0,
        slot_ms: params.rules.slot_ms.into(),
        slots_per_epoch: params.rules.slots_per_epoch.into(),
    }])
    .unwrap();
    let c = [4; 32];
    let mut s = State::new();
    typed::put(&mut s, &keys::champion(&c), &Champion { founder: P, ..Default::default() }).unwrap();
    let mut h = wallet_header();
    let w = wallet();
    let release = ck::ChampionRelease { champion: c };
    ck::check_release(&release).unwrap();
    h.principal = [0xff; 32];
    assert_eq!(code_of(champions::release(&mut s, &cx(&h, &w, &params), &release)), codes::NOT_FOUNDER);
    h.principal = P;
    champions::release(&mut s, &cx(&h, &w, &params), &release).unwrap();
    assert_eq!(typed::get::<ChampionRelease, _>(&s, &keys::champion_release(&c)).unwrap().time_ms, BLOCK.time_ms);
    assert_eq!(code_of(champions::release(&mut s, &cx(&h, &w, &params), &release)), codes::CHAMPION_RELEASED);
    h.principal = ZERO32;
    let day = BLOCK.cycle_day().unwrap();
    typed::put(&mut s, &keys::roster(day), &Roster { roster_root: [8; 32], keys: 1, ..Default::default() }).unwrap();
    let mut list = ck::ChampionList {
        champion: c,
        sender_day: day,
        seat_table: [4; 32],
        step: 1,
        seats: vec![1],
        out: vec![0],
        endorsers: vec![1],
        signature: vec![1; 96],
        ..Default::default()
    };
    ck::check_list(&list).unwrap();
    // Endorsements are opaque here. The node verifies the real lists.
    let other = One([2; 32]);
    let wrong = Cx { rosters: &other, ..cx(&h, &w, &params) };
    let mut bad = list.clone();
    bad.term = 2;
    assert_eq!(code_of(champions::list(&mut s, &wrong, &bad)), codes::TERM_CLOSED);
    bad = list.clone();
    bad.sender_day = day + 1;
    assert_eq!(code_of(champions::list(&mut s, &wrong, &bad)), codes::LIST_SENDER);
    bad = list.clone();
    bad.sender_index = 1;
    assert_eq!(code_of(champions::list(&mut s, &wrong, &bad)), codes::LIST_SENDER);
    bad = list.clone();
    bad.champion = [0xb5; 32];
    assert_eq!(code_of(champions::list(&mut s, &wrong, &bad)), codes::TARGET_INACTIVE);
    typed::put(&mut s, &keys::champion(&bad.champion), &Champion { founder: P, ..Default::default() }).unwrap();
    assert_eq!(code_of(champions::list(&mut s, &wrong, &bad)), codes::NOT_RELEASED);
    assert_eq!(
        code_of(champions::list(&mut s, &Cx { rosters: &other, ..cx(&h, &w, &params) }, &list)),
        codes::LIST_SENDER
    );
    let voter = One(h.key_id);
    let context = Cx { rosters: &voter, ..cx(&h, &w, &params) };
    champions::list(&mut s, &context, &list).unwrap();
    assert_eq!(code_of(champions::list(&mut s, &context, &list)), codes::LIST_SENT);
    assert_eq!(typed::get::<ChampionListLast, _>(&s, &keys::champion_list_last(&c)).unwrap().sent, [1]);
    list.signature.pop();
    assert!(ck::check_list(&list).is_err());
    assert_eq!(ck::term_of(BLOCK.time_ms, BLOCK.time_ms + ck::CHAMPION_TERM_MS), Some(1));
    assert_eq!(ck::term_of(BLOCK.time_ms, BLOCK.time_ms - 1), None);
}
