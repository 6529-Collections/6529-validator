//! Rule version 12's fence (P61 "Identity validator seat: rule
//! version 12", `wallet::Fence`) on the paths a unit test reaches only in
//! part: the live daily join (AUTH kind 2) on the consensus world's real
//! keys and signatures, and the plain unbinding of native membership.
//!
//! - The grant world: rule set L at entry 0 with the anchor's three daily
//!   grants, and rule version 2's entry from N0 + 1 (slot 4) read as the
//!   control row (rule version 11's preview), with rule version 12's seat
//!   over it or not. Every wallet is a cluster of its own on TDH day N0
//!   (`tdh::lone_cid`): rule version 12 seats a wallet bound to no
//!   identity only so. The fixes run at 12:00: slot 2 for N0 + 1 in the
//!   world, then slot 6 for N0 + 2 and slot 10 for N0 + 3.
//! - A kind 2 is left to the fix (check 6 reads no fence for it): a
//!   wallet whose rules leave its own key out joins, its entry stamped
//!   fenced, and seats on no roster; once its rules name its key again its
//!   entry reads unfenced and the next fix seats it, with no new AUTH item.
//!   Under rule version 11 the same grant joins with no stamp and seats.
//! - A wallet whose own key is a HELPER alone in its rules: its kind 1
//!   fails check 6 with 0x2C29 AUTH_KEY_FENCED at field 1, in a block's
//!   AUTH and in the pool's first checks; listed by a grant before its
//!   rules came, the write of its rules stamps its entry and the fix seats
//!   it no more; swept and due to rejoin, its kind 3 fails 0x2C29 too.
//!   Under rule version 11 each of them applies and the fix seats it.
//! - `membership::unbind`, the plain unbinding: the seat's cleanup runs
//!   from rule version 12 (ValidatorSeat[p] goes when it names the wallet,
//!   stays when it names another) and never before; `unbind_under` with no
//!   policy time counts the seat's read, 1 from rule version 12 and 0
//!   before.

mod common;
#[path = "common/world.rs"]
mod world;

use std::rc::Rc;

use chain_exec::consensus::auth::Applied;
use chain_exec::consensus::{roster, slot};
use chain_exec::membership;
use chain_exec::settle::EveryHolder;
use chain_exec::tdh::{lone_cid, TdhLeaf};
use chain_exec::typed::{self, AuthSource, CandidateAt, IdentityImport, Meta, Principal, ValidatorAuth, ValidatorSeat};
use chain_exec::validator_seat;
use chain_exec::wallet::{self, Fence, WalletRecord};
use chain_state::{keys, State};
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{
    rejoin_digest, AuthItem, GenesisAccount, GrantAuthorization, Rejoin, RosterFile, ROSTER_GRANTS,
};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::rules::{Rules, DAY_MS, JOIN_RULE_VERSION};
use chain_tx::schedule::Entry;
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::wallet_rules::WalletPolicy;
use world::*;

// ------------------------------------------------------- the grant world

/// Four slots a day (section 8's clock, `log_rules`).
const SPD: u64 = 4;

/// The anchor's daily grants: each account's label, its test keys (index,
/// share) and its weight.
type Grant = (&'static str, Vec<(usize, u16)>, u64);

fn anchor_grants() -> Vec<Grant> {
    vec![("d1", vec![(0, 6_000), (1, 4_000)], 500), ("d2", vec![(2, 1)], 300), ("d3", vec![(3, 1)], 200)]
}

/// TDH day N0's weights: the anchor's accounts and this file's wallets.
const WEIGHTS: [(&str, u64); 6] = [("d1", 500), ("d2", 300), ("d3", 200), ("n1", 100), ("h1", 100), ("k1", 100)];

/// The test keys this file's wallets name: n1's, h1's and k1's.
const N1_KEY: usize = 5;
const H1_KEY: usize = 6;
const K1_KEY: usize = 7;

/// TDH day N0's cutoff block, the block every grant here names.
const TDH_CUTOFF_N0: u64 = 24_000_000;

/// The grant world (above): rule version 2's entry from N0 + 1 read as the
/// control row, with rule version 12's seat over it when `seat`.
fn grant_world(seat: bool) -> World {
    let rules = log_rules(NETWORK_ID_VALIDATOR_2);
    let entries = vec![Entry::new(1, rules.params(), 0, T0), Entry::new(JOIN_RULE_VERSION, vec![], SPD, T0 + DAY)];
    let mut w = World::with_entries(&rules, entries, test_keys());
    let domain = chain_tx::consensus::registry_domain();
    let mut accounts: Vec<GenesisAccount> = anchor_grants()
        .iter()
        .map(|(l, ks, weight)| GenesisAccount { auth: w.grant_in(l, ks, 1, &domain), weight: *weight })
        .collect();
    accounts.sort_by_key(|a| a.auth.wallet);
    let file = RosterFile { version: ROSTER_GRANTS, tdh_day: N0 - 1, accounts };
    w.anchor_file_in(&file, &domain).expect("the anchor");
    let mut leaves: Vec<TdhLeaf> = WEIGHTS
        .iter()
        .map(|(l, x)| {
            let wa = wallet(l);
            TdhLeaf { wallet: wa, cid: lone_cid(&wa), identity_tdh: *x, wallet_tdh: *x, wallet_count: 1 }
        })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    w.tdh_leaves(N0, leaves);
    let k = keys::tdh_day(N0);
    let d = typed::get::<typed::TdhDay, _>(&w.s, &k).unwrap();
    typed::put(&mut w.s, &k, &typed::TdhDay { cutoff_number: TDH_CUTOFF_N0, ..d }).unwrap();
    w.sched = Rc::new((*w.sched).clone().map_rule_sets(move |r| match r.version >= JOIN_RULE_VERSION {
        true if seat => r.clone().into_control_preview(0).with_seat(),
        true => r.clone().into_control_preview(0),
        false => r.clone(),
    }));
    let at = w.rules_at(SPD);
    assert_eq!(at.validator_seat(), seat, "rule version 12's seat from N0 + 1, or not");
    assert!(!w.rules_at(SPD - 1).validator_seat(), "not before");
    assert!(at.grant_join_open(), "the daily grants stay open under the mapped rule set");
    // N0 + 1's roster, rule set L's fix at slot 2: each fix reads the
    // day before's.
    w.fix_roster(2, N0 + 1);
    w
}

/// Rule version 2's activation before an item applied outside a block, as
/// grant_join.rs runs it (`slot::activate_seat_refs` at the first slot of
/// rule version 2 after the head).
fn activate_if_due(w: &mut World, at: u64) {
    if w.rules_at(at).version < JOIN_RULE_VERSION || w.rules_at(w.head.0).version >= JOIN_RULE_VERSION {
        return;
    }
    let first = (w.head.0 + 1..=at).find(|x| w.rules_at(*x).version >= JOIN_RULE_VERSION).unwrap();
    let (sched, lists) = (w.sched.clone(), w.rosters.clone());
    let cx = ctx(at, w.head, &sched, &lists, &EveryHolder);
    slot::activate_seat_refs(&mut w.s, &cx, &w.seats, first).unwrap();
}

/// One AUTH item at `at` outside a block, after rule version 2's
/// activation.
fn applied(w: &mut World, at: u64, item: &AuthItem) -> Result<Applied, Reject> {
    activate_if_due(w, at);
    w.apply_item(at, item)
}

/// A refusal at `at`, on a copy.
fn refused(w: &World, at: u64, item: &AuthItem) -> Reject {
    applied(&mut w.clone(), at, item).expect_err("refused")
}

/// `label`'s daily grant naming test key `key`, at authVersion 1, as an
/// AUTH kind 2.
fn kind2(w: &World, label: &str, key: usize) -> AuthItem {
    let g = w.grant_in(label, &[(key, 1)], 1, &w.registry_domain);
    AuthItem::Grant(GrantAuthorization::of(&g).expect("a grant's shape"))
}

/// `label`'s chain authorization naming test key `key`, as an AUTH kind 1.
fn kind1(w: &World, label: &str, key: usize) -> AuthItem {
    AuthItem::Authorization(Box::new(w.auth(label, &[(key, 1)], ZERO32, 1)))
}

/// A rejoin of `label`'s account for `day` by test key `key`.
fn kind3(w: &World, label: &str, key: usize, day: u32) -> AuthItem {
    let a = account(label);
    let signature = w.keys[key].sign(&rejoin_digest(&w.nid, &a, day)).compress();
    AuthItem::Rejoin(Rejoin { account: a, key_id: w.keys[key].key_id, day, signature })
}

/// `label`'s wallet rules: two other wallets' keys, full members whose pair
/// meets every class, and its own key at `own` (MEMBER_WALLET,
/// MEMBER_HELPER) or not in them.
fn rules_of(label: &str, own: Option<u8>) -> WalletRecord {
    let mut members: Vec<PolicyMember> =
        own.map(|kind| PolicyMember { kind, id: account(label) }).into_iter().collect();
    let first = members.len() as u8;
    for other in ["rules member one", "rules member two"] {
        members.push(PolicyMember { kind: MEMBER_WALLET, id: account(other) });
    }
    let pair = || {
        vec![
            PolicyNode::new(node::MEMBER, vec![], vec![first]),
            PolicyNode::new(node::MEMBER, vec![], vec![first + 1]),
            PolicyNode::new(node::ALL, vec![0, 1], vec![]),
        ]
    };
    let rules =
        [class::MONEY, class::POLICY, class::RECOVERY, class::EVERYDAY].into_iter().map(|c| (c, pair())).collect();
    WalletRecord::first(WalletPolicy::from_rules(members, rules, 100, 7))
}

/// `label`'s wallet rules written at `at` as its handlers write them:
/// keeping its listed entry's fence from rule version 12 (`wallet::put`).
fn put_rules(w: &mut World, at: u64, label: &str, own: Option<u8>) {
    let fences = w.rules_at(at).validator_seat();
    wallet::put(&mut w.s, &wallet(label), &rules_of(label, own), fences).unwrap();
}

fn va(w: &World, label: &str) -> ValidatorAuth {
    typed::get::<ValidatorAuth, _>(&w.s, &keys::validator_auth(&account(label))).unwrap()
}

fn listed(w: &World, label: &str) -> bool {
    va(w, label).candidate_at != 0
}

/// `label`'s entry on the candidate list.
fn entry(w: &World, label: &str) -> CandidateAt {
    let at = va(w, label).candidate_at;
    assert_ne!(at, 0, "{label} listed");
    let e = typed::get::<CandidateAt, _>(&w.s, &keys::candidate_at(at - 1)).unwrap();
    assert_eq!(e.account, account(label));
    e
}

/// Whether test key `key` is on `day`'s roster under `label`'s account.
fn seated(w: &World, day: u32, key: usize, label: &str) -> bool {
    match w.roster_account(day, &w.keys[key].key_id) {
        Some(a) => {
            assert_eq!(a, account(label), "key {key} on {day}'s roster for another account");
            true
        }
        None => false,
    }
}

/// N0 + 2's fix at slot 6 and N0 + 3's at slot 10 (12:00).
fn fix(w: &mut World, day: u32) {
    let at = u64::from(day - N0 - 1) * SPD + 2;
    w.fix_roster(at, day);
    assert!(seated(w, day, 2, "d2"), "the anchor's d2 seats on {day}: the world's fix seats as before");
}

// ------------------------------------------- the live join: AUTH kind 2

#[test]
fn a_grant_of_a_fenced_wallet_joins_fenced_and_seats_once_its_key_is_back() {
    let mut w = grant_world(true);
    // n1's rules leave its own key out before it joins: candidate_add's
    // entry reads them.
    put_rules(&mut w, 5, "n1", None);
    assert!(wallet::fence_of(&w.s, &wallet("n1")).unwrap().at(w.sched.slot_start_ms(5).unwrap()));
    let grant = kind2(&w, "n1", N1_KEY);
    let got = applied(&mut w, 5, &grant).expect("check 6 leaves a kind 2 to the fix");
    assert_eq!((got.account, got.source), (account("n1"), Some(AuthSource::GRANT)));
    assert!(listed(&w, "n1"));
    assert_eq!(entry(&w, "n1").fence(), Fence { fenced: true, flip_ms: 0 }, "listed, stamped fenced");
    // A fenced wallet never seats, however it was authorized.
    fix(&mut w, N0 + 2);
    assert!(!seated(&w, N0 + 2, N1_KEY, "n1"), "fenced: no seat on N0 + 2");
    // Its rules name its key again: the write stamps its entry unfenced,
    // and the next fix seats it, with no new AUTH item.
    let before = va(&w, "n1");
    put_rules(&mut w, 9, "n1", Some(MEMBER_WALLET));
    assert_eq!(entry(&w, "n1").fence(), Fence::default(), "its key a full member: unfenced");
    fix(&mut w, N0 + 3);
    assert!(seated(&w, N0 + 3, N1_KEY, "n1"), "back on N0 + 3's roster");
    let after = va(&w, "n1");
    assert_eq!((after.authorized_ms, after.auth_version), (before.authorized_ms, before.auth_version), "no new AUTH");
}

#[test]
fn before_rule_version_12_a_grant_of_the_same_wallet_seats_as_ever() {
    let mut w = grant_world(false);
    put_rules(&mut w, 5, "n1", None);
    let grant = kind2(&w, "n1", N1_KEY);
    let got = applied(&mut w, 5, &grant).expect("the grant");
    assert_eq!(got.account, account("n1"));
    assert_eq!(entry(&w, "n1").fence(), Fence::default(), "no stamp before rule version 12");
    fix(&mut w, N0 + 2);
    assert!(seated(&w, N0 + 2, N1_KEY, "n1"), "rule version 11 reads no fence");
}

// ------------------------------------------- a HELPER-only key: fenced

#[test]
fn a_helper_only_key_fails_check_6_for_kinds_1_and_3_and_does_not_seat() {
    let fenced = Reject::field(codes::AUTH_KEY_FENCED, 1, 0);
    for seat in [true, false] {
        let mut w = grant_world(seat);
        let v = if seat { "rule version 12" } else { "rule version 11" };
        // k1's rules hold its own key as a HELPER alone: its kind 1.
        put_rules(&mut w, 5, "k1", Some(MEMBER_HELPER));
        let k1 = kind1(&w, "k1", K1_KEY);
        if seat {
            assert_eq!(refused(&w, 5, &k1), fenced, "{v}: kind 1");
            let AuthItem::Authorization(it) = &k1 else { unreachable!() };
            let (pool, untouched) = w.check_account(5, it);
            assert_eq!((pool, untouched), (Err(fenced), true), "{v}: the pool's first checks say the same");
        } else {
            assert_eq!(applied(&mut w.clone(), 5, &k1).map(|a| a.account), Ok(account("k1")), "{v}: kind 1");
        }
        // h1 joins by its grant before it has rules; then its rules make
        // its key a HELPER alone, and their write stamps its entry.
        let grant = kind2(&w, "h1", H1_KEY);
        applied(&mut w, 5, &grant).expect("h1's grant, no rules yet");
        assert_eq!(entry(&w, "h1").fence(), Fence::default());
        put_rules(&mut w, 5, "h1", Some(MEMBER_HELPER));
        let want = if seat { Fence { fenced: true, flip_ms: 0 } } else { Fence::default() };
        assert_eq!(entry(&w, "h1").fence(), want, "{v}: the rules' write keeps the entry's fence");
        fix(&mut w, N0 + 2);
        assert_eq!(seated(&w, N0 + 2, H1_KEY, "h1"), !seat, "{v}: the fix");
        // Swept off the list with a vote since its grant, as the lapse
        // sweep leaves a due account: its kind 3 on N0 + 2.
        roster::candidate_remove(&mut w.s, &account("h1")).unwrap();
        let before = va(&w, "h1");
        let voted = ValidatorAuth { last_vote_ms: before.authorized_ms + 1, ..before };
        typed::put(&mut w.s, &keys::validator_auth(&account("h1")), &voted).unwrap();
        let rejoin = kind3(&w, "h1", H1_KEY, N0 + 2);
        if seat {
            assert_eq!(refused(&w, 9, &rejoin), fenced, "{v}: kind 3");
            assert!(!listed(&w, "h1"));
        } else {
            assert_eq!(applied(&mut w, 9, &rejoin).map(|a| a.account), Ok(account("h1")), "{v}: kind 3");
            assert!(listed(&w, "h1"), "{v}: listed again");
        }
    }
}

// ------------------------------------------- the plain unbinding

const NETWORK: B32 = [0x7c; 32];
/// The identity.
const X: B32 = [0xa6; 32];
/// The control rule began on day 20,830; the TDH day in force.
const F: u32 = 20_830;
const N: u32 = 20_832;

fn member_wallet(name: &str) -> chain_tx::testing::Wallet {
    chain_tx::testing::Wallet::from_seed(format!("rv12 fence plain unbind {name}").as_bytes())
}

/// X with A and B bound by the import, its seat naming `named`.
fn with_seat(r: &Rules, named: &[u8; 20]) -> State {
    let (a, b) = (member_wallet("A").address(), member_wallet("B").address());
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 2, next: 2, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let pr = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor: a, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&X), &pr).unwrap();
    for w in [a, b] {
        membership::bind(&mut s, &X, &w, membership::VIA_IMPORTED, 0, 1, r.ptdh()).unwrap();
    }
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: N }).unwrap();
    typed::put(&mut s, &keys::validator_seat(&X), &ValidatorSeat { account: address_word(named), set_height: 9 })
        .unwrap();
    s
}

fn seat_of(s: &State) -> Option<B32> {
    validator_seat::of(s, &X).unwrap().map(|v| v.account)
}

#[test]
fn the_plain_unbinding_runs_the_seats_cleanup_from_rule_version_12() {
    let (a, b) = (member_wallet("A").address(), member_wallet("B").address());
    let since = u64::from(F) * DAY_MS;
    let v12 = Rules::seat_preview(NETWORK, since);
    let v11 = Rules::control_preview(NETWORK, since);
    assert!(v12.validator_seat() && !v11.validator_seat());
    // Rule version 12: the seat goes with the wallet it names, and stays
    // when another wallet leaves.
    let mut s = with_seat(&v12, &a);
    membership::unbind(&mut s, &X, &a, &v12).unwrap();
    assert_eq!(seat_of(&s), None, "the named wallet left: no seat");
    let mut s = with_seat(&v12, &a);
    membership::unbind(&mut s, &X, &b, &v12).unwrap();
    assert_eq!(seat_of(&s), Some(address_word(&a)), "another wallet left: the seat stays");
    // Rule version 11 runs no seat's cleanup, whatever the record names.
    for gone in [a, b] {
        let mut s = with_seat(&v11, &a);
        membership::unbind(&mut s, &X, &gone, &v11).unwrap();
        assert_eq!(seat_of(&s), Some(address_word(&a)), "rule version 11");
    }
    // The plain path's counts (`unbind_under` with no policy time, which
    // `unbind` runs): the seat's read from rule version 12 alone, no
    // binding read, and the pTDH reads `unbind` returns.
    for (r, seat_reads) in [(&v12, chain_tx::work::SEAT_UNBIND_READS), (&v11, 0)] {
        let mut s = with_seat(r, &a);
        let mut t = with_seat(r, &a);
        let u = membership::unbind_under(&mut s, &X, &a, r, None).unwrap();
        let plain = membership::unbind(&mut t, &X, &a, r).unwrap();
        assert_eq!((u.seat, u.bindings, u.ptdh), (seat_reads, 0, plain), "version {}", r.version);
        assert_eq!(s.roots(), t.roots(), "the same writes");
    }
    assert_eq!(chain_tx::work::SEAT_UNBIND_READS, 1);
}
