//! Rule version 2's join rules (CHAIN-SPEC 8.1,
//! vector `grantJoin`), item 9's execution side, replayed on the
//! reference's world with real secp256k1 and BLS:
//! - the worlds: section 8's clock, four slots a day, entry 0 rule
//!   version 1 at T0 with the first chain's anchor, a RosterFile v2 of the
//!   reference's three daily grants; entry 1 rule version 2 from N0 + 1,
//!   slot 4; the gate's world adds the switch, rule version 3 on $6529,
//!   from N0 + 2, slot 8. TDH day N0 weighs every wallet. The base world
//!   adds c1's chain authorization in block 1, and blocks 2 and 3. Rule
//!   version 2's activation gives the anchor's accounts AuthSource GRANT
//!   with their blocks (slot processing's `slot::activate_seat_refs`, run
//!   before an item outside a block by `activate_if_due`);
//! - `join`: n1 joins by its daily grant in block 5, AuthSource GRANT,
//!   listed and on N0 + 2's roster; the same grant again fails 0x2C14 at
//!   its field 2; a grant at authVersion 0 with no record is accepted;
//! - `gate`: kinds 2 and 3 fail 0x2C10 under rule version 1 and after the
//!   switch; a grant applies under rule version 2; a kind 1 after the
//!   switch still writes AuthSource, CHAIN with its block;
//! - `chainLeave` and `chainBeforeV2`: a CHAIN account, by a chain leave
//!   or with no record, takes no grant (0x2C1C, field 1); an anchor's
//!   account reads GRANT, the activation's record, and takes a newer one;
//! - `revokeRotate` and `voidGrants`: a daily revoke and a rotation, a
//!   kind 3 by a DROPPED key refused; of two void grants, the first a
//!   block carries seats;
//! - `registryDomain.kind2`: a devnet's grant in its family applies; in
//!   the main family it fails check 4 at its field 6, walletSignature;
//! - `lapse`, `rejoinRefusals` and `chainRejoin`, on the lapse sweep's
//!   world (a 30-hour lease): a swept account's kind 3 by its NAMED key
//!   rejoins it, the lease started again, no vote counted and no
//!   AuthSource written; each refusal in check order; an account with no
//!   record rejoins, reads CHAIN still and takes no grant;
//! - `listFull`: under lapseSweep's caps a kind 3 finds the list full
//!   (check 12, 0x2C1B at field 1);
//! - `excluded`: an account an incident excludes rejoins the list, and the
//!   next fix still leaves it off the roster: a rejoin ends no exclusion;
//! - `refBlock`: check 7's bound, a block at most the
//!   TDH day's cutoff plus 14,400 (0x2C28, a grant's field 3 and a kind
//!   1's 4), a revoke exempt and stored as block 0 and authVersion 0; and
//!   before the first TDH day applies, no cutoff and
//!   every weight 0, so the far kind 1 fails check 9 (0x2C16, field 2);
//! - `mutations`: the reference's switches, each with the case it fails.
//!
//! - `seatRefs`, `seatOrder` and `seatAfterSwitch` (item 8): rule version
//!   2's activation in slot processing and the seat's order by AuthSource
//!   (refBlockNumber, authVersion), through the vectors' own kind 2 and 3
//!   items, and a gap block across the activation.

mod common;
#[path = "common/world.rs"]
mod world;

use chain_exec::typed::{self, AuthSource, ValidatorAuth};
use chain_state::keys;
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{
    decode_auth_item_under, rejoin_digest, AuthItem, Authorization, GenesisAccount, GrantAuthorization, Rejoin,
    RosterFile, ROSTER_AUTHORIZATIONS, ROSTER_GRANTS,
};
use chain_tx::hash::{address_word, unhex, unhex32, B32, ZERO32};
use chain_tx::ids::{self, NETWORK_ID_VALIDATOR_2};
use chain_tx::params::{Param, CURRENCY_ASSET};
use chain_tx::rules::{Rules, GRANT_JOIN_SWITCH_RULE_VERSION, JOIN_RULE_VERSION};
use chain_tx::schedule::Entry;
use serde_json::Value;
use world::*;

/// Four slots a day (section 8's clock).
const SPD: u64 = 4;

/// An anchor grant: its account's label, its keys (test key index,
/// key share) and its weight.
type AnchorGrant = (&'static str, Vec<(usize, u16)>, u64);

/// The reference's anchor grants (`vectors_consensus.GRANTS`).
fn anchor_grants() -> Vec<AnchorGrant> {
    vec![("d1", vec![(0, 6_000), (1, 4_000)], 500), ("d2", vec![(2, 1)], 300), ("d3", vec![(3, 1)], 200)]
}

/// TDH day N0's weights (`vectors_grantjoin.WEIGHTS`).
const WEIGHTS: [(&str, u64); 8] =
    [("d1", 500), ("d2", 300), ("d3", 200), ("c1", 150), ("n1", 100), ("n2", 100), ("n3", 100), ("n4", 100)];

fn grant_join() -> Value {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&common::exact(&std::fs::read_to_string(path).unwrap())).unwrap();
    v["8"]["grantJoin"].clone()
}

fn num(v: &Value) -> u64 {
    u64::try_from(common::int(v)).unwrap()
}

fn b32(v: &Value) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn acct(label: &str) -> B32 {
    address_word(&wallet(label))
}

/// The world (`vectors_grantjoin.world`): entry 1, rule version 2, from
/// N0 + 1; with `switch`, entry 2, the switch, from N0 + 2; the anchor's
/// grants and every signature in the family of `domain`.
fn gj_world(switch: bool, domain: &B32) -> World {
    gj_world_on(&log_rules(NETWORK_ID_VALIDATOR_2), switch, domain)
}

/// `gj_world` on entry 0's `rules`.
fn gj_world_on(rules: &Rules, switch: bool, domain: &B32) -> World {
    gj_world_with(rules, N0 + 1, switch.then_some(N0 + 2), domain, None)
}

/// An anchor account: its wallet's label, its test keys and its weight.
type Seat = (&'static str, Vec<(usize, u16)>, u64);

/// `gj_world_on`, rule version 2's entry from `v2_day` (the reference's
/// `v2_day`, N0 + 1 but in anchorChanged), with `switch_day` the switch's
/// entry from that day (the reference's `switch_day`), its anchor, when
/// given, a RosterFile v1 of `anchor`'s chain authorizations (the
/// reference's `anchor=` and `version=1`), each wallet's TDH on N0 its
/// weight beside WEIGHTS'.
fn gj_world_with(rules: &Rules, v2_day: u32, switch_day: Option<u32>, domain: &B32, anchor: Option<&[Seat]>) -> World {
    gj_world_refs(rules, v2_day, switch_day, domain, anchor, &[])
}

/// `gj_world_with`, each anchor grant of a wallet in `refs` naming its
/// Ethereum block there (the reference's `grant(..., ref=)`) rather than
/// REF_BLOCK, signed over that block.
fn gj_world_refs(
    rules: &Rules,
    v2_day: u32,
    switch_day: Option<u32>,
    domain: &B32,
    anchor: Option<&[Seat]>,
    refs: &[(&str, u64)],
) -> World {
    let rules = rules.clone();
    let v2 = u64::from(v2_day - N0);
    let mut entries =
        vec![Entry::new(1, rules.params(), 0, T0), Entry::new(JOIN_RULE_VERSION, vec![], v2 * SPD, T0 + v2 * DAY)];
    if let Some(day) = switch_day {
        let mut switched = rules.clone();
        switched.min_tx_rule_version = GRANT_JOIN_SWITCH_RULE_VERSION;
        switched.issuance_start_day = day;
        switched.currency_asset = ids::asset_6529();
        let params: Vec<Param> =
            [0x0601, 0x0902, CURRENCY_ASSET].iter().map(|k| (*k, switched.param(*k).unwrap())).collect();
        let k = u64::from(day - N0);
        entries.push(Entry::new(GRANT_JOIN_SWITCH_RULE_VERSION, params, k * SPD, T0 + k * DAY));
    }
    let mut w = World::with_entries(&rules, entries, test_keys());
    let (version, mut accounts): (u16, Vec<GenesisAccount>) = match anchor {
        None => (
            ROSTER_GRANTS,
            anchor_grants()
                .iter()
                .map(|(l, ks, weight)| {
                    let mut auth = w.grant_in(l, ks, 1, domain);
                    if let Some((_, block)) = refs.iter().find(|(r, _)| r == l) {
                        auth.ref_block_number = *block;
                        auth.wallet_signature = wallet_key(l).sign(&auth.grant_digest(domain).unwrap());
                    }
                    GenesisAccount { auth, weight: *weight }
                })
                .collect(),
        ),
        Some(seats) => (
            ROSTER_AUTHORIZATIONS,
            seats
                .iter()
                .map(|(l, ks, weight)| GenesisAccount { auth: w.auth_in(l, ks, ZERO32, 1, domain), weight: *weight })
                .collect(),
        ),
    };
    accounts.sort_by_key(|a| a.auth.wallet);
    let file = RosterFile { version, tdh_day: N0 - 1, accounts };
    w.anchor_file_in(&file, domain).expect("the anchor");
    let mut weights: Vec<([u8; 20], u64)> = WEIGHTS.iter().map(|(l, x)| (wallet(l), *x)).collect();
    weights.extend(anchor.unwrap_or_default().iter().map(|(l, _, x)| (wallet(l), *x)));
    w.tdh_day(N0, &weights);
    tdh_header(&mut w, N0);
    w
}

/// TDH day `day`'s header with its cutoff block, as the reference's
/// grantJoin worlds write it (`vectors_consensus.tdh_header`): 24,000,000
/// for N0 and a day of Ethereum's blocks, 7,200, more a day. Check 7's
/// bound reads it from rule version 2 on.
fn tdh_header(w: &mut World, day: u32) {
    let k = keys::tdh_day(day);
    let d = typed::get::<chain_exec::typed::TdhDay, _>(&w.s, &k).unwrap();
    let cutoff_number = TDH_CUTOFF_N0 + u64::from(day - N0) * 7_200;
    typed::put(&mut w.s, &k, &chain_exec::typed::TdhDay { cutoff_number, ..d }).unwrap();
}

/// TDH day N0's cutoff block in these worlds (`vectors_consensus.TDH_CUTOFF_N0`),
/// the block the anchor's grants name.
const TDH_CUTOFF_N0: u64 = 24_000_000;

/// Day N0 under rule version 1 (`vectors_grantjoin.base`): c1 joins by a
/// chain authorization in block 1, so it reads CHAIN from rule version 2.
/// Blocks 1 to 3.
fn base() -> World {
    let mut w = gj_world(false, &chain_tx::consensus::registry_domain());
    let c1 = w.auth("c1", &[(4, 1)], ZERO32, 1);
    w.block_at(1, &[c1], "b1");
    w.block_at(2, &[], "b2");
    w.block_at(3, &[], "b3");
    w
}

/// `label`'s daily grant naming test keys `ks` as an AUTH kind 2, in the
/// world's family or `domain`'s.
fn kind2_in(w: &World, label: &str, ks: &[(usize, u16)], version: u64, domain: &B32) -> AuthItem {
    AuthItem::Grant(GrantAuthorization::of(&w.grant_in(label, ks, version, domain)).expect("a grant's shape"))
}

fn kind2(w: &World, label: &str, ks: &[(usize, u16)], version: u64) -> AuthItem {
    kind2_in(w, label, ks, version, &w.registry_domain)
}

/// A rejoin of `label`'s account by test key `key` for `day`, signed by
/// that key under the vote's DST.
fn kind3(w: &World, label: &str, key: usize, day: u32) -> AuthItem {
    let account = acct(label);
    let signature = w.keys[key].sign(&rejoin_digest(&w.nid, &account, day)).compress();
    AuthItem::Rejoin(Rejoin { account, key_id: w.keys[key].key_id, day, signature })
}

/// Rule version 2's activation before an item applied outside a block at
/// `slot`, when `slot`'s rule version is 2 or more and no block since the
/// head has run its slot processing, as the reference's `activated` runs
/// it (`vectors_grantjoin.activated`): the product step itself,
/// `slot::activate_seat_refs` (8.1, the draft rules
/// lines 50282-50327), on the world's genesis seats from its start check,
/// at the first slot of rule version 2 after the head. A block runs it in
/// its own slot processing (`World::block`), and running it again there
/// writes nothing new: each record it would write is there.
fn activate_if_due(w: &mut World, slot: u64) {
    if w.rules_at(slot).version < JOIN_RULE_VERSION || w.rules_at(w.head.0).version >= JOIN_RULE_VERSION {
        return;
    }
    let first = (w.head.0 + 1..=slot).find(|x| w.rules_at(*x).version >= JOIN_RULE_VERSION).unwrap();
    let (sched, lists) = (w.sched.clone(), w.rosters.clone());
    let cx = ctx(slot, w.head, &sched, &lists, &chain_exec::settle::EveryHolder);
    chain_exec::consensus::slot::activate_seat_refs(&mut w.s, &cx, &w.seats, first).unwrap();
}

/// The world's AUTH items and blocks after rule version 2's activation:
/// an item outside a block after `activate_if_due`, a block after its own
/// slot processing's.
trait Activated {
    fn applied(&mut self, slot: u64, item: &AuthItem) -> Result<chain_exec::consensus::auth::Applied, Reject>;
    fn applied_auth(&mut self, slot: u64, it: &Authorization) -> Result<chain_exec::consensus::auth::Applied, Reject>;
    fn block_items_at(&mut self, slot: u64, auths: &[AuthItem], label: &str) -> BlockOut;
    fn block_at(&mut self, slot: u64, auths: &[Authorization], label: &str) -> BlockOut;
}

impl Activated for World {
    fn applied(&mut self, slot: u64, item: &AuthItem) -> Result<chain_exec::consensus::auth::Applied, Reject> {
        activate_if_due(self, slot);
        self.apply_item(slot, item)
    }

    fn applied_auth(&mut self, slot: u64, it: &Authorization) -> Result<chain_exec::consensus::auth::Applied, Reject> {
        self.applied(slot, &AuthItem::Authorization(Box::new(it.clone())))
    }

    fn block_items_at(&mut self, slot: u64, auths: &[AuthItem], label: &str) -> BlockOut {
        self.block_items(slot, auths, label)
    }

    fn block_at(&mut self, slot: u64, auths: &[Authorization], label: &str) -> BlockOut {
        self.block(slot, &[], auths, &[], label)
    }
}

fn va(w: &World, label: &str) -> ValidatorAuth {
    typed::get::<ValidatorAuth, _>(&w.s, &keys::validator_auth(&acct(label))).unwrap()
}

fn listed(w: &World, label: &str) -> bool {
    va(w, label).candidate_at != 0
}

/// An account's AuthSource source, None when it has no record.
fn source(w: &World, label: &str) -> Option<u8> {
    AuthSource::read(&w.s, &acct(label)).unwrap().map(|r| r.source)
}

/// A refusal at `slot` on a copy: its code and detail, as the vector
/// gives them.
fn refused(w: &World, slot: u64, item: &AuthItem) -> (u64, u64) {
    let r = w.clone().applied(slot, item).expect_err("refused");
    (u64::from(r.code), u64::from(r.detail))
}

fn want_refusal(v: &Value) -> (u64, u64) {
    (num(&v["code"]), num(&v["detail"]))
}

/// An applied item's result against the vector's: its account, weight,
/// source, named and dropped keys and work, each the vector gives.
fn check_result(got: &chain_exec::consensus::auth::Applied, want: &Value, what: &str) {
    assert_eq!((got.account, got.weight), (b32(&want["account"]), num(&want["weight"])), "{what}");
    if !want["source"].is_null() {
        assert_eq!(got.source.map(u64::from), Some(num(&want["source"])), "{what}: its source");
    }
    if let Some(named) = want["named"].as_array() {
        assert_eq!(got.named, named.iter().map(b32).collect::<Vec<_>>(), "{what}: named");
    }
    if let Some(dropped) = want["dropped"].as_array() {
        assert_eq!(got.dropped, dropped.iter().map(b32).collect::<Vec<_>>(), "{what}: dropped");
    }
    let w = &want["work"];
    assert_eq!(
        (got.work.reads, got.work.writes, got.work.cap_wallets, got.work.ru),
        (num(&w["reads"]), num(&w["writes"]), num(&w["capWallets"]), num(&w["ru"])),
        "{what}: its work"
    );
    assert!(got.work.ru <= num(&w["bound"]), "{what}: within its bound");
}

/// The rule set at `slot` of a world.
fn rules_at(w: &World, slot: u64) -> Rules {
    w.rules_at(slot)
}

#[test]
fn join() {
    let x = &grant_join()["join"];
    let j = &x["join"];
    let mut w = base();
    w.block_at(4, &[], "b4");
    let raw = unhex(j["item"].as_str().unwrap()).unwrap();
    assert_eq!(raw.len() as u64, num(&j["bytes"]));
    let item = decode_auth_item_under(&raw, &rules_at(&w, 5)).expect("a kind 2 under rule version 2");
    assert!(matches!(item, AuthItem::Grant(_)));
    assert_eq!(num(&j["slot"]), 5);
    let out = w.block_items_at(5, std::slice::from_ref(&item), "b5");
    check_result(&out.auth[0], &j["result"], "join");
    assert_eq!((source(&w, "n1"), u64::from(va(&w, "n1").candidate_at)), (Some(1), num(&j["candidateAt"])));
    w.block_at(6, &[], "b6");
    let day = num(&j["rosterDay"]) as u32;
    assert_eq!(day, N0 + 2);
    assert!(w.rosters.0[&day].iter().any(|e| e.key_id == b32(&j["keyOnRoster"])), "on the roster from the next fix");
    // The same grant on N0 + 2: check 7 at its field 2.
    let again = &x["sameGrantNextDay"];
    assert_eq!(refused(&w, num(&again["slot"]), &item), want_refusal(&again["refusal"]));
    assert_eq!(refused(&w, 8, &item), (u64::from(codes::AUTH_VERSION), 2 << 16));
    // A grant at authVersion 0 for an account with no record.
    let z = &x["authVersionZero"];
    let mut w0 = base();
    let raw0 = unhex(z["item"].as_str().unwrap()).unwrap();
    let item0 = decode_auth_item_under(&raw0, &rules_at(&w0, 5)).unwrap();
    let got = w0.applied(num(&z["slot"]), &item0).expect("authVersion 0 with no record");
    check_result(&got, &z["result"], "authVersionZero");
    assert_eq!((va(&w0, "n2").auth_version, listed(&w0, "n2")), (num(&z["authVersion"]), true));
}

#[test]
fn gate() {
    let x = &grant_join()["gate"];
    let kind = (u64::from(codes::AUTH_KIND), 0);
    // Rule version 1, slot 1: kinds 2 and 3 fail 0x2C10, and a kind 1
    // writes no AuthSource.
    let mut w = gj_world(false, &chain_tx::consensus::registry_domain());
    let r1 = &x["ruleVersion1"];
    let slot = num(&r1["slot"]);
    assert_eq!(refused(&w, slot, &kind2(&w, "n4", &[(10, 1)], 1)), want_refusal(&r1["kind2"]));
    assert_eq!(refused(&w, slot, &kind3(&w, "d1", 0, N0)), want_refusal(&r1["kind3"]));
    assert_eq!(want_refusal(&r1["kind2"]), kind);
    let c1 = w.auth("c1", &[(4, 1)], ZERO32, 1);
    let out = w.block_at(slot, &[c1], "b1");
    assert_eq!((out.auth[0].source, source(&w, "c1")), (None, None), "rule version 1: no AuthSource");
    // The gate's world: n4's grant applies at slot 4 under rule version 2,
    // and fails 0x2C10 at slot 8, after the switch, as a kind 3 does.
    let mut g = gj_world(true, &chain_tx::consensus::registry_domain());
    let n4 = kind2(&g, "n4", &[(10, 1)], 1);
    let at2 = g.clone().applied(SPD, &n4).expect("a grant under rule version 2");
    check_result(&at2, &x["ruleVersion2"], "gate.ruleVersion2");
    let after = &x["afterSwitch"];
    let slot = num(&after["slot"]);
    assert_eq!((slot, rules_at(&g, slot).version), (2 * SPD, num(&after["ruleVersion"]) as u32));
    assert_eq!(refused(&g, slot, &n4), want_refusal(&after["kind2"]));
    assert_eq!(refused(&g, slot, &kind3(&g, "d1", 0, N0 + 2)), want_refusal(&after["kind3"]));
    assert_eq!(want_refusal(&after["kind3"]), kind);
    // A kind 1 after the switch is listed and still writes AuthSource,
    // CHAIN with its block, for the seat's order.
    let k1 = g.auth("n4", &[(10, 1)], ZERO32, 1);
    let got = g.applied_auth(slot, &k1).expect("a kind 1 after the switch");
    let rec = AuthSource::read(&g.s, &acct("n4")).unwrap().expect("a record");
    let want = &x["kind1AfterSwitch"];
    assert_eq!((u64::from(rec.source), rec.ref_block_number), (num(&want["source"]), num(&want["refBlockNumber"])));
    assert_eq!((got.source, rec.source, listed(&g, "n4")), (Some(AuthSource::CHAIN), AuthSource::CHAIN, true));
}

#[test]
fn chain_leave() {
    // d3, seated by the anchor, leaves by a chain authorization with no
    // keys at slot 4 under rule version 2: AuthSource CHAIN, its keys
    // DROPPED, off the list. On N0 + 2 its grant, older or newer, fails
    // 0x2C1C at field 1.
    let x = &grant_join()["chainLeave"];
    let mut w = base();
    let leave = w.auth("d3", &[], ZERO32, 2);
    let slot = num(&x["leaveSlot"]);
    let out = w.block_at(slot, &[leave], "b4");
    assert_eq!(out.auth[0].source.map(u64::from), Some(num(&x["source"])));
    assert_eq!(source(&w, "d3"), Some(AuthSource::CHAIN));
    assert!(!listed(&w, "d3") && !out.auth[0].dropped.is_empty());
    assert_eq!(refused(&w, 2 * SPD, &kind2(&w, "d3", &[(3, 1)], 1)), want_refusal(&x["olderGrant"]));
    assert_eq!(refused(&w, 2 * SPD, &kind2(&w, "d3", &[(3, 1)], 3)), want_refusal(&x["newerGrant"]));
    assert_eq!(want_refusal(&x["newerGrant"]), (u64::from(codes::AUTH_GRANT_CLOSED), 1 << 16));
}

#[test]
fn chain_before_v2() {
    // c1's chain authorization in block 1, under rule version 1, wrote no
    // AuthSource: from rule version 2 it reads CHAIN by its authorizedMs,
    // and its grant fails 0x2C1C. d2, which the anchor seated at T0, reads
    // GRANT and takes a newer grant.
    let x = &grant_join()["chainBeforeV2"];
    let mut w = base();
    assert_eq!((source(&w, "c1"), source(&w, "d2")), (None, None));
    assert_eq!(
        (va(&w, "c1").authorized_ms, va(&w, "d2").authorized_ms, T0),
        (num(&x["authorizedMs"]["c1"]), T0, num(&x["authorizedMs"]["T0"]))
    );
    assert_eq!(
        (num(&x["derived"]["c1"]), num(&x["derived"]["d2"])),
        (u64::from(AuthSource::CHAIN), u64::from(AuthSource::GRANT))
    );
    assert_eq!(refused(&w, SPD, &kind2(&w, "c1", &[(4, 1)], 2)), want_refusal(&x["c1Grant"]));
    let d2 = w.applied(SPD, &kind2(&w, "d2", &[(2, 1)], 2)).expect("the anchor's account takes a newer grant");
    check_result(&d2, &x["d2NewerGrant"], "chainBeforeV2.d2NewerGrant");
    assert_eq!((source(&w, "d2"), va(&w, "d2").auth_version), (Some(AuthSource::GRANT), 2));
}

#[test]
fn revoke_and_rotate() {
    // d1's daily revoke, a grant with no keys, takes it off the list with
    // its keys DROPPED; d2's newer grant names key 7 for key 2, which is
    // DROPPED; a kind 3 by that DROPPED key fails 0x2C1E at field 2.
    let x = &grant_join()["revokeRotate"];
    let mut w = base();
    let rev = w.applied(SPD, &kind2(&w, "d1", &[], 2)).expect("a daily revoke");
    check_result(&rev, &x["revoke"], "revoke");
    assert!(!listed(&w, "d1") && va(&w, "d1").keys == 0 && rev.dropped.len() == 2);
    assert_eq!(source(&w, "d1"), Some(AuthSource::GRANT));
    let rot = w.applied(SPD, &kind2(&w, "d2", &[(7, 1)], 2)).expect("a rotation");
    check_result(&rot, &x["rotation"], "rotation");
    assert_eq!(rot.dropped, [w.keys[2].key_id]);
    assert!(listed(&w, "d2"));
    assert_eq!(refused(&w, SPD + 1, &kind3(&w, "d2", 2, N0 + 1)), want_refusal(&x["rejoinByDroppedKey"]));
    assert_eq!(want_refusal(&x["rejoinByDroppedKey"]), (u64::from(codes::REJOIN_KEY), 2 << 16));
}

#[test]
fn void_grants() {
    // n3 holds two grants of authVersion 1 (key 8) and 2 (key 9): the first
    // a block carries seats. 2 first, and 1 later fails 0x2C14; 1 first,
    // and 2 the next day replaces its key.
    let x = &grant_join()["voidGrants"];
    for (first, second) in [(2u64, 1u64), (1, 2)] {
        let mut w = base();
        let g = |v: u64| kind2(&w, "n3", &[(if v == 1 { 8 } else { 9 }, 1)], v);
        let (a, b) = (g(first), g(second));
        w.applied(SPD, &a).expect("the first");
        let want = &x[format!("{first}First")];
        assert_eq!(va(&w, "n3").auth_version, num(&want["seated"]), "{first} first");
        match w.clone().applied(2 * SPD, &b) {
            Err(r) => assert_eq!((u64::from(r.code), u64::from(r.detail)), want_refusal(&want["then"])),
            Ok(_) => {
                assert!(want["then"].is_null(), "{first} first");
                w.applied(2 * SPD, &b).unwrap();
            }
        }
        if want["then"].is_null() {
            assert_eq!(va(&w, "n3").auth_version, num(&want["authVersion"]));
        }
    }
}

#[test]
fn a_devnets_grant_in_its_family() {
    // grantJoin.registryDomain's kind 2 (items 9 and 11): on a devnet whose
    // release configures family "6529-validator-devnet", c1's kind 1 at
    // slot 1, then n1's grant at slot 5 in the family's domain applies; in
    // the main family it fails check 4 at its field 6, walletSignature.
    let x = &grant_join()["registryDomain"];
    let dev = b32(&x["registryDomain"]);
    let mut w = gj_world(false, &dev);
    assert_eq!((*w.domain.domain(), w.registry_domain), (dev, dev));
    w.applied_auth(num(&x["kind1"]["slot"]), &w.auth("c1", &[(4, 1)], ZERO32, 1)).expect("c1's kind 1");
    let k2 = &x["kind2"];
    let slot = num(&k2["slot"]);
    let main = kind2_in(&w, "n1", &[(5, 1)], 1, &chain_tx::consensus::registry_domain());
    assert_eq!(refused(&w, slot, &main), want_refusal(&k2["mainDomain"]));
    assert_eq!(want_refusal(&k2["mainDomain"]), (u64::from(codes::BAD_SIGNATURE), 6 << 16));
    let got = w.applied(slot, &kind2(&w, "n1", &[(5, 1)], 1)).expect("the family's grant");
    check_result(&got, &k2["result"], "registryDomain.kind2");
    assert!(listed(&w, "n1"));
}

// ------------------------------------------------- the lapse sweep's world

/// A vote of `label`'s account counted in the block of `slot`: its
/// lastVoteMs raised to the slot's time (`votes::raise_last_vote`).
fn voted(w: &mut World, label: &str, slot: u64) {
    let rules = w.rules_at(slot);
    let t = w.sched.slot_start_ms(slot).unwrap();
    let mut renewals = chain_exec::consensus::lapse::Renewals::for_block(&rules);
    chain_exec::consensus::votes::raise_last_vote(&mut w.s, &acct(label), t, rules.rule_set.is_l(), &mut renewals)
        .unwrap();
}

fn blocks(w: &mut World, slots: std::ops::Range<u64>) {
    for slot in slots {
        w.block_at(slot, &[], &format!("b{slot}"));
    }
}

/// `vectors_grantjoin.lapse_world`: lapseSweep's lease of 30 hours. d1 and
/// d3 vote in block 1; c1 joins by a chain authorization there and votes
/// in block 5; d2 never votes. Block 6's fix marks d2, and its sweep
/// removes it; block 10's, N0 + 2's, marks d1 and d3, whose leases ended,
/// and removes them. c1's lease runs to N0 + 3's fix.
fn lapse_world() -> World {
    let mut rules = log_rules(NETWORK_ID_VALIDATOR_2);
    rules.lease_ms = 30 * 3_600_000;
    let mut w = gj_world_on(&rules, false, &chain_tx::consensus::registry_domain());
    let c1 = w.auth("c1", &[(4, 1)], ZERO32, 1);
    w.block_at(1, &[c1], "b1");
    voted(&mut w, "d1", 1);
    voted(&mut w, "d3", 1);
    blocks(&mut w, 2..6);
    voted(&mut w, "c1", 5);
    blocks(&mut w, 6..11);
    for gone in ["d1", "d2", "d3"] {
        assert!(!listed(&w, gone), "{gone} swept");
    }
    assert!(listed(&w, "c1"), "c1 stays listed");
    w
}

/// A kind 3's result against the vector's: its account, weight, source
/// written, list place and work, within its row.
fn check_rejoin(w: &World, got: &chain_exec::consensus::auth::Applied, want: &Value, label: &str) {
    assert_eq!((got.account, got.weight), (b32(&want["account"]), num(&want["weight"])), "{label}");
    assert_eq!((got.source, want.get("sourceWritten")), (None, None), "{label}: no AuthSource");
    assert_eq!(u64::from(va(w, label).candidate_at), num(&want["candidateAt"]), "{label}");
    let x = &want["work"];
    assert_eq!(
        (got.work.reads, got.work.writes, got.work.cap_wallets, got.work.ru),
        (num(&x["reads"]), num(&x["writes"]), num(&x["capWallets"]), num(&x["ru"])),
        "{label}: its work"
    );
    let rules = w.rules_at(w.head.0);
    let bound = chain_tx::work::rejoin_work_bound_at(rules.prices().auth(), got.work.cap_wallets);
    assert_eq!(bound, num(&x["bound"]), "{label}: its row");
    assert!(got.work.ru <= bound, "{label}: within its row");
}

#[test]
fn lapse_and_rejoin() {
    // d1, swept at slot 10 with its keys still NAMED: its grant again fails
    // 0x2C14, and its kind 3 by key 0 at slot 11 rejoins it. Its record,
    // the activation's GRANT, stays as it was; authorizedMs becomes the
    // block's time and lastVoteMs stays. Its lease runs past N0 + 3's fix; on N0 + 3 its
    // newer grant is accepted, GRANT; without a vote it lapses at N0 + 4's
    // fix, and a second rejoin fails 0x2C1F.
    let x = &grant_join()["lapse"];
    let mut w = lapse_world();
    let d1_keys = [(0, 6_000), (1, 4_000)];
    assert_eq!(refused(&w, 11, &kind2(&w, "d1", &d1_keys, 1)), want_refusal(&x["sameGrant"]));
    let rj = &x["rejoin"];
    let item = kind3(&w, "d1", 0, N0 + 2);
    let AuthItem::Rejoin(r) = &item else { unreachable!() };
    let raw = chain_tx::consensus::encode_rejoin_item(r);
    assert_eq!((raw.clone(), raw.len() as u64), (unhex(rj["item"].as_str().unwrap()).unwrap(), num(&rj["bytes"])));
    assert_eq!(decode_auth_item_under(&raw, &rules_at(&w, 11)), Ok(item.clone()));
    let before = va(&w, "d1");
    let b = &rj["before"];
    assert_eq!(
        (before.authorized_ms, before.last_vote_ms, u64::from(before.auth_day)),
        (num(&b["authorizedMs"]), num(&b["lastVoteMs"]), num(&b["authDay"]))
    );
    let slot = num(&rj["slot"]);
    let got = w.applied(slot, &item).expect("the rejoin");
    check_rejoin(&w, &got, &rj["result"], "d1");
    let after = va(&w, "d1");
    let a = &rj["after"];
    assert_eq!(
        (after.authorized_ms, after.last_vote_ms, u64::from(after.auth_day), after.weight, u64::from(after.weight_day)),
        (num(&a["authorizedMs"]), num(&a["lastVoteMs"]), num(&a["authDay"]), num(&a["weight"]), num(&a["weightDay"]))
    );
    assert_eq!(after.authorized_ms, w.sched.slot_start_ms(slot).unwrap());
    let rec = AuthSource::read(&w.s, &acct("d1")).unwrap().expect("the activation's record");
    assert_eq!((u64::from(rec.source), rec.ref_block_number), (num(&rj["source"]), 24_000_000), "as it was");
    let mut grant_w = w.clone();
    blocks(&mut w, 11..15);
    let fix = &x["listedAfterFix"];
    assert_eq!((14, listed(&w, "d1")), (num(&fix["slot"]), fix["listed"].as_bool().unwrap()));
    let newer = grant_w.applied(3 * SPD, &kind2(&grant_w, "d1", &d1_keys, 2)).expect("a newer grant");
    check_result(&newer, &x["newerGrantNextDay"], "lapse.newerGrantNextDay");
    assert_eq!(source(&grant_w, "d1"), Some(AuthSource::GRANT));
    blocks(&mut w, 15..19);
    assert_eq!(num(&x["lapsedAgainAt"]), 18);
    assert!(!listed(&w, "d1"), "no vote since the rejoin: lapsed again");
    assert_eq!(refused(&w, 19, &kind3(&w, "d1", 0, N0 + 4)), want_refusal(&x["secondRejoin"]));
}

#[test]
fn rejoin_refusals() {
    // Kind 3's refusals at slot 11 (N0 + 2), each its code and field, in
    // check order: the day; another account's key; a chain-left account,
    // whose keys are DROPPED; a listed account (c1); one with no vote since
    // its authorization (d2); a second the same day; weight 0 on the TDH
    // day; a signature by another key.
    let x = &grant_join()["rejoinRefusals"];
    let w = lapse_world();
    let (slot, day) = (num(&x["slot"]), N0 + 2);
    assert_eq!(slot, 11);
    assert_eq!(refused(&w, slot, &kind3(&w, "d3", 3, day - 1)), want_refusal(&x["day"]));
    assert_eq!(refused(&w, slot, &kind3(&w, "d1", 3, day)), want_refusal(&x["anotherAccountsKey"]));
    let mut left = w.clone();
    let leave = left.auth("d3", &[], ZERO32, 2);
    left.block_at(slot, &[leave], "b11");
    assert_eq!(refused(&left, slot, &kind3(&left, "d3", 3, day)), want_refusal(&x["chainLeft"]));
    assert_eq!(refused(&w, slot, &kind3(&w, "c1", 4, day)), want_refusal(&x["listed"]));
    assert_eq!(refused(&w, slot, &kind3(&w, "d2", 2, day)), want_refusal(&x["noVoteSince"]));
    let mut twice = w.clone();
    twice.applied(slot, &kind3(&twice, "d1", 0, day)).expect("the rejoin");
    assert_eq!(refused(&twice, slot, &kind3(&twice, "d1", 0, day)), want_refusal(&x["secondSameDay"]));
    let mut poor = w.clone();
    let weights: Vec<([u8; 20], u64)> =
        WEIGHTS.iter().filter(|(l, _)| *l != "d3").map(|(l, x)| (wallet(l), *x)).collect();
    poor.tdh_day(N0 + 1, &weights);
    tdh_header(&mut poor, N0 + 1);
    assert_eq!(refused(&poor, slot, &kind3(&poor, "d3", 3, day)), want_refusal(&x["weightZero"]));
    let AuthItem::Rejoin(mut bad) = kind3(&w, "d3", 3, day) else { unreachable!() };
    bad.signature = w.keys[0].sign(&rejoin_digest(&w.nid, &acct("d3"), day)).compress();
    assert_eq!(refused(&w, slot, &AuthItem::Rejoin(bad)), want_refusal(&x["badSignature"]));
}

#[test]
fn a_chain_account_rejoins() {
    // c1, its kind 1 under rule version 1 and so no AuthSource record,
    // lapses at N0 + 3's fix (slot 14); its kind 3 at slot 15 rejoins it,
    // it still has no record and reads CHAIN, and its grant still fails
    // 0x2C1C.
    let x = &grant_join()["chainRejoin"];
    let mut w = lapse_world();
    blocks(&mut w, 11..15);
    assert!(!listed(&w, "c1"), "c1 lapsed at N0 + 3's fix");
    let slot = num(&x["slot"]);
    let got = w.applied(slot, &kind3(&w, "c1", 4, N0 + 3)).expect("a CHAIN account rejoins");
    check_rejoin(&w, &got, &x["rejoin"], "c1");
    assert!(listed(&w, "c1"));
    assert_eq!(source(&w, "c1"), None, "no record written");
    assert_eq!(AuthSource::source(&w.s, &acct("c1")).unwrap(), chain_exec::typed::Source::Chain);
    // With no record its seat key is a rule version 1 kind 1's, block
    // 2^64 - 1 and authVersion 0 (8.1, the draft rules lines 50304-50307 at
    // the reference).
    assert_eq!(AuthSource::seat_ref(&w.s, &acct("c1")).unwrap(), (u64::MAX, 0));
    assert_eq!(refused(&w, slot, &kind2(&w, "c1", &[(4, 1)], 2)), want_refusal(&x["grantAfter"]));
}

#[test]
fn a_full_list_refuses_a_rejoin() {
    // Check 12 for a kind 3: under lapseSweep's rules (AUTH's maxItems 2,
    // maxRosterKeys 1, maxCandidates 22) the anchor seats 22 accounts by
    // chain authorizations. g1 votes in block 1 and the rest in block 5;
    // N0 + 2's fix marks g1, whose lease ended, and block 10's sweep removes
    // it. n1 joins by its grant, and the list is full again: g1's kind 3 at
    // slot 11 fails 0x2C1B at field 1.
    let x = &grant_join()["listFull"];
    let mut rules = log_rules(NETWORK_ID_VALIDATOR_2);
    rules.lease_ms = 30 * 3_600_000;
    rules.max_roster_keys = 1;
    rules.section_caps[usize::from(chain_tx::rules::SECTION_AUTH) - 1].max_items = 2;
    let mut seats: Vec<Seat> = vec![("g1", vec![(0, 1)], 500)];
    let labels = [
        "j0", "j1", "j2", "j3", "j4", "j5", "j6", "j7", "j8", "j9", "j10", "j11", "j12", "j13", "j14", "j15", "j16",
        "j17", "j18", "j19", "j20",
    ];
    seats.extend(labels.iter().enumerate().map(|(n, l)| (*l, vec![(n + 1, 1)], 50)));
    let mut w = gj_world_with(&rules, N0 + 1, None, &chain_tx::consensus::registry_domain(), Some(&seats));
    let bound = w.rules_at(11).max_candidates();
    assert_eq!((bound, num(&x["maxCandidates"])), (22, 22));
    assert_eq!(
        u64::from(typed::get::<chain_exec::typed::RosterScan, _>(&w.s, &keys::roster_scan()).unwrap().candidates),
        bound
    );
    w.block_at(1, &[], "b1");
    voted(&mut w, "g1", 1);
    blocks(&mut w, 2..6);
    for l in &labels {
        voted(&mut w, l, 5);
    }
    blocks(&mut w, 6..11);
    assert!(!listed(&w, "g1") && labels.iter().all(|l| listed(&w, l)), "only g1 lapses");
    w.applied(10, &kind2(&w, "n1", &[(22, 1)], 1)).expect("n1 joins");
    let slot = num(&x["slot"]);
    assert_eq!(refused(&w, slot, &kind3(&w, "g1", 0, N0 + 2)), want_refusal(&x["refusal"]));
    assert_eq!(want_refusal(&x["refusal"]), (u64::from(codes::AUTH_LIST_FULL), 1 << 16));
}

#[test]
fn an_excluded_account_rejoins_the_list_not_the_roster() {
    // d1, excluded until N0 + 4 by an incident (written directly with 8.1's
    // hook after it), rejoins at slot 11; N0 + 3's fix (slot 14) leaves it
    // off N0 + 4's roster while the exclusion runs.
    let x = &grant_join()["excluded"];
    let mut w = lapse_world();
    let a = acct("d1");
    let until = num(&x["excludedUntilDay"]) as u32;
    assert_eq!(until, N0 + 4);
    let k = keys::incident(&a);
    let i = typed::get::<chain_exec::typed::Incident, _>(&w.s, &k).unwrap();
    typed::put(&mut w.s, &k, &chain_exec::typed::Incident { excluded_until_day: until, ..i }).unwrap();
    w.refresh(&[a]);
    let got = w.applied(11, &kind3(&w, "d1", 0, N0 + 2)).expect("an excluded account rejoins");
    check_rejoin(&w, &got, &x["rejoin"], "d1");
    blocks(&mut w, 11..15);
    let day = num(&x["rosterDay"]) as u32;
    assert_eq!((day, x["onRoster"].as_bool()), (N0 + 4, Some(false)));
    let on: Vec<B32> = w.rosters.0[&day].iter().map(|e| e.key_id).collect();
    assert!(listed(&w, "d1"), "listed again");
    assert!(!on.contains(&w.keys[0].key_id) && !on.contains(&w.keys[1].key_id), "not on the roster");
}

/// `label`'s daily grant as a kind 2 of block `block`, its signature over
/// the grant's digest with that block.
fn kind2_at(w: &World, label: &str, ks: &[(usize, u16)], version: u64, block: u64) -> AuthItem {
    let mut g = w.grant_in(label, ks, version, &w.registry_domain);
    g.ref_block_number = block;
    g.wallet_signature = wallet_key(label).sign(&g.grant_digest(&w.registry_domain).unwrap());
    AuthItem::Grant(GrantAuthorization::of(&g).unwrap())
}

#[test]
fn the_block_bound() {
    // Check 7's bound from rule version 2 on (vector `refBlock`): a block
    // at most TDH day N0's cutoff, 24,000,000, plus 14,400. At slot 4 n15's
    // grant at the bound joins; n15's a block past it, and n16's of block
    // 2^64 - 1, fail 0x2C28 AUTH_REF_BLOCK at the grant's field 3, and a
    // kind 1 of that block at field 4. Under rule version 1 the same kind 1
    // applies. A revoke seats nothing and is exempt: d1's of block 2^64 -
    // 1 applies at slot 4 and stores block 0 and authVersion 0; its grant
    // of block 24,010,000 at authVersion 3 on N0 + 2 stores its own.
    // Before the first TDH day applies, `tdhCycleCurrent` 0, the same kind
    // 1 passes the bound, as there is no cutoff, and fails check 9 at field
    // 2: every weight is 0 then, though the world still holds day N0's
    // lists and header (8.1, the draft rules line 48953
    // and lines 50355-50358; the vector's description, lines 53701-53704).
    let x = &grant_join()["refBlock"];
    let pair = |w: &mut World| {
        // n15 and n16 one cluster, n15's TDH all of it (`_pair_leaves`).
        let cid = chain_tx::hash::keccak256(b"grantJoin seat cid bound");
        let mut leaves: Vec<chain_exec::tdh::TdhLeaf> = WEIGHTS
            .iter()
            .map(|(l, t)| chain_exec::tdh::TdhLeaf {
                wallet: wallet(l),
                cid: cid_of(&wallet(l)),
                identity_tdh: *t,
                wallet_tdh: *t,
                wallet_count: 1,
            })
            .collect();
        for (l, own) in [("n15", 100), ("n16", 0)] {
            leaves.push(chain_exec::tdh::TdhLeaf {
                wallet: wallet(l),
                cid,
                identity_tdh: 100,
                wallet_tdh: own,
                wallet_count: 2,
            });
        }
        leaves.sort_by_key(|l| l.wallet);
        w.tdh_leaves(N0, leaves);
        tdh_header(w, N0);
    };
    let mut w = base();
    pair(&mut w);
    let (cutoff, margin) = (num(&x["cutoffNumber"]), num(&x["margin"]));
    assert_eq!((cutoff, margin), (TDH_CUTOFF_N0, chain_exec::consensus::auth::REF_BLOCK_MARGIN));
    let bound = cutoff + margin;
    let at = &x["atBound"];
    assert_eq!(num(&at["refBlockNumber"]), bound);
    let got = w.clone().applied(SPD, &kind2_at(&w, "n15", &[(17, 1)], 1, bound)).expect("a grant at the bound");
    check_result(&got, &at["result"], "refBlock.atBound");
    let past = &x["pastBound"];
    assert_eq!(refused(&w, SPD, &kind2_at(&w, "n15", &[(17, 1)], 1, bound + 1)), want_refusal(&past["refusal"]));
    let far = &x["farFuture"];
    assert_eq!(num(&far["refBlockNumber"]), u64::MAX);
    assert_eq!(refused(&w, SPD, &kind2_at(&w, "n16", &[(18, 1)], 1, u64::MAX)), want_refusal(&far["grant"]));
    let far_kind1 = |w: &World| {
        let mut it = w.auth("n16", &[(18, 1)], ZERO32, 1);
        it.ref_block_number = u64::MAX;
        it.wallet_signature = wallet_key("n16").sign(&it.digest(&w.nid, &w.registry_domain));
        AuthItem::Authorization(Box::new(it))
    };
    assert_eq!(refused(&w, SPD, &far_kind1(&w)), want_refusal(&far["kind1"]));
    assert_eq!(want_refusal(&far["kind1"]), (u64::from(codes::AUTH_REF_BLOCK), 4 << 16));
    let before = &x["beforeFirstTdhDay"];
    assert_eq!(num(&before["tdhCycleCurrent"]), 0);
    let pre = before_first_tdh_day(&w);
    assert_eq!(refused(&pre, SPD, &far_kind1(&pre)), want_refusal(&before["kind1"]));
    assert_eq!(want_refusal(&before["kind1"]), (u64::from(codes::AUTH_NO_TDH), 2 << 16));
    // Under rule version 1, at slot 1, the same kind 1 applies.
    let mut v1 = gj_world(false, &chain_tx::consensus::registry_domain());
    pair(&mut v1);
    assert_eq!((num(&x["ruleVersion1"]["slot"]), x["ruleVersion1"]["kind1"].as_str()), (1, Some("applies")));
    v1.applied(1, &far_kind1(&v1)).expect("rule version 1 checks no block");
    // A revoke is exempt and stores no block.
    let r = &x["revoke"];
    let mut rv = w.clone();
    let revoke = rv.applied(num(&r["slot"]), &kind2_at(&rv, "d1", &[], 2, u64::MAX)).expect("a revoke past the bound");
    check_result(&revoke, &r["result"], "refBlock.revoke");
    let stored = |w: &World, label: &str| {
        let rec = AuthSource::read(&w.s, &acct(label)).unwrap().unwrap();
        (u64::from(rec.source), rec.ref_block_number, rec.auth_version)
    };
    let want_stored = |v: &Value| (num(&v["source"]), num(&v["refBlockNumber"]), num(&v["authVersion"]));
    assert_eq!(stored(&rv, "d1"), want_stored(&r["stored"]));
    assert_eq!(stored(&rv, "d1"), (u64::from(AuthSource::GRANT), 0, 0));
    let again = &r["reauthorized"];
    let item = kind2_at(&rv, "d1", &[(19, 1)], 3, 24_010_000);
    let got = rv.applied(num(&again["slot"]), &item).expect("its re-authorization");
    check_result(&got, &again["result"], "refBlock.reauthorized");
    assert_eq!(stored(&rv, "d1"), want_stored(&again["stored"]));
    assert_eq!(stored(&rv, "d1"), (u64::from(AuthSource::GRANT), 24_010_000, 3));
}

/// `w` with `Meta.tdhCycleCurrent` 0, the state before the first TDH day
/// applies, everything else as it is: day N0's header and lists stay
/// held, as the reference's harness keeps its leaves (vector `refBlock`'s
/// `beforeFirstTdhDay`).
fn before_first_tdh_day(w: &World) -> World {
    let mut pre = w.clone();
    typed::put(&mut pre.s, &keys::meta(), &chain_exec::typed::Meta { tdh_cycle_current: 0 }).unwrap();
    pre
}

#[test]
fn a_revoke_before_the_first_tdh_day_weighs_0() {
    // Check 9's weight, which a kind 1 or a kind 2 computes for every
    // authorization, is 0 before the first TDH day applies,
    // `tdhCycleCurrent` 0, though the world still holds day N0's lists
    // (8.1, the draft rules). c1's chain
    // revoke at slot 4 applies and writes weight 0 and weightDay 0 where,
    // with day N0 in force, it writes c1's 150 and N0. As with the
    // reference's `weight_in_force`, the item's reads, writes and cap
    // wallets are the same either way, 10, 6 and 1. The reference at
    // draft B gives each of these; it read the leaves, and the
    // revoke wrote weight 150 with weightDay 0.
    let w = base();
    let revoke = |w: &World| AuthItem::Authorization(Box::new(w.auth("c1", &[], ZERO32, 2)));
    let weight_of = |w: &World| {
        let va = typed::get::<ValidatorAuth, _>(&w.s, &keys::validator_auth(&acct("c1"))).unwrap();
        (va.weight, va.weight_day)
    };
    let mut at_n0 = w.clone();
    let in_force = at_n0.applied(SPD, &revoke(&at_n0)).expect("a revoke with day N0 in force");
    assert_eq!((in_force.weight, weight_of(&at_n0)), (150, (150, N0)));
    let mut pre = before_first_tdh_day(&w);
    let got = pre.applied(SPD, &revoke(&pre)).expect("a revoke before the first TDH day");
    assert_eq!((got.weight, weight_of(&pre)), (0, (0, 0)));
    let work = |a: &chain_exec::consensus::auth::Applied| (a.work.reads, a.work.writes, a.work.cap_wallets);
    assert_eq!(work(&got), work(&in_force));
    assert_eq!(work(&got), (10, 6, 1));
}

#[test]
fn a_rejoin_before_the_first_tdh_day_has_no_weight() {
    // Kind 3's check 9 (8.1, the draft rules lines
    // 50385-50387): the weight above 0, 0 before the first TDH day
    // applies. d3's rejoin at slot 11 (N0 + 2) on the lapse sweep's world
    // applies at day N0's weight, 200, and fails 0x2C16 at field 1 with
    // `tdhCycleCurrent` 0, day N0's lists still held. The reference at
    // draft B gives both; the second applied too.
    let lw = lapse_world();
    let day = N0 + 2;
    let rejoined = lw.clone().applied(11, &kind3(&lw, "d3", 3, day)).expect("d3 rejoins with day N0 in force");
    assert_eq!(rejoined.weight, 200);
    let pre = before_first_tdh_day(&lw);
    assert_eq!(refused(&pre, 11, &kind3(&pre, "d3", 3, day)), (u64::from(codes::AUTH_NO_TDH), 1 << 16));
}

// ------------------------------------------------- 8.1 step 3: the seat

/// grantJoin's Ethereum blocks (`vectors_grantjoin`): the anchor's grants',
/// an older stale grant's and a newer one's.
const REF_BLOCK: u64 = 24_000_000;
const REF_OLD: u64 = 23_990_000;
const REF_NEW: u64 = 24_010_000;

/// TDH day N0 again with WEIGHTS and `pairs` (`_pair_leaves`): each (cid
/// label, holder, other, identityTDH) two wallets of one cluster, the
/// holder's walletTDH the cluster's and the other's 0. Day N0's header
/// keeps its cutoff block.
fn pair_leaves(w: &mut World, pairs: &[(&str, &str, &str, u64)]) {
    use chain_exec::tdh::TdhLeaf;
    let mut leaves: std::collections::BTreeMap<[u8; 20], TdhLeaf> = WEIGHTS
        .iter()
        .map(|(l, x)| {
            let wa = wallet(l);
            (wa, TdhLeaf { wallet: wa, cid: cid_of(&wa), identity_tdh: *x, wallet_tdh: *x, wallet_count: 1 })
        })
        .collect();
    for (cl, holder, other, ident) in pairs {
        let cid = id(&format!("grantJoin seat cid {cl}"));
        for (lab, own) in [(holder, *ident), (other, 0)] {
            let wa = wallet(lab);
            let leaf = TdhLeaf { wallet: wa, cid, identity_tdh: *ident, wallet_tdh: own, wallet_count: 2 };
            leaves.insert(wa, leaf);
        }
    }
    w.tdh_leaves(N0, leaves.into_values().collect());
    tdh_header(w, N0);
}

/// `label`'s AuthSource as (source, refBlockNumber, authVersion), None
/// with no record.
fn record(w: &World, label: &str) -> Option<(u8, u64, u64)> {
    AuthSource::read(&w.s, &acct(label)).unwrap().map(|r| (r.source, r.ref_block_number, r.auth_version))
}

/// Day `day`'s roster by account.
fn on_roster(w: &World, day: u32) -> std::collections::BTreeSet<B32> {
    w.rosters.0[&day].iter().map(|e| e.account).collect()
}

fn roster_eq(got: &chain_exec::typed::Roster, want: &Value, at: &str) {
    assert_eq!(
        (got.roster_root, got.top, got.keys, got.accounts, got.w, got.x, got.f, got.flags),
        (
            b32(&want["rosterRoot"]),
            b32(&want["top"]),
            num(&want["keys"]) as u32,
            num(&want["accounts"]) as u32,
            num(&want["W"]),
            num(&want["X"]),
            num(&want["F"]),
            num(&want["flags"]) as u8,
        ),
        "{at}: the Roster record"
    );
}

/// The fix of `day` at `slot` its leases at `lease_slot`'s time, on a copy
/// of `w`: how many AuthSource records it read.
fn seat_sources_read(w: &World, day: u32, slot: u64, lease_slot: u64) -> u64 {
    let lease_ms = w.sched.slot_start_ms(lease_slot).unwrap();
    let at = chain_exec::consensus::roster::FixAt { day, slot, lease_ms, anchor: false };
    w.clone().fix_counting_reads(at, false, chain_state::keys::family::AUTH_SOURCE).1
}

#[test]
fn the_seat_refs() {
    // Activation (the reference 8.1 step 3, lines 49564-49596, and
    // "The source and the block", lines 50282-50327), vector
    // grantJoin.seatRefs, on base: c1 joins by a kind 1 in block 1 under
    // rule version 1, then rule version 2 from slot 4. "D's fix" here is
    // the fix of day D, which runs on day D - 1 (8.1, line 50193).
    // - activation: block 4's slot processing (`slot::activate_seat_refs`)
    //   writes AuthSource GRANT of block REF_BLOCK at authVersion 1 for d1,
    //   d2 and d3, the anchor's accounts no kind 1 changed, and none for
    //   c1: three reads and three writes, 20,700 RU at rule set L's 500 and
    //   6,400.
    // - missingFile: a node without the genesis roster file runs no slot
    //   processing: the start check refuses it with 0x2C27 field 1
    //   (`slot::run`'s `genesis`, lines 50293-50298), so the
    //   activation writes nothing.
    // - principalEntry: a v1 roster file whose entry names a principal is
    //   refused by the tooling and by our anchor (`File`).
    // - tie, version, anchor and ruleVersion1, by the vector's kind 2
    //   grants: N0 + 2's fix in block 6 seats the higher tie wallet by
    //   authorizedMs at one block and authVersion, n13 by authVersion at one
    //   block, d2 over n10's stale grant, n11's newer grant over d3, and c1,
    //   with no record, over n12's grant; its roster record is the
    //   vector's.
    let gj = grant_join();
    let x = &gj["seatRefs"];
    let r = &x["refBlockNumber"];
    let av = &x["authVersion"];
    assert_eq!((num(&r["anchor"]), num(&r["n10"]), num(&r["n11"])), (REF_BLOCK, REF_OLD, REF_NEW));
    let (lo, hi) = if acct("n8") < acct("n9") { ("n8", "n9") } else { ("n9", "n8") };
    let mut w = base();
    pair_leaves(
        &mut w,
        &[
            ("tie", lo, hi, 400),
            ("anchor stale", "d2", "n10", 300),
            ("anchor fresh", "d3", "n11", 200),
            ("rule version 1", "c1", "n12", 150),
            ("version", "n13", "n14", 350),
        ],
    );
    // missingFile: the release's files without the roster.
    let m = &x["missingFile"];
    let schedule = [0x41u8, 0x16];
    let no_roster = [("schedule", &schedule[..])];
    let root = chain_state::anchor::genesis_files_root(&no_roster).unwrap();
    let refused = chain_exec::consensus::auth::verify_genesis_grants(
        &no_roster,
        &w.nid,
        &chain_tx::consensus::registry_domain(),
        chain_exec::consensus::auth::GenesisPin::FilesRoot(root),
    )
    .expect_err("no roster file");
    let (code, field) = refused.code_field().unwrap();
    assert_eq!(
        (u64::from(code), u64::from(field) << 16, m["name"].as_str()),
        (num(&m["code"]), num(&m["detail"]), Some("GENESIS_FILES")),
        "missingFile"
    );
    // principalEntry (the reference, 8.1 lines 50176-50177 and
    // 50289-50291): a v1 roster file whose one entry names a principal.
    // The tooling refuses it, "principal not zero" at place 1, and so does
    // our anchor, at that account (`File`, index 0, place 1) and before
    // any signature, on a world not yet anchored. So no genesis entry
    // names a principal, and the activation's account is always the
    // entry's wallet's address account.
    let pe = &x["principalEntry"];
    let pf = RosterFile::decode(&unhex(pe["file"].as_str().unwrap()).unwrap()).expect("principalEntry: decodes");
    assert_eq!((pf.version, pf.accounts.len()), (ROSTER_AUTHORIZATIONS, 1), "principalEntry");
    assert_ne!(pf.accounts[0].auth.principal, ZERO32, "principalEntry: a principal");
    assert_eq!(pe["tooling"], serde_json::json!([["principal not zero", 1]]), "principalEntry: the tooling");
    assert_eq!(pe["anchor"].as_str(), Some("refused"), "principalEntry: the anchor");
    let mut fresh = World::new(&log_rules(NETWORK_ID_VALIDATOR_2), test_keys());
    assert_eq!(
        fresh.anchor_file_in(&pf, &chain_tx::consensus::registry_domain()).err(),
        Some(chain_exec::consensus::auth::AnchorRefused::File { index: 0 }),
        "principalEntry: our anchor"
    );
    // The activation, in block 4's slot processing.
    let a = &x["activation"];
    assert_eq!((num(&a["slot"]), rules_at(&w, SPD - 1).version, rules_at(&w, SPD).version), (SPD, 1, 2));
    let out = w.block_at(SPD, &[], "the activation's block");
    let act = out.seat_refs.expect("rule version 2's activation");
    assert_eq!(
        (act.slot, act.read, act.written, act.work),
        (SPD, 3, num(&a["written"]), num(&a["work"])),
        "activation"
    );
    assert_eq!(act.work, 3 * 500 + 3 * 6_400, "activation: rule set L's read and write");
    for lab in ["d1", "d2", "d3"] {
        let want = &a["records"][lab];
        let want = (num(&want["source"]) as u8, num(&want["refBlockNumber"]), num(&want["authVersion"]));
        assert_eq!((record(&w, lab), want.0), (Some(want), AuthSource::GRANT), "activation: {lab}");
    }
    assert_eq!((a["c1"].as_str(), record(&w, "c1")), (Some("no record"), None), "activation: c1");
    // The grants at slot 4 and slot 5, outside blocks.
    let at = &x["authorizedAt"];
    assert_eq!((num(&at[lo]), num(&at[hi]), num(&at["n13"]), num(&at["n14"])), (SPD, SPD + 1, SPD, SPD + 1));
    for (lab, key, version) in
        [(lo, 10, num(&av[lo])), ("n10", 12, 5), ("n11", 13, 1), ("n12", 14, 1), ("n13", 15, num(&av["n13"]))]
    {
        let it = kind2_at(&w, lab, &[(key, 1)], version, num(&r[lab]));
        w.applied(SPD, &it).unwrap_or_else(|e| panic!("{lab}'s grant: {e:?}"));
    }
    let next = w.block_at(SPD + 1, &[], "b5");
    assert_eq!(next.seat_refs, None, "the activation runs once");
    for (lab, key) in [(hi, 11), ("n14", 16)] {
        let it = kind2_at(&w, lab, &[(key, 1)], num(&av[lab]), num(&r[lab]));
        w.applied(SPD + 1, &it).unwrap_or_else(|e| panic!("{lab}'s grant: {e:?}"));
    }
    // N0 + 2's fix, in block 6.
    let day = num(&x["rosterDay"]) as u32;
    let out = w.block_at(SPD + 2, &[], "the fix's block");
    let fix = out.fixes.iter().find(|f| f.day == day).expect("N0 + 2's fix");
    let on = on_roster(&w, day);
    let seats = &x["seats"];
    for (case, lab, lost) in [
        ("tie", hi, lo),
        ("version", "n13", "n14"),
        ("anchorStale", "d2", "n10"),
        ("anchorFresh", "n11", "d3"),
        ("ruleVersion1", "c1", "n12"),
    ] {
        assert_eq!(b32(&seats[case]), acct(lab), "seatRefs.{case}: the seat");
        assert!(on.contains(&acct(lab)) && !on.contains(&acct(lost)), "seatRefs.{case}");
    }
    roster_eq(&fix.record, &x["roster"], "seatRefs");
    // seatSourcesRead: the AuthSource records the
    // seat's order read in this fix, as the fix reports them
    // (`Fixed::seat_reads`, priced in its work): one for each admitted
    // address account of a cid of two or more, the lease at slot 5's time.
    assert_eq!(fix.seat_reads, num(&gj["seatRefs"]["seatSourcesRead"]), "seatRefs.seatSourcesRead");
}

#[test]
fn the_seat_refs_anchor_changed() {
    // Activation (8.1, the activation's T0 condition, the draft rules lines
    // 50291-50307), vector grantJoin.seatRefs.anchorChanged
    //: the activation writes GRANT
    // only for a genesis account whose authorizedMs is still T0. Rule
    // version 2 is from N0 + 2 (`v2_day`, slot 8), so an anchor account can
    // authorize again under rule version 1: check 8 holds it to one
    // authorization a day, the anchor's on N0. d2 and n21 are one cluster
    // (300). d2 authorizes again by a kind 1 of its own key 2 at
    // authVersion 2 in block 5, on N0 + 1, through apply_items: its
    // authorizedMs is slot 5's time, and rule version 1 writes no
    // AuthSource. Block 8's activation reads d1, d2 and d3 and writes GRANT
    // for d1 and d3 alone, 3 reads and 2 writes, 14,300 RU at rule set L's
    // 500 and 6,400. d2 keeps no record and reads (CHAIN, 2^64 - 1, 0),
    // above every block: n21's grant of block REF_NEW at slot 8 joins
    // without d2's seat, and d2 holds it on N0 + 3's roster. Its mutation,
    // ANCHOR_REFS_ALL, a record for every anchor account whatever its
    // authorizedMs, seats n21.
    use chain_exec::typed::Source;
    let gj = grant_join();
    let x = &gj["seatRefs"]["anchorChanged"];
    let rules = log_rules(NETWORK_ID_VALIDATOR_2);
    let v2_day = num(&x["ruleVersion2From"]) as u32;
    let (kind1_slot, join) = (num(&x["kind1Slot"]), num(&x["activationSlot"]));
    assert_eq!((v2_day, kind1_slot, join), (N0 + 2, SPD + 1, 2 * SPD));
    let mut w = gj_world_with(&rules, v2_day, None, &chain_tx::consensus::registry_domain(), None);
    assert_eq!((rules_at(&w, join - 1).version, rules_at(&w, join).version), (1, 2));
    pair_leaves(&mut w, &[("anchor changed", "d2", "n21", 300)]);
    blocks(&mut w, 1..kind1_slot);
    let again = w.auth("d2", &[(2, 1)], ZERO32, 2);
    let out = w.block_items_at(kind1_slot, &[AuthItem::Authorization(Box::new(again))], "d2's kind 1");
    assert_eq!(out.auth.len(), 1, "d2's kind 1 applies under rule version 1");
    assert_eq!(
        (va(&w, "d2").authorized_ms, w.sched.slot_start_ms(kind1_slot).unwrap()),
        (num(&x["authorizedMs"]), num(&x["authorizedMs"])),
        "d2 authorized again at slot 5"
    );
    assert_eq!((rules_at(&w, kind1_slot).version, record(&w, "d2")), (1, None), "rule version 1 writes none");
    blocks(&mut w, kind1_slot + 1..join);
    let act = w.block_at(join, &[], "the activation's block").seat_refs.expect("the activation");
    let a = &x["activation"];
    assert_eq!(
        (act.slot, act.read, act.written, act.work),
        (join, 3, num(&a["written"]), num(&a["work"])),
        "anchorChanged"
    );
    assert_eq!((act.written, act.work), (2, 3 * 500 + 2 * 6_400), "d1 and d3 alone, at [L]'s 500 and 6,400");
    for lab in ["d1", "d3"] {
        assert_eq!(record(&w, lab), Some((AuthSource::GRANT, REF_BLOCK, 1)), "{lab}: the activation's record");
    }
    let d2 = acct("d2");
    assert!(x["d2Record"].is_null() && record(&w, "d2").is_none(), "d2 keeps no record");
    let reading = &x["d2Reading"];
    let source = match AuthSource::source(&w.s, &d2).unwrap() {
        Source::Open => 0,
        Source::Grant => AuthSource::GRANT,
        Source::Chain => AuthSource::CHAIN,
    };
    let (block, version) = AuthSource::seat_ref(&w.s, &d2).unwrap();
    assert_eq!(
        (u64::from(source), block, version),
        (num(&reading["source"]), num(&reading["refBlockNumber"]), num(&reading["authVersion"])),
        "d2 reads (CHAIN, 2^64 - 1, 0)"
    );
    assert_eq!((u64::from(source), block), (u64::from(AuthSource::CHAIN), u64::MAX));
    // n21's grant of a newer block joins d2's cluster without its seat.
    // Its key, test key 21, and its authVersion, 1, are the reference
    // generator's, not the vector's, which gives neither: the generator's
    // kind2 call for n21 (vectors_grantjoin.py:611),
    // its authVersion kind2's default (vectors_grantjoin.py:79). No checked
    // figure depends on them: the seat compares AuthSource's
    // (refBlockNumber, authVersion), and d2's block, 2^64 - 1, is above
    // n21's, so n21's authVersion never decides it, and neither the seat
    // nor the roster's accounts read the key.
    let g = &x["grant"];
    let n21 = g["wallet"].as_str().unwrap();
    let it = kind2_at(&w, n21, &[(21, 1)], 1, num(&g["refBlockNumber"]));
    w.applied(join, &it).expect("a grant in d2's cluster");
    assert!(listed(&w, n21), "n21 joins");
    w.block_at(join + 1, &[], "b9");
    let out = w.block_at(join + 2, &[], "the fix's block");
    let day = num(&x["rosterDay"]) as u32;
    let fix = out.fixes.iter().find(|f| f.day == day).expect("N0 + 3's fix");
    // seatSourcesRead: the fix's AuthSource reads for
    // the seat's order, d2's cluster's two, the lease at slot 9's time.
    assert_eq!(
        fix.seat_reads,
        num(&gj["seatRefs"]["anchorChanged"]["seatSourcesRead"]),
        "anchorChanged.seatSourcesRead"
    );
    let on = on_roster(&w, day);
    assert_eq!(b32(&x["seat"]), d2, "anchorChanged: d2 is the seat");
    assert!(on.contains(&d2) && !on.contains(&acct(n21)), "d2 holds its cluster's seat on N0 + 3's roster");
}

#[test]
fn the_seat_order() {
    // Activation (the reference 8.1 step 3, lines 49564-49596),
    // vector grantJoin.seatOrder: from rule version 2 on, under either
    // currency, a cid of two or more admitted address accounts seats the
    // greatest AuthSource (refBlockNumber, authVersion), then the greatest
    // authorizedMs, then the lower account.
    // - replay, on base: n5's grant of block REF_NEW at slot 4, n6's stale
    //   grant of REF_OLD at authVersion 3 replayed at slot 5, each the
    //   vector's result; N0 + 2's fix in block 6 seats n5 and reads both
    //   AuthSources.
    // - rejoin, on the lapse world: n7's grant of REF_NEW at slot 11; d1,
    //   the anchor's at REF_BLOCK, its record the activation's, swept at
    //   slot 10, rejoins by kind 3 at slot 12, later; N0 + 4's fix in block
    //   14 seats n7.
    let x = &grant_join()["seatOrder"];
    let c = &x["replay"];
    let (r, at, av) = (&c["refBlockNumber"], &c["authorizedAt"], &c["authVersion"]);
    let mut w = base();
    pair_leaves(&mut w, &[("replay", "n5", "n6", 300)]);
    w.block_at(SPD, &[], "the activation's block");
    let it = kind2_at(&w, "n5", &[(5, 1)], num(&av["n5"]), num(&r["n5"]));
    let holder = w.applied(num(&at["n5"]), &it).expect("the holder's grant");
    check_result(&holder, &c["holder"], "seatOrder.replay.holder");
    w.block_at(SPD + 1, &[], "b5");
    let it = kind2_at(&w, "n6", &[(6, 1)], num(&av["n6"]), num(&r["n6"]));
    let replayed = w.applied(num(&at["n6"]), &it).expect("a replayed stale grant joins");
    check_result(&replayed, &c["replayed"], "seatOrder.replay.replayed");
    assert!(num(&at["n5"]) < num(&at["n6"]) && num(&r["n5"]) > num(&r["n6"]), "the replay is later, of an older block");
    let day = num(&c["rosterDay"]) as u32;
    assert_eq!(seat_sources_read(&w, day, SPD + 2, SPD + 1), num(&c["seatSourcesRead"]), "replay: two AuthSources");
    w.block_at(SPD + 2, &[], "the fix's block");
    let on = on_roster(&w, day);
    assert_eq!(acct("n5"), b32(&c["seat"]), "seatOrder.replay: the holder is the seat");
    assert!(on.contains(&acct("n5")) && !on.contains(&acct("n6")) && listed(&w, "n6"), "the replay joins, no seat");
    // rejoin.
    let c = &x["rejoin"];
    let (r, at) = (&c["refBlockNumber"], &c["authorizedAt"]);
    assert_eq!((num(&r["d1"]), num(&r["n7"])), (REF_BLOCK, REF_NEW));
    let mut w = lapse_world();
    pair_leaves(&mut w, &[("rejoin", "d1", "n7", 500)]);
    assert_eq!(record(&w, "d1"), Some((AuthSource::GRANT, REF_BLOCK, 1)), "rejoin: d1's record the activation's");
    let it = kind2_at(&w, "n7", &[(7, 1)], 1, num(&r["n7"]));
    let joined = w.applied(num(&at["n7"]), &it).expect("n7's grant");
    check_result(&joined, &c["joined"], "seatOrder.rejoin.joined");
    w.block_at(11, &[], "b11");
    let rejoined = w.applied(num(&at["d1"]), &kind3(&w, "d1", 0, N0 + 3)).expect("d1's rejoin");
    check_rejoin(&w, &rejoined, &c["rejoined"], "d1");
    blocks(&mut w, 12..15);
    let day = num(&c["rosterDay"]) as u32;
    let on = on_roster(&w, day);
    assert_eq!(acct("n7"), b32(&c["seat"]), "seatOrder.rejoin: n7 is the seat");
    assert!(on.contains(&acct("n7")) && !on.contains(&acct("d1")), "a rejoin of an old wallet does not move the seat");
    assert!(va(&w, "d1").authorized_ms > va(&w, "n7").authorized_ms, "d1 rejoined later");
}

#[test]
fn the_seat_order_after_the_switch() {
    // Activation (the reference 8.1 step 3, lines 49566-49578),
    // vector grantJoin.seatAfterSwitch: rule version 2 on $fake6529 from
    // N0 + 1 and the switch, rule version 3 on $6529, from N0 + 4, on the
    // lapse sweep's lease of 30 hours. n5 and n6 one cluster (300), n6's
    // stale grant of REF_OLD at authVersion 3 replayed at slot 12 after
    // n5's of REF_NEW at slot 11; d1, the anchor's at REF_BLOCK, and n7, of
    // REF_NEW, another (500), d1 swept at slot 10 and rejoining by kind 3
    // at slot 12 after n7's grant at slot 11. N0 + 5's fix at slot 18 on
    // $6529, its leases at slot 15's time, still seats n5 and n7, reads the
    // two cids' four AuthSources, and its roster record is the vector's.
    let c = &grant_join()["seatAfterSwitch"];
    let (r, at) = (&c["refBlockNumber"], &c["authorizedAt"]);
    let switch = num(&c["switchDay"]) as u32;
    let mut rules = log_rules(NETWORK_ID_VALIDATOR_2);
    rules.lease_ms = 30 * 3_600_000;
    let mut w = gj_world_with(&rules, N0 + 1, Some(switch), &chain_tx::consensus::registry_domain(), None);
    let c1 = w.auth("c1", &[(4, 1)], ZERO32, 1);
    w.block_at(1, &[c1], "b1");
    voted(&mut w, "d1", 1);
    voted(&mut w, "d3", 1);
    blocks(&mut w, 2..11);
    assert!(!listed(&w, "d1"), "d1 swept at N0 + 2's fix");
    pair_leaves(&mut w, &[("after switch A", "n5", "n6", 300), ("after switch B", "n7", "d1", 500)]);
    for (lab, key) in [("n5", 5), ("n7", 7)] {
        assert_eq!(num(&at[lab]), 11);
        let it = kind2_at(&w, lab, &[(key, 1)], 1, num(&r[lab]));
        w.applied(11, &it).unwrap_or_else(|e| panic!("{lab}'s grant: {e:?}"));
    }
    w.block_at(11, &[], "b11");
    assert_eq!((num(&at["n6"]), num(&at["d1"])), (12, 12));
    w.applied(12, &kind2_at(&w, "n6", &[(6, 1)], 3, num(&r["n6"]))).expect("n6's replay");
    w.applied(12, &kind3(&w, "d1", 0, N0 + 3)).expect("d1's rejoin");
    assert_eq!(record(&w, "d1").map(|x| x.1), Some(num(&r["d1"])), "d1's block, the activation's");
    blocks(&mut w, 12..16);
    let (day, slot) = (num(&c["fixDay"]) as u32, num(&c["fixSlot"]));
    let rv = rules_at(&w, slot);
    assert_eq!(
        (u64::from(rv.version), rv.currency_asset, slot),
        (num(&c["ruleVersion"]), ids::asset_6529(), u64::from(day - N0) * SPD - 2)
    );
    assert_eq!(seat_sources_read(&w, day, slot, 15), num(&c["seatSourcesRead"]), "four AuthSources");
    let lease_ms = w.sched.slot_start_ms(15).unwrap();
    let fix = w.fix_roster_leased(slot, day, lease_ms);
    let on = on_roster(&w, day);
    let seats: Vec<B32> = c["seats"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(seats, vec![acct("n5"), acct("n7")]);
    for (a, seated) in [("n5", true), ("n7", true), ("n6", false), ("d1", false)] {
        assert_eq!(on.contains(&acct(a)), seated, "seatAfterSwitch: {a}");
    }
    roster_eq(&fix.record, &c["roster"], "seatAfterSwitch");
}

#[test]
fn a_gap_block_across_the_activation() {
    // Activation (the reference 8.1, lines 50285-50327, and 8.9's
    // launchGapBlockActivation): a gap block from the anchor to slot 22,
    // N0 + 6's fix, crosses slot 4, the first of rule version 2. Its slot
    // processing runs the activation once there, before that slot's epoch
    // processing and the fixes after it, writing the anchor's three
    // AuthSource records; each way of running the block (every fix in full
    // from state, from memory, by records and by the exact shortcut) gives
    // the same activation, fixes, records and trees. d2 and d3 are one
    // cluster from N0, so every fix from N0 + 2 on reads their two
    // AuthSources for the seat.
    use chain_exec::consensus::slot::{self, Committed, Later};
    let mut w = gj_world(false, &chain_tx::consensus::registry_domain());
    pair_leaves(&mut w, &[("gap", "d2", "d3", 300)]);
    let to = 22;
    let run = |later: Later| {
        let parent = w.s.copy_full();
        let mut s = w.s.copy_full();
        let store = common::OneFork::new(&w.rosters, &parent);
        let committed = Committed::new(&parent, &store);
        let cx = ctx(to, w.head, &w.sched, &committed, &chain_exec::settle::EveryHolder);
        let ran = slot::run_with(&mut s, &cx, &committed, &w.held, &w.seats, &[], later, w.height + 1).unwrap();
        (s, ran)
    };
    let (sa, a) = run(Later::FULL);
    let act = a.seat_refs.expect("the activation in the gap");
    assert_eq!((act.slot, act.read, act.written), (SPD, 3, 3), "once, at the first slot of rule version 2");
    assert_eq!(act.work, 3 * 500 + 3 * 6_400, "rule set L's read and write");
    assert_eq!(a.fixes.iter().map(|f| f.day).collect::<Vec<_>>(), (N0 + 1..=N0 + 6).collect::<Vec<_>>());
    assert_eq!(a.work(), a.fixes.iter().map(|f| f.work).sum::<u64>() + act.work, "the block's total takes it");
    let rows =
        |r: &slot::SlotRan| r.fixes.iter().map(|f| (f.day, f.record.clone(), f.entries.clone())).collect::<Vec<_>>();
    for later in [Later::MEMORY, Later::RECORDS, Later::FAST] {
        let (sb, b) = run(later);
        assert_eq!((b.seat_refs, rows(&b), sb.roots()), (a.seat_refs, rows(&a), sa.roots()), "{later:?}");
        if later == Later::FAST {
            // Gate 3, the rule set with its rule version, holds no fix
            // across the activation: N0 + 2's, the first of rule version 2,
            // is in full. No seat moves here (the anchor's grants all name
            // REF_BLOCK), so gate 2 holds from the next, and the shortcut
            // takes each one after it; versionOnly's moves one
            // (`the_version_only_shortcut`).
            let settled: Vec<u32> = b.fixes.iter().filter(|f| f.settled).map(|f| f.day).collect();
            assert_eq!(settled, (N0 + 3..=N0 + 6).collect::<Vec<_>>(), "the first fix of rule version 2 in full");
        }
    }
    let mut after = w.clone();
    after.s = sa;
    for lab in ["d1", "d2", "d3"] {
        assert_eq!(record(&after, lab), Some((AuthSource::GRANT, REF_BLOCK, 1)), "{lab}: the activation's record");
    }
}

#[test]
fn the_version_only_shortcut() {
    // 8.1's exact shortcut at an entry that raises only the rule version
    // (the reference 8.1, the four gates, lines 49924-49946; vector
    // `gapShortcut.versionOnly`, the reference's
    // `vectors_grantjoin.version_only_shortcut`). Rule version 2 activates
    // on N0 + 2 at slot 8 and sets no value. d2 and d3, anchor wallets, are
    // one cluster, the higher account's grant naming REF_NEW and the
    // lower's REF_BLOCK: rule version 1 seats the cluster by authorizedMs,
    // both the anchor's, then the lower account; rule version 2 by
    // AuthSource first, which its activation writes, so the higher. A gap
    // block at slot 18 runs the fixes of N0 + 1 to N0 + 5. Gate 3 compares
    // the rule set with its version (`roster::settled`, `Rules`' equality),
    // so the fix at slot 10, N0 + 3's, the first after the activation, runs
    // in full and seats the higher wallet; N0 + 4's too, since the seat
    // moved (gate 2); N0 + 5's takes the shortcut. Every way of running the
    // block gives the vector's full fix: its Roster roots, the
    // registration root and each day's seat, from N0 + 3's on the moved
    // one. A gate 3 blind to the version would settle N0 + 3's and N0 +
    // 4's too and carry the lower seat over (the vector's mutation: 3
    // settled, N0 + 3's record the first to differ).
    use chain_exec::consensus::slot::{self, Committed, Later};
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&common::exact(&std::fs::read_to_string(path).unwrap())).unwrap();
    let x = &v["8"]["gapShortcut"]["versionOnly"];
    let (lo, hi) = if acct("d2") < acct("d3") { ("d2", "d3") } else { ("d3", "d2") };
    let c = &x["cluster"];
    assert_eq!((b32(&c["lower"]), b32(&c["higher"])), (acct(lo), acct(hi)));
    assert_eq!((num(&c["lowerRef"]), num(&c["higherRef"])), (REF_BLOCK, REF_NEW));
    let v2_day = N0 + num(&x["ruleVersion2Day"]) as u32;
    assert_eq!((v2_day, num(&x["ruleVersion2Slot"])), (N0 + 2, 2 * SPD));
    let rules = log_rules(NETWORK_ID_VALIDATOR_2);
    let domain = chain_tx::consensus::registry_domain();
    let mut w = gj_world_refs(&rules, v2_day, None, &domain, None, &[(hi, REF_NEW)]);
    assert_eq!((w.rules_at(2 * SPD).version, w.rules_at(2 * SPD - 1).version), (2, 1));
    pair_leaves(&mut w, &[("versionOnly", lo, hi, 250)]);
    let to = num(&x["slot"]);
    assert_eq!(to, 18);
    let run = |later: Later| {
        let parent = w.s.copy_full();
        let mut s = w.s.copy_full();
        let store = common::OneFork::new(&w.rosters, &parent);
        let committed = Committed::new(&parent, &store);
        let cx = ctx(to, w.head, &w.sched, &committed, &chain_exec::settle::EveryHolder);
        let ran = slot::run_with(&mut s, &cx, &committed, &w.held, &w.seats, &[], later, w.height + 1).unwrap();
        (s, ran)
    };
    let (sa, a) = run(Later::FULL);
    let rows =
        |r: &slot::SlotRan| r.fixes.iter().map(|f| (f.day, f.record.clone(), f.entries.clone())).collect::<Vec<_>>();
    for later in [Later::MEMORY, Later::RECORDS, Later::FAST] {
        let (sb, b) = run(later);
        let roots = |r: &slot::SlotRan| r.fixes.iter().map(|f| (f.day, f.record.roster_root)).collect::<Vec<_>>();
        assert_eq!(roots(&b), roots(&a), "{later:?}: the full fix's Roster roots");
        assert!(rows(&b) == rows(&a) && sb.roots() == sa.roots(), "{later:?}: the full fix's records, lists and trees");
        if later == Later::FAST {
            let settled: Vec<u32> = b.fixes.iter().filter(|f| f.settled).map(|f| f.day).collect();
            assert_eq!(settled, [N0 + 5], "N0 + 3's in full (gate 3), N0 + 4's too (gate 2), N0 + 5's settled");
            assert_eq!(settled.len() as u64, num(&x["settled"]));
        }
    }
    assert_eq!(a.fixes.iter().map(|f| f.day).collect::<Vec<_>>(), (N0 + 1..=N0 + 5).collect::<Vec<_>>());
    assert_eq!(a.fixes.len() as u64, num(&x["fixes"]));
    let roots: Vec<B32> = x["rosterRoots"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(a.fixes.iter().map(|f| f.record.roster_root).collect::<Vec<_>>(), roots, "the Roster roots");
    assert_eq!(sa.roots().1, b32(&x["registrationRoot"]), "the registration root");
    for f in &a.fixes {
        let on: std::collections::BTreeSet<B32> = f.entries.iter().map(|e| e.account).collect();
        let seated: Vec<B32> = [lo, hi].iter().map(|l| acct(l)).filter(|a| on.contains(a)).collect();
        let want: Vec<B32> = x["seats"][(f.day - N0).to_string()].as_array().unwrap().iter().map(b32).collect();
        assert_eq!(seated, want, "N0 + {}: the cluster's seat", f.day - N0);
    }
    // The reference's mutation, gate 3 blind to the rule version. Its
    // product twin, the version masked in roster::settled's comparison of
    // the two fixes' Rules, was planted by hand (the draft E re-pin,
    // draft F) across all of chain-exec's tests: it failed this test, its
    // shortcut's records differing from N0 + 3's on, and roster.rs's
    // `the_shortcut_holds_only_by_its_four_gates`, whose rule-version-only
    // entry it settles, and nothing else.
    assert_eq!(
        (x["mutation"]["name"].as_str(), num(&x["mutation"]["settled"]), num(&x["mutation"]["firstDiffDay"])),
        (Some("SHORTCUT_IGNORES_VERSION"), 3, 3),
        "the reference's mutation: gate 3 blind to the version settles N0 + 3's and N0 + 4's and differs from N0 + 3's"
    );
}

#[test]
fn the_reference_mutations() {
    // The reference's twenty-two switches (vector `mutations`), each with the
    // case it fails. Item 9's and item 11's each have a mutant of chain-exec
    // that fails the same case's test here or in genesis_grants (the core
    // lane's mutant runs); the seat's order's and the activation's are
    // item 8's.
    let got: Vec<(String, String)> = grant_join()["mutations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["switch"].as_str().unwrap().to_string(), m["case"].as_str().unwrap().to_string()))
        .collect();
    let want = [
        ("GRANT_KIND_ALWAYS", "gate"),
        ("GRANT_AFTER_SWITCH", "gate"),
        ("SOURCE_NO_DERIVE", "chainBeforeV2"),
        ("CHAIN_NOT_STICKY", "chainLeave"),
        ("GRANT_ZERO_REFUSED", "join"),
        ("REJOIN_ANY_DAY", "rejoinRefusals"),
        ("REJOIN_DROPPED_KEY", "revokeRotate"),
        ("REJOIN_LISTED_OK", "rejoinRefusals"),
        ("REJOIN_NO_VOTE_NEEDED", "rejoinRefusals"),
        ("REJOIN_AS_VOTE", "lapse"),
        ("REJOIN_NO_LEASE", "lapse"),
        ("SEAT_V2_BY_AUTHORIZED", "seatOrder"),
        ("SEAT_ORDER_CURRENCY_GATE", "seatAfterSwitch"),
        ("DOMAIN_CONSTANT", "registryDomain"),
        ("SEAT_TIE_NO_MS", "seatRefs"),
        ("SEAT_BLOCK_NO_VERSION", "seatRefs"),
        ("ANCHOR_REFS_SKIPPED", "seatRefs"),
        ("ANCHOR_REFS_ALL", "seatRefs"),
        ("REF_BLOCK_UNBOUNDED", "refBlock"),
        ("REVOKE_BOUNDED", "refBlock"),
        ("REVOKE_STORES_REF", "refBlock"),
        ("WEIGHT_BEFORE_TDH_DAY", "refBlock"),
    ];
    let want: Vec<(String, String)> = want.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
    assert_eq!(got, want);
}
