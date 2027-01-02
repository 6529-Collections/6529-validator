//! The Lean model's seat order (CHAIN-SPEC 8.1 step 3, one seat a
//! cluster), replayed through chain-exec's own roster fix.
//!
//! **The file** is the repository's own `vectors/sm/seats/seats.json`,
//! read in place, which CI checks is what the Lean model writes; its
//! SHA-256 is pinned here (`SEATS`), the bytes of the reference (rule
//! versions 5 and 6 and the switch at 7, roster/rv6 and roster/rv7 naming
//! rule chain-address-weight-row6). It is written by
//! `Validator/Chain/AddressWeight.lean` (rule chain-address-weight, whose
//! row in `lean/MANIFEST.toml` pins the reference, the seat order as
//! at draft A, with the first chain's switch at rule version 7 since
//! rc.26) and read
//! back by `Oracle.Seats`. Its format is `vectors/sm/seats/README.md`. Its
//! 26 cases cover what P61's own vectors leave out: three and four wallets tied on (refBlockNumber,
//! authVersion), clusters of exactly 16 and 17 wallets, the no-record
//! reading (2^64 - 1, 0) beside recorded blocks at and just below it,
//! rule version 1's order beside rule version 2's, and one fix of several
//! clusters, singles and a wallet with no leaf under rule versions 1 to 7
//! and before the first TDH day applies. Rule version 3 changes the
//! proposer and vesting rules on $fake6529 and keeps rule version 2's seat
//! order, as do rule version 4, the backup maker, rule version 5, TDH
//! agreement on the chain, and rule version 6, identities with native
//! membership (a bound validator keeps its address account's seat), also
//! on $fake6529; rule version 7 is the first chain's switch, to $6529, so
//! roster/rv7 alone runs on $6529 and catches a seat order gated on the
//! currency. That rule versions 6 and 7, both under native membership,
//! leave the seat order and the counted weights as they were is proved
//! by rule chain-address-weight-row6 (`Validator/Identity/RosterSeats.lean`),
//! a bound validator included.
//!
//! **Each case** is one fix, run by `roster::fix` on a world of its own
//! (`fix_case`):
//! - the rule values are rule version 1's (`Rules::v1`), its clock
//!   included, through the first chain's rule versions: rule version 1
//!   from T0, rule version 2 from N0 + 1 and rule version 3's entry
//!   (`schedule::rule_entry`, `RULE_V3_ENTRY`: proposerWindowEpochs 4,
//!   vestRule 2, vestDivisor 90, offRosterWorkBps 2,000) from N0 + 2, both
//!   on $fake6529, rule version 4's entry (`RULE_V4_ENTRY`: backupDelayMs
//!   15,000) from N0 + 3, rule version 5's entry (`rule_v5_params`: TDH
//!   agreement's keys, tdhApplyFromMs 0 and the fee floors) from N0 + 4,
//!   rule version 6's entry (identities) from N0 + 5 on $fake6529.
//!   The model puts the switch at 7. The replay inserts rows 7 through
//!   21 before it, so the switch sets minTxRuleVersion 22, issuanceStartDay
//!   and currencyAsset $6529 at N0 + 21 in the test only (3.6). The
//!   fix runs at `rosterFixMs` on the first day of the case's rule version,
//!   so `seat_by_source` reads the version and currency at that slot. Rule
//!   versions 3 to 5 change the proposer, vesting, backup and TDH
//!   agreement rules, not the seat order, and rule version 6 the identity
//!   rules, keeping it by the model's assumption (the gap above), so
//!   roster/rv3's to roster/rv6's counts and reads are roster/rv2's.
//!   `the_rule_values_by_rule_version` checks every value of the
//!   schedule's RuleParams against `Rules::v1` and names each departure:
//!   rule version 3's four from rule version 3, rule version 4's
//!   backupDelayMs from rule version 4, rule version 5's four that differ
//!   from rule version 1's values (tdhApplyFromMs, tdhAgreeMode and the two
//!   fee floors) from rule version 5, rule version 6's that differ from
//!   rule version 1's (`ROW6_DEPARTS`) from rule version 6, the switch's
//!   three at the mapped switch, and the one below;
//! - each account is an address account at `account`, listed in the
//!   candidate list in the order the run gives. Its ValidatorAuth carries
//!   the case's `weight` and `authorizedMs`, and it has one NAMED key, a
//!   test key of its own. Its CandidateAt entry and AccountKeys come from
//!   those (`entries::refresh`). Its AuthSource record is written when the
//!   case gives one;
//! - with `tdhDayApplied`, TDH day N0 applies with the case's leaves.
//!   Without it, `Meta.tdhCycleCurrent` stays 0 and there is no list;
//! - the day before the fix has an empty roster, so every account is on
//!   its first roster day, which no compared figure reads;
//! - the README gives no `lastVoteMs`: each account's is its
//!   `authorizedMs`, so no lease has ended at the fix, and the seat order
//!   and the counts don't read it;
//! - each account names one key, so its roster weight is its counted
//!   weight after the cap.
//!
//! **The cap.** The file's `counted` is step 3's, before the cap (P53
//! 6.3): its README's `expect` table gives it as "Every account's counted
//! weight before the groups and the parties". The roster carries the
//! weights after them, so each case runs under two rule sets (`Cap`):
//! - rule version 1's cap values (`Cap::V1`). Where a case has fewer
//!   parties than capMinParties, 6, the cap is inactive and every roster
//!   weight is the model's count: 18 cases. In the eight roster fixes (7
//!   parties, and 16 before the first TDH day) it is active: the roster
//!   carries the same accounts, each at most its count, and in roster/rv1
//!   to rv7 it binds, three parties at 269 (`the_seat_cases` checks which
//!   cases it binds in). So in those seven
//!   cases this file ties the
//!   seat order to the Lean model but not the cap's own output: the file
//!   gives no capped weight, and nothing here checks the 269s. The cap's
//!   figures are tied elsewhere: spec_consensus.rs's `the_cap_vector`
//!   replays the spec's `cap` vector (eight parties under rule version 1's
//!   19.99% from six parties, D97's split in a group, a cluster's seat
//!   capped as one party), and `consensus::cap`'s unit tests hold the
//!   water fill and its bound;
//! - the same with capMinParties above every case's parties (`Cap::Off`),
//!   the one departure it adds to the world's: the cap is inactive in every
//!   case, so every roster weight is its step 3 count and every count is
//!   compared.
//!
//! **Compared**, each case against the model's `expect`:
//! - every account's counted weight: its roster weight, or 0 off the
//!   roster (`counted`);
//! - each listed cid's seat: the one account of the cid counted above 0
//!   (`seats`);
//! - the fix's AuthSource reads, `Fixed::seat_reads` (`seatSourcesRead`);
//! - each account's reading, `AuthSource::source` and `seat_ref`
//!   (`readings`).
//!
//! Each case runs in the file's account order and in one shuffle of it
//! (`shuffled`, a fixed seed a case), under each rule set, and every run
//! must give the model's result, so the seat order can't depend on the
//! file's order. A fix that refuses is a difference of its case, not a
//! panic.
//!
//! **The mutants**, each planted alone in product code, each failing
//! `the_seat_cases` at the cases named, in all four runs of each (both
//! orders, both rule sets), the first named first. They were planted when
//! the roster fixes stopped at roster/rv4; roster/rv5 to rv7 run rule
//! version 2's order as roster/rv2 does, so they are named by that, not
//! by a new planting:
//! - rule version 2's key, its (refBlockNumber, authVersion) level
//!   reversed (`seats_with`): pairOrder/rv2, nearMaxBelow, nearMaxTie and
//!   nearMaxVersion /rv2, sixteen/rv2, roster/rv2 to rv7;
//! - its `authorizedMs` level reversed: tie3/rv2, tie4Account/rv2,
//!   pairOrder/rv2, nearMaxTie/rv2, sixteen/rv2, roster/rv2 to rv7;
//! - its account level reversed, the higher account first:
//!   tie4Account/rv2 and tieAllEqual/rv2;
//! - rule version 1's order, its `authorizedMs` reversed (`seats_with`'s
//!   fallback): tie3/rv1 and seven more rule version 1 cases;
//! - its account level reversed: tie4Account/rv1 and tieAllEqual/rv1;
//! - authVersion before refBlockNumber (`seat_key`): pairOrder/rv2,
//!   nearMaxBelow/rv2, nearMaxTie/rv2, sixteen/rv2, roster/rv2 to rv7;
//! - the no-record reading (0, 0) (`AuthSource::seat_ref`): sixteen/rv2,
//!   a seat, and the other cases with an account that has no AuthSource
//!   record, the rule version 1 ones by their readings;
//! - the no-record reading (2^64 - 2, 0): sixteen/rv2's readings, and the
//!   other cases with an account that has no record;
//! - the no-record source open, not CHAIN (`AuthSource::source`):
//!   sixteen/rv2's readings, and the other cases with an account that has
//!   no record;
//! - a leaf of 16 wallets read alone (`tdh::reads_alone`, `>=`):
//!   sixteen/rv2, sixteen/rv1 and the seven roster fixes of 7 parties;
//! - a leaf of 17 wallets read as a cluster (`> 17`): seventeen/rv2,
//!   seventeen/rv1 and the seven roster fixes of 7 parties;
//! - AuthSource reads for a cid of one too (`seats_with`'s guard
//!   `xs.len() > 1` weakened to `!xs.is_empty()`): roster/rv2, 13 reads
//!   for the model's 11, and roster/rv3 to rv7;
//! - the order gated on $fake6529, the reference's currency gate
//!   (`seat_by_source`): roster/rv7 alone, the first chain's switch on
//!   $6529, as the file's README says;
//! - the order at rule version 2 alone (`seat_by_source`'s `>=` as `==`):
//!   roster/rv3 to rv7, the rule versions after it;
//! - before the first TDH day, no leaf rather than the stored weight
//!   (`leaf_place`, `Place::NoLeaf` for `NoDay`): roster/beforeFirstDay,
//!   whose every count is then 0 and whose fix refuses, a kept roster
//!   with none before it.

mod common;
#[path = "common/world.rs"]
mod world;

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use chain_exec::consensus::roster::{self, FixAt, Fixed};
use chain_exec::settle::EveryHolder;
use chain_exec::tdh::TdhLeaf;
use chain_exec::typed::{self, AuthSource, BlsKey, KeyAuth, KeyAuthAt, RosterScan, Source, ValidatorAuth};
use chain_exec::ExecError;
use chain_state::keys;
use chain_tx::hash::{unhex32, B32, ZERO32};
use chain_tx::ids::{self, NETWORK_ID_VALIDATOR_2};
use chain_tx::params::key_name_type;
use chain_tx::rules::{Rules, BACKUP_RULE_VERSION, JOIN_RULE_VERSION, LIVENESS_RULE_VERSION, TDH_AGREE_RULE_VERSION};
use chain_tx::schedule::{rule_entry, Entry, Schedule};
use serde_json::Value as Json;
use world::*;

/// The SHA-256 of the repository's `vectors/sm/seats/seats.json` this
/// replay was checked against: the reference's, the model at
/// the reference, with rule versions 4, 5 and 6 on $fake6529 and the
/// switch at 7, as the reference writes it, whose cases are the same and
/// whose roster/rv6 and roster/rv7 `about` texts, which the replay doesn't
/// read, name rule chain-address-weight-row6. When the Lean model writes the
/// file anew, check the replay and update this.
const SEATS: &str = "1503cef54a2d5a61c13496d8ff0920bfd5115bb34f7a752c46fd51479c171a03";

/// The last row before the Lean file's switch.
const ROW6: u32 = 6;

/// The additional rows in this crate, before the closed switch. Check
/// each by name and compare the seat parameters with row 6.
const EXTRA_ROWS: [&str; 15] = [
    "waves, groups and decisions",
    "handle claims limited by TDH",
    "shared accounts, passkeys and rules on any wallet",
    "proxy TDH, proposals, identity merges, statements and extras, and AI providers",
    "escrow, fee sponsors, held transfers, the identity control rule, one key a merge and failing closed",
    "created assets, the 6529 NFT, the identity's validator seat, the model list, pTDH classes, the wait cap, the vote take-back and strict wallet records",
    "the Ethereum input, the handle corrections, the bounded settle start and the marks' clean-up, the shared cancel rule and the helper rule",
    "the 6529 NFT market and heirs for merged identities, and the validator seat's reads in the exit's and the keyed merge's admission",
    "shared account rule changes by proposal and member approvals, and 6529 AI's paid channels",
    "no change of rules",
    "submission edits, delayed large payments, founder-run champions, and co-signing through a wallet's own rules with the take-back that sticks",
    "the 6529 NFT content changes, the listed contracts, the outbox and the bridge, decision export and delivery jobs, the strict Escrow read, batch payments, messaging devices, 6529 Approvals v2, curation and private groups",
    "wallet delegates, public posts, champion listings, network proposals, allowances, hashlocks, asset settings, stored orders, indexed blobs, edition rights, locks and attestor sets",
    "Ethereum dates, storage, AI, NFT instruments and NETWORK instructions",
    "Level for ordinary handles, test handles and a seven-day rename wait",
];

/// The crate's rule version for the file's `version`: the same below the
/// file's switch, moved past the crate's extra rows from it on.
fn crate_version(version: u32) -> u32 {
    if version >= switch_version() {
        version + EXTRA_ROWS.len() as u32
    } else {
        version
    }
}

/// Rule version 6's entry's values that differ from rule version 1's
/// (`Rules::v1`); its other ten keys' values are rule version 1's fields
/// already.
const ROW6_DEPARTS: [&str; 1] = ["awardWalkDaysMax"];

fn file() -> Json {
    use sha2::{Digest, Sha256};
    let path = format!("{}/../../vectors/sm/seats/seats.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).unwrap();
    let sha: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sha, SEATS, "vectors/sm/seats/seats.json is the file this replay was checked against, byte for byte");
    serde_json::from_str(&common::exact(std::str::from_utf8(&bytes).unwrap())).unwrap()
}

fn num(v: &Json) -> u64 {
    u64::try_from(common::int(v)).unwrap()
}

/// A word or wallet as the file writes it: `0x` and lower-case hex.
fn hex_of(v: &Json) -> &str {
    let s = v.as_str().unwrap_or_else(|| panic!("not hex: {v}"));
    assert!(s.starts_with("0x") && s[2..].bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)), "{s}");
    s
}

fn b32(v: &Json) -> B32 {
    unhex32(hex_of(v)).unwrap()
}

fn wallet_of(v: &Json) -> [u8; 20] {
    let s = hex_of(v);
    assert_eq!(s.len(), 42, "a wallet: {s}");
    let w = unhex32(&format!("0x{:0>64}", &s[2..])).unwrap();
    w[12..].try_into().unwrap()
}

/// The rule set a run takes (the module doc's "The cap").
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Cap {
    /// Rule version 1's cap values.
    V1,
    /// Rule version 1's cap values with capMinParties above every case's
    /// parties: the cap inactive, the one departure this adds.
    Off,
}

/// The rule version the file gives the first chain's switch: its cases'
/// highest `ruleVersion`, the one case on $6529 (its README), 7. The
/// crate's `FIRST_CHAIN_SWITCH_RULE_VERSION` is it moved past the crate's
/// extra rows (`crate_version`; `the_seat_cases` checks the two agree).
fn switch_version() -> u32 {
    static SWITCH: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *SWITCH.get_or_init(|| {
        let v = file();
        let versions = v["cases"].as_array().unwrap().iter().map(|c| u32::try_from(num(&c["ruleVersion"])).unwrap());
        versions.max().expect("the file's cases")
    })
}

/// `r` without rule version 12's validator seat: VALIDATOR_SEAT_SET out of
/// its definition, so `Rules::validator_seat` is false. A rule set that
/// doesn't run the seat comes back as it is.
fn without_seat(r: &Rules) -> Rules {
    if !r.validator_seat() {
        return r.clone();
    }
    let mut d = chain_tx::versions::Definition::of(r);
    d.ops.retain(|(c, _)| *c != chain_tx::ops::code::VALIDATOR_SEAT_SET);
    let mut out = r.clone();
    out.define(&d);
    assert!(!out.validator_seat(), "the seat closed");
    out
}

/// The world every case runs on (the module doc): rule version 1's
/// values, with rule version 2 from N0 + 1, rule version 3 from N0 + 2 on
/// $fake6529, each later rule version of the crate's table a day after the
/// one before (rule version 4, the backup maker, rule version 5, TDH
/// agreement, rule version 6, identities, and the crate's extra rows), and
/// the switch on $6529 the day after, under `cap`.
fn seats_world(cap: Cap) -> World {
    let nid = ids::NETWORK_ID_CHAIN_1;
    let r1 = match cap {
        Cap::V1 => Rules::v1(nid),
        Cap::Off => Rules { cap_min_parties: u16::MAX, ..Rules::v1(nid) },
    };
    // Rule version 2 keeps minTxRuleVersion 1 (8.1), and rule versions 3
    // to 6's entries their currency (`rule_entry`); the first chain's
    // switch after them is on $6529, over the values before it.
    let switch = crate_version(switch_version());
    let mut entries = vec![Entry::new(1, r1.params(), 0, T0)];
    for version in JOIN_RULE_VERSION..switch {
        let e = rule_entry(&Schedule::new(entries.clone(), nid), version, Some(N0 + version - 1)).unwrap();
        // The Ethereum input's row with a test ethStart (the cut sets it).
        entries.push(chain_tx::schedule::with_eth_start(e, &chain_tx::schedule::TEST_ETH_START));
    }
    let before = Schedule::new(entries.clone(), nid).rules(entries.len() - 1).unwrap().clone();
    let sw = Rules {
        version: switch,
        min_tx_rule_version: switch,
        currency_asset: ids::asset_6529(),
        issuance_start_day: N0 + switch - 1,
        ..before
    };
    let spd = DAY / u64::from(r1.slot_ms);
    let k = u64::from(switch - 1);
    entries.push(Entry::new(
        sw.version,
        vec![
            (0x0601, switch.to_be_bytes().to_vec()),
            (0x0902, sw.issuance_start_day.to_be_bytes().to_vec()),
            (chain_tx::params::CURRENCY_ASSET, sw.currency_asset.to_vec()),
        ],
        k * spd,
        T0 + k * DAY,
    ));
    let mut w = World::new(&log_rules(nid), test_keys());
    // The model covers rule versions 1 to 7 and predates rule version 12's
    // validator seat: its cases' clusters of unbound wallets and of 17
    // wallets are a list grouped by Ethereum consolidations, legal before
    // the seat, and its expectations are rule version 2's order. So the
    // world's rule sets run without the seat (`without_seat`), and the
    // switch keeps the model's rule; the seat is replayed against its own
    // vectors (rv12_seat_vectors) and tested in rv12_validator_seat.
    let schedule = Schedule::new(entries, nid);
    assert_eq!(schedule.check(), Vec::<String>::new());
    w.sched = Rc::new(schedule.map_rule_sets(without_seat));
    assert_eq!(w.sched.check(), Vec::<String>::new());
    w
}

/// The fix's slot under the crate's rule version `version`: `rosterFixMs`
/// on the first day of its entry.
fn fix_slot(w: &World, version: u32) -> u64 {
    let r = w.rules_at(0);
    let spd = DAY / u64::from(r.slot_ms);
    let days = u64::from(crate_version(switch_version()));
    let first = (0..days).map(|d| d * spd).find(|x| w.rules_at(*x).version == version).expect("the rule version");
    first + u64::from(r.roster_fix_ms) / u64::from(r.slot_ms)
}

/// The RuleParams keys, `base`'s and `r`'s, whose values in `r` are not
/// `base`'s, by name: rule version 3's two keys, which `base` at rule
/// version 1 doesn't register, against the values `base` holds for them.
fn departures(r: &Rules, base: &Rules) -> Vec<String> {
    let keys: BTreeSet<u16> = base.params().into_iter().chain(r.params()).map(|(k, _)| k).collect();
    let mut out: Vec<String> = keys
        .into_iter()
        .filter(|k| r.param(*k) != base.param(*k))
        .map(|k| key_name_type(k).map_or(format!("{k:#06x}"), |x| x.0))
        .collect();
    out.sort();
    out
}

/// `case`'s fix with its accounts listed in `order` (indices into
/// `accounts`) under `cap`: the world after it and the fix, or the fix's
/// refusal. The crate's extra rows put its switch as many days after the
/// file's, so the switch case's times (its accounts' `authorizedMs`, each
/// its last vote) move as many days with it: its lease and active window
/// end where the file's do.
fn fix_case(case: &Json, order: &[usize], cap: Cap) -> (World, Result<Fixed, ExecError>) {
    let mut w = seats_world(cap);
    let file_version = u32::try_from(num(&case["ruleVersion"])).unwrap();
    let version = crate_version(file_version);
    let moved_ms = u64::from(version - file_version) * DAY;
    let slot = fix_slot(&w, version);
    assert_eq!(w.rules_at(slot).version, version);
    let on_6529 = w.rules_at(slot).currency_asset == ids::asset_6529();
    assert_eq!(on_6529, version == crate_version(switch_version()), "the file's switch alone on $6529");
    let day = w.day(slot) + 1;
    let accounts = case["accounts"].as_array().unwrap();
    let mut listed = Vec::new();
    for (i, j) in order.iter().enumerate() {
        let x = &accounts[*j];
        let a = b32(&x["account"]);
        assert_eq!(a[..12], [0; 12], "an address account's word: {a:?}");
        let key = &w.keys[i];
        let va = ValidatorAuth {
            auth_version: 1,
            auth_day: N0,
            wallet: a[12..].try_into().unwrap(),
            machine_group: ZERO32,
            keys: 1,
            listed: 1,
            candidate_at: i as u32 + 1,
            weight: num(&x["weight"]),
            weight_day: N0,
            authorized_ms: num(&x["authorizedMs"]) + moved_ms,
            last_vote_ms: num(&x["authorizedMs"]) + moved_ms,
        };
        let named = KeyAuth {
            account: a,
            pubkey: BlsKey(key.pubkey),
            share: 1,
            status: KeyAuth::NAMED,
            changed_day: N0,
            index: 0,
        };
        let kid = key.key_id;
        typed::put(&mut w.s, &keys::validator_auth(&a), &va).unwrap();
        typed::put(&mut w.s, &keys::key_auth_at(&a, 0), &KeyAuthAt { key_id: kid }).unwrap();
        typed::put(&mut w.s, &keys::key_auth(&kid), &named).unwrap();
        let src = &x["authSource"];
        if !src.is_null() {
            let r = AuthSource {
                source: num(&src["source"]) as u8,
                ref_block_number: num(&src["refBlockNumber"]),
                auth_version: num(&src["authVersion"]),
            };
            typed::put(&mut w.s, &keys::auth_source(&a), &r).unwrap();
        }
        listed.push(a);
    }
    let n = listed.len() as u32;
    typed::put(&mut w.s, &keys::roster_scan(), &RosterScan { candidates: n, ..Default::default() }).unwrap();
    chain_exec::consensus::entries::refresh(&mut w.s, &listed).unwrap();
    if case["tdhDayApplied"].as_bool().unwrap() {
        let mut leaves: Vec<TdhLeaf> = case["leaves"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| TdhLeaf {
                wallet: wallet_of(&l["wallet"]),
                cid: b32(&l["cid"]),
                identity_tdh: num(&l["identityTDH"]),
                wallet_tdh: num(&l["walletTDH"]),
                wallet_count: u8::try_from(num(&l["walletCount"])).unwrap(),
            })
            .collect();
        leaves.sort_by_key(|l| l.wallet);
        w.tdh_leaves(N0, leaves);
    }
    w.rosters.0.insert(day - 1, Vec::new());
    let (sched, lists) = (w.sched.clone(), w.rosters.clone());
    let cx = ctx(slot, w.head, &sched, &lists, &EveryHolder);
    let at = FixAt::alone(&sched, day, slot).unwrap();
    let f = roster::fix(&mut w.s, &cx, &w.held, at, &[]);
    (w, f)
}

/// A reading's source as the file writes it: 0 open, 1 GRANT, 2 CHAIN.
fn source_number(s: Source) -> u64 {
    match s {
        Source::Open => 0,
        Source::Grant => u64::from(AuthSource::GRANT),
        Source::Chain => u64::from(AuthSource::CHAIN),
    }
}

/// How `case`'s fix in `order` under `cap` differs from the model's
/// `expect`, one line each naming the case and the run, and whether the
/// cap cut a count.
fn differences(case: &Json, order: &[usize], run: &str, cap: Cap) -> (Vec<String>, bool) {
    let id = case["id"].as_str().unwrap();
    let at = format!("{id} ({run}, {cap:?})");
    let (w, f) = fix_case(case, order, cap);
    let f = match f {
        Ok(f) => f,
        Err(x) => return (vec![format!("{at}: the fix refused: {x:?}")], false),
    };
    let e = &case["expect"];
    let mut out = Vec::new();
    let mut on: BTreeMap<B32, u64> = BTreeMap::new();
    for x in &f.entries {
        *on.entry(x.account).or_default() += x.weight;
    }
    // counted: every account, in the file's order. Each party of the cap
    // is one account counted above 0 (a seat's party is its cid, which
    // has one), and with fewer than capMinParties the cap is inactive.
    let parties = e["counted"].as_array().unwrap().iter().filter(|c| num(&c["weight"]) > 0).count();
    let exact = cap == Cap::Off || parties < usize::from(Rules::v1(NETWORK_ID_VALIDATOR_2).cap_min_parties);
    let mut counted = BTreeMap::new();
    let mut cut = false;
    for c in e["counted"].as_array().unwrap() {
        let a = b32(&c["account"]);
        let (got, want) = (on.remove(&a).unwrap_or(0), num(&c["weight"]));
        counted.insert(a, got);
        cut |= got < want;
        let wrong = if exact { got != want } else { got > want || (got > 0) != (want > 0) };
        if wrong {
            let how = if exact { "" } else { " (at most, the cap active)" };
            out.push(format!("{at}: {} counted {got}, the model's {want}{how}", hex_of(&c["account"])));
        }
    }
    for (a, x) in on {
        out.push(format!("{at}: {a:?} on the roster at {x}, not an account of the case"));
    }
    // seats: each listed cid's one account counted above 0.
    let cid_of: BTreeMap<[u8; 20], B32> =
        case["leaves"].as_array().unwrap().iter().map(|l| (wallet_of(&l["wallet"]), b32(&l["cid"]))).collect();
    for s in e["seats"].as_array().unwrap() {
        let cid = b32(&s["cid"]);
        let seated: Vec<B32> = counted
            .iter()
            .filter(|(a, x)| **x > 0 && cid_of.get(&<[u8; 20]>::try_from(&a[12..]).unwrap()) == Some(&cid))
            .map(|(a, _)| *a)
            .collect();
        if seated != vec![b32(&s["account"])] {
            out.push(format!(
                "{at}: cid {} seats {seated:?}, the model's {}",
                hex_of(&s["cid"]),
                hex_of(&s["account"])
            ));
        }
    }
    // seatSourcesRead: the fix's own count.
    if f.seat_reads != num(&e["seatSourcesRead"]) {
        out.push(format!("{at}: seat_reads {}, the model's seatSourcesRead {}", f.seat_reads, e["seatSourcesRead"]));
    }
    // readings: each account's source and seat key.
    for r in e["readings"].as_array().unwrap() {
        let a = b32(&r["account"]);
        let source = source_number(AuthSource::source(&w.s, &a).unwrap());
        let pair = AuthSource::seat_ref(&w.s, &a).unwrap();
        let want = (num(&r["source"]), (num(&r["refBlockNumber"]), num(&r["authVersion"])));
        if (source, pair) != want {
            out.push(format!("{at}: {} reads ({source}, {pair:?}), the model's {want:?}", hex_of(&r["account"])));
        }
    }
    (out, cut)
}

/// One shuffle of `0..n` from `seed` (Fisher-Yates over splitmix64),
/// never the identity for two or more.
fn shuffled(n: usize, seed: u64) -> Vec<usize> {
    let mut x = seed;
    let mut next = || {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let mut order: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        order.swap(i, (next() % (i as u64 + 1)) as usize);
    }
    if n > 1 && order.iter().enumerate().all(|(i, j)| i == *j) {
        order.rotate_left(1);
    }
    order
}

#[test]
fn the_seat_cases() {
    // Every case, in the file's order and shuffled, gives the model's
    // seats, counted weights, AuthSource reads and readings.
    let v = file();
    assert_eq!(
        (v["format"].as_str(), v["machine"].as_str(), v["version"].as_u64()),
        (Some("6529-sm-vectors/1"), Some("seats"), Some(1))
    );
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 26);
    let rows = &chain_tx::versions::FIRST_CHAIN;
    assert!(!chain_tx::versions::dormant(19));
    assert!(!std::hint::black_box(chain_tx::versions::SWITCH_SCHEDULABLE));
    let crate_switch = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    assert_eq!(crate_version(switch_version()), crate_switch, "the file's switch is the crate's, past its extra rows");
    let extra: Vec<&str> = rows[switch_version() as usize - 1..].iter().map(|r| r.what).collect();
    assert_eq!(extra, EXTRA_ROWS, "the crate's rows beyond the file's, by name");
    let versions: BTreeSet<u64> = cases.iter().map(|c| num(&c["ruleVersion"])).collect();
    assert_eq!(versions, BTreeSet::from([1, 2, 3, 4, 5, 6, 7]), "rule versions 1 to 7");
    let mut out = Vec::new();
    let mut cut = BTreeSet::new();
    for cap in [Cap::Off, Cap::V1] {
        for (i, case) in cases.iter().enumerate() {
            let n = case["accounts"].as_array().unwrap().len();
            for (order, run) in
                [((0..n).collect::<Vec<_>>(), "file order"), (shuffled(n, 6_529 + i as u64), "shuffled")]
            {
                let (d, c) = differences(case, &order, run, cap);
                out.extend(d);
                if c {
                    cut.insert((cap, case["id"].as_str().unwrap().to_string()));
                }
            }
        }
    }
    assert!(out.is_empty(), "{} differences:\n{}", out.len(), out.join("\n"));
    // Under rule version 1's cap values the cap binds in the seven roster
    // fixes of 7 parties alone, roster/rv7 on $6529 among them; with it
    // off, nowhere.
    let fixes = ["roster/rv1", "roster/rv2", "roster/rv3", "roster/rv4", "roster/rv5", "roster/rv6", "roster/rv7"];
    let want: BTreeSet<(Cap, String)> = fixes.iter().map(|id| (Cap::V1, id.to_string())).collect();
    assert_eq!(cut, want, "where the cap cuts a count");
}

#[test]
fn the_rule_values_by_rule_version() {
    // Every RuleParams value at each fix's slot is rule version 1's
    // (`Rules::v1`), but rule version 3's entry's four from rule version 3
    // (`RULE_V3_ENTRY`), rule version 4's backupDelayMs from rule version 4
    // when it comes before the file's switch (`RULE_V4_ENTRY`), rule
    // version 5's from rule version 5 when it comes before the switch
    // (`rule_v5_params`: of its nine values, the four that differ from
    // rule version 1's, the other five being rule version 1's field
    // values already), rule version 6's `ROW6_DEPARTS` from rule version
    // 6 when it comes before the switch, the switch's three at the switch
    // and, under `Cap::Off`, capMinParties;
    // the switch alone is on $6529. With the file's switch at 4, its
    // backupDelayMs is rule version 1's 0, no backup.
    let v1 = Rules::v1(NETWORK_ID_VALIDATOR_2);
    let (sw, switch) = (switch_version(), ["currencyAsset", "issuanceStartDay", "minTxRuleVersion"]);
    let v3: Vec<String> = chain_tx::schedule::RULE_V3_ENTRY.iter().map(|(k, _)| key_name_type(*k).unwrap().0).collect();
    assert_eq!(v3, ["proposerWindowEpochs", "vestDivisor", "offRosterWorkBps", "vestRule"]);
    let v5: Vec<String> =
        chain_tx::schedule::rule_v5_params().iter().map(|(k, _)| key_name_type(*k).unwrap().0).collect();
    assert_eq!(
        v5,
        [
            "feeResource.1",
            "feeResource.2",
            "tdhApplyFromMs",
            "tdhAgreeMode",
            "tdhPendingDays",
            "tdhAttestItemsMax",
            "tdhAttestKeysMax",
            "tdhFloorNum",
            "tdhFloorDen",
        ]
    );
    // The four of them whose values aren't rule version 1's.
    let v5_departs = ["feeResource.1", "feeResource.2", "tdhAgreeMode", "tdhApplyFromMs"];
    assert_eq!(chain_tx::versions::FIRST_CHAIN[ROW6 as usize - 1].what, "identities and award claims");
    assert_eq!(chain_tx::versions::FIRST_CHAIN.len() as u32, ROW6 + EXTRA_ROWS.len() as u32);
    for cap in [Cap::V1, Cap::Off] {
        let w = seats_world(cap);
        // The crate's extra rows: row 6's values and their own keys, none a
        // seat reads; the switch holds them too.
        let r6 = w.rules_at(fix_slot(&w, ROW6));
        let mut extra_departs: Vec<String> = Vec::new();
        for (i, name) in EXTRA_ROWS.iter().enumerate() {
            let rv = ROW6 + 1 + i as u32;
            let r = w.rules_at(fix_slot(&w, rv));
            assert_eq!(chain_tx::versions::FIRST_CHAIN[rv as usize - 1].what, *name);
            assert_eq!(r.version, rv);
            assert!(r.waves() && r.identities() && r.currency_asset != ids::asset_6529(), "{cap:?} at row {rv}");
            assert_eq!(
                (r.max_roster_keys, r.cap_min_parties, r.slot_ms, r.slots_per_epoch),
                (r6.max_roster_keys, r6.cap_min_parties, r6.slot_ms, r6.slots_per_epoch),
                "{cap:?}: row {rv} keeps the seats' values"
            );
            extra_departs.extend(departures(&r, &r6));
        }
        for version in 1..=sw {
            let r = w.rules_at(fix_slot(&w, crate_version(version)));
            let mut want: Vec<String> = Vec::new();
            if version < LIVENESS_RULE_VERSION {
                // Rule version 3's two keys, which neither registry before
                // it holds and `departures` can't see there, at rule
                // version 1's values: `is_linear` and the proposer's draw
                // read the fields whatever the registry.
                assert_eq!((r.proposer_window_epochs, r.vest_rule), (0, 1), "{cap:?} at rule version {version}");
            } else {
                want.extend(v3.iter().cloned());
                let got = (r.proposer_window_epochs, r.vest_rule, r.vest_divisor, r.off_roster_work_bps);
                assert_eq!(got, (4, 2, 90, 2_000), "{cap:?} at rule version {version}");
            }
            if version >= BACKUP_RULE_VERSION && sw > BACKUP_RULE_VERSION {
                want.push("backupDelayMs".into());
            }
            let tdh = (r.tdh_agree_mode(), r.tdh_pending_days(), r.tdh_attest_items_max(), r.tdh_attest_keys_max());
            if version >= TDH_AGREE_RULE_VERSION && sw > TDH_AGREE_RULE_VERSION {
                want.extend(v5_departs.iter().map(|x| x.to_string()));
                assert_eq!(
                    (tdh, r.tdh_floor(), r.tdh_apply_from_ms),
                    ((1, 7, 2, 4_096), (3, 4), 0),
                    "{cap:?} at rule version {version}"
                );
            } else {
                // Rule versions 1 to 4 read rule version 5's keys as their
                // own meaning: the equality rule, no attestation taken.
                assert_eq!(tdh, (0, 0, 0, 0), "{cap:?} at rule version {version}");
            }
            // Identities with native membership from rule version 6 on: a
            // bound wallet's address account keeps its seat (1.14).
            let row6 = version >= ROW6 && sw > ROW6;
            if row6 {
                want.extend(ROW6_DEPARTS.iter().map(|x| x.to_string()));
            }
            assert_eq!((r.identities(), r.native_membership()), (row6, row6), "{cap:?} at rule version {version}");
            if version == sw {
                want.extend(switch.iter().map(|x| x.to_string()));
                want.extend(extra_departs.iter().cloned());
            }
            if cap == Cap::Off {
                want.push("capMinParties".into());
            }
            want.sort();
            want.dedup();
            assert_eq!(departures(&r, &v1), want, "{cap:?} at rule version {version}");
            assert_eq!(r.version, crate_version(version));
            assert_eq!(r.currency_asset == ids::asset_6529(), version == sw);
        }
    }
}

#[test]
fn a_shuffle_moves_every_case() {
    // Each case's shuffle is another order than the file's.
    let v = file();
    for (i, case) in v["cases"].as_array().unwrap().iter().enumerate() {
        let n = case["accounts"].as_array().unwrap().len();
        assert!(n > 1 && shuffled(n, 6_529 + i as u64) != (0..n).collect::<Vec<_>>(), "{}", case["id"]);
    }
}
