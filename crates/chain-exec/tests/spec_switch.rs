//! CHAIN-SPEC 3.6's vectors, the switch to $6529 (`vectors.json` "3",
//! the reference), through chain-exec's switch step and deletion
//! (`chain_exec::switch`), from each vector's records:
//! - `switchNoCounters`: no PRINCIPAL or ADDRESS counter and an empty
//!   queue; the deletion ends in one unit;
//! - `deletionWalk`: every phase, blocks stopped inside phases 1, 2 and 5
//!   and by `systemChunkItems`, a $6529 pending credit passed over;
//! - `v1Switch`: the switch on rule version 1's chain, v1Log's last state;
//! - `switchStep9`: step 9 around the switch and its deletion;
//! - `switchAdmission`: its refusals through chain-exec's admission;
//! - rule version 6's `rv6.currencySwitch` (chain-tx's rv6-vectors.json):
//!   the switch at rule version 7 over a row-6 world, an address account's
//!   CLAIMABLE deleted in phase 4.
//!
//! 3.6's text moved from draft A to draft B only in what it explains (row
//! 29's grants, rule version 1 having none). At draft C the switch stops
//! move 4's walks (step 4) and the deletion walks the off-roster list too
//! (`offAccounts`): `a_walk_under_way_stops_at_the_switch` here, and
//! switchRejoin in spec_awards.rs.
//! The block log across the switch, currencySwitchLog, replays in
//! spec_awards.rs on section 7's chain.
//!
//! From rule version 18, P61 1.31's `exportSwitchJobs` (chain-tx's
//! vectors-bridge.json) replays the switch over the
//! delivery jobs, `export_switch_jobs`: the switch step's part for jobs,
//! and the deletion's units over them, each against the reference's RU,
//! burn, records and root.
//!
//! Each gives the switch step's work, the FeeShares it deletes, what it
//! burns and the cursor it writes; each block's units, work, burn and
//! cursor; and the records and root after.

mod common;
#[path = "common/switch.rs"]
mod switch_check;

use chain_exec::switch;
use chain_exec::typed::{self, Asset};
use chain_state::state::StateWrite;
use chain_state::{keys, State};
use chain_tx::hash::{unhex32, B32};
use chain_tx::rules::Rules;
use serde_json::Value as Json;
use std::collections::BTreeMap;
use switch_check::{block_eq, cursor_eq, step_eq, unit_json};

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn n(v: &Json) -> u64 {
    common::int(v) as u64
}

fn bytes(v: &Json) -> Vec<u8> {
    chain_tx::hash::unhex(v.as_str().unwrap()).unwrap()
}

fn hex(b: &[u8]) -> String {
    chain_tx::hash::hex(b)
}

const N0: u32 = 20_769;

fn load(records: &Json) -> State {
    let mut s = State::new();
    for r in records.as_array().unwrap() {
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    s
}

/// The app tree's records, sorted, as the vectors list them.
fn records(s: &State) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> =
        s.entries().unwrap().into_iter().filter(|(k, _)| k[0] != 0x0C).map(|(k, v)| (hex(&k), hex(&v))).collect();
    out.sort();
    out
}

fn want_records(v: &Json) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["stateKey"].as_str().unwrap().to_lowercase(), r["valueBytes"].as_str().unwrap().to_lowercase()))
        .collect();
    out.sort();
    out
}

/// The switch's rule sets: `prev`, and the switch entry's over it
/// (3.6): rule version 2 with minTxRuleVersion 2, issuanceStartDay S and
/// currencyAsset $6529.
fn after(prev: &Rules, day: u32) -> Rules {
    Rules {
        version: 2,
        min_tx_rule_version: 2,
        issuance_start_day: day,
        currency_asset: chain_tx::ids::asset_6529(),
        ..prev.clone()
    }
}

/// The switch entry's rule set over `prev` from rule set `r` (3.6, 3.4 rule
/// 6): the rule version after `prev`'s, issuanceStartDay S and
/// currencyAsset $6529.
fn over(prev: &Rules, r: Rules, day: u32) -> Rules {
    Rules { version: prev.version + 1, issuance_start_day: day, currency_asset: chain_tx::ids::asset_6529(), ..r }
}

/// The switch's prices of rule set `r` (`SettleRules::switch_work`), which
/// the deletion and the step's price read.
fn switch_prices(r: &Rules) -> chain_econ::switch::work::Prices {
    chain_exec::Params::new(r.clone()).settle_rules().unwrap().switch_work()
}

fn fake_asset(s: &State) -> Asset {
    typed::get::<Asset, _>(s, &keys::asset(&chain_tx::ids::asset_fake6529())).unwrap()
}

#[test]
fn the_switch_with_no_counters() {
    // 3.6 with no PRINCIPAL or ADDRESS NumberCounter and an empty queue:
    // the cursor at day S - 1, and one unit ends the deletion.
    let v = vectors();
    let x = &v["3"]["switchNoCounters"];
    let day = n(&x["switchDay"]) as u32;
    let mut s = load(&x["initialRecords"]);
    let mut prev = Rules::with_later_ops([0; 32]);
    prev.issuance_start_day = N0;
    let next = after(&prev, day);
    let got = switch::step(&mut s, &prev, &next, day, 1).unwrap();
    step_eq(&got, &x["switchStep"], "switchNoCounters");
    let d = switch::deletion(
        &mut s,
        next.system_work_ru(),
        u64::from(next.system_chunk_items),
        &switch_prices(&next),
        false,
    )
    .unwrap()
    .unwrap();
    block_eq(&d, &x["deletion"], "switchNoCounters");
    assert_eq!(records(&s), want_records(&x["records"]), "the records after");
    assert_eq!(s.roots().0, b32(&x["appStateRoot"]));
    assert_eq!(
        switch::deletion(&mut s, 1, 1, &switch_prices(&next), false).unwrap(),
        None,
        "no deletion runs once it finished"
    );
}

#[test]
fn the_deletion_walk() {
    // 3.6's walk over every phase, across blocks that end inside phases
    // 1, 2 and 5 and one systemChunkItems stops; a $6529 pending credit
    // made at the switch lies in phase 5's range and is passed over.
    use chain_state::keys::HolderKind;
    let v = vectors();
    let x = &v["3"]["deletionWalk"];
    let day = n(&x["switchDay"]) as u32;
    let mut s = load(&x["initialRecords"]);
    assert_eq!(s.roots().0, b32(&x["initialAppStateRoot"]));
    let mut prev = Rules::with_later_ops([0; 32]);
    prev.issuance_start_day = N0;
    let next = after(&prev, day);
    let got = switch::step(&mut s, &prev, &next, day, 1).unwrap();
    step_eq(&got, &x["switchStep"], "deletionWalk");
    // A's $6529 credit to U3, made at the switch.
    let real = chain_tx::ids::asset_6529();
    let a = b32(&x["accounts"]["A"]);
    let e18 = 10u128.pow(18);
    chain_exec::money::credit(&mut s, HolderKind::Principal, &a, &real, 3 * e18).unwrap();
    let k = keys::asset(&real);
    let asset = typed::get::<Asset, _>(&s, &k).unwrap();
    typed::put(&mut s, &k, &Asset { issued: 3 * e18, ..asset }).unwrap();
    let u3: [u8; 20] = chain_tx::hash::keccak256(b"P61 switch address walk U3")[..20].try_into().unwrap();
    let params = chain_exec::Params::new(next.clone());
    let block = chain_exec::Block { height: 2, time_ms: u64::from(day) * 86_400_000 };
    let credited = chain_exec::money::credit_address(&mut s, &u3, 2 * e18, &a, &block, &params).unwrap();
    assert_eq!(credited, chain_exec::money::Credited::Pending(b32(&x["pending6529"])));
    chain_exec::money::debit(&mut s, HolderKind::Principal, &a, &real, 2 * e18).unwrap();
    for (i, b) in x["blocks"].as_array().unwrap().iter().enumerate() {
        let at = format!("block {i}: {}", b["step"].as_str().unwrap());
        let budget = if b["budget"].is_null() { next.system_work_ru() } else { n(&b["budget"]) };
        let d =
            switch::deletion(&mut s, budget, n(&b["systemChunkItems"]), &switch_prices(&next), false).unwrap().unwrap();
        block_eq(&d, b, &at);
        match switch::cursor(&s).unwrap() {
            Some(c) => cursor_eq(&c, &b["cursor"], &at),
            None => assert!(b["cursor"].is_null(), "{at}: the cursor"),
        }
    }
    assert_eq!(records(&s), want_records(&x["records"]), "the records after");
    assert_eq!(s.roots().0, b32(&x["appStateRoot"]));
    let fa = fake_asset(&s);
    assert_eq!(fa.issued, fa.burned, "every $fake6529 issued is burned");
}

#[test]
fn the_switch_of_rule_version_1() {
    // 3.6 on rule version 1's chain, v1Log's last state, under its rule
    // set: the step deletes the FeeShares and burns the pools; ten blocks
    // at the full budget walk phases 1, 2 and 4; every $fake6529 issued is
    // burned.
    let v = vectors();
    let x = &v["3"]["v1Switch"];
    let log = &v["5"]["v1Log"];
    // v1Log's schedule, the rule set in force at its head: entry 1 sets
    // systemChunkItems 2.
    let entries = log["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| chain_tx::schedule::Entry {
            rule_version: n(&e["ruleVersion"]) as u32,
            params: e["params"].as_array().unwrap().iter().map(|p| (n(&p["key"]) as u16, bytes(&p["value"]))).collect(),
            params_hash: b32(&e["paramsHash"]),
            activation_slot: n(&e["activationSlot"]),
            activation_time_ms: n(&e["activationTimeMs"]),
            program_ids_root: b32(&e["programIdsRoot"]),
        })
        .collect();
    let nid = b32(&log["anchor"]["header"]["networkId"]);
    let sched = chain_tx::schedule::Schedule::new(entries, nid);
    let prev = sched.rules_at(u64::MAX / 2).unwrap().clone();
    assert_eq!(prev.system_chunk_items, 2);
    let day = n(&x["switchDay"]) as u32;
    let mut s = load(&x["recordsBefore"]);
    assert_eq!(fake_asset(&s).issued, common::int(&x["issuedBefore"]));
    let next = after(&prev, day);
    let height = log["blocks"].as_array().map_or(0, |b| b.len() as u64) + 1;
    let got = switch::step(&mut s, &prev, &next, day, height).unwrap();
    step_eq(&got, &x["switchStep"], "v1Switch");
    let mut phases = std::collections::BTreeSet::new();
    for (i, b) in x["deletionBlocks"].as_array().unwrap().iter().enumerate() {
        let d = switch::deletion(
            &mut s,
            next.system_work_ru(),
            u64::from(next.system_chunk_items),
            &switch_prices(&next),
            false,
        )
        .unwrap()
        .unwrap();
        block_eq(&d, b, &format!("v1Switch block {i}"));
        for u in &d.units {
            phases.insert(unit_json(u)["phase"].as_str().unwrap().to_string());
        }
    }
    assert!(switch::cursor(&s).unwrap().is_none(), "the deletion finished");
    let want: std::collections::BTreeSet<String> =
        x["phasesWalked"].as_array().unwrap().iter().map(|p| p.as_str().unwrap().to_string()).collect();
    assert_eq!(phases, want);
    let a = fake_asset(&s);
    let w = &x["assetAfter"];
    assert_eq!((a.issued, a.burned), (common::int(&w["issued"]), common::int(&w["burned"])));
    assert_eq!(records(&s), want_records(&x["recordsAfter"]), "the records after");
    assert_eq!(s.roots().0, b32(&x["appStateRootAfter"]));
}

#[test]
fn step_9_across_the_switch() {
    // 3.6 at step 9 (switchStep9): 6.6's fee-log tree switches to $6529
    // at the start of the next day, its switch step and then its whole
    // deletion, and seven transactions signed at rule version 2 are judged
    // at step 9 around it: a claim of two $fake6529 credits before the
    // deletion and after it (0x2903, the items holding no $6529); P's
    // $6529 transfer with no $6529 (0x0305); S's session key, its FEE
    // budget in $fake6529 (0x0305, header field 5); the transfer once P
    // holds $6529 (admitted); and a PROPOSAL_EXECUTE and a PROPOSAL_APPROVE
    // of a proposal made at rule version 1, which step 9 admits and the
    // handler refuses (0x2208).
    use chain_exec::fees::{BlockFees, FeeStep};
    use chain_exec::tx::{self, TxOutcome};
    use chain_exec::{Env, Fail, Params};
    use chain_state::keys::HolderKind;
    let v = vectors();
    let x = &v["3"]["switchStep9"];
    let six = &v["6"];
    let network = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let day = n(&x["switchDay"]) as u32;
    let mut s = load(&x["initialRecords"]);
    assert_eq!(s.roots().0, b32(&x["initialAppStateRoot"]));
    let prev = Rules::with_later_ops(network);
    let next = after(&prev, day);
    let r = &x["rulesAfter"];
    assert_eq!(
        (u64::from(next.min_tx_rule_version), u64::from(next.issuance_start_day), next.currency_asset),
        (n(&r["minTxRuleVersion"]), n(&r["issuanceStartDay"]), b32(&r["currencyAsset"]))
    );
    let height = n(&six["feeLog"]["height"]);
    let got = switch::step(&mut s, &prev, &next, day, height).unwrap();
    step_eq(&got, &x["switchStep"], "switchStep9");
    let params = Params { activation_day: N0, ..Params::new(next.clone()) };
    let fee_rules = chain_econ::fees::FeeRules::v1();
    let floors: Vec<(u8, u128)> = next.fee_resources.iter().map(|(id, r)| (*id, r.min_base_fee)).collect();
    let pb = &six["proposerBucket"];
    let fees = BlockFees {
        fee_rules: &fee_rules,
        base_fees: floors,
        ru_so_far: 0,
        proposer: (b32(&pb["account"]), b32(&pb["keyId"])),
    };
    let tau = u64::from(day) * 86_400_000 + 3_600_000 + 60_000;
    let block = chain_exec::Block { height: height + 1, time_ms: tau };
    let held = chain_exec::tdh::HeldLists::new();
    let judge = |s: &State, c: &Json| {
        let name = c["name"].as_str().unwrap();
        let raw = bytes(&c["signedTx"]);
        let (code, detail, handler) = match tx::admit_signed_at(s, &raw, &next, &block, &chain_tx::sig::Native) {
            Err(Fail::Rule(r)) => (r.code, r.detail, None),
            Err(Fail::Stop(e)) => panic!("{name}: {e:?}"),
            Ok((a, signers)) => {
                assert_eq!(a.tx_id, b32(&c["txId"]), "{name}");
                let env = Env { block, params: &params, tdh: &held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
                let step = FeeStep::new(&fees, signers.fee_allowance, &next);
                match tx::execute_charged(s, &env, &a, &signers.cosigners, &step).unwrap() {
                    TxOutcome::Inadmissible(r) => (r.code, r.detail, None),
                    TxOutcome::Executed(e) => (0, 0, Some(e.code)),
                }
            }
        };
        let want = u16::from_str_radix(c["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        assert_eq!((code, u64::from(detail)), (want, n(&c["detail"])), "{name}");
        if let Some(h) = c.get("handler") {
            let h = u16::from_str_radix(h.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            assert_eq!(handler, Some(h), "{name}: the handler");
        }
    };
    let cases = x["cases"].as_array().unwrap();
    judge(&s, &cases[0]);
    let blocks = x["deletion"].as_array().unwrap();
    for (i, b) in blocks.iter().enumerate() {
        let d = switch::deletion(
            &mut s,
            next.system_work_ru(),
            u64::from(next.system_chunk_items),
            &switch_prices(&next),
            false,
        )
        .unwrap()
        .unwrap();
        block_eq(&d, b, &format!("switchStep9's deletion {i}"));
    }
    assert!(switch::cursor(&s).unwrap().is_none());
    assert_eq!(s.roots().0, b32(&x["appStateRootAfterDeletion"]));
    judge(&s, &cases[1]);
    judge(&s, &cases[2]);
    // A stand-in for P's first released award, and X's.
    let real = chain_tx::ids::asset_6529();
    let e18 = 10u128.pow(18);
    let p = chain_tx::hash::keccak256(b"P61 fee principal P");
    let xp = chain_tx::hash::keccak256(b"P61 fee principal X");
    for pid in [p, xp] {
        chain_exec::money::credit(&mut s, HolderKind::Principal, &pid, &real, 2 * e18).unwrap();
    }
    let k = keys::asset(&real);
    let a = typed::get::<Asset, _>(&s, &k).unwrap();
    typed::put(&mut s, &k, &Asset { issued: 4 * e18, ..a }).unwrap();
    for c in &cases[3..] {
        judge(&s, c);
    }
}

#[test]
fn switch_admission_refuses_another_asset_before_any_handler() {
    // 3.6's switchAdmission through chain-exec's admission (tx::admit_signed_at)
    // under the switch's rule sets, rule set L's entry 0 and the switch
    // entry, before it and from it. The refusals, a transfer or FEE budget
    // in an asset other than currencyAsset (0x010D) and a rule version not
    // in force (0x0108), come with their details before any state is read,
    // so the transfer handler's own asset check guards an invariant no
    // admitted transaction reaches. The admitted ones pass those steps;
    // chain-tx replays them whole (crates/chain-tx/tests/spec_switch.rs).
    use chain_exec::{tx, Fail};
    let v = vectors();
    let entry = |e: &Json| chain_tx::schedule::Entry {
        rule_version: n(&e["ruleVersion"]) as u32,
        params: e["params"].as_array().unwrap().iter().map(|p| (n(&p["key"]) as u16, bytes(&p["value"]))).collect(),
        params_hash: b32(&e["paramsHash"]),
        activation_slot: n(&e["activationSlot"]),
        activation_time_ms: n(&e["activationTimeMs"]),
        program_ids_root: b32(&e["programIdsRoot"]),
    };
    let l0 = v["3"]["invalidSchedules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"].as_str().unwrap().starts_with("[L] "))
        .map(|c| entry(&c["entries"][0]))
        .unwrap();
    let nid = chain_tx::ids::NETWORK_ID_VALIDATOR_2;
    let sched = chain_tx::schedule::Schedule::new_l(vec![l0, entry(&v["3"]["switchEntry"]["entry"])], nid);
    assert_eq!(sched.check(), Vec::<String>::new());
    let (before, after) = (sched.rules(0).unwrap().clone(), sched.rules(1).unwrap().clone());
    let code = |c: &Json| u16::from_str_radix(c.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let cases = v["3"]["switchAdmission"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let mut refused = 0;
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let rules = if c["ruleSet"] == "before" { &before } else { &after };
        let block = chain_exec::Block { height: 1, time_ms: n(&c["tauMs"]) };
        let got =
            match tx::admit_signed_at(&State::new(), &bytes(&c["signedTx"]), rules, &block, &chain_tx::sig::Native) {
                Ok(_) => (0, 0),
                Err(Fail::Rule(r)) => (r.code, u64::from(r.detail)),
                Err(Fail::Stop(e)) => panic!("{name}: {e:?}"),
            };
        match code(&c["expect"]) {
            0 => assert!(![0x010D, 0x0108].contains(&got.0), "{name}: past step 6, got {got:?}"),
            want => {
                assert_eq!(got, (want, n(&c["detail"])), "{name}");
                refused += 1;
            }
        }
    }
    assert_eq!(refused, 5);
}

#[test]
fn the_switch_step_deletes_an_all_zero_newest_share() {
    // 3.6 step 1 over 7.3's walk: a share of amount 0 and totalWeight 0
    // has no record and reads as zero (4.1, vector zeroWeightLog), and
    // FeeShares can name it the newest, as after a block with no fees at a
    // slot whose W_s is 0. The step reads it as zero, deletes its key,
    // lists it and charges it as any share, as switch.py's switch_step.
    use chain_exec::typed::{FeeShare, FeeShares};
    let v = vectors();
    let x = &v["3"]["switchNoCounters"];
    let day = n(&x["switchDay"]) as u32;
    let mut s = load(&x["initialRecords"]);
    typed::put(&mut s, &keys::fee_share(5), &FeeShare { amount: 0, total_weight: 100, paid: 0, next_slot: 6 }).unwrap();
    typed::put(&mut s, &keys::fee_shares(), &FeeShares { oldest_slot: 5, newest_slot: 6, unassigned: 0 }).unwrap();
    assert!(!chain_state::records::exists(&s, &keys::fee_share(6)).unwrap(), "slot 6's share is all zero");
    let mut prev = Rules::with_later_ops([0; 32]);
    prev.issuance_start_day = N0;
    let next = after(&prev, day);
    let got = switch::step(&mut s, &prev, &next, day, 1).unwrap();
    assert_eq!(got.shares_deleted, vec![5, 6]);
    assert_eq!(got.work, chain_econ::switch::step_work_at(2, &switch_prices(&next)));
    for k in [keys::fee_share(5), keys::fee_share(6), keys::fee_shares()] {
        assert!(!chain_state::records::exists(&s, &k).unwrap());
    }
}

#[test]
fn only_3_6s_currency_change_is_a_switch() {
    // 3.4 rule 6: the one currency change is $fake6529 to $6529 at the
    // next rule version. Any other stops the block: the step is 3.6's.
    let (fake, real) = (chain_tx::ids::asset_fake6529(), chain_tx::ids::asset_6529());
    let prev = Rules::with_later_ops([0; 32]);
    assert_eq!((prev.version, prev.currency_asset), (1, fake));
    let next = after(&prev, N0 + 3);
    assert_eq!(switch::changes_currency(&prev, &next), Ok(true));
    assert_eq!(switch::changes_currency(&prev, &prev), Ok(false));
    assert_eq!(switch::changes_currency(&next, &Rules { version: 3, ..next.clone() }), Ok(false));
    let why =
        Err(chain_exec::ExecError::Invariant("a currency change other than 3.6's switch, which 3.4 rule 6 refuses"));
    assert_eq!(switch::changes_currency(&next, &Rules { version: 3, currency_asset: fake, ..next.clone() }), why);
    assert_eq!(switch::changes_currency(&prev, &Rules { currency_asset: [7; 32], ..next.clone() }), why);
    assert_eq!(switch::changes_currency(&prev, &Rules { version: 3, ..next.clone() }), why);
    assert_eq!(
        switch::changes_currency(
            &Rules { currency_asset: real, ..prev.clone() },
            &Rules { currency_asset: fake, ..next }
        ),
        why
    );
}

#[test]
fn a_switch_that_changes_vest_rule_stops_the_block() {
    // 3.4 rule 6 (switch.py's switch_step asserts
    // it): the switch keeps vestRule, so the step, reading the rule set
    // before it, and the deletion's units, reading the one in force, take
    // 7.4's rule alike. Schedule::check refuses any other switch
    // (spec_schedule's a_switch_keeps_vest_rule); one met here is a broken
    // invariant, and the block writes nothing. Kept, the step runs.
    let v = vectors();
    let x = &v["3"]["switchNoCounters"];
    let day = n(&x["switchDay"]) as u32;
    let mut prev = Rules::with_later_ops([0; 32]);
    prev.issuance_start_day = N0;
    let why = Err(chain_exec::ExecError::Invariant("a switch that changes vestRule"));
    for (from, to) in [(1, 2), (2, 1)] {
        let mut s = load(&x["initialRecords"]);
        let before = s.roots().0;
        let p = Rules { vest_rule: from, ..prev.clone() };
        let next = Rules { vest_rule: to, ..after(&p, day) };
        assert_eq!(switch::step(&mut s, &p, &next, day, 1).map(|_| ()), why, "vestRule {from} to {to}");
        assert_eq!(s.roots().0, before, "vestRule {from} to {to}: nothing written");
    }
    let mut s = load(&x["initialRecords"]);
    let next = after(&prev, day);
    assert_eq!((prev.vest_rule, next.vest_rule), (1, 1));
    assert!(switch::step(&mut s, &prev, &next, day, 1).is_ok(), "vestRule kept");
}

#[test]
fn a_bucket_unit_deletes_its_vest_entries_only_under_vestrule_2() {
    // 3.6 and 7.4 (D181): under vestRule 2 in the rule set in force each
    // bucket's unit deletes its VestEntries with its balance; under
    // vestRule 1 a bucket has none, and the unit neither reads nor writes
    // them, as switch.py's bucket unit reads
    // `SE.linear(rules)`. A record planted under vestRule 1 is left as it
    // is; the same under vestRule 2 goes. deletionWalk's records, whose
    // phase 2 visits buckets.
    use chain_econ::switch::Action;
    let v = vectors();
    let x = &v["3"]["deletionWalk"];
    let day = n(&x["switchDay"]) as u32;
    let mut s = load(&x["initialRecords"]);
    let mut prev = Rules::with_later_ops([0; 32]);
    prev.issuance_start_day = N0;
    let next = after(&prev, day);
    switch::step(&mut s, &prev, &next, day, 1).unwrap();
    // The whole deletion, and the buckets its units visited.
    let run = |t: &mut State, prices: &chain_econ::switch::work::Prices, linear: bool| {
        let mut buckets = Vec::new();
        while switch::under_way(&*t).unwrap() {
            let d = switch::deletion(t, 1_000_000_000, 1_000, prices, linear).unwrap().expect("a deletion runs");
            buckets.extend(d.units.iter().filter_map(|u| match u.action {
                Action::Bucket { account, key, .. } => Some((account, key)),
                _ => None,
            }));
        }
        buckets
    };
    let v1 = switch_prices(&next);
    let first = run(&mut s.copy_full(), &v1, false)[0];
    let k = keys::vest_entries(&first.0, &first.1);
    let held = typed::VestEntries { entries: vec![chain_econ::linear::VestEntry { day: day - 1, part: 1, left: 5 }] };
    for (linear, prices, kept) in [(false, v1, true), (true, v1.with_vest_entries(), false)] {
        let mut t = s.copy_full();
        typed::put(&mut t, &k, &held).unwrap();
        assert_eq!(run(&mut t, &prices, linear)[0], first);
        assert_eq!(chain_state::records::exists(&t, &k).unwrap(), kept, "vestRule 2: {linear}");
    }
}

#[test]
fn a_stored_cursor_no_step_writes_stops_the_deletion() {
    // 3.6: chain-econ's `Cursor::check` refuses a stored CurrencySwitch no
    // step or block writes; the deletion stops the block on it, with
    // nothing written. Phase 6, which has no position; phase 7 with no
    // SwitchJobs (from rule version 18), whose `jobsTo` is then 0; and
    // `next` past its phase's range.
    let v = vectors();
    let x = &v["3"]["switchNoCounters"];
    let day = n(&x["switchDay"]) as u32;
    let mut s = load(&x["initialRecords"]);
    let mut prev = Rules::with_later_ops([0; 32]);
    prev.issuance_start_day = N0;
    let next = after(&prev, day);
    let got = switch::step(&mut s, &prev, &next, day, 1).unwrap();
    let why = Err(chain_exec::ExecError::Invariant("a CurrencySwitch cursor no switch step or deletion writes"));
    let bad = [
        chain_econ::switch::Cursor { phase: 6, ..got.cursor },
        chain_econ::switch::Cursor { phase: 7, next: 0, ..got.cursor },
        chain_econ::switch::Cursor { next: u64::from(day) + 5, ..got.cursor },
    ];
    for c in bad {
        let mut t = s.copy_full();
        typed::put(&mut t, &keys::currency_switch(), &chain_exec::typed::CurrencySwitch::from(c)).unwrap();
        let before = t.roots();
        let mut o = chain_state::Overlay::new(&t);
        assert_eq!(
            switch::deletion(
                &mut o,
                next.system_work_ru(),
                u64::from(next.system_chunk_items),
                &switch_prices(&next),
                false
            ),
            why,
            "{c:?}"
        );
        assert_eq!(t.roots(), before);
    }
    // The cursor the step wrote runs.
    assert!(switch::deletion(
        &mut s,
        next.system_work_ru(),
        u64::from(next.system_chunk_items),
        &switch_prices(&next),
        false
    )
    .unwrap()
    .is_some());
}

#[test]
fn the_retired_jobs_go_in_phases_5_and_7() {
    // P61 1.31, "At the switch to $6529", and 3.6's phase 7, JOBS
    // (the draft rules, lines 15896-15924 and 40108-40117):
    // a job holding $fake6529 loses its escrow, burned, and its
    // DeliveryJob, in phase 5 where a DELIVERY_JOB_END item names it and
    // in phase 7 where its entry's EntryJobs lists it below `jobsTo`. A
    // job of another asset stays, as does one past `jobsTo` that no item
    // names; EntryJobs and the items stay; a job phase 5 took is not
    // burned again in phase 7.
    // SwitchJobs goes when phase 7 ends, with CurrencySwitch. No rule set
    // of the table registers the outbox before the switch yet, so the step
    // writes no SwitchJobs here; this one, jobsTo 3, stands for it
    // (`the_switch_step_writes_switch_jobs` runs the step's write). The
    // units run at rule version 18's table, whose figures the work table
    // gives (the draft rules): this rule set is rule set L's,
    // and those two rows give no [L] figure. Each job a unit names is
    // priced by presence (the draft rules, line 15837, 40171 and 40177-40179):
    // 7,400 when it exists, 2,400 when it is gone, gone too when a unit
    // before it in the block took it.
    use chain_econ::switch::work::Prices;
    use chain_econ::switch::{Action, JobItem};
    use chain_exec::{jobs, money};
    use chain_state::keys::HolderKind;
    use chain_state::{queue, records};
    let v = vectors();
    let x = &v["3"]["switchNoCounters"];
    let day = n(&x["switchDay"]) as u32;
    let mut s = load(&x["initialRecords"]);
    let (fake, real) = (chain_tx::ids::asset_fake6529(), chain_tx::ids::asset_6529());
    let [a, b, c, d, e, f] = [[0xA1; 32], [0xB2; 32], [0xC3; 32], [0xD4; 32], [0xE5; 32], [0xF6; 32]];
    // d's and e's CLAIM_END items, due the day after the switch, and index
    // 4's JOBS item, at or past jobsTo, due 25 hours after its entry's
    // expiry at the switch's day: the same bucket, seq 2.
    let now = u64::from(day) * queue::BUCKET_MS;
    for id in [d, e] {
        queue::add(&mut s, queue::EXPIRY, now, jobs::claim_end_item(&id, now + queue::BUCKET_MS)).unwrap();
    }
    queue::add(&mut s, queue::EXPIRY, now, jobs::jobs_item(4, u64::from(day) * 86_400)).unwrap();
    let mut prev = Rules::with_later_ops([0; 32]);
    prev.issuance_start_day = N0;
    let next = after(&prev, day);
    switch::step(&mut s, &prev, &next, day, 1).unwrap();
    assert!(!records::exists(&s, &keys::switch_jobs()).unwrap(), "no outbox before the switch");
    assert_eq!(switch::cursor(&s).unwrap().map(|c| c.jobs_to), Some(0));
    let base = s.copy_full();
    typed::put(&mut s, &keys::switch_jobs(), &typed::SwitchJobs { jobs_to: 3 }).unwrap();
    assert_eq!(switch::cursor(&s).unwrap().map(|c| c.jobs_to), Some(3), "jobsTo, SwitchJobs'");
    for (index, ids) in [(0, vec![a, b]), (2, vec![d]), (3, vec![c, e]), (4, vec![f])] {
        typed::put(&mut s, &keys::entry_jobs(index), &typed::EntryJobs { jobs: ids }).unwrap();
    }
    // Each job with the index whose EntryJobs lists it, its asset and its
    // escrow.
    let held =
        [(a, 0, fake, 40), (b, 0, real, 25), (c, 3, fake, 13), (d, 2, fake, 70), (e, 3, fake, 110), (f, 4, fake, 55)];
    for (id, index, asset, x) in held {
        let j = typed::DeliveryJob { index, asset, max_amount: x, status: 1, ..typed::DeliveryJob::default() };
        typed::put(&mut s, &keys::delivery_job(&id), &j).unwrap();
        money::credit(&mut s, HolderKind::Escrow, &id, &asset, x).unwrap();
    }
    assert_eq!(switch_prices(&next), Prices::L, "rule set L's table");
    // The whole deletion at rule version 18's table: what it burned, phase
    // 5's job items and phase 7's units with their work, and its blocks.
    let run = |t: &mut State| {
        let (mut burned, mut items, mut indexes, mut blocks) = (0u128, Vec::new(), Vec::new(), 0);
        while switch::under_way(&*t).unwrap() {
            let got = switch::deletion(t, 1_000_000_000, 1_000, &Prices::V1, false).unwrap().unwrap();
            burned += got.burned;
            blocks += 1;
            for u in &got.units {
                match u.action {
                    Action::DeliveryJobEnd { item, .. } => items.push((item, u.work)),
                    Action::Jobs { index } => indexes.push((index, u.work)),
                    _ => {}
                }
            }
        }
        (burned, items, indexes, blocks)
    };
    let claim = |job| JobItem::ClaimEnd { job };
    let jobs4 = JobItem::Jobs { index: 4 };
    // With no SwitchJobs and no job: the items alone, each QueueItem 3,700,
    // d's opening its bucket, 3,700 more, and each job or EntryJobs read
    // absent, 2,400.
    let (none, items, indexes, _) = run(&mut base.copy_full());
    let want = [(claim(d), 3_700 + 3_700 + 2_400), (claim(e), 3_700 + 2_400), (jobs4, 3_700 + 2_400)];
    assert_eq!(items, want, "the items with no SwitchJobs");
    assert!(indexes.is_empty(), "no phase 7 with no SwitchJobs");
    let (burned, items, indexes, blocks) = run(&mut s);
    assert_eq!(blocks, 1, "one block: each unit finds what the units before it took");
    // Phase 5: d's and e's jobs there, 7,400 each; index 4's JOBS item,
    // its QueueItem, EntryJobs and f.
    let want = [(claim(d), 3_700 + 3_700 + 7_400), (claim(e), 3_700 + 7_400), (jobs4, 3_700 + 3_700 + 7_400)];
    assert_eq!(items, want);
    // Phase 7: index 0 with SwitchJobs' read and two jobs, 1 absent, 2
    // listing d, which phase 5 took: 3,700 for SwitchJobs, 3,700 or 2,400
    // absent for EntryJobs, 7,400 a job there, 2,400 a job gone.
    assert_eq!(indexes, [(0, 3_700 + 3_700 + 2 * 7_400), (1, 2_400), (2, 3_700 + 2_400)]);
    assert_eq!(burned - none, 40 + 70 + 110 + 55, "a, d, e and f, each once");
    for (id, _, asset, x) in held {
        let kept = id == b || id == c;
        assert_eq!(records::exists(&s, &keys::delivery_job(&id)).unwrap(), kept, "{id:?}");
        let left = money::balance(&s, HolderKind::Escrow, &id, &asset).unwrap();
        assert_eq!(left, if kept { x } else { 0 }, "{id:?}'s escrow");
    }
    for index in [0, 2, 3, 4] {
        assert!(records::exists(&s, &keys::entry_jobs(index)).unwrap(), "EntryJobs {index}");
    }
    for seq in [0, 1, 2] {
        assert!(records::exists(&s, &keys::queue_item(queue::EXPIRY, u64::from(day) + 1, seq)).unwrap());
    }
    assert!(!records::exists(&s, &keys::switch_jobs()).unwrap(), "SwitchJobs goes with phase 7");
    assert!(!records::exists(&s, &keys::currency_switch()).unwrap());
}

#[test]
fn the_switch_step_writes_switch_jobs() {
    // 3.6 step 6 from rule version 18 (P61 1.31, "At the switch to $6529";
    // the draft rules): where the rule set
    // before the switch registers the outbox (outboxValueRegister), the
    // step reads OutboxState, one read more at the SwitchJobs row of the
    // new rule set's switch table, 3,700, and writes SwitchJobs with its
    // `count` as `jobsTo`, phase 7's bound, which the cursor takes;
    // SwitchJobs goes when phase 7 ends. A count of 0 makes an all-zero
    // record, so none (4.1), and no phase 7, while the step still reads
    // OutboxState.
    // Where only the rule set after it registers the outbox, the step
    // neither reads nor writes it. No row of the table registers the outbox
    // yet, so the rule sets are the outbox's test preview over the decision
    // export's (`Rules::outbox_preview`).
    use chain_econ::switch::Action;
    use chain_state::records;
    use chain_tx::params::OUTBOX_VALUE_REGISTER;
    let v = vectors();
    let x = &v["3"]["switchNoCounters"];
    let day = n(&x["switchDay"]) as u32;
    // The step over the vector's records with OutboxState's count `count`:
    // the state after it, its work less the step's own at the new rule
    // set's prices, and the cursor's jobsTo.
    let step = |prev: &Rules, next: &Rules, count: u64| {
        let mut s = load(&x["initialRecords"]);
        typed::put(&mut s, &keys::outbox_state(), &typed::OutboxState { count }).unwrap();
        let got = switch::step(&mut s, prev, next, day, 1).unwrap();
        let prices = chain_exec::Params::new(next.clone()).switch_work(prev.is_linear()).unwrap();
        let read = got.work - chain_econ::switch::step_work_at(got.shares_deleted.len() as u64, &prices);
        (s, read, got.cursor.jobs_to)
    };
    // The deletion to its end at the rule set in force: phase 7's indexes.
    let delete = |s: &mut State, next: &Rules| {
        let linear = next.is_linear();
        let prices = chain_exec::Params::new(next.clone()).switch_work(linear).unwrap();
        let mut indexes = Vec::new();
        while switch::under_way(&*s).unwrap() {
            let d = switch::deletion(s, 1_000_000_000, 1_000, &prices, linear).unwrap().unwrap();
            indexes.extend(d.units.iter().filter_map(|u| match u.action {
                Action::Jobs { index } => Some(index),
                _ => None,
            }));
        }
        indexes
    };
    let net = [0; 32];
    let prev = Rules { issuance_start_day: N0, ..Rules::outbox_preview(net) };
    let next = over(&prev, prev.clone(), day);
    assert!(prev.holds_key(OUTBOX_VALUE_REGISTER) && next.holds_key(OUTBOX_VALUE_REGISTER));
    assert_eq!(prev.currency_asset, chain_tx::ids::asset_fake6529());
    assert!(switch::changes_currency(&prev, &next).unwrap(), "3.6's switch");
    // OutboxState's count 3: SwitchJobs' jobsTo 3, in the cursor too, and
    // phase 7 over indexes 0 to 2.
    let (mut s, read, jobs_to) = step(&prev, &next, 3);
    assert!(records::exists(&s, &keys::switch_jobs()).unwrap(), "SwitchJobs written");
    assert_eq!(typed::get::<typed::SwitchJobs, _>(&s, &keys::switch_jobs()).unwrap().jobs_to, 3);
    assert_eq!((read, jobs_to), (3_700, 3), "OutboxState's read, and jobsTo in the cursor");
    assert_eq!(switch::cursor(&s).unwrap().map(|c| c.jobs_to), Some(3));
    assert_eq!(delete(&mut s, &next), [0, 1, 2], "phase 7 walks the indexes below jobsTo");
    assert!(!records::exists(&s, &keys::switch_jobs()).unwrap(), "SwitchJobs goes with phase 7");
    assert!(!records::exists(&s, &keys::currency_switch()).unwrap());
    // Count 0: OutboxState still read, and no SwitchJobs, no phase 7.
    let (mut s, read, jobs_to) = step(&prev, &next, 0);
    assert!(!records::exists(&s, &keys::switch_jobs()).unwrap(), "an all-zero SwitchJobs is no record");
    assert_eq!((read, jobs_to), (3_700, 0));
    assert!(delete(&mut s, &next).is_empty(), "no phase 7");
    // The read is priced at the SwitchJobs row of the rule set after the
    // switch, not the one before: here the one before is the outbox's
    // preview at rule set L's prices, 500 at that row, a rule set no row
    // of the table makes (rule set L registers no outbox), so that the two
    // tables differ; the one after keeps the preview's own, 3,700.
    let at_l = Rules { price_table: chain_tx::rules::PriceTable::L, ..prev.clone() };
    let l_prices = chain_exec::Params::new(at_l.clone()).switch_work(at_l.is_linear()).unwrap();
    assert_eq!(l_prices.switch_jobs(), 500, "rule set L's SwitchJobs row");
    let mut s = load(&x["initialRecords"]);
    typed::put(&mut s, &keys::outbox_state(), &typed::OutboxState { count: 3 }).unwrap();
    let got = switch::step(&mut s, &at_l, &next, day, 1).unwrap();
    let at_next = chain_exec::Params::new(next.clone()).switch_work(at_l.is_linear()).unwrap();
    let own = chain_econ::switch::step_work_at(got.shares_deleted.len() as u64, &at_next);
    assert_eq!(got.work, own + 3_700, "the step and its read at the new rule set's table");
    assert_eq!(got.cursor.jobs_to, 3, "jobsTo in the cursor");
    // The outbox registered by the rule set after the switch alone: the
    // gate is the rule set before.
    let before = Rules { issuance_start_day: N0, ..Rules::export_preview(net) };
    let opens = over(&before, Rules::outbox_preview(net), day);
    assert!(!before.holds_key(OUTBOX_VALUE_REGISTER) && opens.holds_key(OUTBOX_VALUE_REGISTER));
    let (s, read, jobs_to) = step(&before, &opens, 3);
    assert!(!records::exists(&s, &keys::switch_jobs()).unwrap(), "no outbox before the switch");
    assert_eq!((read, jobs_to), (0, 0), "no OutboxState read");
}

/// vectors-bridge.json's `exportSwitchJobs` (chain-tx's
/// `vectors/spec/vectors-bridge.json`, the release's bytes).
fn switch_jobs_vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-bridge.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap();
    all["exportSwitchJobs"].clone()
}

/// The jobs' records in `s` as delivery.py's `job_records` lists them,
/// each by its key: each DeliveryJob, each escrow's Balance, each
/// EntryJobs and SwitchJobs.
fn job_records(s: &State) -> BTreeMap<String, String> {
    use chain_state::keys::{family as fam, HolderKind};
    let held = |k: &[u8]| match keys::family_of(k) {
        Some(fam::BALANCE) => k.get(2) == Some(&(HolderKind::Escrow as u8)),
        Some(f) => [fam::DELIVERY_JOB, fam::ENTRY_JOBS, fam::SWITCH_JOBS].contains(&f),
        None => false,
    };
    s.entries().unwrap().into_iter().filter(|(k, _)| held(k)).map(|(k, v)| (hex(&k), hex(&v))).collect()
}

/// The root of an app tree that holds `s`'s jobs' records alone, as the
/// vectors give it.
fn jobs_root(s: &State) -> B32 {
    let mut t = State::new();
    for (k, v) in job_records(s) {
        t.set(&chain_tx::hash::unhex(&k).unwrap(), chain_tx::hash::unhex(&v).unwrap()).unwrap();
    }
    t.roots().0
}

/// A JSON array of strings.
fn strs(v: &Json) -> Vec<&str> {
    v.as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect()
}

/// A row's changes to the jobs' records `rec`: each key it deletes, there
/// before, and each value it writes.
fn apply_row(rec: &mut BTreeMap<String, String>, row: &Json) {
    for k in strs(&row["deleted"]) {
        assert!(rec.remove(k).is_some(), "{k} deleted, and not there");
    }
    for (k, v) in row["written"].as_object().unwrap() {
        rec.insert(k.clone(), v.as_str().unwrap().to_owned());
    }
}

/// The one job a row's `deleted` keys or `written` records name by its
/// DeliveryJob key, 0x0B02 and the id.
fn row_job(row: &Json, field: &str) -> B32 {
    let listed: Vec<&str> = match &row[field] {
        Json::Array(_) => strs(&row[field]),
        Json::Object(o) => o.keys().map(String::as_str).collect(),
        other => panic!("{field}: {other}"),
    };
    let ids: Vec<B32> = listed.iter().filter_map(|k| unhex32(k.strip_prefix("0x0b02")?)).collect();
    assert_eq!(ids.len(), 1, "{field}: one DeliveryJob");
    ids[0]
}

/// The jobs a unit names, in its order, as the state before it lists
/// them: a CLAIM_END item's one, or the EntryJobs of a JOBS item's entry
/// or of a phase 7 index.
fn named(s: &State, a: &chain_econ::switch::Action) -> Vec<B32> {
    use chain_econ::switch::{Action, JobItem};
    match *a {
        Action::DeliveryJobEnd { item: JobItem::ClaimEnd { job }, .. } => vec![job],
        Action::DeliveryJobEnd { item: JobItem::Jobs { index }, .. } | Action::Jobs { index } => {
            chain_exec::jobs::entry_jobs(s, index).unwrap().unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

/// A job's fate in a unit, from the state before it and the state after
/// it: gone already, deleted, or kept.
fn fate(before: &State, after: &State, id: &B32) -> &'static str {
    let there = |s: &State| chain_exec::jobs::job(s, id).unwrap().is_some();
    match (there(before), there(after)) {
        (false, _) => "gone",
        (true, false) => "deleted",
        (true, true) => "kept",
    }
}

/// One group of `exportSwitchJobs` through chain-exec's deletion at rule
/// version 18's table, `chunk` units a block. Its jobs' records, their
/// root checked, and beside them $fake6529's Asset, which the burns go to,
/// the group's DELIVERY_JOB_END items `items` at its rows' places, and
/// CurrencySwitch at the first of them, or at phase 7 with none. Each job
/// unit's RU against its row, and with one unit a block the jobs it names;
/// after each block its burn, the jobs' records and their root. A row with
/// no RU, the transactions between two units, is written as it stands.
fn switch_jobs_walk(g: &Json, items: &[chain_econ::switch::JobItem], chunk: u64, at: &str) {
    use chain_econ::switch::{work::Prices, Action, Cursor, JobItem, PHASE_JOBS, PHASE_PENDING};
    use chain_exec::jobs;
    use chain_state::queue;
    let fake = chain_tx::ids::asset_fake6529();
    let mut s = State::new();
    for (k, v) in g["records"].as_object().unwrap() {
        s.set(&chain_tx::hash::unhex(k).unwrap(), bytes(v)).unwrap();
    }
    assert_eq!(s.roots().0, b32(&g["root"]), "{at}: the jobs' root before the walk");
    let mut want = job_records(&s);
    let rows = g["units"].as_array().unwrap();
    let places: Vec<&Json> = rows.iter().filter(|r| r.get("bucket").is_some()).collect();
    assert_eq!(places.len(), items.len(), "{at}: an item for each phase 5 row");
    for (r, j) in places.iter().zip(items) {
        let (bucket, seq) = (n(&r["bucket"]), n(&r["seq"]));
        let due = bucket * queue::BUCKET_MS;
        let it = match *j {
            JobItem::Jobs { index } => queue::Item { due_time: due, ..jobs::jobs_item(index, 0) },
            JobItem::ClaimEnd { job } => jobs::claim_end_item(&job, due),
        };
        assert_eq!(queue::add(&mut s, queue::EXPIRY, 0, it).unwrap(), (bucket, seq), "{at}: an item's place");
    }
    let c = match (places.first(), places.last()) {
        (Some(a), Some(b)) => {
            let (from, to) = (n(&a["bucket"]), n(&b["bucket"]));
            Cursor { phase: PHASE_PENDING, next: from, queue_from: from, queue_to: to, ..Cursor::default() }
        }
        _ => Cursor { phase: PHASE_JOBS, ..Cursor::default() },
    };
    let c = Cursor { retired: fake, ..c };
    typed::put(&mut s, &keys::currency_switch(), &typed::CurrencySwitch::from(c)).unwrap();
    let asset = keys::asset(&fake);
    typed::put(&mut s, &asset, &Asset { issued: 100 * 10u128.pow(18), ..Asset::default() }).unwrap();
    let jobs_unit = |a: &Action| matches!(a, Action::DeliveryJobEnd { .. } | Action::Jobs { .. });
    let mut rows = rows.iter().peekable();
    let (mut burned, mut ends) = (0u128, false);
    while switch::under_way(&s).unwrap() {
        let before = s.copy_full();
        let d = switch::deletion(&mut s, 1_000_000_000, chunk, &Prices::V1, false).unwrap().unwrap();
        let (mut block_burned, mut root) = (0u128, None);
        for u in d.units.iter().filter(|u| jobs_unit(&u.action)) {
            let row = rows.next().unwrap_or_else(|| panic!("{at}: a unit past the rows"));
            let step = format!("{at}: {}", row["step"].as_str().unwrap());
            assert_eq!(u.work, n(&row["ru"]), "{step}: its RU");
            if let Some(i) = row.get("index") {
                assert_eq!(u.action, Action::Jobs { index: n(i) }, "{step}");
            }
            if chunk == 1 {
                let got: Vec<&str> = named(&before, &u.action).iter().map(|id| fate(&before, &s, id)).collect();
                assert_eq!(got, strs(&row["jobs"]), "{step}: the jobs it names");
            }
            block_burned += common::int(&row["burned"]);
            apply_row(&mut want, row);
            root = Some(b32(&row["root"]));
            if let Some(e) = row.get("ends") {
                ends = e.as_bool().unwrap();
            }
        }
        assert_eq!(d.burned, block_burned, "{at}: a block's burn");
        assert_eq!(d.finished, ends, "{at}: the deletion ends at phase 7's last index");
        assert_eq!(job_records(&s), want, "{at}: the jobs' records after a block");
        if let Some(r) = root {
            assert_eq!(jobs_root(&s), r, "{at}: the jobs' root after a block");
        }
        burned += d.burned;
        while let Some(row) = rows.next_if(|r| r.get("ru").is_none()) {
            for k in strs(&row["deleted"]) {
                s.delete(&chain_tx::hash::unhex(k).unwrap()).unwrap();
            }
            for (k, v) in row["written"].as_object().unwrap() {
                s.set(&chain_tx::hash::unhex(k).unwrap(), bytes(v)).unwrap();
            }
            apply_row(&mut want, row);
            assert_eq!(job_records(&s), want, "{at}: {}", row["step"].as_str().unwrap());
            assert_eq!(jobs_root(&s), b32(&row["root"]), "{at}: the jobs' root after the transactions");
        }
    }
    assert!(rows.next().is_none(), "{at}: every row ran");
    assert_eq!(typed::get::<Asset, _>(&s, &asset).unwrap().burned, burned, "{at}: $fake6529's burned");
}

#[test]
fn export_switch_jobs() {
    // P61 1.31, "At the switch to $6529", and 3.6's step 6, phases 5 and 7
    // and the work table's jobs rows (the draft rules, lines 15896-15924,
    // 15983-16002, 39947-39953 and 40170-40196):
    // vectors-bridge.json's exportSwitchJobs, the reference's switch over
    // the delivery jobs from rule version 18, at its table.
    // The switch step's part for jobs over OutboxState's count, the entries
    // each world exported: where the rule set before registers the outbox,
    // the step reads OutboxState, 3,700, and stores SwitchJobs with the
    // count as `jobsTo`, none at 0 (4.1); rule set L reads and writes
    // nothing, though its OutboxState holds a count, so the gate is the
    // rule set and not the record. The groups give no OutboxState record:
    // each count is the entries its world exports, which its `jobsTo`
    // checks where the step writes one.
    use chain_econ::switch::{work::Prices, JobItem};
    use chain_exec::jobs;
    let x = switch_jobs_vectors();
    let net = [0; 32];
    let (outbox, l) = (Rules::outbox_preview(net), Rules::with_later_ops(net));
    assert!(!l.holds_key(chain_tx::params::OUTBOX_VALUE_REGISTER), "rule set L registers no outbox");
    for (name, count) in [("phase5", 2), ("inBlock", 1), ("noEntry", 0), ("phase7", 2), ("ruleSetL", 2)] {
        let (g, prev) = (&x[name], if name == "ruleSetL" { &l } else { &outbox });
        let mut t = State::new();
        typed::put(&mut t, &keys::outbox_state(), &typed::OutboxState { count }).unwrap();
        let ru = jobs::switch_step(&mut t, prev, &Prices::V1).unwrap();
        assert_eq!(ru, n(&g["switchStep"]["ru"]), "{name}: the step's RU");
        let jobs_to = g["switchStep"]["switchJobs"].get("jobsTo").map(n);
        assert_eq!(jobs::jobs_to(&t).unwrap(), jobs_to, "{name}: SwitchJobs' jobsTo");
        let stored = g["records"].get("0x0925").and_then(Json::as_str);
        assert_eq!(job_records(&t).get("0x0925").map(String::as_str), stored, "{name}: SwitchJobs' bytes");
        assert_eq!(job_records(&t).len(), usize::from(stored.is_some()), "{name}: no other jobs' record");
    }
    let none = &x["noEntry"];
    assert!(none["records"].as_object().unwrap().is_empty(), "noEntry: no jobs' record");
    assert!(none["units"].as_array().unwrap().is_empty(), "noEntry: no unit, so no phase 7");
    // Phase 5's items in queue order at their rows' places: entry a's JOBS
    // item (index 0); the CLAIM_END items of entry c's claimed job, gone,
    // which no record holds, so any id no record holds stands for it, of
    // its job held for its claim, the one that row deletes, and of entry
    // a's $6529 job, the one the transactions write; and entry c's JOBS
    // item (index 1). One unit a block, the transactions after the first.
    let p5 = &x["phase5"];
    let (held, six) = (row_job(&p5["units"][3], "deleted"), row_job(&p5["units"][1], "written"));
    let (a, c) = (JobItem::Jobs { index: 0 }, JobItem::Jobs { index: 1 });
    let claim = |job| JobItem::ClaimEnd { job };
    switch_jobs_walk(p5, &[a, claim([0xC1; 32]), claim(held), claim(six), c], 1, "phase5");
    // inBlock: one block runs entry a's JOBS item and phase 7's index 0,
    // which finds the four jobs the item took gone; phase7: the lists built
    // by hand. In one block or one unit a block, each unit's RU the same.
    for chunk in [1_000, 1] {
        switch_jobs_walk(&x["inBlock"], &[a], chunk, "inBlock");
        switch_jobs_walk(&x["phase7"], &[], chunk, "phase7");
    }
}

#[test]
fn a_walk_under_way_stops_at_the_switch() {
    // 3.6 step 4 (`chain_econ::switch::settle_stop`):
    // a walk of days S - 3 to S - 2 under way, its second day's DaySplits
    // and its SettleRange written, and the best-effort walk with 2 left of
    // an off-roster list of 3. The step writes SettleCursor (finishedDay
    // S - 1, day 0, its accounts, prevDayEnd and dayEnd, the rest at rest),
    // deletes the DaySplits and SettleRange, and sets OffRosterWalk's left
    // to 0, its count and next kept; CurrencySwitch's offAccounts is 3.
    use chain_exec::typed::{DaySplits, OffRosterWalk, SettleCursorRecord, SettleRange};
    let v = vectors();
    let x = &v["3"]["switchNoCounters"];
    let day = n(&x["switchDay"]) as u32;
    let mut s = load(&x["initialRecords"]);
    let split = chain_econ::daily::AwardSplit { amount: 9, total: 10, cut_remainder: 1, cut_key: [7; 32] };
    let walk = chain_econ::daily::SettleCursor {
        finished_day: day - 4,
        day: day - 3,
        accounts: 7,
        walk_end: 5,
        prev_day_end: 5,
        day_end: 6,
        next: 2,
        buckets_left: 1,
        credits_left: 9,
        day_credits_left: 30,
        step: 2,
        proposer_issue: split,
        ..Default::default()
    };
    typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(walk)).unwrap();
    typed::put(&mut s, &keys::settle_range(), &SettleRange { last_day: day - 2 }).unwrap();
    let ds = DaySplits { proposer_issue: split, keys: 1, ..DaySplits::default() };
    typed::put(&mut s, &keys::day_splits(day - 2), &ds).unwrap();
    typed::put(&mut s, &keys::off_roster_walk(), &OffRosterWalk { count: 3, next: 1, left: 2 }).unwrap();
    let mut prev = Rules::with_later_ops([0; 32]);
    prev.issuance_start_day = N0;
    let next = after(&prev, day);
    let got = switch::step(&mut s, &prev, &next, day, 1).unwrap();
    let c: chain_econ::daily::SettleCursor = chain_exec::awards::cursor(&s).unwrap().into();
    let want = chain_econ::daily::SettleCursor {
        finished_day: day - 1,
        accounts: 7,
        prev_day_end: 5,
        day_end: 6,
        ..Default::default()
    };
    assert_eq!(c, want, "SettleCursor at rest but for its list and the day ends");
    let gone = |k: Vec<u8>| !chain_state::records::exists(&s, &k).unwrap();
    assert!(gone(keys::settle_range()), "SettleRange");
    assert!(gone(keys::day_splits(day - 2)), "the walk's later DaySplits");
    let w = typed::get::<OffRosterWalk, _>(&s, &keys::off_roster_walk()).unwrap();
    assert_eq!((w.count, w.next, w.left), (3, 1, 0), "the best-effort walk's left");
    assert_eq!((got.cursor.accounts, got.cursor.off_accounts), (7, 3));
    assert_eq!(got.from_day, day - 3, "phase 1 from the stopped walk's first day");
}

/// rule version 6's vectors (chain-tx's `vectors/spec/rv6-vectors.json`,
/// an extract of the release's vectors.json), key `rv6`.
fn rv6() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/rv6-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap();
    all["rv6"].clone()
}

#[test]
fn the_switch_over_rule_version_6() {
    // rv6.currencySwitch (3.6 under rule version 6, the vectors at
    // the release): the switch at rule version 7, day S =
    // C + 2, over the module's imported world with native membership,
    // where an address account holds claimable awards (ann1, CLAIM), so
    // phase 4 deletes an address word's CLAIMABLE balance as well as its
    // ADDRESS one. The rule sets are the schedule's: rule versions 1 to 6
    // a day apart from N0, row 6 with the module's file, and the switch
    // entry. Three blocks at systemChunkItems 2 and the full system
    // budget; each unit is the vector's, and what each PRINCIPALS or
    // ADDRESSES unit took is the balance its holder held before the block,
    // gone after it.
    use chain_exec::money;
    use chain_state::keys::HolderKind;
    use chain_tx::schedule::{rule_entry, rule_entry_with_import, Entry, Schedule};
    let all = rv6();
    let x = &all["currencySwitch"];
    let day = n(&x["switchDay"]) as u32;
    let mut s = load(&x["initialRecords"]);
    assert_eq!(s.roots().0, b32(&x["initialAppStateRoot"]), "the records before the switch block");

    // The schedule: entry 0 on N0, rows 2 to 6 a day apart (row 6's with
    // the module's file), then the vector's switch entry as the crate's
    // table places it (below).
    let net = chain_tx::ids::NETWORK_ID_CHAIN_1;
    let v1 = Rules::v1(net);
    let mut es = vec![Entry::new(1, v1.params(), 0, u64::from(N0) * 86_400_000)];
    for v in 2..=6 {
        let before = Schedule::new(es.clone(), net);
        let e = match v {
            6 => rule_entry_with_import(&before, v, Some(N0 + v - 1), b32(&all["file"]["keccak256"])),
            _ => rule_entry(&before, v, Some(N0 + v - 1)),
        };
        es.push(e.unwrap());
    }
    let se = &x["switchEntry"];
    let params: Vec<chain_tx::params::Param> =
        se["params"].as_array().unwrap().iter().map(|p| (n(&p["key"]) as u16, bytes(&p["value"]))).collect();
    let rv = u32::try_from(n(&se["ruleVersion"])).unwrap();
    let switch_entry = Entry::new(rv, params, n(&se["activationSlot"]), n(&se["activationTimeMs"]));
    assert_eq!(switch_entry.params_hash, b32(&se["paramsHash"]), "the switch entry's paramsHash");
    assert_eq!(switch_entry.program_ids_root, b32(&se["programIdsRoot"]), "the switch entry's programIdsRoot");
    assert_eq!(chain_tx::params::encode_params(&switch_entry.params), bytes(&x["paramsCe"]), "its params' CE");
    assert_eq!(switch_entry.activation_time_ms / 86_400_000, u64::from(day), "on day S");
    // The vector places its switch at row 7. Insert one day for each
    // subsequent definition, including the joint row 19, and move the
    // transaction floor and issuance day with the synthetic switch.
    // Replay the step and the deletion on the vector's original day.
    let extra = [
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
    let rows: Vec<&str> = chain_tx::versions::FIRST_CHAIN[rv as usize - 1..].iter().map(|r| r.what).collect();
    assert_eq!(rows, extra, "the crate's rows past the vector's, by name");
    let crate_switch = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    assert_eq!(crate_switch, rv + extra.len() as u32, "the crate's switch");
    assert!(!chain_tx::versions::dormant(19));
    assert_eq!(crate_switch, 22);
    for (k, v) in (rv..crate_switch).enumerate() {
        let before = Schedule::new(es.clone(), net);
        // The Ethereum input's entry, once a row carries it, with an
        // ethStart (its own is zero, which 3.2 refuses).
        let e = rule_entry(&before, v, Some(day + k as u32)).unwrap();
        es.push(chain_tx::schedule::with_eth_start(e, &chain_tx::schedule::TEST_ETH_START));
    }
    let moved_day = day + extra.len() as u32;
    let mut moved_params = switch_entry.params.clone();
    for (key, value) in moved_params.iter_mut() {
        match *key {
            // minTxRuleVersion
            0x0601 => *value = crate_switch.to_be_bytes().to_vec(),
            // issuanceStartDay
            0x0902 => *value = moved_day.to_be_bytes().to_vec(),
            _ => {}
        }
    }
    let before = Schedule::new(es.clone(), net);
    let last = es.last().unwrap();
    let slot_ms = u64::from(before.rules(es.len() - 1).unwrap().slot_ms);
    let ms = u64::from(moved_day) * 86_400_000;
    let slot = last.activation_slot + (ms - last.activation_time_ms) / slot_ms;
    es.push(Entry::new(crate_switch, moved_params, slot, ms));
    let sched = Schedule::new(es, net);
    assert_eq!(sched.check(), Vec::<String>::new());
    let at = crate_switch as usize - 1;
    let (prev, next) = (sched.rules(at - 1).unwrap().clone(), sched.rules(at).unwrap().clone());
    assert!(prev.version == crate_switch - 1 && prev.native_membership(), "prev: the last row, native membership on");
    assert_eq!((next.version, next.currency_asset), (crate_switch, chain_tx::ids::asset_6529()), "the switch to $6529");
    assert!(switch::changes_currency(&prev, &next).unwrap());

    // The switch step. The rule set before it registers the outbox (row
    // 18), so the step reads OutboxState's count for SwitchJobs too (P61
    // 1.31): that read's RU beside the vector's work, and no record, as no
    // entry is in the outbox (`jobsTo` 0, a record at rest).
    let st = &x["switchStep"];
    let got = switch::step(&mut s, &prev, &next, day, n(&st["height"])).unwrap();
    assert!(prev.holds_key(chain_tx::params::OUTBOX_VALUE_REGISTER), "the last row registers the outbox");
    let step_prices = chain_exec::Params::new(next.clone()).switch_work(prev.is_linear()).unwrap();
    let mut st_crate = st.clone();
    // This projects the old vector onto the current switch entry. Its
    // predecessor adds the standing counter, AccountCount and PotCount
    // reads. All three lists are empty, so none writes a retirement cursor.
    assert_eq!(chain_exec::bridge::bridge_state(&s).unwrap().lines, 0);
    assert!(chain_tx::standing::enabled(&prev));
    assert!(chain_tx::actions::active(&prev));
    assert!(!chain_state::records::exists(&s, &keys::st_retirement()).unwrap());
    assert!(!chain_state::records::exists(&s, &0x1c03u16.to_be_bytes()).unwrap());
    assert!(!chain_state::records::exists(&s, &0x1c05u16.to_be_bytes()).unwrap());
    assert_eq!(step_prices.share(), 3_700);
    st_crate["work"] = (n(&st["work"]) + step_prices.switch_jobs() + 3 * step_prices.share()).into();
    step_eq(&got, &st_crate, "rv6.currencySwitch");
    assert_eq!(got.cursor.jobs_to, 0, "no entry in the outbox");
    let fake = fake_asset(&s);
    let fake_want = &st["assetFake6529"];
    assert_eq!((fake.issued, fake.burned), (common::int(&fake_want["issued"]), common::int(&fake_want["burned"])));
    let real = typed::get::<Asset, _>(&s, &keys::asset(&chain_tx::ids::asset_6529())).unwrap();
    assert_eq!(real.issued, common::int(&st["asset6529"]["issued"]), "Asset[$6529]");

    // The deletion, block by block.
    let retired = chain_tx::ids::asset_fake6529();
    let p = chain_exec::Params::new(next.clone());
    let linear = p.is_linear();
    let prices = p.switch_work(linear).unwrap();
    let blocks = x["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 3);
    for (i, b) in blocks.iter().enumerate() {
        let at = format!("rv6.currencySwitch block {}: {}", i + 1, b["step"].as_str().unwrap_or(""));
        // Each numbered holder's balances before the block, with what the
        // vector says its unit took.
        let held: Vec<(&str, HolderKind, B32, u128, u128, &Json)> = b["units"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|u| {
                let phase = u["phase"].as_str().unwrap();
                let kind = match phase {
                    "PRINCIPALS" => HolderKind::Principal,
                    "ADDRESSES" => HolderKind::Address,
                    _ => {
                        assert!(u.get("took").is_none(), "a {phase} unit takes no balance");
                        return None;
                    }
                };
                let id = b32(&u["id"]);
                let own = money::balance(&s, kind, &id, &retired).unwrap();
                let claimable = money::balance(&s, HolderKind::Claimable, &id, &retired).unwrap();
                Some((phase, kind, id, own, claimable, &u["took"]))
            })
            .collect();
        let d = switch::deletion(&mut s, next.system_work_ru(), n(&b["systemChunkItems"]), &prices, linear)
            .unwrap()
            .unwrap();
        // The units as the reference lists them, what each took aside.
        let mut want = b.clone();
        for u in want["units"].as_array_mut().unwrap() {
            u.as_object_mut().unwrap().remove("took");
        }
        block_eq(&d, &want, &at);
        assert!(!held.is_empty(), "{at}: a block that takes balances");
        for (phase, kind, id, own, claimable, t) in &held {
            let main = if *phase == "PRINCIPALS" { "PRINCIPAL" } else { "ADDRESS" };
            let mut keys: Vec<&str> = t.as_object().unwrap().keys().map(String::as_str).collect();
            keys.sort_unstable();
            let mut want_keys = [main, "CLAIMABLE"];
            want_keys.sort_unstable();
            assert_eq!(keys, want_keys, "{at}: what {} took", hex(id));
            let (want_own, want_claimable) = (common::int(&t[main]), common::int(&t["CLAIMABLE"]));
            assert_eq!((*own, *claimable), (want_own, want_claimable), "{at}: what {} took", hex(id));
            assert_eq!(money::balance(&s, *kind, id, &retired).unwrap(), 0, "{at}: {main} {} after", hex(id));
            assert_eq!(money::balance(&s, HolderKind::Claimable, id, &retired).unwrap(), 0, "{at}: CLAIMABLE after");
        }
        match switch::cursor(&s).unwrap() {
            Some(c) => cursor_eq(&c, &b["cursor"], &at),
            None => assert!(b["cursor"].is_null(), "{at}: the cursor"),
        }
        assert_eq!(fake_asset(&s).burned, common::int(&b["assetFake6529"]["burned"]), "{at}: burned so far");
        let (a, r) = s.len();
        assert_eq!((s.roots().0, a + r), (b32(&b["appStateRoot"]), n(&b["n"])), "{at}: the root and records");
    }
    assert_eq!(records(&s), want_records(&x["records"]), "the records after");
    assert_eq!(s.roots().0, b32(&x["appStateRoot"]));
    let fa = fake_asset(&s);
    assert_eq!(fa.issued, fa.burned, "every $fake6529 issued is burned");
    // ann1's AwardDelivery (CLAIM) is carried: the deletion takes balances,
    // not modes.
    let ann1 = b32(&x["accounts"]["ann1"]);
    assert!(chain_state::records::exists(&s, &keys::award_delivery(&ann1)).unwrap(), "ann1's AwardDelivery");
    assert_eq!(switch::deletion(&mut s, 1, 1, &prices, linear).unwrap(), None, "no deletion once it finished");
}
