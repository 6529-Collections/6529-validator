//! The client's work margin over step 9's bound under rule version 6 (P61
//! 5.4; the identity lead's ruling of 22 Nov, after the identity devnet's
//! 0x1009 on drafts at the bound): step 9's bound counts the envelope's
//! worst state alone, so a handler that writes records needs more than it.
//! A draft's default maxWork is the bound plus
//! `chain_tx::work::CLIENT_WORK_MARGIN`, 150,000 RU since P61 5.4 at
//! the reference (CAPABILITY_GRANT's worst new state). Every
//! transaction rule version 6's logs sign (the rv6 vectors at the release,
//! the reference: nativeCreate, joinRemove,
//! delegations, ratingCap and credits) carries the reference's own margin,
//! 100,000 RU, over its bound under this release's row-6 prices, within
//! the client margin, and every one the reference runs uses no more than
//! it and none runs out (0x1009).
//!
//! The logs' replays (spec_rv6_membership, spec_rv6_delegations) execute
//! these transactions at that maxWork; chain-api's draft test runs each
//! row-6 operation at its worst at the client margin.

use chain_tx::envelope::SignedTx;
use chain_tx::hash::unhex;
use chain_tx::rules::Rules;
use chain_tx::work::{self, CLIENT_WORK_MARGIN};
use serde_json::Value as Json;

/// The margin the reference's logs at the release sign every transaction
/// with over step 9's bound.
const REFERENCE_MARGIN: u64 = 100_000;

fn rv6() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/rv6-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    all["rv6"].clone()
}

fn u(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

#[test]
fn every_rv6_transaction_fits_the_client_margin() {
    let v = rv6();
    let mut by_op = std::collections::BTreeMap::<u16, usize>::new();
    let mut refused = 0;
    for log in ["nativeCreate", "joinRemove", "delegations", "ratingCap", "credits"] {
        for e in v[log]["steps"].as_array().unwrap().iter().filter(|e| e["kind"] == "transaction") {
            let name = format!("{log}: {}", e["step"].as_str().unwrap());
            let raw = unhex(e["signedTx"].as_str().unwrap()).unwrap();
            let rules = Rules::row6_preview(SignedTx::decode(&raw).unwrap().network_id);
            // A transaction steps 1 to 8 refuse does no work.
            let Ok(a) = chain_tx::admit(&raw, &rules) else {
                assert_eq!(e["stage"], "steps 1 to 8", "{name}: refused statelessly, run by the reference");
                refused += 1;
                continue;
            };
            let bound = work::admission_bound(&a.op, &a.tx.signatures, &rules, false)
                .unwrap_or_else(|| panic!("{name}: no bound under row 6"));
            let max_work = a.tx.header.max_work;
            assert_eq!(
                max_work,
                bound + REFERENCE_MARGIN,
                "{name}: maxWork, step 9's bound and the reference's margin"
            );
            assert!(max_work <= bound + CLIENT_WORK_MARGIN, "{name}: within the client margin");
            assert_ne!(e["code"], "0x1009", "{name}: ran out at the margin");
            if let Some(ru) = e.get("ruUsed") {
                assert!(u(ru) <= max_work, "{name}: ruUsed {} past maxWork {max_work}", u(ru));
            }
            *by_op.entry(a.op.code()).or_default() += 1;
        }
    }
    // Every operation row 6 opens that the logs sign, and the transfer and
    // the award claim beside them.
    let ops: Vec<u16> = by_op.keys().copied().collect();
    for c in [0x0101, 0x010F, 0x0110, 0x0120, 0x0121, 0x0701, 0x0901] {
        assert!(ops.contains(&c), "0x{c:04X} in the logs: {ops:04X?}");
    }
    assert!(refused > 0 && by_op.values().sum::<usize>() > 40, "{by_op:?}, {refused} refused");
}

/// Rule version 6's rule set as a schedule puts it in force on `network`
/// (the reference's worlds' `schedule(file_hash)`): entry 0 and each row's
/// entry after it a day apart, row 6's with importFileHash `file_hash`, so
/// it keeps the values rule versions 2 to 5 set, rule version 5's fee
/// floors among them.
fn rule_version_6(network: chain_tx::hash::B32, file_hash: chain_tx::hash::B32) -> Rules {
    use chain_tx::rules::DAY_MS;
    use chain_tx::schedule::{rule_entry, rule_entry_with_import, Entry, Schedule};
    // Entry 0 on its issuanceStartDay (3.3), each row a day after the last.
    let v1 = Rules::v1(network);
    let n0 = v1.issuance_start_day;
    let mut es = vec![Entry::new(1, v1.params(), 0, u64::from(n0) * DAY_MS)];
    for v in 2..=6 {
        let before = Schedule::new(es.clone(), network);
        let day = Some(n0 + v - 1);
        let e = match v {
            6 => rule_entry_with_import(&before, v, day, file_hash),
            _ => rule_entry(&before, v, day),
        };
        es.push(e.unwrap());
    }
    let sched = Schedule::new(es, network);
    assert_eq!(sched.check(), Vec::<String>::new());
    let r = sched.rules(5).unwrap().clone();
    assert_eq!(r.version, 6);
    r
}

/// rv6.worstCases (P61 5.4's client margin; the reference's
/// `worst_cases`): each operation rule version 6 opens, at its worst, on
/// its own world, signed at step 9's bound plus the client margin. Each
/// case's transaction goes through admission (steps 1 to 8) and
/// `tx::execute_charged` (step 9, the envelope, the handler and the fee
/// step at the block's base fees from the case's FeeMarket records, no
/// tip) under rule version 6's rule set as a schedule puts it in force
/// (`rule_version_6`). Its bound and maxWork are the
/// case's, and so are its code, detail, opWork, the envelope's and the
/// handler's new state bytes, ruUsed, the reserve, the charge and the
/// refund. Every record it changes is one the case changes, value for
/// value, and the other way round, so the state after it, from the case's
/// records and execution's writes alone, has the case's root and size.
///
/// Each case's state holds TdhDay[tdhDay] and Meta naming it, a TDH day
/// applied over the case's `leaves` (the two RATING_SETs' rater's 16
/// wallets, none for the others), which this replay holds as the day's
/// lists: the cap reads them under TdhDay's wallet root.
#[test]
fn the_worst_cases() {
    use chain_exec::fees::{self, BlockFees, FeeRules, FeeStep};
    use chain_exec::tdh::{self, HeldLists, Lists, TdhLeaf};
    use chain_exec::{tx, Block, Env, Fail, Params, TxOutcome};
    use chain_state::state::{StateView, StateWrite};
    use chain_state::State;
    use chain_tx::hash::{hex, unhex32, B32};
    use std::collections::{BTreeMap, BTreeSet};

    let w = rv6()["worstCases"].clone();
    assert_eq!(u(&w["clientMargin"]), CLIENT_WORK_MARGIN, "P61 5.4's client margin");
    let cases = w["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 16);
    let bytes = |v: &Json| unhex(v.as_str().unwrap()).unwrap();
    let b32 = |v: &Json| -> B32 { unhex32(v.as_str().unwrap()).unwrap() };
    let code = |v: &Json| u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let num = |v: &Json| -> u128 {
        match v {
            Json::String(s) => s.parse().unwrap(),
            v => u128::from(u(v)),
        }
    };
    let put = |s: &mut State, k: &[u8], v: &Option<Vec<u8>>| match v {
        Some(v) => s.set(k, v.clone()).unwrap(),
        None => s.delete(k).unwrap(),
    };
    let size = |s: &State| {
        let (a, r) = s.len();
        a + r
    };
    // Every mismatch, each case's, so that one run shows them all.
    let mut bad: Vec<String> = Vec::new();
    let mut ops = BTreeSet::new();
    let mut ran = 0;
    let mut most_above = i64::MIN;
    for c in cases {
        let steps = c["steps"].as_array().unwrap();
        let t = &steps[0];
        let name = format!("{} ({})", t["step"].as_str().unwrap(), c["opType"].as_str().unwrap());
        assert_eq!(steps.len(), 1, "{name}: one transaction");
        assert_eq!(t["kind"], "transaction", "{name}");
        let mut s = State::new();
        for r in c["initialRecords"].as_array().unwrap() {
            put(&mut s, &bytes(&r["stateKey"]), &r["valueBytes"].as_str().map(|h| unhex(h).unwrap()));
        }
        assert_eq!(s.roots().0, b32(&c["initialAppStateRoot"]), "{name}: the initial records' root");
        let raw = bytes(&t["signedTx"]);
        let rules = rule_version_6(SignedTx::decode(&raw).unwrap().network_id, b32(&w["fileHash"]));
        let block = Block { height: u(&t["height"]), time_ms: u(&t["atMs"]) };
        let (a, signers) = match tx::admit_signed_at(&s, &raw, &rules, &block, &chain_tx::sig::Native) {
            Ok(x) => x,
            Err(Fail::Rule(r)) => {
                bad.push(format!("{name}: refused at admission {:#06x} detail {:#x}", r.code, r.detail));
                continue;
            }
            Err(Fail::Stop(x)) => panic!("{name}: {x}"),
        };
        ops.insert(a.op.code());
        assert_eq!(format!("0x{:04X}", a.op.code()), c["opType"].as_str().unwrap(), "{name}");
        assert_eq!(a.tx_id, b32(&t["txId"]), "{name}");
        let bound = work::admission_bound(&a.op, &a.tx.signatures, &rules, false)
            .unwrap_or_else(|| panic!("{name}: no bound under row 6"));
        let max_work = a.tx.header.max_work;
        let theirs = (u(&c["workBound"]), u(&c["maxWork"]));
        if (bound, max_work) != theirs {
            bad.push(format!("{name}: bound and maxWork {:?}, the case's {theirs:?}", (bound, max_work)));
        }
        assert_eq!(theirs.1, theirs.0 + CLIENT_WORK_MARGIN, "{name}: signed at the client margin");
        // The TDH day the case's state applied, and its wallet list.
        let day = u(&c["tdhDay"]) as u32;
        let mut leaves: Vec<TdhLeaf> = c["leaves"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| TdhLeaf {
                wallet: bytes(&l["wallet"]).try_into().unwrap(),
                cid: b32(&l["cid"]),
                identity_tdh: u(&l["identityTDH"]),
                wallet_tdh: u(&l["walletTDH"]),
                wallet_count: u(&l["walletCount"]) as u8,
            })
            .collect();
        leaves.sort_by_key(|l| l.wallet);
        if a.op.code() == chain_tx::ops::code::RATING_SET {
            assert_eq!(leaves.len(), 16, "{name}: the rater's 16 wallets");
        }
        let mut held = HeldLists::new();
        assert!(day > 0, "{name}: a TDH day applied");
        let d = held.insert_lists(day, Lists { leaves, ..Lists::default() }).unwrap();
        assert_eq!(tdh::day_lists(&s, day).unwrap(), Some(d), "{name}: TdhDay[{day}] is the leaves' lists");
        let resources = rules
            .fee_resources
            .iter()
            .map(|(id, r)| {
                let res = chain_econ::fees::FeeResource {
                    kind: r.kind,
                    section_id: r.section_id,
                    target_per_slot: r.target_per_slot,
                    max_per_block: r.max_per_block,
                    min_base_fee: r.min_base_fee,
                    change_denominator: r.change_denominator,
                };
                (*id, res)
            })
            .collect();
        let fee_rules = FeeRules::new(resources).unwrap();
        let base_fees = fees::base_fees_of(&s, &fee_rules).unwrap();
        let block_fees = BlockFees { fee_rules: &fee_rules, base_fees, ru_so_far: 0, proposer: ([0; 32], [0; 32]) };
        let fee = FeeStep::new(&block_fees, signers.fee_allowance, &rules);
        let params = Params::new(rules.clone());
        let env = Env { block, params: &params, tdh: &held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        let x = match tx::execute_charged(&s, &env, &a, &signers.cosigners, &fee) {
            Ok(TxOutcome::Executed(x)) => x,
            Ok(TxOutcome::Inadmissible(r)) => {
                bad.push(format!("{name}: inadmissible at step 9, {:#06x} detail {:#x}", r.code, r.detail));
                continue;
            }
            Err(e) => {
                bad.push(format!("{name}: execution stops: {e}"));
                continue;
            }
        };
        ran += 1;
        let got = (x.code, x.detail, x.op_work, x.envelope_bytes, x.handler_bytes, x.ru_used);
        let want = (
            code(&t["code"]),
            u(&t["detail"]) as u32,
            u(&t["opWork"]),
            u(&t["envelopeStateBytes"]),
            u(&t["stateBytes"]),
            u(&t["ruUsed"]),
        );
        if got != want {
            bad.push(format!(
                "{name}: (code, detail, opWork, envelope bytes, handler bytes, ruUsed) {got:?}, the case's {want:?}"
            ));
        }
        if x.ru_used != u(&c["ruUsed"]) || x.ru_used > max_work {
            bad.push(format!("{name}: ruUsed {}, the case's {}, maxWork {max_work}", x.ru_used, c["ruUsed"]));
        }
        let above = x.ru_used as i64 - bound as i64;
        if above != c["aboveBound"].as_i64().unwrap() {
            bad.push(format!("{name}: {above} above the bound, the case's {}", c["aboveBound"]));
        }
        most_above = most_above.max(above);
        let f = &t["fee"];
        match &x.fee {
            Some(ch) => {
                let got = (ch.charge + ch.refund, ch.charge, ch.refund);
                let want = (num(&f["reserve"]), num(&f["charge"]), num(&f["refund"]));
                if got != want {
                    bad.push(format!("{name}: (reserve, charge, refund) {got:?}, the case's {want:?}"));
                }
            }
            None => bad.push(format!("{name}: no fee step")),
        }
        // What execution changes and what the case changes, both ways: a
        // write of the value a record already holds (a delivery's AwardDelivery
        // rewritten as it was) changes nothing.
        let logged: BTreeMap<Vec<u8>, Option<Vec<u8>>> = t["changed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (bytes(&r["stateKey"]), r["valueBytes"].as_str().map(|h| unhex(h).unwrap())))
            .collect();
        for (k, v) in x.diff.iter().filter(|(k, v)| s.get(k).unwrap() != **v) {
            if logged.get(k) != Some(v) {
                let side = if logged.contains_key(k) { "another value" } else { "nothing" };
                bad.push(format!("{name}: writes {} where the case writes {side}", hex(k)));
            }
        }
        for k in logged.keys().filter(|k| x.diff.get(*k).is_none_or(|v| s.get(k).unwrap() == *v)) {
            bad.push(format!("{name}: the case changes {} and execution doesn't", hex(k)));
        }
        for (k, v) in &x.diff {
            put(&mut s, k, v);
        }
        if (s.roots().0, size(&s)) != (b32(&t["appStateRoot"]), u(&t["n"])) {
            bad.push(format!("{name}: the root and size after it aren't the case's"));
        }
        assert_eq!((b32(&c["finalAppStateRoot"]), u(&c["finalN"])), (b32(&t["appStateRoot"]), u(&t["n"])), "{name}");
    }
    // Every operation row 6 opens, and the transfer.
    let want: BTreeSet<u16> = [
        0x0101, 0x0102, 0x0103, 0x010F, 0x0110, 0x0120, 0x0121, 0x0201, 0x0301, 0x0303, 0x0701, 0x0901, 0x0904, 0x0905,
    ]
    .into_iter()
    .collect();
    assert_eq!(ops, want, "the cases' operations");
    assert!(bad.is_empty(), "{} of the worst cases' checks failed:\n{}", bad.len(), bad.join("\n"));
    assert_eq!(most_above, w["mostAboveBound"].as_i64().unwrap(), "the most above the bound");
    assert!((most_above as u64) < CLIENT_WORK_MARGIN, "within the client margin");
    assert_eq!(ran, 16);
}
