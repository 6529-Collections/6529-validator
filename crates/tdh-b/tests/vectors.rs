//! The 117 TDH v1.4 conformance vectors in `vectors/tdh`: every block P26 §13
//! makes normative. `legacy_expected` and `effective_time_variant` describe
//! other rules and are not checked.
//!
//! Conformance asks only that an input with `expected_invalid`, or a case
//! in `cutoff_invalid`, has no result: the reason string is informational,
//! and P26 defines no precedence among the rules (§13). A malformed input,
//! with a value outside its type, is one with no result too: the reader
//! refuses it ([`common::OutOfType`], vectors 68-71, 75, 77-84 and 88). A
//! file that is no vector at all ([`common::NoVector`]) is neither: every
//! file here is in the format, which [`common::load`] checks first. On top of that,
//! program B checks its own error against the rule the vector was built for
//! (`invalid_matches`, `exact_invalid`, `cutoff_error_of`). Those are
//! program B's own regression tests, not conformance.

mod common;

use std::collections::BTreeSet;

use common::*;
use serde_json::Value;
use tdh_b::arith::{additional_sets_u, base, final_tdh, rate};
use tdh_b::cutoff::{boundary, cycle_day_from_yyyymmdd, find_cutoff, whole_days, CutoffError};
use tdh_b::decode::{decode_log, Decoded, Malformed};
use tdh_b::primitives::{to_hex, Address};
use tdh_b::registry::RegistryError;
use tdh_b::tdh::{
    compute_cycle, CycleInput, CycleResult, InputInvalid, LogField, RangeLimit, Record, TransactionField,
};
use tdh_b::{Registry, U256};

/// Runs every normative block of one vector file and returns the number of
/// individual checks made.
fn run(name: &str) -> usize {
    // the whole file's format first (a file that is no vector panics here)
    let v = load(name);
    let obj = v.as_object().expect("vector is an object");
    let reg = match registry_with(v.get("params")) {
        Ok(reg) => reg,
        // a malformed registry (vectors 68 and 70): no hash and no cycle,
        // and nothing else in the vector to check
        Err(e) => {
            for k in obj.keys() {
                let cycle_only = ["description", "derivation", "params", "cycle", "transfers", "consolidation_events"];
                assert!(
                    cycle_only.contains(&k.as_str()) || k == "expected_invalid",
                    "{name}: {k} beside a malformed registry"
                );
            }
            return check_no_result(name, &v, NoResult::OutOfType(e));
        }
    };
    let mut checks = 0;
    if let Some(cases) = v.get("registry_hashes") {
        checks += check_registry_hashes(cases);
    }
    if let Some(a) = v.get("arithmetic") {
        checks += check_arithmetic(a, &reg);
    }
    checks += check_cutoff(&v, &reg);
    if v.get("logs").is_some() || v.get("malformed_logs").is_some() {
        checks += check_decoding(name, &v, &reg);
    }
    if v.get("expected").is_some() || v.get("expected_invalid").is_some() {
        checks += check_cycle(name, &v, &reg);
    }
    assert!(checks > 0, "{name}: nothing checked");
    checks
}

fn check_registry_hashes(cases: &Value) -> usize {
    let mut n = 0;
    for c in cases.as_array().expect("array") {
        let reg = registry_with(c.get("params")).expect("a registry of typed values");
        assert_eq!(to_hex(&reg.hash()), c["hash"].as_str().unwrap(), "registry hash with {}", c["params"]);
        n += 1;
    }
    n
}

fn check_arithmetic(a: &Value, reg: &Registry) -> usize {
    let mut n = 0;
    for (k, cases) in a.as_object().expect("object") {
        for c in cases.as_array().expect("array") {
            match k.as_str() {
                "rate_cents" => {
                    let min = c.get("minimum_one").and_then(Value::as_bool).unwrap_or(false).then_some(100);
                    let got = rate(u64_of(&c["n"]), u64_of(&c["d"]), min).unwrap();
                    assert_eq!(got, u128::from(u64_of(&c["expected"])), "RATE {c}");
                }
                "base_tdh" => {
                    let got = base(u128::from(u64_of(&c["rate_c"])), u128::from(u64_of(&c["raw"]))).unwrap();
                    assert_eq!(got, u128::from(u64_of(&c["expected"])), "BASE {c}");
                }
                "final_tdh" => {
                    let got = final_tdh(u64_of(&c["base"]), u64_of(&c["beta_c"]));
                    assert_eq!(got, u128::from(u64_of(&c["expected"])), "FINAL {c}");
                }
                "additional_sets_u" => {
                    let got = additional_sets_u(
                        u128::from(u64_of(&c["sets"])),
                        u64::from(reg.additional_set_first),
                        u64::from(reg.additional_set_ratio),
                    );
                    assert_eq!(got, u64_of(&c["expected"]), "ADD {c}");
                }
                other => panic!("unknown arithmetic block {other}"),
            }
            n += 1;
        }
    }
    n
}

/// The numbers in a reason, in order.
fn numbers(reason: &str) -> Vec<u64> {
    reason.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).map(|s| s.parse().unwrap()).collect()
}

/// Why a cutoff case has no cutoff in program B.
#[derive(Debug, PartialEq, Eq)]
enum NoCutoff {
    /// The date is not eight digits naming a calendar date on or after
    /// 1970-01-01, so it names no cycle (P26 §4.1, vector 74).
    NotACycleDate,
    /// A header key, a header timestamp or `finalized` outside its type or
    /// not in canonical form (P26 §3.2, vector 88).
    OutOfType(OutOfType),
    /// §4.2's search over the headers.
    Search(CutoffError),
}

/// A cutoff case through program B: §4.1's cycle day of the date, the
/// headers and `finalized` at their types, then §4.2's search over the
/// headers.
fn cutoff_of(c: &Value) -> Result<(u64, u64), NoCutoff> {
    let n = c["date"].as_str().and_then(cycle_day_from_yyyymmdd).ok_or(NoCutoff::NotACycleDate)?;
    let headers = headers_of(c).map_err(NoCutoff::OutOfType)?;
    let finalized = finalized_of(c).map_err(NoCutoff::OutOfType)?;
    find_cutoff(&headers, finalized, boundary(n)).map_err(NoCutoff::Search)
}

/// Program B's own check: the exact error a `cutoff_invalid` case's reason
/// names. A header-order reason names two blocks; `find_cutoff` reports the
/// later of the first pair, in block order, whose timestamps do not
/// increase, which in these cases is the later of the two named.
fn cutoff_error_of(c: &Value) -> NoCutoff {
    let reason = c["reason"].as_str().expect("reason");
    let blocks = numbers(reason);
    let out = |field: &str, ty| NoCutoff::OutOfType(OutOfType { field: field.into(), ty, section: UINT64_SECTIONS });
    if [" is not a calendar date (", " is not eight digits YYYYMMDD (", " is before 1970-01-01: no cycle day ("]
        .iter()
        .any(|p| reason.contains(p))
    {
        // "<date> is not a calendar date (S4.1)" and the like (vector 74)
        NoCutoff::NotACycleDate
    } else if reason.starts_with("header key ") && reason.ends_with(" is not the canonical decimal of a block number") {
        // vector 88: "026165481", "+26165481"
        out("headers key", BLOCK_KEY)
    } else if reason.starts_with("header timestamp ") && reason.ends_with(" not a uint64") {
        // vector 88: a string, -0
        out("headers", "uint64")
    } else if reason.starts_with("finalized ") && reason.ends_with(" not a uint64") {
        // vector 88: a string
        out("finalized", "uint64")
    } else if reason.starts_with("no header pair straddles the boundary") {
        // "..., and block 2^64 - 1 has no next block (S4.2)" (vector 74)
        NoCutoff::Search(CutoffError::NoStraddle)
    } else if reason.ends_with(" is not finalized") {
        // "block b + 1 = <next> is not finalized"
        let next = *blocks.last().expect("block number");
        NoCutoff::Search(CutoffError::NotFinal { next, finalized: u64_of(&c["finalized"]) })
    } else if [
        "timestamps do not increase (",       // "(<earlier> > <later>)", adjacent
        "timestamps fall from block ",        // "<earlier> to <later>, away from the boundary"
        " is stamped after block ",           // "block <earlier> ... block <later> (across a gap)"
        " have one timestamp (across a gap)", // "blocks <earlier> and <later> ..."
    ]
    .iter()
    .any(|p| reason.contains(p))
    {
        assert_eq!(blocks.len(), 2, "two blocks in {reason}");
        NoCutoff::Search(CutoffError::NonIncreasingTimestamps { block: blocks[0].max(blocks[1]) })
    } else {
        panic!("unknown cutoff_invalid reason {reason}")
    }
}

fn check_cutoff(v: &Value, reg: &Registry) -> usize {
    let mut n = 0;
    if let Some(c) = v.get("cutoff") {
        let got = cutoff_of(c);
        let want = (u64_of(&c["expected"]["block"]), u64_of(&c["expected"]["timestamp"]));
        assert_eq!(got, Ok(want), "cutoff {c}");
        n += 1;
    }
    for c in v.get("cutoff_invalid").and_then(Value::as_array).into_iter().flatten() {
        let got = cutoff_of(c);
        // conformance: no cutoff
        assert!(got.is_err(), "cutoff_invalid {}: got {got:?}", c["reason"]);
        // program B's own check: the error the reason names
        assert_eq!(got, Err(cutoff_error_of(c)), "cutoff_invalid {}", c["reason"]);
        n += 1;
    }
    for c in v.get("days").and_then(Value::as_array).into_iter().flatten() {
        let got = whole_days(u64_of(&c["T"]), u64_of(&c["acquired"]), u64::from(reg.day_s));
        assert_eq!(got, u64_of(&c["expected"]), "days {c}");
        n += 1;
    }
    n
}

/// Why each of a vector's `malformed_logs` is malformed, in order. The
/// vectors carry no per-log reason, so these follow each `derivation`.
fn malformed_reasons(name: &str) -> Vec<Malformed> {
    use Malformed::*;
    let len = |expected, got| DataLength { expected, got };
    let word = |topic_or_word| AddressWord { topic_or_word };
    match name {
        // TransferSingle data of 3 words; a recipient and an operator topic with
        // high bytes; three TransferBatch layouts of 224 bytes, not 128 + 64n
        // (unequal arrays, a padded values offset, a trailing word); ERC-721
        // data; amounts of 2^64 in TransferSingle and TransferBatch; 63 bytes
        "27-malformed-transfer-logs.json" => vec![
            len("64", 96),
            word("to topic"),
            word("operator topic"),
            len("128 + 64n", 224),
            len("128 + 64n", 224),
            len("128 + 64n", 224),
            Erc721Data,
            AmountTooLarge,
            AmountTooLarge,
            len("64", 63),
        ],
        // RegisterDelegation of 2 words; RevokeDelegation of 2 words;
        // allTokens 2; a sub-delegation `from` word with high bytes; a wallet
        // topic with high bytes; RevokeDelegationUsingSubDelegation of 1 word
        "26-delegation-decoding.json" => {
            vec![len("96", 64), len("32", 64), AllTokens, word("data word `from`"), word("wallet topic"), len("64", 32)]
        }
        other => panic!("{other}: malformed logs without listed reasons"),
    }
}

fn check_decoding(name: &str, v: &Value, reg: &Registry) -> usize {
    let ts = timestamps_of(v.get("timestamps")).expect("typed timestamps");
    let mut n = 0;
    let mut transfers = Vec::new();
    let mut kept = Vec::new();
    for l in v.get("logs").and_then(Value::as_array).into_iter().flatten() {
        let log = raw_log_of(l).expect("a typed log");
        match decode_log(&log, ts[&log.block], reg) {
            Ok(Decoded::Ignored) => {}
            Ok(Decoded::Transfers(t)) => transfers.extend(t),
            Ok(Decoded::Delegation(e)) => {
                if e.is_kept(reg) {
                    kept.push(e);
                }
            }
            Err(e) => panic!("log {l} rejected: {e}"),
        }
    }
    transfers.sort_by_key(|t| t.key());
    let want_t = v.get("expected_transfers").and_then(Value::as_array).cloned().unwrap_or_default();
    assert_eq!(transfers.len(), want_t.len(), "transfer count");
    for (t, w) in transfers.iter().zip(&want_t) {
        let w = w.as_array().expect("transfer tuple");
        assert_eq!(
            (t.block, t.tx_index, t.log_index, t.batch_pos, t.timestamp),
            (u64_of(&w[0]), u64_of(&w[1]), u64_of(&w[2]), u64_of(&w[3]), u64_of(&w[4]))
        );
        assert_eq!(to_hex(&t.tx_hash), w[5].as_str().unwrap());
        assert_eq!(t.contract, addr_of(&w[6]));
        assert_eq!(t.token_id, u256_of(&w[7]));
        assert_eq!((t.from, t.to), (addr_of(&w[8]), addr_of(&w[9])));
        assert_eq!(U256::from_u64(t.amount), u256_of(&w[10]));
        n += 1;
    }
    let want_e = v.get("expected_events").and_then(Value::as_array).cloned().unwrap_or_default();
    assert_eq!(kept.len(), want_e.len(), "kept event count");
    for (e, w) in kept.iter().zip(&want_e) {
        assert_eq!(e.position(), (u64_of(&w["block"]), u64_of(&w["tx_index"]), u64_of(&w["log_index"])));
        assert_eq!(Some(e.kind), kind_of(&w["kind"]));
        assert_eq!((e.w1, e.w2), (addr_of(&w["from"]), addr_of(&w["to"])));
        n += 1;
    }
    let malformed = v.get("malformed_logs").and_then(Value::as_array).cloned().unwrap_or_default();
    if !malformed.is_empty() {
        let reasons = malformed_reasons(name);
        assert_eq!(reasons.len(), malformed.len(), "{name}: malformed log count");
        for (l, reason) in malformed.iter().zip(reasons) {
            let log = raw_log_of(l).expect("a typed log");
            assert_eq!(decode_log(&log, ts[&log.block], reg), Err(reason.clone()), "{name}: {l}");
            // and a cycle input refuses it, at its position, rather than skip it
            let mut input = CycleInput { cutoff_block: log.block, ..CycleInput::default() };
            let got = input.add_logs(std::slice::from_ref(&log), &ts, reg);
            let want = InputInvalid::Malformed { block: log.block, log_index: log.log_index, reason };
            assert_eq!(got, Err(want), "{name}: {l}");
            n += 1;
        }
    }
    n
}

fn check_record(what: &str, r: &Record, want: &Value, reg: &Registry) -> usize {
    let mut n = 0;
    for (k, w) in want.as_object().expect("record") {
        match k.as_str() {
            "balance" => assert_eq!(r.balance, u128::from(u64_of(w)), "{what} balance"),
            "raw" => assert_eq!(r.raw, u128::from(u64_of(w)), "{what} raw"),
            "base" => assert_eq!(r.base, u128::from(u64_of(w)), "{what} base"),
            "boost_c" => assert_eq!(r.beta, u64_of(w), "{what} boost"),
            "final" => assert_eq!(r.final_tdh, u64_of(w), "{what} final"),
            "rate_e4" => assert_eq!(r.rate_e4, u128::from(u64_of(w)), "{what} rate_e4"),
            "tokens" => {
                for (tk, tw) in w.as_object().expect("tokens") {
                    let t = r.tokens.get(&token_key_of(tk, reg)).unwrap_or_else(|| panic!("{what}: no token {tk}"));
                    for (f, fw) in tw.as_object().expect("token") {
                        let got = match f.as_str() {
                            "balance" => t.balance,
                            "raw" => t.raw,
                            "base" => t.base,
                            "final" => u128::from(t.final_tdh),
                            other => panic!("unknown token field {other}"),
                        };
                        assert_eq!(got, u128::from(u64_of(fw)), "{what} {tk} {f}");
                        n += 1;
                    }
                }
                continue;
            }
            other => panic!("unknown record field {other}"),
        }
        n += 1;
    }
    n
}

fn check_expected(name: &str, res: &CycleResult, e: &Value, reg: &Registry) -> usize {
    let mut n = 0;
    for (k, w) in e.as_object().expect("expected") {
        match k.as_str() {
            "H" => {
                assert_eq!(res.h, u64_of(w), "{name}: H");
                n += 1;
            }
            "edition" => {
                for (id, ew) in w.as_object().unwrap() {
                    let got = res.editions.get(&U256::from_dec_str(id).unwrap()).copied();
                    let want = if ew.is_null() { None } else { Some(u64_of(ew)) };
                    assert_eq!(got, want, "{name}: edition {id}");
                    n += 1;
                }
            }
            "rates" => {
                for (tk, rw) in w.as_object().unwrap() {
                    let got = res.rates.get(&token_key_of(tk, reg)).copied().flatten();
                    let want = if rw.is_null() { None } else { Some(u64_of(rw)) };
                    assert_eq!(got, want, "{name}: rate {tk}");
                    n += 1;
                }
            }
            "identities" => {
                for (key, rw) in w.as_object().unwrap() {
                    let r = res.identity_by_key(key).unwrap_or_else(|| panic!("{name}: no identity {key}"));
                    n += check_record(&format!("{name}: identity {key}"), r, rw, reg);
                }
            }
            "wallets" => {
                for (a, rw) in w.as_object().unwrap() {
                    let addr = Address::from_hex(a).unwrap();
                    let r = res.wallets.get(&addr).unwrap_or_else(|| panic!("{name}: no wallet {a}"));
                    n += check_record(&format!("{name}: wallet {a}"), r, rw, reg);
                }
            }
            "absent" => {
                for key in w.as_array().unwrap() {
                    let key = key.as_str().unwrap();
                    assert!(res.identity_by_key(key).is_none(), "{name}: identity {key} has a record");
                    if let Some(a) = Address::from_hex(key) {
                        assert!(!res.wallets.contains_key(&a), "{name}: wallet {key} has a record");
                    }
                    n += 1;
                }
            }
            "totals" => {
                for (f, tw) in w.as_object().unwrap() {
                    let got = match f.as_str() {
                        "final" => u128::from(res.totals.final_tdh),
                        "final_excluding_sinks" => u128::from(res.totals.final_excluding_sinks),
                        "base" => res.totals.base,
                        "raw" => res.totals.raw,
                        other => panic!("unknown total {other}"),
                    };
                    assert_eq!(got, u128::from(u64_of(tw)), "{name}: total {f}");
                    n += 1;
                }
            }
            "clusters" => {
                let want: BTreeSet<Vec<Address>> = w
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| {
                        let mut c: Vec<Address> = c.as_array().unwrap().iter().map(addr_of).collect();
                        c.sort();
                        c
                    })
                    .collect();
                let got: BTreeSet<Vec<Address>> = res.clusters.iter().cloned().collect();
                assert_eq!(got, want, "{name}: clusters");
                assert_eq!(res.clusters.len(), want.len(), "{name}: cluster count");
                n += 1;
            }
            "unclustered" => {
                for a in w.as_array().unwrap() {
                    let a = addr_of(a);
                    assert!(!res.clusters.iter().any(|c| c.contains(&a)), "{name}: {a} is clustered");
                    n += 1;
                }
            }
            // §6.0, §10: the rule version the cycle's source sets
            "rule_version" => {
                assert_eq!(Some(res.rule_version), w.as_str(), "{name}: rule_version");
                n += 1;
            }
            other => panic!("{name}: unknown expected block {other}"),
        }
    }
    n
}

/// Check the reason for an invalid input as well as the error kind.
/// Match each section listed in the reason against the error's sections.
/// Some labels include a prefix, as in `P26 S4.2` in vectors 100 and 101.
/// For reasons referring to `(README, Types)` or listing no sections, check
/// the kind alone. Reject any unknown reason.
fn invalid_matches(err: &NoResult, reason: &str) -> Result<(), String> {
    let sections = reason
        .strip_suffix(')')
        .and_then(|r| r.rsplit_once('('))
        .map(|(_, s)| s)
        .filter(|s| s.starts_with('S') || s.starts_with("P26 S"))
        .map(|s| {
            s.split(", ")
                .map(|p| {
                    let p = p.strip_prefix("P26 ").unwrap_or(p);
                    p.strip_prefix('S').map(str::to_string).unwrap_or_else(|| p.replacen(" S", " ", 1))
                })
                .collect::<Vec<_>>()
        });
    let format_only = reason.ends_with("(README, Types)") || !reason.ends_with(')');
    match sections {
        Some(sections) => {
            if !sections.iter().all(|want| err.section().split('/').any(|s| s == want)) {
                return Err(format!("got {err} (§{}), want {reason}", err.section()));
            }
        }
        None if format_only => {}
        None => return Err(format!("no section in {reason}")),
    }
    let verdict = |ok: bool| if ok { Ok(()) } else { Err(format!("got {err:?}, want {reason}")) };
    // a value outside its type, refused by the reader (vectors 68-71, 75,
    // 77-84)
    let out_of_type = |field: &str, ty: &str| matches!(err, NoResult::OutOfType(e) if e.field == field && e.ty == ty);
    if let Some(rest) = reason.strip_prefix("registry ") {
        // "registry <field> <value> is not a <type> (S10)"
        let field = format!("params.{}", rest.split(' ').next().unwrap_or_default());
        let ty = rest.split_once(" is not a ").map(|(_, t)| t.split(' ').next().unwrap_or_default());
        return verdict(ty.is_some_and(|ty| out_of_type(&field, ty)));
    }
    let typed: &[(&str, &str, &str)] = &[
        ("removed is not a boolean", "raw_logs.removed", "JSON boolean"),
        ("the cutoff timestamp is not a uint64", "cycle.timestamp", "uint64"),
        // vector 77: "a transfer's amount 2^256 is not a uint256 (S3.2)"
        ("a transfer's amount ", "transfers.amount", "uint256"),
        // vectors 78 and 79: "a header timestamp 2^64 + ... is not a uint64 (S3.2)"
        ("a header timestamp ", "timestamps", "uint64"),
        // vector 80: "tx_index -0 is not a uint64 (README, Types)"
        ("tx_index -0 ", "transfers.tx_index", "uint64"),
        // vector 81: "token id \"1\" is a string, not a uint256 (S3.2)"
        ("token id \"", "transfers.token", "uint256"),
        // vector 82: "timestamps key \"01001\" is not the canonical decimal of a block number"
        ("timestamps key \"", "timestamps key", BLOCK_KEY),
        // vector 84: "claim_max key \"01\" is not the canonical decimal of a token id"
        ("claim_max key \"", "claim_max key", TOKEN_KEY),
        // vector 83: "claim_max 2^32 + 310 is not a uint32 (S5.2)"
        ("claim_max ", "claim_max", "uint32"),
    ];
    if let Some((_, field, ty)) = typed.iter().find(|(p, _, _)| reason.starts_with(p)) {
        return verdict(out_of_type(field, ty));
    }
    if format_only {
        return Err(format!("unknown reason {reason}"));
    }
    let NoResult::Invalid(err) = err else {
        return verdict(false);
    };
    let kind = if reason.starts_with("underflow") {
        matches!(err, InputInvalid::Underflow { .. })
    } else if reason.starts_with("duplicate canonical key") {
        matches!(err, InputInvalid::DuplicateTransfer { .. })
    } else if reason.starts_with("a holder of a Meme with E = 0") {
        matches!(err, InputInvalid::ZeroEditionHeld { .. })
    } else if reason.starts_with("H >= 2^53") {
        *err == InputInvalid::OutOfRange(RangeLimit::H)
    } else if reason.starts_with("base * beta >= 2^53") {
        *err == InputInvalid::OutOfRange(RangeLimit::BaseBeta)
    } else if reason.starts_with("transfers of one transaction differ in txHash") {
        matches!(err, InputInvalid::InconsistentTransaction { field: TransactionField::TxHash, .. })
    } else if reason.starts_with("transfers of one transaction differ in timestamp") {
        matches!(err, InputInvalid::InconsistentTransaction { field: TransactionField::Timestamp, .. })
    } else if reason.starts_with("a net movement of 2^64 or more") {
        matches!(err, InputInvalid::OutOfRange(RangeLimit::NetMovement { .. }))
    } else if reason.starts_with("two delegation events at one position") {
        matches!(err, InputInvalid::DuplicateDelegationEvent { .. })
    } else if reason.starts_with("a log given twice") {
        matches!(err, InputInvalid::DuplicateLog { .. })
    } else if reason.starts_with("txIndex decreases as logIndex increases") {
        matches!(err, InputInvalid::InconsistentLogPosition { .. })
    } else if reason.starts_with("a transfer in a block <= B stamped after T") {
        matches!(err, InputInvalid::TimestampAfterCutoff { .. })
    } else if reason.starts_with("a delegation event in a block <= B stamped after T") {
        // vector 100 (D136)
        matches!(err, InputInvalid::EventAfterCutoff { .. })
    } else if reason.starts_with("a balance of 2^64 or more") {
        *err == InputInvalid::OutOfRange(RangeLimit::Balance)
    } else if reason.starts_with("season_starts must start at 1") {
        *err == InputInvalid::Registry(RegistryError::SeasonStarts)
    } else if ["a header below B stamped at T", "block B stamped other than T"].iter().any(|p| reason.starts_with(p)) {
        matches!(err, InputInvalid::HeaderOrder { .. })
    } else if [
        // Vector 63. Supply the log once, raw or decoded.
        "two logs at one (block, logIndex), one of them an ignored raw log",
        // vector 72
        "a decoded transfer at a raw log's (block, logIndex)",
    ]
    .iter()
    .any(|p| reason.starts_with(p))
    {
        matches!(err, InputInvalid::RawAndDecoded { .. })
    } else if reason.starts_with("txIndex falls as logIndex rises") {
        matches!(err, InputInvalid::InconsistentLogPosition { .. })
    } else if reason.starts_with("consolidation_collections is not strictly ascending") {
        *err == InputInvalid::Registry(RegistryError::ListOrder)
    } else if reason.starts_with("consolidation_ungated_max_wallets must be at least 2") {
        // vector 101
        *err == InputInvalid::Registry(RegistryError::ConsolidationUngatedMaxWallets)
    } else if reason.starts_with("a delegation event at the log position of a transfer") {
        // vector 119
        matches!(err, InputInvalid::DuplicateLog { .. })
    } else if reason.starts_with("transfers at one log position differ in txIndex") {
        // vector 120
        matches!(err, InputInvalid::InconsistentLogPosition { .. })
    } else if reason.starts_with("the network's final TDH is 2^53 or more") {
        // vector 126
        *err == InputInvalid::OutOfRange(RangeLimit::TotalFinal)
    } else if let Some(field) = reason.strip_prefix("transfers at one log position differ in ") {
        // vectors 85-87: "... differ in recipient (S3.1)", sender, contract
        let field = field.split(' ').next().unwrap_or_default();
        matches!(err, InputInvalid::OneLogDiffers { field: f, .. } if f.to_string() == field)
    } else {
        return Err(format!("unknown reason {reason}"));
    };
    if kind {
        Ok(())
    } else {
        Err(format!("got {err:?}, want {reason}"))
    }
}

/// Program B's own check, not conformance: the exact error of each negative
/// scenario vector, from its derivation.
fn exact_invalid(name: &str, reg: &Registry) -> NoResult {
    let out_of_type =
        |field: &str, ty, section| NoResult::OutOfType(common::OutOfType { field: field.to_string(), ty, section });
    match name {
        // season_starts [1, 2^256 + 2]
        "68-invalid-registry-out-of-type.json" => out_of_type("params.season_starts", "uint256", "10"),
        // removed: "false"
        "69-invalid-removed-not-boolean.json" => out_of_type("raw_logs.removed", "JSON boolean", "3.1"),
        // day_s 2^64 + 86,400
        "70-invalid-day-s-out-of-type.json" => out_of_type("params.day_s", "uint32", "10"),
        // T = 2^64 + 1,791,676,799
        "71-invalid-timestamp-out-of-range.json" => out_of_type("cycle.timestamp", "uint64", UINT64_SECTIONS),
        // day_s 2^32 + 86,400
        "75-invalid-day-s-uint32.json" => out_of_type("params.day_s", "uint32", "10"),
        // an amount of 2^256 after B
        "77-invalid-amount-out-of-type.json" => out_of_type("transfers.amount", "uint256", "3.2"),
        // timestamps {"1001": 2^64 + 1,783,036,799}, with "raw_logs": [] and with none
        "78-invalid-timestamp-with-empty-raw-logs.json" | "79-invalid-timestamp-without-raw-logs.json" => {
            out_of_type("timestamps", "uint64", UINT64_SECTIONS)
        }
        // "tx_index": -0
        "80-invalid-negative-zero.json" => out_of_type("transfers.tx_index", "uint64", UINT64_SECTIONS),
        // "token": "1"
        "81-invalid-token-id-string.json" => out_of_type("transfers.token", "uint256", "3.2"),
        // timestamps keys "1001" and "01001"
        "82-invalid-timestamps-key-leading-zero.json" => out_of_type("timestamps key", BLOCK_KEY, UINT64_SECTIONS),
        // claim_max {"1": 2^32 + 310}
        "83-invalid-claim-max-out-of-type.json" => out_of_type("claim_max", "uint32", "5.2"),
        // claim_max {"01": 333}
        "84-invalid-claim-max-key-leading-zero.json" => out_of_type("claim_max key", TOKEN_KEY, "3.2/5.2"),
        other => NoResult::Invalid(exact_invalid_input(other, reg)),
    }
}

fn exact_invalid_input(name: &str, reg: &Registry) -> InputInvalid {
    let id = U256::from_u64;
    match name {
        // A holds 1 copy of Meme 1 and sends 2
        "29-invalid-underflow.json" => InputInvalid::Underflow {
            contract: reg.memes,
            token_id: id(1),
            wallet: Address::from_hex("0x00000000000000000000000000000000000000a1").unwrap(),
        },
        // the transfer A -> B in block 1002, twice
        "30-invalid-duplicate-transfer.json" => InputInvalid::DuplicateTransfer { key: (1002, 0, 0, 0) },
        // X holds a copy of Meme 2, E[2] = 0
        "31-invalid-zero-edition-holder.json" => InputInvalid::ZeroEditionHeld { meme_id: id(2) },
        "32-invalid-rate-range.json" => InputInvalid::OutOfRange(RangeLimit::H),
        "33-invalid-final-range.json" => InputInvalid::OutOfRange(RangeLimit::BaseBeta),
        // A holds 1 copy of Meme 1 and sends 2 to W, which returns them in the
        // same transaction: netted it moves nothing, but the test runs before netting
        "44-invalid-underflow-before-netting.json" => InputInvalid::Underflow {
            contract: reg.memes,
            token_id: id(1),
            wallet: Address::from_hex("0x00000000000000000000000000000000000000a1").unwrap(),
        },
        // transaction (2000, 1): A -> R with the FirstGM burn hash, R -> ZERO another
        "48-invalid-transaction-hash.json" => {
            InputInvalid::InconsistentTransaction { block: 2000, tx_index: 1, field: TransactionField::TxHash }
        }
        // transaction (2000, 1): A -> W at T-10d, W -> B one second later
        "49-invalid-transaction-timestamp.json" => {
            InputInvalid::InconsistentTransaction { block: 2000, tx_index: 1, field: TransactionField::Timestamp }
        }
        // transaction (2000, 0): DEAD sends A 2^64 - 1 copies of Meme 1 twice
        "50-invalid-net-amount.json" => InputInvalid::OutOfRange(RangeLimit::NetMovement {
            block: 2000,
            tx_index: 0,
            contract: reg.memes,
            token_id: id(1),
        }),
        // two REVOKE events at (1200, 0, 0), neither kept
        "51-invalid-duplicate-delegation-event.json" => {
            InputInvalid::DuplicateDelegationEvent { position: (1200, 0, 0) }
        }
        // the ApprovalForAll log at (101, 0), given twice
        "52-invalid-duplicate-ignored-log.json" => InputInvalid::DuplicateLog { block: 101, log_index: 0 },
        // block 2000: logIndex 0 in transaction 1, logIndex 1 in transaction 0
        "53-invalid-log-order.json" => InputInvalid::InconsistentLogPosition { block: 2000, log_index: 1, tx_index: 0 },
        // block B - 1 stamped T + 12
        "54-invalid-transfer-after-cutoff.json" => InputInvalid::TimestampAfterCutoff { block: 26_165_480 },
        // A's balance of Meme 1 is 2^65 - 2
        "58-invalid-balance-range.json" => InputInvalid::OutOfRange(RangeLimit::Balance),
        // season_starts [2, 5]
        "60-invalid-registry.json" => InputInvalid::Registry(RegistryError::SeasonStarts),
        // block B - 1 stamped T: not before B's T in the header set
        "61-invalid-log-stamped-at-cutoff.json" => InputInvalid::HeaderOrder { block: 26_165_481 },
        // block B stamped T - 12
        "62-invalid-cutoff-block-timestamp.json" => InputInvalid::HeaderOrder { block: 26_165_481 },
        // The decoded mint and the ignored ApprovalForAll log both
        // claim log index 3 in block 1001.
        "63-invalid-transfer-at-ignored-log.json" => InputInvalid::RawAndDecoded { block: 1001, log_index: 3 },
        // block 1001: the decoded mint at logIndex 2 in transaction 1, the
        // ignored raw log at logIndex 5 in transaction 0
        "64-invalid-ignored-log-order.json" => {
            InputInvalid::InconsistentLogPosition { block: 1001, log_index: 5, tx_index: 0 }
        }
        // consolidation_collections [0x8888...8888, The Memes]
        "66-invalid-registry-list-order.json" => InputInvalid::Registry(RegistryError::ListOrder),
        // a decoded transfer at batchPos 1 of the raw TransferBatch log at (1001, 0)
        "72-invalid-transfer-at-raw-transfer-log.json" => InputInvalid::RawAndDecoded { block: 1001, log_index: 0 },
        // (1001, 0): batchPos 0 mints Meme 1 to A, batchPos 1 Meme 2 to C
        "85-invalid-transfers-at-one-position-recipient.json" => {
            InputInvalid::OneLogDiffers { block: 1001, log_index: 0, field: LogField::Recipient }
        }
        // (1001, 0): batchPos 0 mints Meme 1 to A, batchPos 1 moves Meme 2 from C to A
        "86-invalid-transfers-at-one-position-sender.json" => {
            InputInvalid::OneLogDiffers { block: 1001, log_index: 0, field: LogField::Sender }
        }
        // (1001, 0): batchPos 0 a Memes mint, batchPos 1 a Gradients mint
        "87-invalid-transfers-at-one-position-contract.json" => {
            InputInvalid::OneLogDiffers { block: 1001, log_index: 0, field: LogField::Contract }
        }
        // a use-case-1 event in block 26,215,700 <= B stamped T + 1
        "100-invalid-delegation-event-after-cutoff.json" => InputInvalid::EventAfterCutoff { block: 26_215_700 },
        // consolidation_ungated_max_wallets 1
        "101-invalid-ungated-max-wallets.json" => InputInvalid::Registry(RegistryError::ConsolidationUngatedMaxWallets),
        // (1001, 0): the mint of Meme 1 to A and A's registration of B
        "119-invalid-delegation-event-at-transfer.json" => InputInvalid::DuplicateLog { block: 1001, log_index: 0 },
        // (1001, 0): batchPos 0 in transaction 0, batchPos 1 in transaction 1
        "120-invalid-transfers-at-one-position-tx-index.json" => {
            InputInvalid::InconsistentLogPosition { block: 1001, log_index: 0, tx_index: 1 }
        }
        // 100 finals of 9 x 10^13 and one of 7,199,254,740,992
        "126-invalid-network-final-range.json" => InputInvalid::OutOfRange(RangeLimit::TotalFinal),
        other => panic!("{other}: a negative vector without an exact error"),
    }
}

fn check_cycle(name: &str, v: &Value, reg: &Registry) -> usize {
    assert!(v.get("expected").is_none() || v.get("expected_invalid").is_none(), "{name}: both expected blocks");
    let result = cycle_input_of(v, reg).and_then(|input| Ok(compute_cycle(&input, reg)?));
    match (v.get("expected"), result) {
        (Some(e), Ok(res)) => check_expected(name, &res, e, reg),
        (Some(_), Err(err)) => panic!("{name}: no result: {err}"),
        (None, Ok(_)) => panic!("{name}: produced a result, want {}", v["expected_invalid"]),
        (None, Err(err)) => check_no_result(name, v, err),
    }
}

/// An `expected_invalid` vector, and program B's reason for no result.
fn check_no_result(name: &str, v: &Value, err: NoResult) -> usize {
    // conformance: the input has no result, for whatever reason (P26 §13)
    let reason = v.get("expected_invalid").unwrap_or_else(|| panic!("{name}: no result: {err}"));
    // program B's own checks: the rule the vector was built for
    let reason = reason.as_str().expect("reason");
    invalid_matches(&err, reason).unwrap_or_else(|e| panic!("{name}: {e}"));
    // `exact_invalid` reads only addresses that no negative vector overrides
    assert_eq!(err, exact_invalid(name, &Registry::tdh_v1_4()), "{name}");
    1
}

/// The matching is by kind as well as section: a failure of the same section
/// but another kind, or a reason the matcher does not know, is a mismatch.
#[test]
fn negative_matching_is_strict() {
    let nr = NoResult::Invalid;
    let dup_event = nr(InputInvalid::DuplicateDelegationEvent { position: (1002, 0, 0) });
    assert!(invalid_matches(&dup_event, "duplicate canonical key (S3.1)").is_err());
    let dup_log = nr(InputInvalid::DuplicateLog { block: 1002, log_index: 0 });
    assert!(invalid_matches(&dup_log, "duplicate canonical key (S3.1)").is_err());
    let dup = nr(InputInvalid::DuplicateTransfer { key: (1002, 0, 0, 0) });
    assert!(invalid_matches(&dup, "duplicate canonical key (S3.1)").is_ok());
    assert!(invalid_matches(&dup, "underflow (S7.1)").is_err());
    assert!(invalid_matches(&dup, "a new kind of failure (S3.1)").is_err());
    assert!(invalid_matches(&dup, "duplicate canonical key").is_err());
    assert!(invalid_matches(&nr(InputInvalid::OutOfRange(RangeLimit::G)), "H >= 2^53 (S8.7)").is_err());
    let malformed =
        nr(InputInvalid::Malformed { block: 1, log_index: 0, reason: tdh_b::decode::Malformed::AmountTooLarge });
    assert!(invalid_matches(&malformed, "underflow (S7.1)").is_err());
    // several sections: each must be one of the error's
    let net = nr(InputInvalid::OutOfRange(RangeLimit::NetMovement {
        block: 2000,
        tx_index: 0,
        contract: Address::ZERO,
        token_id: U256::ONE,
    }));
    assert!(invalid_matches(&net, "a net movement of 2^64 or more (S7.1, S8.7)").is_ok());
    assert!(invalid_matches(&net, "a net movement of 2^64 or more (S7.1, S3.2)").is_err());
    let h = nr(InputInvalid::OutOfRange(RangeLimit::H));
    assert!(invalid_matches(&h, "a net movement of 2^64 or more (S8.7)").is_err());
    let hash = nr(InputInvalid::InconsistentTransaction { block: 2000, tx_index: 1, field: TransactionField::TxHash });
    assert!(invalid_matches(&hash, "transfers of one transaction differ in txHash (S3.2)").is_ok());
    assert!(invalid_matches(&hash, "transfers of one transaction differ in timestamp (S3.2)").is_err());
    // cutoff reasons parse to one exact error
    let c = serde_json::json!({ "reason": "block b + 1 = 102 is not finalized", "finalized": 101 });
    assert_eq!(cutoff_error_of(&c), NoCutoff::Search(CutoffError::NotFinal { next: 102, finalized: 101 }));
    let c = serde_json::json!({ "reason": "timestamps do not increase (101 > 102)" });
    assert_eq!(cutoff_error_of(&c), NoCutoff::Search(CutoffError::NonIncreasingTimestamps { block: 102 }));
    let c = serde_json::json!({ "reason": "block 90 is stamped after block 100 (across a gap)" });
    assert_eq!(cutoff_error_of(&c), NoCutoff::Search(CutoffError::NonIncreasingTimestamps { block: 100 }));
    // the kinds of vector 74
    let c = serde_json::json!({ "reason": "20261032 is not a calendar date (S4.1)" });
    assert_eq!(cutoff_error_of(&c), NoCutoff::NotACycleDate);
    let c = serde_json::json!({ "reason": "19691231 is before 1970-01-01: no cycle day (S4.1, P28 cycleDay)" });
    assert_eq!(cutoff_error_of(&c), NoCutoff::NotACycleDate);
    let top = "no header pair straddles the boundary, and block 2^64 - 1 has no next block (S4.2)";
    assert_eq!(cutoff_error_of(&serde_json::json!({ "reason": top })), NoCutoff::Search(CutoffError::NoStraddle));
    // the new kinds: section and kind both
    let order = nr(InputInvalid::InconsistentLogPosition { block: 2000, log_index: 1, tx_index: 0 });
    assert!(invalid_matches(&order, "txIndex decreases as logIndex increases within a block (S3.1)").is_ok());
    assert!(invalid_matches(&order, "a log given twice (S3.1)").is_err());
    let seasons = nr(InputInvalid::Registry(RegistryError::SeasonStarts));
    assert!(invalid_matches(&seasons, "season_starts must start at 1 (S5.4, S10)").is_ok());
    let sinks = nr(InputInvalid::Registry(RegistryError::SinksWithoutZero));
    assert!(invalid_matches(&sinks, "season_starts must start at 1 (S5.4, S10)").is_err());
    let raw = nr(InputInvalid::OutOfRange(RangeLimit::Raw));
    assert!(invalid_matches(&raw, "a balance of 2^64 or more (S8.7)").is_err());
    // the kinds of vectors 61-66
    let header = nr(InputInvalid::HeaderOrder { block: 26_165_481 });
    assert!(invalid_matches(&header, "a header below B stamped at T (S4.2)").is_ok());
    assert!(invalid_matches(&header, "block B stamped other than T (S4.2)").is_ok());
    let late = nr(InputInvalid::TimestampAfterCutoff { block: 26_165_480 });
    assert!(invalid_matches(&late, "a header below B stamped at T (S4.2)").is_err());
    let raw_and_decoded = nr(InputInvalid::RawAndDecoded { block: 1001, log_index: 3 });
    let at_ignored = "two logs at one (block, logIndex), one of them an ignored raw log (S3.1)";
    assert!(invalid_matches(&raw_and_decoded, at_ignored).is_ok());
    assert!(invalid_matches(&dup_log, at_ignored).is_err());
    assert!(invalid_matches(&order, at_ignored).is_err());
    let across = "txIndex falls as logIndex rises, across an ignored raw log (S3.1)";
    assert!(invalid_matches(&order, across).is_ok());
    assert!(invalid_matches(&dup_log, across).is_err());
    let lists = nr(InputInvalid::Registry(RegistryError::ListOrder));
    let unordered = "consolidation_collections is not strictly ascending (S10)";
    assert!(invalid_matches(&lists, unordered).is_ok());
    assert!(invalid_matches(&seasons, unordered).is_err());
    // the kinds of vectors 68-72: a value outside its type, by field and type
    let at_raw = "a decoded transfer at a raw log's (block, logIndex) (S3.1)";
    assert!(invalid_matches(&raw_and_decoded, at_raw).is_ok());
    assert!(invalid_matches(&dup_log, at_raw).is_err());
    let out = |field: &str, ty, section| NoResult::OutOfType(common::OutOfType { field: field.into(), ty, section });
    let day_s = out("params.day_s", "uint32", "10");
    assert!(invalid_matches(&day_s, "registry day_s 2^64 + 86,400 is not a uint32 (S10)").is_ok());
    assert!(invalid_matches(&day_s, "registry day_s 2^64 + 86,400 is not a uint64 (S10)").is_err());
    assert!(invalid_matches(&day_s, "registry season_starts entry 2^256 + 2 is not a uint256 (S10)").is_err());
    assert!(invalid_matches(&seasons, "registry day_s 2^64 + 86,400 is not a uint32 (S10)").is_err());
    let removed = out("raw_logs.removed", "JSON boolean", "3.1");
    assert!(invalid_matches(&removed, "removed is not a boolean (S3.1)").is_ok());
    assert!(invalid_matches(&removed, "removed is not a boolean (S3.2)").is_err());
    let t = out("cycle.timestamp", "uint64", UINT64_SECTIONS);
    assert!(invalid_matches(&t, "the cutoff timestamp is not a uint64 (S3.2, P28 S2.3)").is_ok());
    assert!(invalid_matches(&t, "the cutoff timestamp is not a uint64 (S3.2, P28 S2.4)").is_err());
    let b = out("cycle.block", "uint64", UINT64_SECTIONS);
    assert!(invalid_matches(&b, "the cutoff timestamp is not a uint64 (S3.2, P28 S2.3)").is_err());
    // the kinds of vectors 75-87: by field and type, or by the differing field
    let amount = out("transfers.amount", "uint256", "3.2");
    assert!(invalid_matches(&amount, "a transfer's amount 2^256 is not a uint256 (S3.2)").is_ok());
    assert!(invalid_matches(&amount, "a transfer's amount 2^256 is not a uint256 (S3.1)").is_err());
    assert!(invalid_matches(&amount, "token id \"1\" is a string, not a uint256 (S3.2)").is_err());
    let neg_zero = out("transfers.tx_index", "uint64", UINT64_SECTIONS);
    assert!(invalid_matches(&neg_zero, "tx_index -0 is not a uint64 (README, Types)").is_ok());
    assert!(invalid_matches(&b, "tx_index -0 is not a uint64 (README, Types)").is_err());
    let key = out("timestamps key", BLOCK_KEY, UINT64_SECTIONS);
    let leading = "timestamps key \"01001\" is not the canonical decimal of a block number";
    assert!(invalid_matches(&key, leading).is_ok());
    assert!(invalid_matches(&out("timestamps", "uint64", UINT64_SECTIONS), leading).is_err());
    let claim = out("claim_max", "uint32", "5.2");
    assert!(invalid_matches(&claim, "claim_max 2^32 + 310 is not a uint32 (S5.2)").is_ok());
    assert!(invalid_matches(&claim, "claim_max key \"01\" is not the canonical decimal of a token id").is_err());
    let recipient = nr(InputInvalid::OneLogDiffers { block: 1001, log_index: 0, field: LogField::Recipient });
    assert!(invalid_matches(&recipient, "transfers at one log position differ in recipient (S3.1)").is_ok());
    assert!(invalid_matches(&recipient, "transfers at one log position differ in sender (S3.1)").is_err());
    assert!(invalid_matches(&dup_log, "transfers at one log position differ in recipient (S3.1)").is_err());
    assert!(invalid_matches(&recipient, "a new kind of failure").is_err());
    // the kinds of vectors 100 and 101, their sections
    // named "P26 S4.2" and "P26 S10"
    let event_late = nr(InputInvalid::EventAfterCutoff { block: 26_215_700 });
    let event_reason = "a delegation event in a block <= B stamped after T (P26 S4.2)";
    assert!(invalid_matches(&event_late, event_reason).is_ok());
    assert!(invalid_matches(&late, event_reason).is_err());
    assert!(invalid_matches(&event_late, "a transfer in a block <= B stamped after T (S4.2)").is_err());
    assert!(invalid_matches(&event_late, "a delegation event in a block <= B stamped after T (P26 S3.1)").is_err());
    let ungated = nr(InputInvalid::Registry(RegistryError::ConsolidationUngatedMaxWallets));
    let ungated_reason = "consolidation_ungated_max_wallets must be at least 2 (P26 S10)";
    assert!(invalid_matches(&ungated, ungated_reason).is_ok());
    assert!(
        invalid_matches(&nr(InputInvalid::Registry(RegistryError::ConsolidationMaxWallets)), ungated_reason).is_err()
    );
    assert!(invalid_matches(&ungated, "consolidation_ungated_max_wallets must be at least 2 (P26 S6.3)").is_err());
    // vector 88's cutoff reasons
    let c = serde_json::json!({ "reason": "header key \"+26165481\" is not the canonical decimal of a block number" });
    assert_eq!(
        cutoff_error_of(&c),
        NoCutoff::OutOfType(OutOfType { field: "headers key".into(), ty: BLOCK_KEY, section: UINT64_SECTIONS })
    );
    let c = serde_json::json!({ "reason": "finalized \"26165482\" is a string, not a uint64" });
    assert_eq!(
        cutoff_error_of(&c),
        NoCutoff::OutOfType(OutOfType { field: "finalized".into(), ty: "uint64", section: UINT64_SECTIONS })
    );
}

/// With no `use_case`, the event takes the registry's value. The default
/// is 999. An explicit `use_case` keeps its own value.
#[test]
fn event_without_use_case_has_the_registry_value() {
    let e = serde_json::json!({
        "block": 1100, "tx_index": 0, "log_index": 0, "kind": "REGISTER", "collection": "memes",
        "from": "0x00000000000000000000000000000000000000a1",
        "to": "0x00000000000000000000000000000000000000b2",
    });
    let v1_4 = registry_with(None).unwrap();
    let other = registry_with(Some(&serde_json::json!({ "consolidation_use_case": 1000 }))).unwrap();
    assert_eq!(event_of(&e, &v1_4).unwrap().use_case, U256::from_u64(999));
    let ev = event_of(&e, &other).unwrap();
    assert_eq!(ev.use_case, U256::from_u64(1000));
    assert!(ev.is_kept(&other) && !ev.is_kept(&v1_4));
    let mut given = e.clone();
    given["use_case"] = serde_json::json!(999);
    assert_eq!(event_of(&given, &other).unwrap().use_case, U256::from_u64(999));
    assert!(!event_of(&given, &other).unwrap().is_kept(&other));
}

/// A decoded event can omit `timestamp`. If present, the timestamp must
/// fit a `uint64`. The registry checks the group size as a `uint32` and
/// the activation time as a `uint64`.
#[test]
fn event_timestamp_is_optional() {
    let mut e = serde_json::json!({
        "block": 1100, "tx_index": 0, "log_index": 0, "kind": "REGISTER", "collection": "memes",
        "from": "0x00000000000000000000000000000000000000a1",
        "to": "0x00000000000000000000000000000000000000b2",
    });
    let reg = registry_with(None).unwrap();
    assert_eq!(event_of(&e, &reg).unwrap().timestamp, None);
    e["timestamp"] = serde_json::json!(1_792_022_400u64);
    assert_eq!(event_of(&e, &reg).unwrap().timestamp, Some(1_792_022_400));
    e["timestamp"] = serde_json::json!(0);
    assert_eq!(event_of(&e, &reg).unwrap().timestamp, Some(0));
    e["timestamp"] = serde_json::json!(u64::MAX);
    assert_eq!(event_of(&e, &reg).unwrap().timestamp, Some(u64::MAX));
    let params = serde_json::json!({
        "consolidation_ungated_max_wallets": 4294967295u64, "consolidation_gate_activation_s": u64::MAX
    });
    let reg = registry_with(Some(&params)).unwrap();
    assert_eq!((reg.consolidation_ungated_max_wallets, reg.consolidation_gate_activation_s), (u32::MAX, u64::MAX));
    let v1_4 = Registry::tdh_v1_4();
    assert_eq!(
        (v1_4.consolidation_max_wallets, v1_4.consolidation_ungated_max_wallets, v1_4.consolidation_gate_activation_s),
        (4, 3, 1_792_022_400)
    );
}

/// Reads a vector's text as program B does: the whole file's format first,
/// then the registry and the cycle's inputs, each value at its type.
fn read_text(text: &str) -> Result<Result<CycleInput, NoResult>, NoVector> {
    let v = parse(text, &[])?;
    Ok(registry_with(v.get("params")).map_err(NoResult::from).and_then(|r| cycle_input_of(&v, &r)))
}

/// Check the type and encoding of every input, including logs and
/// transfers after the cutoff, and timestamps that no log uses.
/// A value outside its type or in the wrong encoding gives no result.
#[test]
fn every_input_value_is_read_at_its_type() {
    let base = || {
        serde_json::json!({
            "params": { "season_starts": [1] },
            "cycle": { "block": 2000, "timestamp": 1_791_676_799u64 },
            "transfers": [{
                "block": 1001, "tx_index": 0, "log_index": 0, "batch_pos": 0, "timestamp": 1_783_036_799u64,
                "tx": format!("0x{}", "11".repeat(32)), "contract": "memes", "token": 1,
                "from": "0x0000000000000000000000000000000000000000",
                "to": "0x00000000000000000000000000000000000000a1", "amount": 1
            }],
            "consolidation_events": [{
                "block": 1100, "tx_index": 0, "log_index": 0, "kind": "REGISTER", "collection": "memes",
                "from": "0x00000000000000000000000000000000000000a1",
                "to": "0x00000000000000000000000000000000000000b2"
            }],
            "raw_logs": [{
                "address": "0x33fd426905f149f8376e227d0c9d3340aad17af1",
                "topics": [format!("0x{}", "12".repeat(32))], "data": "0x",
                "blockNumber": "0x3ea", "transactionIndex": "0x0", "logIndex": "0x0",
                "transactionHash": format!("0x{}", "13".repeat(32))
            }],
            "timestamps": { "1002": 1_783_036_800u64 },
            "claim_max": { "1": 333 }
        })
    };
    let read = |v: &Value| read_text(&v.to_string()).expect("in the format");
    let input = read(&base()).expect("a typed input");
    assert_eq!((input.transfers.len(), input.delegation_events.len(), input.log_items.len()), (1, 1, 1));
    assert_eq!(input.claim_max.get(&U256::ONE), Some(&333));
    let num = |s: &str| serde_json::from_str::<Value>(s).unwrap();
    let set = |v: &mut Value, path: &[&str], value: Value| {
        let mut at = v;
        for k in &path[..path.len() - 1] {
            at = if let Ok(i) = k.parse::<usize>() { &mut at[i] } else { &mut at[*k] };
        }
        at[path[path.len() - 1]] = value;
    };
    let malformed = |path: &[&str], value: Value| {
        let mut v = base();
        set(&mut v, path, value.clone());
        match read(&v) {
            Err(NoResult::OutOfType(_)) => {}
            other => panic!("{path:?} = {value}: {other:?}"),
        }
    };
    let top64 = "18446744073709551616";
    let top256 = "115792089237316195423570985008687907853269984665640564039457584007913129639936";
    for (path, value) in [
        (&["cycle", "block"][..], num(top64)),
        (&["cycle", "timestamp"], num("1.5")),
        (&["cycle", "timestamp"], num("1e3")),
        (&["cycle", "timestamp"], num("-1")),
        (&["cycle", "timestamp"], num("-0")),
        (&["cycle", "timestamp"], Value::from("1791676799")),
        (&["transfers", "0", "token"], Value::from("1")),
        (&["transfers", "0", "token"], num(top256)),
        (&["transfers", "0", "amount"], Value::from(true)),
        (&["transfers", "0", "amount"], num("-1")),
        (&["transfers", "0", "amount"], num("-0")),
        (&["transfers", "0", "amount"], num("1.0")),
        (&["transfers", "0", "amount"], num(top256)),
        (&["transfers", "0", "amount"], Value::from("1")),
        (&["transfers", "0", "log_index"], num(top64)),
        (&["transfers", "0", "tx_index"], num("-0")),
        (&["transfers", "0", "tx"], Value::from("0x11")),
        (&["consolidation_events", "0", "use_case"], num(&format!("2{}", "0".repeat(77)))),
        (&["consolidation_events", "0", "use_case"], Value::from("999")),
        (&["consolidation_events", "0", "collection"], Value::from("punks")),
        (&["consolidation_events", "0", "timestamp"], num(top64)),
        (&["consolidation_events", "0", "timestamp"], num("-1")),
        (&["consolidation_events", "0", "timestamp"], num("-0")),
        (&["consolidation_events", "0", "timestamp"], num("1.5")),
        (&["consolidation_events", "0", "timestamp"], num("1e3")),
        (&["consolidation_events", "0", "timestamp"], Value::from("1792022400")),
        (&["consolidation_events", "0", "timestamp"], Value::Null),
        (&["consolidation_events", "0", "timestamp"], Value::from(true)),
        (&["raw_logs", "0", "removed"], Value::from("false")),
        (&["raw_logs", "0", "removed"], Value::Null),
        (&["raw_logs", "0", "removed"], Value::from(0)),
        (&["raw_logs", "0", "blockNumber"], Value::from(1002)),
        (&["raw_logs", "0", "logIndex"], Value::from("0x10000000000000000")),
        (&["raw_logs", "0", "data"], Value::from("0x1")),
        (&["timestamps", "1002"], num(top64)),
        (&["timestamps", "1002"], num("-0")),
        (&["timestamps", "1002"], Value::from("1783036800")),
        (&["claim_max", "1"], num("4294967296")),
        (&["claim_max", "1"], num("-0")),
        (&["claim_max", "1"], Value::from("333")),
        (&["params", "day_s"], num("4294967296")),
        (&["params", "day_s"], num("4295053696")),
        (&["params", "firstgm_edition_adjustment"], num("9223372036854775808")),
        (&["params", "firstgm_edition_adjustment"], num("-0")),
        (&["params", "consolidation_max_wallets"], num("-1")),
        (&["params", "consolidation_ungated_max_wallets"], num("4294967296")),
        (&["params", "consolidation_ungated_max_wallets"], num("-1")),
        (&["params", "consolidation_gate_activation_s"], num(top64)),
        (&["params", "consolidation_gate_activation_s"], Value::from("1792022400")),
        (&["params", "season_starts"], Value::from(1)),
    ] {
        malformed(path, value);
    }
    // map keys: the canonical decimal of the integer, so no two keys name
    // one value (vectors 82, 84, 88)
    for key in ["01002", "+1002", " 1002", "1e3", "0x3ea", "", "-1"] {
        let mut v = base();
        v["timestamps"].as_object_mut().unwrap().insert(key.into(), num("1783036800"));
        assert!(matches!(read(&v), Err(NoResult::OutOfType(_))), "timestamps key {key:?}");
        let mut v = base();
        v["claim_max"].as_object_mut().unwrap().insert(key.into(), num("1"));
        assert!(matches!(read(&v), Err(NoResult::OutOfType(_))), "claim_max key {key:?}");
    }
    let mut zero = base();
    zero["timestamps"]["0"] = num("1");
    zero["claim_max"]["0"] = num("1");
    assert!(read(&zero).is_ok(), "0 is canonical");
    // the int64 takes a minus sign on a negative value
    let mut adj = base();
    adj["params"]["firstgm_edition_adjustment"] = num("-2588");
    assert!(read(&adj).is_ok());
    // a raw log after B and one marked removed are no inputs, but their
    // values are typed all the same; other members of a raw log are not read
    malformed(&["raw_logs", "0", "blockNumber"], Value::from("0x10000000000000000"));
    let mut late = base();
    late["raw_logs"][0]["blockNumber"] = Value::from("0x7d1");
    late["raw_logs"][0]["removed"] = Value::from(true);
    late["raw_logs"][0]["blockHash"] = Value::from(17);
    assert!(read(&late).is_ok());
    late["raw_logs"][0]["removed"] = Value::from("true");
    assert!(matches!(read(&late), Err(NoResult::OutOfType(_))));
    // timestamps are read wherever they appear: unused, beside an empty
    // raw_logs, without raw_logs (vectors 78 and 79)
    let mut unused = base();
    unused["timestamps"]["5"] = num(top64);
    assert!(matches!(read(&unused), Err(NoResult::OutOfType(_))));
    unused["raw_logs"] = serde_json::json!([]);
    assert!(matches!(read(&unused), Err(NoResult::OutOfType(_))));
    unused.as_object_mut().unwrap().remove("raw_logs");
    assert!(matches!(read(&unused), Err(NoResult::OutOfType(_))));
    // a decoded amount of 2^64 to 2^256 - 1 is in its uint256 type: no
    // result in a block <= B (P26 §3.2), not an input after it (vector 76);
    // 2^256 is malformed after B too (vector 77)
    let mut big = base();
    big["transfers"][0]["amount"] = num(&format!("1{}", "0".repeat(70)));
    assert_eq!(read(&big), Err(NoResult::AmountTooLarge { key: (1001, 0, 0, 0) }));
    big["transfers"][0]["block"] = Value::from(2001);
    assert_eq!(read(&big).map(|i| i.transfers.len()), Ok(0));
    big["transfers"][0]["amount"] = num(&U256::from_be_bytes(&[0xff; 32]).to_dec_string());
    assert_eq!(read(&big).map(|i| i.transfers.len()), Ok(0));
    big["transfers"][0]["amount"] = num(top256);
    assert!(matches!(read(&big), Err(NoResult::OutOfType(_))));
}

/// Check the file format first. A malformed file fails this check even
/// if a later step would reject an input for another reason.
#[test]
fn files_that_are_no_vector() {
    let good = r#"{"cycle": {"block": 2000, "timestamp": 1791676799},
        "transfers": [{"block": 1001, "tx_index": 0, "log_index": 0, "batch_pos": 0, "timestamp": 1783036799,
            "tx": "0x1111111111111111111111111111111111111111111111111111111111111111", "contract": "memes",
            "token": 1, "from": "0x0000000000000000000000000000000000000000",
            "to": "0x00000000000000000000000000000000000000a1", "amount": 1}]}"#;
    assert!(read_text(good).unwrap().is_ok());
    let no_vector = |text: &str| assert!(read_text(text).is_err(), "{text}");
    // not JSON: a leading zero, a + sign, NaN, a trailing comma
    no_vector(&good.replace("\"amount\": 1", "\"amount\": 01"));
    no_vector(&good.replace("\"amount\": 1", "\"amount\": +1"));
    no_vector(&good.replace("\"amount\": 1", "\"amount\": NaN"));
    no_vector(&good.replace("\"amount\": 1}", "\"amount\": 1,}"));
    // a member named twice, at the top or deep, and after unescaping;
    // the duplicate is caught even beside a value outside its type
    no_vector(&good.replace("\"amount\": 1", "\"amount\": 1, \"amount\": 1"));
    no_vector(&good.replace("\"amount\": 1", "\"amount\": 1, \"\\u0061mount\": 1"));
    no_vector(&good.replace("{\"cycle\"", "{\"params\": {}, \"params\": {}, \"cycle\""));
    no_vector(&good.replace("\"amount\": 1", "\"amount\": -0, \"token\": 1"));
    // a missing field: a transfer's, the cycle's, the cycle itself
    no_vector(&good.replace("\"batch_pos\": 0, ", ""));
    no_vector(&good.replace("\"block\": 2000, ", ""));
    no_vector(&good.replace("\"cycle\": {\"block\": 2000, \"timestamp\": 1791676799},", ""));
    // a missing field behind a value outside its type
    no_vector(&good.replace("\"token\": 1", "\"token\": \"1\"").replace("\"batch_pos\": 0, ", ""));
    // containers of the wrong kind
    no_vector(&good.replace("\"transfers\": [{", "\"transfers\": {\"0\": {").replace("1}]}", "1}}}"));
    no_vector(&good.replace("{\"cycle\"", "{\"params\": null, \"cycle\""));
    no_vector(&good.replace("{\"cycle\"", "{\"timestamps\": [], \"cycle\""));
    no_vector(&good.replace("{\"cycle\"", "{\"claim_max\": null, \"cycle\""));
    no_vector(&good.replace("{\"cycle\"", "{\"consolidation_events\": [7], \"cycle\""));
    // unknown keys and names, a kind or a contract outside the format
    no_vector(&good.replace("{\"cycle\"", "{\"transfer\": [], \"cycle\""));
    no_vector(&good.replace("{\"cycle\"", "{\"params\": {\"day_length\": 86400}, \"cycle\""));
    no_vector(&good.replace("\"amount\": 1", "\"amount\": 1, \"note\": 1"));
    no_vector(&good.replace("\"contract\": \"memes\"", "\"contract\": \"0x33fd426905f149f8376e227d0c9d3340aad17af1\""));
    no_vector(&good.replace("\"contract\": \"memes\"", "\"contract\": \"punks\""));
    let event = r#""consolidation_events": [{"block": 1100, "tx_index": 0, "log_index": 0, "kind": "DELEGATE",
        "collection": "memes", "from": "0x00000000000000000000000000000000000000a1",
        "to": "0x00000000000000000000000000000000000000b2"}], "cycle""#;
    no_vector(&good.replacen("\"cycle\"", event, 1));
    assert!(read_text(&good.replacen("\"cycle\"", &event.replace("DELEGATE", "REVOKE"), 1)).unwrap().is_ok());
    // a raw log without one of its seven fields, and raw logs without
    // timestamps
    let log = r#""raw_logs": [{"address": "0x33fd426905f149f8376e227d0c9d3340aad17af1",
        "topics": ["0x1212121212121212121212121212121212121212121212121212121212121212"], "data": "0x",
        "blockNumber": "0x3ea", "transactionIndex": "0x0", "logIndex": "0x0",
        "transactionHash": "0x1313131313131313131313131313131313131313131313131313131313131313"}], "cycle""#;
    no_vector(&good.replacen("\"cycle\"", log, 1));
    let with_ts = format!("\"timestamps\": {{\"1002\": 1783036800}}, {log}");
    assert!(read_text(&good.replacen("\"cycle\"", &with_ts, 1)).unwrap().is_ok());
    no_vector(&good.replacen("\"cycle\"", &with_ts.replace("\"logIndex\": \"0x0\",", ""), 1));
    // the difftest's own keys only where its runner names them
    let case = good.replacen("{\"cycle\"", "{\"difftest\": {}, \"cycle\"", 1);
    no_vector(&case);
    assert!(parse(&case, &["difftest"]).is_ok());
    // the scan for duplicates reads strings whole
    assert_eq!(duplicate_member(r#"{"a": "{\"a\": 1, \"a\": 2}", "b": [{"a": 1}, {"a": 2}]}"#), None);
    assert_eq!(duplicate_member(r#"{"a": {"b": 1, "c": {"b": 2}}, "d": {"b": 3, "b" : 4}}"#), Some("b".into()));
}

macro_rules! vectors {
    ($($test:ident => $file:literal),* $(,)?) => {
        $(
            #[test]
            fn $test() {
                let n = run($file);
                println!("{}: {} checks", $file, n);
            }
        )*

        const FILES: &[&str] = &[$($file),*];
    };
}

vectors! {
    v01_zero => "01-zero.json",
    v02_single_erc721 => "02-single-erc721.json",
    v03_erc1155_editions => "03-erc1155-editions.json",
    v04_mid_period_transfer => "04-mid-period-transfer.json",
    v05_same_block_out_then_in => "05-same-block-out-then-in.json",
    v06_consolidation_age_carry => "06-consolidation-age-carry.json",
    v07_consolidation_lifo_from_end => "07-consolidation-lifo-from-end.json",
    v08_burns => "08-burns.json",
    v09_firstgm => "09-firstgm.json",
    v10_boost_tiers => "10-boost-tiers.json",
    v11_edition_floors => "11-edition-floors.json",
    v12_rounding_boundaries => "12-rounding-boundaries.json",
    v12b_final_ties => "12b-final-ties.json",
    v13_log_decoding => "13-log-decoding.json",
    v14_consolidation_clusters => "14-consolidation-clusters.json",
    v15_cutoff_and_days => "15-cutoff-and-days.json",
    v16_cluster_same_block => "16-cluster-same-block.json",
    v17_creation_mint_eligibility => "17-creation-mint-eligibility.json",
    v18_erc721_round_trip => "18-erc721-round-trip.json",
    v19_season_count => "19-season-count.json",
    v20_held_zero_day => "20-held-zero-day.json",
    v21_zero_edition => "21-zero-edition.json",
    v22_no_eligible_meme => "22-no-eligible-meme.json",
    v23_identity_sums => "23-identity-sums.json",
    v24_ages_and_counts => "24-ages-and-counts.json",
    v25_raw_log_cycle => "25-raw-log-cycle.json",
    v26_delegation_decoding => "26-delegation-decoding.json",
    v27_malformed_transfer_logs => "27-malformed-transfer-logs.json",
    v28_registry_hash => "28-registry-hash.json",
    v29_invalid_underflow => "29-invalid-underflow.json",
    v30_invalid_duplicate_transfer => "30-invalid-duplicate-transfer.json",
    v31_invalid_zero_edition_holder => "31-invalid-zero-edition-holder.json",
    v32_invalid_rate_range => "32-invalid-rate-range.json",
    v33_invalid_final_range => "33-invalid-final-range.json",
    v34_cutoff_edges => "34-cutoff-edges.json",
    v35_edition_floor_threshold => "35-edition-floor-threshold.json",
    v36_erc1155_send_and_return => "36-erc1155-send-and-return.json",
    v37_pass_through_cluster_carry => "37-pass-through-cluster-carry.json",
    v38_pairing_order => "38-pairing-order.json",
    v39_mint_forwarded => "39-mint-forwarded.json",
    v40_mint_and_burn_in_one_transaction => "40-mint-and-burn-in-one-transaction.json",
    v41_firstgm_netting => "41-firstgm-netting.json",
    v42_batch_repeated_id => "42-batch-repeated-id.json",
    v43_different_transactions => "43-different-transactions.json",
    v44_invalid_underflow_before_netting => "44-invalid-underflow-before-netting.json",
    v45_inserted_round_trip => "45-inserted-round-trip.json",
    v46_round_trip_before_sale => "46-round-trip-before-sale.json",
    v47_sink_round_trip => "47-sink-round-trip.json",
    v48_invalid_transaction_hash => "48-invalid-transaction-hash.json",
    v49_invalid_transaction_timestamp => "49-invalid-transaction-timestamp.json",
    v50_invalid_net_amount => "50-invalid-net-amount.json",
    v51_invalid_duplicate_delegation_event => "51-invalid-duplicate-delegation-event.json",
    v52_invalid_duplicate_ignored_log => "52-invalid-duplicate-ignored-log.json",
    v53_invalid_log_order => "53-invalid-log-order.json",
    v54_invalid_transfer_after_cutoff => "54-invalid-transfer-after-cutoff.json",
    v55_cutoff_header_order => "55-cutoff-header-order.json",
    v56_zero_to_zero => "56-zero-to-zero.json",
    v57_consolidated_sink => "57-consolidated-sink.json",
    v58_invalid_balance_range => "58-invalid-balance-range.json",
    v59_registry_overrides => "59-registry-overrides.json",
    v60_invalid_registry => "60-invalid-registry.json",
    v61_invalid_log_stamped_at_cutoff => "61-invalid-log-stamped-at-cutoff.json",
    v62_invalid_cutoff_block_timestamp => "62-invalid-cutoff-block-timestamp.json",
    v63_invalid_transfer_at_ignored_log => "63-invalid-transfer-at-ignored-log.json",
    v64_invalid_ignored_log_order => "64-invalid-ignored-log-order.json",
    v65_registry_lists => "65-registry-lists.json",
    v66_invalid_registry_list_order => "66-invalid-registry-list-order.json",
    v67_removed_logs => "67-removed-logs.json",
    v68_invalid_registry_out_of_type => "68-invalid-registry-out-of-type.json",
    v69_invalid_removed_not_boolean => "69-invalid-removed-not-boolean.json",
    v70_invalid_day_s_out_of_type => "70-invalid-day-s-out-of-type.json",
    v71_invalid_timestamp_out_of_range => "71-invalid-timestamp-out-of-range.json",
    v72_invalid_transfer_at_raw_transfer_log => "72-invalid-transfer-at-raw-transfer-log.json",
    v73_registry_uint256 => "73-registry-uint256.json",
    v74_cutoff_dates_and_top_block => "74-cutoff-dates-and-top-block.json",
    v75_invalid_day_s_uint32 => "75-invalid-day-s-uint32.json",
    v76_amounts_after_cutoff => "76-amounts-after-cutoff.json",
    v77_invalid_amount_out_of_type => "77-invalid-amount-out-of-type.json",
    v78_invalid_timestamp_with_empty_raw_logs => "78-invalid-timestamp-with-empty-raw-logs.json",
    v79_invalid_timestamp_without_raw_logs => "79-invalid-timestamp-without-raw-logs.json",
    v80_invalid_negative_zero => "80-invalid-negative-zero.json",
    v81_invalid_token_id_string => "81-invalid-token-id-string.json",
    v82_invalid_timestamps_key_leading_zero => "82-invalid-timestamps-key-leading-zero.json",
    v83_invalid_claim_max_out_of_type => "83-invalid-claim-max-out-of-type.json",
    v84_invalid_claim_max_key_leading_zero => "84-invalid-claim-max-key-leading-zero.json",
    v85_invalid_transfers_at_one_position_recipient => "85-invalid-transfers-at-one-position-recipient.json",
    v86_invalid_transfers_at_one_position_sender => "86-invalid-transfers-at-one-position-sender.json",
    v87_invalid_transfers_at_one_position_contract => "87-invalid-transfers-at-one-position-contract.json",
    v88_cutoff_header_keys => "88-cutoff-header-keys.json",
    v89_four_wallet_fresh_links => "89-four-wallet-fresh-links.json",
    v90_four_wallet_gate_fails => "90-four-wallet-gate-fails.json",
    v91_gate_boundary_second => "91-gate-boundary-second.json",
    v92_reregistration_refreshes_time => "92-reregistration-refreshes-time.json",
    v93_revoke_clears_time => "93-revoke-clears-time.json",
    v94_gate_member_m => "94-gate-member-m.json",
    v95_same_block_pair_key_order => "95-same-block-pair-key-order.json",
    v96_fifth_wallet_refused => "96-fifth-wallet-refused.json",
    v97_four_wallet_age_carry => "97-four-wallet-age-carry.json",
    v98_raw_log_four_wallet => "98-raw-log-four-wallet.json",
    v99_event_without_timestamp => "99-event-without-timestamp.json",
    v100_invalid_delegation_event_after_cutoff => "100-invalid-delegation-event-after-cutoff.json",
    v101_invalid_ungated_max_wallets => "101-invalid-ungated-max-wallets.json",
    v102_registry_gate_activation => "102-registry-gate-activation.json",
    v103_registry_five_wallets => "103-registry-five-wallets.json",
    v104_reregistration_without_time => "104-reregistration-without-time.json",
    v105_raw_log_clusters => "105-raw-log-clusters.json",
    v106_format_members => "106-format-members.json",
    v107_unicode_strings => "107-unicode-strings.json",
    v119_invalid_delegation_event_at_transfer => "119-invalid-delegation-event-at-transfer.json",
    v120_invalid_transfers_at_one_position_tx_index => "120-invalid-transfers-at-one-position-tx-index.json",
    v121_second_side_revokes => "121-second-side-revokes.json",
    v122_carried_copies_keep_order => "122-carried-copies-keep-order.json",
    v123_season_bonus_stops_at_twenty => "123-season-bonus-stops-at-twenty.json",
    v124_registry_editions => "124-registry-editions.json",
    v125_registry_boosts => "125-registry-boosts.json",
    v126_invalid_network_final_range => "126-invalid-network-final-range.json",
    v128_cutoff_block_at_midnight => "128-cutoff-block-at-midnight.json",
}

/// Refuse each file in `vectors/tdh-no-vector` with [`common::NoVector`]
/// before reading any value. Cases include extra fields, lone or reversed
/// surrogate escapes, invalid UTF-8 and a leading byte order mark.
#[test]
fn every_no_vector_file_is_refused() {
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(no_vector_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 17);
    for f in &files {
        let bytes = std::fs::read(f).unwrap();
        match parse_bytes(&bytes, &[]) {
            Err(NoVector(why)) => println!("{}: {why}", f.display()),
            Ok(_) => panic!("{}: read as a vector", f.display()),
        }
    }
}

/// Strings contain Unicode scalar values. Use UTF-8 without a byte order
/// mark. A high surrogate escape must have a low surrogate escape directly
/// after it. The reader permits noncharacters.
#[test]
fn strings_are_unicode_scalar_values() {
    let with = |s: &str| format!(r#"{{"description": "{s}", "arithmetic": []}}"#);
    for bad in [r"\ud800", r"\udc00", r"\udc00\ud800", r"\ud800A", r"\ud800x", r"\ud800\ud800", r"\udbff"] {
        assert!(parse(&with(bad), &[]).is_err(), "{bad} read");
        assert!(parse(&format!(r#"{{"description": "", "{bad}": 1}}"#), &[]).is_err(), "member {bad} read");
    }
    for good in [r"😀", r"􏿿", r"￿﷐", r"�", "\u{1f600}", "\u{ffff}"] {
        assert!(parse(&with(good), &[]).is_ok(), "{good} refused");
    }
    // bytes: not UTF-8, a surrogate in UTF-8's form, a byte order mark
    let text = with("a");
    for bad in [&b"\xff"[..], &b"\xed\xa0\x80"[..]] {
        let bytes = [text.as_bytes(), bad].concat();
        assert!(parse_bytes(&bytes, &[]).is_err());
    }
    assert!(parse_bytes(&[&b"\xef\xbb\xbf"[..], text.as_bytes()].concat(), &[]).is_err());
    assert!(parse_bytes(text.as_bytes(), &[]).is_ok());
}

/// Every file in `vectors/tdh` has a test above, and there are 117.
#[test]
fn every_vector_file_is_run() {
    let mut on_disk: Vec<String> = std::fs::read_dir(vectors_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|f| f.ends_with(".json"))
        .collect();
    on_disk.sort();
    let mut listed: Vec<String> = FILES.iter().map(|s| s.to_string()).collect();
    listed.sort();
    assert_eq!(on_disk, listed);
    assert_eq!(listed.len(), 117);
}

/// Check the expected results and rejection reasons in examples 108
/// through 118 and 127 under `vectors/tdh-v15`.
#[test]
fn the_consolidation_source_vectors() {
    let mut names: Vec<String> = std::fs::read_dir(v15_dir())
        .expect("vectors/tdh-v15")
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".json"))
        .collect();
    names.sort();
    assert_eq!(names.len(), 12);
    let reg = Registry::tdh_v1_4();
    let mut checks = 0;
    for name in &names {
        let v = load_from(&v15_dir(), name);
        let result = cycle_input_of(&v, &reg).and_then(|input| Ok(compute_cycle(&input, &reg)?));
        match (v.get("expected"), result) {
            (Some(e), Ok(res)) => checks += check_expected(name, &res, e, &reg),
            (Some(_), Err(err)) => panic!("{name}: no result: {err}"),
            (None, Ok(_)) => panic!("{name}: produced a result, want {}", v["expected_invalid"]),
            (None, Err(err)) => {
                let want = match &name[..3] {
                    "110" => matches!(err, NoResult::Invalid(InputInvalid::DuplicateDelegationEvent { .. })),
                    "118" => matches!(err, NoResult::Invalid(InputInvalid::EventAfterCutoff { .. })),
                    _ => matches!(err, NoResult::Invalid(InputInvalid::BadMembership { .. })),
                };
                assert!(want, "{name}: got {err:?}, want {}", v["expected_invalid"]);
                checks += 1;
            }
        }
    }
    assert!(checks > names.len(), "{checks} checks");
}

/// tdh-v1.5's two files that are no vector: `consolidation` with a member
/// the format doesn't name, and a membership identity that is no list.
#[test]
fn the_consolidation_source_no_vector_files() {
    for e in std::fs::read_dir(v15_no_vector_dir()).expect("vectors/tdh-v15-no-vector") {
        let path = e.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        assert!(parse_bytes(&bytes, &[]).is_err(), "{}: read as a vector", path.display());
    }
}
