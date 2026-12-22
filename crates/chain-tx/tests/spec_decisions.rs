//! P61 1.16's stateless vectors (rule version 7), `vectors-decisions.json`
//! as the reference writes it (the fixture manifest
//! pins the copy):
//!
//! - `rv7DecisionOps`: each operation's step-6 rules, a body that passes
//!   and one fault per rule, with its code and detail (`field << 16 |
//!   item`), DecisionConfig's 25 rules among them. This file runs the
//!   results-and-polls lane's operations: DECISION_CREATE, DECISION_OPEN,
//!   DECISION_ARCHIVE, the pauses, SETTLEMENT_REQUEST and the polls; the
//!   decisions lane's entries and votes are its own file's.
//! - `rv7Prices`: the count's units and a poll's close (each operation's
//!   opWork and admission are the decisions lane's test, beside W2's rows),
//!   and with `voteWalk` rule version 7's worst VOTE_SET and
//!   SETTLEMENT_REQUEST beside `maxTxWork` (5.4's Limits).
//!
//! The faults are changes to the passing body of their operation; the
//! header's `expiresAt` is the reference's T0. The rule set is rule
//! version 7's preview with its entry's values.

use chain_tx::codes::Reject;
use chain_tx::hash::unhex;
use chain_tx::header::TxHeader;
use chain_tx::ops::{code, Op};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Ty, Value};
use chain_tx::wave_ops::{PollCreate, WavePauseSet};
use serde_json::{Map, Value as Json};

const T0: u64 = 1_795_000_000_000;

/// The operations this file runs, by the reference's names.
const OURS: [(&str, u16, &str); 8] = [
    ("DECISION_CREATE", code::DECISION_CREATE, "DecisionCreateBody"),
    ("DECISION_OPEN", code::DECISION_OPEN, "DecisionOpenBody"),
    ("DECISION_ARCHIVE", code::DECISION_ARCHIVE, "DecisionArchiveBody"),
    ("WAVE_PAUSE_SET", code::WAVE_PAUSE_SET, "WavePauseSetBody"),
    ("WAVE_PAUSE_REMOVE", code::WAVE_PAUSE_REMOVE, "WavePauseRemoveBody"),
    ("SETTLEMENT_REQUEST", code::SETTLEMENT_REQUEST, "SettlementRequestBody"),
    ("POLL_CREATE", code::POLL_CREATE, "PollCreateBody"),
    ("POLL_BALLOT_SET", code::POLL_BALLOT_SET, "PollBallotSetBody"),
];

fn vectors() -> Json {
    let path = format!("{}/vectors/spec/vectors-decisions.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn rv7() -> Rules {
    Rules::row7_preview(chain_tx::ids::NETWORK_ID_VALIDATOR_2)
}

/// A JSON integer that may pass u64, or a negative one.
fn int(j: &Json) -> i128 {
    j.as_i64().map(i128::from).unwrap_or_else(|| j.to_string().parse().unwrap_or_else(|_| panic!("{j}")))
}

/// A JSON value of the reference as the schema value of type `t`.
fn value_of(t: &Ty, j: &Json) -> Value {
    match t {
        Ty::Uint(_) => Value::Uint(u128::try_from(int(j)).unwrap()),
        Ty::Int(_) => Value::Int(int(j)),
        Ty::Bool => Value::Bool(j.as_bool().unwrap()),
        Ty::Address | Ty::BytesN(_) | Ty::Bytes(_) => Value::Bytes(unhex(j.as_str().unwrap()).unwrap()),
        Ty::Str(_) => Value::Str(j.as_str().unwrap().to_string()),
        Ty::List(it, _) | Ty::Set(it, _) => {
            Value::List(j.as_array().unwrap().iter().map(|x| value_of(it, x)).collect())
        }
        Ty::Opt(inner) => value_of(inner, j),
        Ty::Struct(name) => struct_of(name, j.as_object().unwrap()),
    }
}

fn struct_of(name: &str, o: &Map<String, Json>) -> Value {
    let fields = registry().fields(name).unwrap_or_else(|| panic!("no struct {name}"));
    Value::Struct(fields.iter().map(|(f, t)| value_of(t, o.get(*f).unwrap_or_else(|| panic!("{name}.{f}")))).collect())
}

/// `base` with each key of `change` replaced, as the reference's
/// `dict(base, **change)`.
fn merged(base: &Map<String, Json>, change: Option<&Json>) -> Map<String, Json> {
    let mut m = base.clone();
    if let Some(c) = change.and_then(Json::as_object) {
        for (k, v) in c {
            m.insert(k.clone(), v.clone());
        }
    }
    m
}

fn op_of(code: u16, body: &str, o: &Map<String, Json>) -> Op {
    Op::from_value(code, &struct_of(body, o)).unwrap_or_else(|| panic!("0x{code:04X} does not take its body"))
}

fn header() -> TxHeader {
    TxHeader { expires_at: T0, ..TxHeader::default() }
}

#[test]
fn step_6_of_the_decision_and_poll_operations() {
    let v = vectors();
    let cases = v["rv7DecisionOps"].as_array().unwrap();
    let rules = rv7();
    let ok: std::collections::BTreeMap<&str, Map<String, Json>> = cases
        .iter()
        .filter(|c| c.get("body").is_some())
        .map(|c| (c["op"].as_str().unwrap(), c["body"].as_object().unwrap().clone()))
        .collect();
    let mut ran = 0;
    for c in cases {
        let name = c["op"].as_str().unwrap();
        let Some(&(_, code, body)) = OURS.iter().find(|o| o.0 == name) else { continue };
        let o = match (c.get("body"), c.get("change"), c.get("configChange")) {
            (Some(b), _, _) => b.as_object().unwrap().clone(),
            (_, Some(ch), _) => merged(&ok[name], Some(ch)),
            (_, _, Some(ch)) => {
                let mut m = ok[name].clone();
                let cfg = merged(m["decision"].as_object().unwrap(), Some(ch));
                m.insert("decision".into(), Json::Object(cfg));
                m
            }
            _ => panic!("a case with no body"),
        };
        let got = op_of(code, body, &o).check(&header(), &rules);
        let want = match (c["code"].as_u64().unwrap() as u16, c["detail"].as_u64().unwrap() as u32) {
            (0, _) => Ok(()),
            (code, detail) => Err(Reject { code, detail }),
        };
        assert_eq!(got, want, "{name} {c}");
        ran += 1;
    }
    // 8 of the 12 passing bodies, 22 of the 28 faults, the 29 config faults.
    assert_eq!(ran, 8 + 22 + 29, "every case of this lane's operations ran");
}

/// 3.2's commit rule at row 7 (the reference): row
/// 7's rule set, at the values rows 2 to 6 leave, writes
/// `commitRuleAtRow7` records a block at most, the vote
/// scan's part (`voteScanCommitPart`) among them; so importRecordsPerBlock
/// holds the rule up to 8,105 and breaks it at 8,106 and at row 6's
/// 8,192, while row 6, without waves, has no vote scan part.
#[test]
fn the_commit_rule_at_row_7_counts_the_vote_scan() {
    let v = vectors();
    let p = &v["rv7Prices"];
    // Row 7's rule set as a chain reaches it: rule version 3's vestRule 2
    // and offRosterWorkBps 2,000, which the preview (rule version 1 with
    // rows 6 and 7) leaves at their launch values, add 56 records to rule
    // version 1's 13,805 (P61 3.2: 13,861 at rule version 6's values).
    let at_row7 = || Rules { vest_rule: 2, off_roster_work_bps: 2_000, ..rv7() };
    let r = at_row7();
    let (n, parts) = r.system_commit_records();
    assert_eq!((parts.import, parts.vote_scan), (7_600, p["voteScanCommitPart"].as_u64().unwrap()));
    assert_eq!(n, p["commitRuleAtRow7"].as_u64().unwrap());
    assert!(n <= p["commitRecordsMax"].as_u64().unwrap() && r.commit_rule_holds());
    for (records, holds) in [(8_105, true), (8_106, false), (8_192, false)] {
        let r = Rules { import_records_per_block: records, ..at_row7() };
        assert_eq!(r.commit_rule_holds(), holds, "importRecordsPerBlock {records}");
    }
    let row6 = Rules::row6_preview(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    assert_eq!(row6.system_commit_records().1.vote_scan, 0);
}

#[test]
fn the_count_and_the_close_at_rule_version_7s_prices() {
    let v = vectors();
    let sys = &v["rv7Prices"]["system"];
    let prices = rv7().prices();
    assert_eq!(Some(prices.settle_scoring_unit()), sys["scoringUnit"].as_u64());
    assert_eq!(Some(prices.settle_closing_unit()), sys["closingUnit"].as_u64());
    assert_eq!(Some(prices.poll_close()), sys["pollClose"].as_u64());
}

#[test]
fn a_poll_closes_at_most_30_days_after_its_header_expires() {
    let rules = rv7();
    let h = header();
    let poll = |close_time| {
        Op::PollCreate(PollCreate {
            wave_id: [1; 32],
            options_hash: [2; 32],
            option_count: 2,
            max_choices: 1,
            close_time,
            min_tdh: 1,
            only_posters: false,
            snapshot_day: 1,
        })
    };
    assert_eq!(poll(T0).check(&h, &rules), Ok(()));
    assert_eq!(poll(T0 + 2_592_000_000).check(&h, &rules), Ok(()));
    assert_eq!(poll(T0 + 2_592_000_001).check(&h, &rules), Err(Reject::field(0x010D, 5, 0)));
    let pause = |start, end| {
        Op::WavePauseSet(WavePauseSet {
            decision_id: [3; 32],
            expected_config_version: 1,
            start,
            end,
            reason: 6,
            ..Default::default()
        })
    };
    assert_eq!(pause(T0, T0).check(&h, &rules), Ok(()), "a pause of one instant");
    assert_eq!(pause(T0, 0).check(&h, &rules), Ok(()), "open-ended");
}

fn n(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a u64: {j}"))
}

/// P61 5.4's Limits for rule version 7: its worst
/// VOTE_SET and SETTLEMENT_REQUEST, each at the most its ruUsed can reach,
/// beside `maxTxWork`: row 7's 6,000,000, and the 5,870,000 floor 3.2 sets
/// under the Rule 7 keys. The examples are `voteWalk` and `rv7Prices`.
#[test]
fn rule_version_7s_worst_transactions_fit_max_tx_work() {
    use chain_tx::header::{SigEntry, ROLE_SIGNER};
    use chain_tx::rules::{MIN_MAX_TX_WORK, ROW7_MIN_MAX_TX_WORK};
    use chain_tx::wave_ops::{SettlementRequest, VoteSet};
    use chain_tx::work::{admission_bound_stored, Stored};
    let v = vectors();
    let rules = rv7();
    assert_eq!(rules.max_tx_work, n(&v["voteWalk"]["maxTxWork"]), "row 7's maxTxWork");
    let per_byte = u64::from(rules.state_ru_per_byte);
    // The worst signature, a secp256k1 one (90,000), as 5.4 counts both.
    let sig = [SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![], proof: vec![] }];
    // VOTE_SET from a principal with a policy whose VoterBudget holds 256
    // votes: the walk reads and releases all 256, makes a first vote and
    // approves its entry. Step 9's bound, and the records it writes beyond
    // it: Vote, VoteAt, VoterBudget, VoterAt, EntryHistory and a
    // one-winner Result, 1,044 bytes (5.4).
    let vote = Op::VoteSet(VoteSet::default());
    let walk = Stored { active_votes: 256, live_pauses: 0 };
    let bound = admission_bound_stored(&vote, &sig, &rules, true, &walk).unwrap();
    let most = bound + 1_044 * per_byte;
    assert_eq!(most, n(&v["voteWalk"]["ruUsedAtMost"]), "5,824,164");
    assert_eq!(ROW7_MIN_MAX_TX_WORK, n(&v["voteWalk"]["maxTxWorkFloor"]));
    assert_eq!(ROW7_MIN_MAX_TX_WORK, n(&v["rv7Prices"]["maxTxWorkFloor"]));
    assert!(MIN_MAX_TX_WORK < most && most <= ROW7_MIN_MAX_TX_WORK, "the VOTE_SET fits the [7] floor");
    // SETTLEMENT_REQUEST from a principal with a policy, the Decision at 16
    // live pauses, closing a result of 16 winners (its 1,273-byte Result
    // in the bound): the most entries a transaction scores is 27 at
    // 6,000,000 and at the [7] floor of 5,870,000 alike, with a policy or
    // without (5.4, "What fits a transaction").
    let pauses = Stored { active_votes: 0, live_pauses: 16 };
    let settle = |max_entries: u16, policy: bool| {
        let o = Op::SettlementRequest(SettlementRequest { max_entries, ..Default::default() });
        admission_bound_stored(&o, &sig, &rules, policy, &pauses).unwrap()
    };
    let most_entries =
        |policy: bool, max_work: u64| (0..=u16::MAX).take_while(|e| settle(*e, policy) <= max_work).count() - 1;
    assert_eq!(most_entries(true, rules.max_tx_work) as u64, n(&v["rv7Prices"]["maxEntriesPerSettlement"]));
    assert_eq!(most_entries(false, rules.max_tx_work), 27);
    assert_eq!((most_entries(true, ROW7_MIN_MAX_TX_WORK), most_entries(false, ROW7_MIN_MAX_TX_WORK)), (27, 27));
    assert_eq!(most_entries(true, ROW7_MIN_MAX_TX_WORK) as u64, n(&v["rv7Prices"]["maxEntriesAtFloor"]));
    let worst = settle(27, true);
    assert_eq!(worst, 5_865_614, "349,100 + 27 x 196,400 + 90,000 + 1,509 x 50 + 48,264");
    assert_eq!(worst, n(&v["rv7Prices"]["ops"]["SETTLEMENT_REQUEST"]["ruUsedAt27"]));
    assert!(worst <= rules.max_tx_work && worst <= ROW7_MIN_MAX_TX_WORK);
    assert_eq!(
        worst - settle(0, true),
        27 * n(&v["rv7Prices"]["system"]["scoringUnit"]),
        "a scoring unit an entry, at the count's price"
    );
    // The reference's settlement states: for each count of live
    // pauses, with a policy or without, the most entries a SETTLEMENT_REQUEST
    // scores at 6,000,000 and at the [7] floor.
    let in_state = |entries: u16, policy: bool, live: u8| {
        let o = Op::SettlementRequest(SettlementRequest { max_entries: entries, ..Default::default() });
        let st = Stored { active_votes: 0, live_pauses: live };
        admission_bound_stored(&o, &sig, &rules, policy, &st).unwrap()
    };
    let most_in = |policy: bool, live: u8, max_work: u64| {
        (0..=u16::MAX).take_while(|e| in_state(*e, policy, live) <= max_work).count() as u64 - 1
    };
    let states = v["rv7Prices"]["settlementStates"].as_array().unwrap();
    assert_eq!(states.len(), 18);
    for st in states {
        let (live, policy) = (n(&st["livePauses"]) as u8, st["policy"].as_bool().unwrap());
        let got = (most_in(policy, live, rules.max_tx_work), most_in(policy, live, ROW7_MIN_MAX_TX_WORK));
        assert_eq!(got, (n(&st["entriesAt6000000"]), n(&st["entriesAtFloor"])), "{live} live pauses, policy {policy}");
    }
    let h = &v["rv7Prices"]["heaviestSettlementAt6000000"];
    let (entries, live) = (n(&h["entries"]) as u16, n(&h["livePauses"]) as u8);
    assert_eq!(in_state(entries, h["policy"].as_bool().unwrap(), live), n(&h["ruUsed"]), "5,998,950");
    // And it is the heaviest a SETTLEMENT_REQUEST can be at 6,000,000: over
    // every count of live pauses (0 to maxLivePauses) and policy, the most
    // entries that fit, and their work, top out there.
    let mut heaviest = (0, 0, 0, false);
    for live in 0..=u8::try_from(rules.max_live_pauses).unwrap() {
        for policy in [false, true] {
            let k = most_in(policy, live, rules.max_tx_work) as u16;
            let ru = in_state(k, policy, live);
            if ru > heaviest.0 {
                heaviest = (ru, k, live, policy);
            }
        }
    }
    assert_eq!(heaviest, (n(&h["ruUsed"]), entries, live, h["policy"].as_bool().unwrap()));
}
