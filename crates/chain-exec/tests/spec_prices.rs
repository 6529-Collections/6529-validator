//! Execution's prices (`chain_exec::prices`, CHAIN-SPEC 5.4, 5.7, 8.1, 8.4,
//! 8.5) against the reference: rule set L's rows of
//! `prices.L_PRICES`, which chain-tx pins beside the vectors as
//! `prices.py`, row by row, and rule version 1's against the vector
//! `v1Prices`. chain-tx's `spec_prices` checks its own rows and names the
//! consensus and identity_split rows as execution's; with this test every
//! row of the table is tied.

mod common;

use chain_exec::prices::Prices;
use serde_json::Value as Json;

fn prices_py() -> String {
    let path = format!("{}/../chain-tx/vectors/spec/prices.py", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).unwrap().replace("\r\n", "\n")
}

/// `L_PRICES`' rows: (module, constant, value), for whole constants.
fn l_prices() -> Vec<(String, String, u64)> {
    let text = prices_py();
    let start = text.find("L_PRICES = [").expect("L_PRICES");
    let end = start + text[start..].find("\n]").unwrap();
    text[start..end]
        .lines()
        .skip(1)
        .filter_map(|l| {
            let row = l.trim().trim_start_matches('(').trim_end_matches("),");
            let parts: Vec<&str> = row.split(", ").collect();
            assert_eq!(parts.len(), 4, "{l}");
            (parts[2] == "None").then(|| {
                let n = parts[3].replace('_', "").parse::<u64>().unwrap();
                (parts[0].trim_matches('"').to_string(), parts[1].trim_matches('"').to_string(), n)
            })
        })
        .collect()
}

/// Execution's price of a row, `None` for another crate's.
fn ours(p: &Prices, module: &str, name: &str) -> Option<u64> {
    let (f, r, b) = (p.fix(), p.records(), p.binding());
    Some(match (module, name) {
        ("consensus", "WORK_SCAN_ACCOUNT") => p.scan_account(),
        ("consensus", "WORK_FIX_PREVIOUS") => f.previous(),
        ("consensus", "WORK_FIX_CANDIDATE") => f.candidate(),
        ("consensus", "WORK_FIX_ACCOUNT") => f.account(),
        ("consensus", "WORK_FIX_KEY") => f.key(),
        ("consensus", "WORK_FIX_PARTY") => f.party(),
        ("consensus", "WORK_SWEEP_ENTRY") => p.sweep_entry(),
        ("consensus", "WORK_SWEEP_REMOVAL") => p.sweep_removal(),
        ("consensus", "WORK_SWEEP_CHUNK") => p.sweep_chunk(),
        ("consensus", "WORK_FIX_CHUNK") => p.fix_chunk(),
        ("consensus", "RECORDS_FIX_CANDIDATE") => r.candidate(),
        ("consensus", "RECORDS_FIX_KEY") => r.key(),
        ("consensus", "RECORDS_FIX_DROPPED") => r.dropped(),
        ("consensus", "RECORDS_FIX_INCIDENT") => r.incident(),
        ("consensus", "WORK_SETTLED_CANDIDATE") => p.settled_candidate(),
        ("consensus", "WORK_SETTLED_ACCOUNT") => p.settled_account(),
        ("consensus", "WORK_EPOCH_STEP") => p.epoch_step(),
        ("consensus", "WORK_RAISE") => p.raise_unit(),
        ("identity_split", "W_CHANGED") => b.changed(),
        ("identity_split", "W_WALLET") => b.wallet(),
        ("identity_split", "W_PRINCIPAL") => b.principal(),
        ("identity_split", "W_NUMBER") => b.number(),
        ("identity_split", "MIN_ROOM") => b.min_room(),
        _ => return None,
    })
}

#[test]
fn rule_set_ls_rows_are_l_prices() {
    let l = Prices::table(chain_tx::rules::RuleSetKind::L);
    let rows = l_prices();
    let mut checked = 0;
    for (module, name, value) in &rows {
        if let Some(x) = ours(&l, module, name) {
            assert_eq!(x, *value, "{module}.{name}");
            checked += 1;
        }
    }
    // The consensus rows the scan, the fix, the oracle, the sweep, the
    // shortcut, the epoch step and the raise price, and identity_split's 5.
    assert_eq!(checked, 18 + 5);
    // chain-tx's rows execution prices with too: a read, a commit, and
    // the raise's read and write at them.
    let row = |n: &str| rows.iter().find(|r| r.0 == "consensus" && r.1 == n).unwrap().2;
    assert_eq!(
        (l.read(), l.commit(), l.raise_read(), l.raise_write()),
        (row("WORK_READ"), row("WORK_COMMIT"), row("RAISE_READ"), row("RAISE_WRITE"))
    );
    let tx = chain_tx::work::Prices::table(chain_tx::rules::RuleSetKind::L);
    assert_eq!((l.read(), l.commit(), l.scan_wallet()), (tx.read(), tx.commit(), tx.auth().cap_wallet()));
}

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap()
}

fn n(v: &Json) -> u64 {
    common::int(v) as u64
}

#[test]
fn rule_version_1s_rows_are_the_vectors() {
    let v = vectors();
    let x = &v["8"]["v1Prices"];
    let p = Prices::table(chain_tx::rules::RuleSetKind::V1);
    assert_eq!((p.read(), p.commit()), (n(&x["readRu"]), n(&x["commitRu"])));
    assert_eq!((p.scan_account(), p.scan_wallet()), (n(&x["scan"]["account"]), n(&x["scan"]["wallet"])));
    let b = &x["binding"];
    assert_eq!(
        (p.binding().changed(), p.binding().wallet(), p.binding().principal(), p.binding().min_room()),
        (n(&b["changed"]), n(&b["wallet"]), n(&b["principal"]), n(&b["minRoom"]))
    );
    // A raise unit's price, its writes outside RU (5.4).
    for u in x["raiseUnits"].as_array().unwrap() {
        let work = p.raise_unit() + p.raise_read() * n(&u["reads"]) + p.raise_write() * n(&u["writes"]);
        assert_eq!(work, n(&u["work"]), "{}", u["name"]);
    }
    for c in x["settledFix"].as_array().unwrap() {
        assert_eq!(
            p.settled_work(n(&c["lists"]), n(&c["candidates"]), n(&c["accounts"])),
            n(&c["work"]),
            "{}",
            c["name"]
        );
    }
    let fw = &x["fixWork"];
    let rows = &fw["rows"];
    assert_eq!(
        (p.fix().previous(), p.fix().candidate(), p.fix().account(), p.fix().key(), p.fix().party(), p.fix_chunk()),
        (
            n(&rows["previousEntry"]),
            n(&rows["candidate"]),
            n(&rows["accountKeys"]),
            n(&rows["namedKey"]),
            n(&rows["partyLeaf"]),
            n(&rows["lapseChunk"])
        )
    );
    let r1 = chain_tx::rules::Rules::v1([0; 32]);
    let (cands, lim, per) =
        (r1.max_candidates(), u64::from(r1.max_roster_keys), u64::from(r1.max_validator_keys_per_account));
    let chunks = u64::from(chain_exec::consensus::lapse::chunks(&r1));
    let account = p.fix().account() + p.fix().key() * per + p.fix().party();
    // The group table's distinct listed wallets, each leaf at the party
    // row (the reference 8.1).
    let listed = chain_exec::consensus::cap::listed_wallets(&chain_exec::consensus::cap::groups_v1());
    assert_eq!(listed, n(&fw["groupLeaves"]));
    let bound = p.fix().previous() * lim
        + p.fix().candidate() * cands
        + account * lim
        + p.fix_chunk() * chunks
        + listed * p.fix().party();
    let day = lim * (p.fix().previous() + p.fix().candidate() + p.fix().account() + p.fix().key() + p.fix().party())
        + listed * p.fix().party();
    assert_eq!((account, chunks, bound), (n(&fw["perAccountBound"]), n(&fw["lapseChunks"]), n(&fw["bound"])));
    assert_eq!((bound, day), (1_559_236_300, n(&fw["oneKeyDay"])));
    // v1BudgetDays' raise unit, a key of three accounts: 15 reads, its 4
    // writes outside RU.
    let ru = &v["8"]["v1BudgetDays"]["ruleVersion1"]["parts"]["raiseUnit"];
    assert_eq!(p.raise_unit() + p.raise_read() * n(&ru["reads"]) + p.raise_write() * n(&ru["writes"]), n(&ru["work"]));
}

#[test]
fn one_path_prices_both_rule_sets() {
    // Each rule set's Params picks its own tables: execution's
    // (`Prices::of`), chain-tx's (`Rules::prices`) and the settle's
    // (`SettleRules::work`). The runs at each rule set's prices are
    // roster.rs's `rule_version_1s_fix_and_sweep_at_its_prices` and
    // `an_account_the_day_before_does_not_carry_is_first_day`, and
    // system.rs's binding step under each.
    use chain_exec::params::Params;
    for (params, want) in [
        (Params::v1(), Prices::table(chain_tx::rules::RuleSetKind::V1)),
        (Params::with_later_ops(), Prices::table(chain_tx::rules::RuleSetKind::L)),
    ] {
        assert_eq!(Prices::of(&params.rules), want);
        assert_eq!(params.rules.prices(), chain_tx::work::Prices::table(params.rules.rule_set.kind()));
        let settle = params.settle_rules().unwrap().work();
        let econ = if params.rules.rule_set.is_l() {
            chain_econ::daily::work::Prices::L
        } else {
            chain_econ::daily::work::Prices::V1
        };
        assert_eq!(settle, econ);
    }
}

/// The settle's price of a row of `L_PRICES`, `None` for another module's
/// (7.5's settle, and 1.11's route and credit rows the payout prices).
fn settle_row(w: &chain_econ::daily::work::Prices, module: &str, name: &str) -> Option<u64> {
    Some(match (module, name) {
        ("settle", "WORK_START_KEY") => w.start_per_key(),
        ("settle", "WORK_ACCOUNT") => w.account(),
        ("settle", "WORK_BUCKET") => w.settled(),
        ("settle", "WORK_FOLD") => w.fold(),
        ("settle", "WORK_CHUNK") => w.chunk(),
        ("settle", "WORK_MODE") => w.mode_read(),
        ("settle", "WORK_TO_CLAIMABLE") => w.to_claimable(),
        ("accounts", "WORK_ROUTE") => w.route_read(),
        ("accounts", "WORK_CREDIT") => w.credit(),
        ("accounts", "WORK_CREDIT_PENDS") => w.credit_pends(),
        _ => return None,
    })
}

/// Every rule set kind. The match makes a kind added to `RuleSetKind` a
/// compile error here, so it joins the list.
fn kinds() -> [chain_tx::rules::RuleSetKind; 2] {
    use chain_tx::rules::RuleSetKind;
    let every = |k: RuleSetKind| match k {
        RuleSetKind::V1 | RuleSetKind::L => k,
    };
    [every(RuleSetKind::V1), every(RuleSetKind::L)]
}

#[test]
fn the_settle_seam_maps_each_rule_set_to_its_own_table() {
    // `Params::settle_rules`, chain-exec's one seam to the settle's prices
    // (no_bare_prices pins it). For every rule set kind, on both rule sets'
    // values, the SettleRules it builds carries the rule set's own values
    // and the kind's prices: rule version 1's are the vector `v1Prices`'
    // settle rows, and rule set L's are `L_PRICES`' settle, route and credit
    // rows. A kind mapped to another kind's table, or two kinds mapped to
    // one, fails here. A kind added to `RuleSetKind` and left unmapped does
    // not compile: the seam's match has no wildcard.
    use chain_exec::params::Params;
    use chain_tx::rules::{RuleSet, RuleSetKind, Rules};
    let v = vectors();
    let s1 = &v["8"]["v1Prices"]["settle"];
    let rows = l_prices();
    let mut tables = Vec::new();
    for kind in kinds() {
        for base in [Rules::v1([0; 32]), Rules::with_later_ops([0; 32])] {
            let rules = Rules { rule_set: RuleSet::for_tests(kind), price_table: kind.price_table(), ..base };
            let sr = Params::new(rules.clone()).settle_rules().expect("the rule set's settle values hold");
            // The rule set's own values.
            assert_eq!(
                (sr.issuance_start_day, sr.proposer_share_bps, sr.max_payout_credits, sr.max_settle_credits),
                (
                    rules.issuance_start_day,
                    rules.proposer_share_bps,
                    rules.max_payout_credits,
                    rules.max_settle_credits
                ),
                "{kind:?}'s values"
            );
            assert_eq!(sr.payout_credit_fee, rules.payout_credit_fee);
            assert_eq!(sr.vesting, chain_econ::vesting::Vesting::new(rules.vest_divisor, rules.vest_dust).unwrap());
            // The kind's prices.
            let w = sr.work();
            match kind {
                RuleSetKind::V1 => {
                    assert_eq!(
                        (w.start_per_key(), w.account(), w.settled(), w.fold(), w.chunk(), w.mode_read(), w.credit()),
                        (
                            n(&s1["startKey"]),
                            n(&s1["account"]),
                            n(&s1["bucket"]),
                            n(&s1["fold"]),
                            n(&s1["chunk"]),
                            n(&s1["payoutRead"]),
                            n(&s1["credit"])
                        ),
                        "rule version 1's settle rows, v1Prices"
                    );
                    assert_eq!(w, chain_econ::daily::work::Prices::V1);
                }
                RuleSetKind::L => {
                    let mut checked = 0;
                    for (module, name, value) in &rows {
                        if let Some(x) = settle_row(&w, module, name) {
                            assert_eq!(x, *value, "rule set L's {module}.{name}");
                            checked += 1;
                        }
                    }
                    assert_eq!(checked, 7 + 3, "L_PRICES' settle rows and its route and credit rows");
                    assert_eq!(w, chain_econ::daily::work::Prices::L);
                }
            }
            tables.push((kind, w));
        }
    }
    // Each kind's table is its own: the two differ, and the values a rule
    // set brings change none.
    let of = |k: RuleSetKind| tables.iter().filter(|t| t.0 == k).map(|t| t.1).collect::<Vec<_>>();
    let (v1, l) = (of(RuleSetKind::V1), of(RuleSetKind::L));
    assert!(v1.iter().all(|w| *w == v1[0]) && l.iter().all(|w| *w == l[0]));
    assert_ne!(v1[0], l[0], "two kinds, two tables");
}
