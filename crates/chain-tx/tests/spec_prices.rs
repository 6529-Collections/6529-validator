//! CHAIN-SPEC 5.4's prices against the reference's
//! `prices.py`, which chain-tx pins beside the vectors: rule version 1's
//! cold read price and the prices built from it (`work::Prices::V1`), and
//! rule set L's 9 November prices row by row against `L_PRICES` (at
//! draft A, with the sweep's and the fix's chunk rows), the
//! table `prices.use("L")` applies (`work::Prices::L`). The remaining
//! rows cover settlement in chain-econ, the scan, fix, sweep, raise,
//! epoch and binding steps in chain-exec, and deletion in the reference.

use chain_tx::rules::{RuleSetKind, Rules};
use chain_tx::work::{self, Prices};

fn prices_py() -> String {
    let path = format!("{}/vectors/spec/prices.py", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).unwrap().replace("\r\n", "\n")
}

/// `L_PRICES`' rows: (module, constant, item, value), item `None` for a
/// whole constant.
fn l_prices() -> Vec<(String, String, Option<u64>, u64)> {
    let text = prices_py();
    let start = text.find("L_PRICES = [").expect("L_PRICES");
    let end = start + text[start..].find("\n]").unwrap();
    text[start..end]
        .lines()
        .skip(1)
        .map(|l| {
            let row = l.trim().trim_start_matches('(').trim_end_matches("),");
            let parts: Vec<&str> = row.split(", ").collect();
            assert_eq!(parts.len(), 4, "{l}");
            let item = match parts[2] {
                "None" => None,
                x => Some(u64::from_str_radix(x.trim_start_matches("0x"), 16).unwrap()),
            };
            let n = |s: &str| s.replace('_', "").parse::<u64>().unwrap();
            (parts[0].trim_matches('"').into(), parts[1].trim_matches('"').into(), item, n(parts[3]))
        })
        .collect()
}

/// A number the file states as `NAME = value`.
fn stated(name: &str) -> u64 {
    let text = prices_py();
    let line = text.lines().find(|l| l.starts_with(&format!("{name} = "))).unwrap_or_else(|| panic!("{name}"));
    let v = line.split('=').nth(1).unwrap().split('#').next().unwrap().trim();
    v.replace('_', "").parse().unwrap()
}

#[test]
fn rule_set_ls_prices_are_l_prices() {
    let rows = l_prices();
    // draft A adds the sweep's and the fix's chunk reads; draft B the
    // settle's fold into an own bucket at 4,000 (it was 4,500), [L]'s
    // linked fold and its passed bucket, the leave, a day's KeyDay, a
    // range's further day and OffRosterWalk; draft C the fix's seat read,
    // WORK_FIX_SEAT (rule version 2's seat order); draft D 7.4's linear
    // vesting (D181): the settle's VestEntries and ForfeitEntries rows and
    // the deletion's VestEntries row; draft E the fix's
    // WORK_FIX_SEAT_IDENTITY (rule version 12's seat).
    // P61 adds three switch prices for the pool walk.
    assert_eq!(rows.len(), 73);
    for (key, ru) in [("WORK_OPEN_POOLS", 500), ("WORK_ASSET_NUMBER", 1_000), ("WORK_SHARE", 500)] {
        let row = ("switch".to_string(), key.to_string(), None, ru);
        assert_eq!(rows.iter().filter(|r| **r == row).count(), 1, "{key}");
    }
    let l = *Prices::table(RuleSetKind::L);
    let rl = Rules::with_later_ops(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    assert_eq!(rl.prices(), &l);
    let mut checked = 0;
    let mut others = std::collections::BTreeMap::new();
    for (module, name, item, value) in &rows {
        let mine = match (module.as_str(), name.as_str(), item) {
            ("execution", "OP_WORK", Some(0x0901)) => Some(l.transfer_op_work()),
            ("proposals", "WORK_TRANSFER", None) => Some(l.transfer_op_work()),
            ("accounts", "WORK_ROUTE", None) => Some(l.route_read()),
            ("accounts", "WORK_CREDIT", None) => Some(l.credit()),
            ("accounts", "WORK_CREDIT_PENDS", None) => Some(l.credit_pends()),
            ("consensus", "WORK_READ" | "RAISE_READ", None) => Some(l.read()),
            ("consensus", "WORK_COMMIT" | "RAISE_WRITE", None) => Some(l.commit()),
            ("consensus", "WORK_SCAN_WALLET", None) => Some(l.auth().cap_wallet()),
            ("consensus", "AUTH_BOUND_ITEM", None) => Some(l.auth().bound_item()),
            ("consensus", "AUTH_BOUND_WALLET", None) => Some(l.auth().bound_wallet()),
            ("consensus", "AUTH_BOUND_NAMED", None) => Some(l.auth().bound_named()),
            ("consensus", "AUTH_BOUND_TAKEN", None) => Some(l.auth().bound_taken()),
            ("consensus", "AUTH_BOUND_WALKED", None) => Some(l.auth().bound_walked()),
            ("consensus", "AUTH_BOUND_LIMITED", None) => Some(l.auth().bound_limited()),
            _ => None,
        };
        match mine {
            Some(m) => {
                assert_eq!(m, *value, "{module}.{name}");
                checked += 1;
            }
            None => *others.entry(module.clone()).or_insert(0) += 1,
        }
    }
    // chain-tx's 16 rows, the raise's read and write among them at the
    // read and commit; the settle's 15 are chain-econ's, its two linear
    // vesting rows among them (D181); consensus' other 19 and
    // identity_split's 5 chain-exec's (the scan, the fix with its seat
    // read, the sweep, the raise, the epoch step, the binding step); the
    // deletion's 17 the switch round's, its linear vesting row among them.
    assert_eq!(checked, 16);
    let others: Vec<(&str, i32)> = others.iter().map(|(m, n)| (m.as_str(), *n)).collect();
    assert_eq!(others, [("consensus", 20), ("identity_split", 5), ("settle", 15), ("switch", 17)]);
    // The 9 November basis: 500 a read, present or absent, which it had no
    // separate price for (prices.OLD_READ_RU); its commit at 6,400.
    assert_eq!((stated("OLD_READ_RU"), l.read(), l.absent(), l.commit()), (500, 500, 500, 6_400));
    assert_eq!((l.auth().read(), l.auth().commit(), l.auth().grant(), l.tdh_apply()), (500, 6_400, 18_200, 5_000));
}

#[test]
fn rule_version_1s_prices() {
    // The cold read price at the design size, its two rounded results and
    // the commit, as 5.4 derives them; then the prices built from them.
    let p = *Prices::table(RuleSetKind::V1);
    assert_eq!(stated("DESIGN_RECORDS"), 64_000_000);
    let r = Rules::v1(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    assert_eq!(r.prices(), &p);
    assert_eq!((p.read(), p.absent(), p.commit()), (3_700, 2_400, 6_900));
    // BALANCE_TRANSFER: 7,530 of compute and 9 present and 6 absent reads,
    // 55,230, rounded up.
    assert_eq!(13_200 - (9 * 430 + 6 * 300) + 9 * 3_700 + 6 * 2_400, 55_230);
    let l = Rules::with_later_ops([0; 32]);
    assert_eq!(
        (p.transfer_op_work(), work::base_op_work_at(0x0901, &p), work::base_op_work_in(0x0901, &r)),
        (55_300, Some(55_300), Some(55_300))
    );
    assert_eq!(
        (work::base_op_work_in(0x0901, &l), work::base_op_work_at(0x0901, Prices::table(RuleSetKind::L))),
        (Some(13_200), Some(13_200))
    );
    // Every other operation's opWork is the same in both rule sets, the
    // pTDH row's included: each starts at the waves row's envelope figure,
    // as row 7's operations do. The profile statements' (D192) take rule
    // version 6's method at the rule set's read prices
    // (`work::statements_op_work`), with the paying wallet's read, 41,000 here.
    for c in chain_tx::statements::OPS {
        assert_eq!(work::base_op_work_in(c, &r), Some(41_000), "0x{c:04x}");
    }
    // The identity merges' (P61, rule version 10) take the same method
    // (`work::merges_op_work`): 95,000 and 33,600 here.
    assert_eq!(work::base_op_work_in(chain_tx::ops::code::IDENTITY_MERGE, &r), Some(95_000));
    assert_eq!(work::base_op_work_in(chain_tx::ops::code::IDENTITY_MERGE_STEP, &r), Some(33_600));
    let own = |op: u16| chain_tx::statements::OPS.contains(&op) || chain_tx::merges::OPS.contains(&op);
    for op in (0..=u16::MAX).filter(|op| *op != 0x0901 && !own(*op)) {
        assert_eq!(work::base_op_work_in(op, &r), work::base_op_work_in(op, &l), "0x{op:04x}");
    }
    assert_eq!(work::base_op_work_in(chain_tx::ops::code::IDENTITY_CREATE, &r), Some(27_300));
    // from_reads: 7.5's and 5.3's compute stays, each read at 3,700.
    assert_eq!((p.route_read(), p.route_per_recipient(), p.credit(), p.credit_pends()), (3_700, 130, 11_100, 18_500));
    assert_eq!(p.tdh_apply(), 8_200);
    assert_eq!(work::from_reads(3_000, 1_500, p.read()), 12_600);
    // 8.1's AUTH rows, their reads at 3,700 and writes at 6,900.
    let a = p.auth();
    assert_eq!((a.read(), a.commit(), a.cap_wallet(), a.grant()), (3_700, 6_900, 7_400, 18_200));
    assert_eq!(
        (a.bound_item(), a.bound_wallet(), a.bound_named(), a.bound_taken(), a.bound_walked(), a.bound_limited()),
        (60_400, 11_100, 24_900, 70_000, 35_000, 129_600)
    );
    // An item's work and its bound at the rule set's prices: 2 reads, a
    // write, a cap wallet and a limited key; a wallet, 2 named keys, one
    // taken, 3 old entries walked and a limited key.
    assert_eq!((work::auth_work_in(2, 1, 1, true, &r), work::auth_work_at(p.auth(), 2, 1, 1, true)), (39_900, 39_900));
    assert_eq!(work::auth_work_in(2, 1, 1, true, &l), 26_600);
    assert_eq!(
        (work::auth_work_bound_in(1, 2, 1, 3, true, &r), work::auth_work_bound_at(p.auth(), 1, 2, 1, 3, true)),
        (425_900, 425_900)
    );
    assert_eq!(work::auth_work_bound_in(1, 2, 1, 3, true, &l), 308_300);
    // Rule version 2's rows (8.1), at rule version
    // 1's read and write in both rule sets: AuthSource's read and write
    // and the TDH header's read, 14,300, and a kind 3's own, 6 reads and 3
    // writes, 42,900. A kind 2 naming one key, its cap one wallet: 66,800
    // under rule set L, vector grantJoin's join.
    let la = Prices::table(RuleSetKind::L).auth();
    for a in [p.auth(), la] {
        assert_eq!((a.bound_source(), a.bound_rejoin()), (14_300, 42_900));
    }
    assert_eq!(work::auth_work_bound_joined_at(la, 1, 1, 0, 0), 66_800);
    assert_eq!(work::rejoin_work_bound_at(p.auth(), 16), 220_500);
}
