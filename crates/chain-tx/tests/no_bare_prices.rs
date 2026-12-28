//! No price that quietly prices at rule version 1. A price that differs
//! between the rule sets (5.4, 7.5, 8.1) is read from the rule set in force
//! (`Rules::prices`, `SettleRules::new`'s choice, chain-exec's
//! `Prices::of`), or from a table named outright (`Prices::V1`,
//! `Prices::L`). A public constant copied from a table, or a function that
//! picks rule version 1's table for its caller, lets a rule set L path
//! price at rule version 1 and still pass a test by luck.
//!
//! chain-econ's settle tables are held by the compiler, and this scan is
//! their backup: outside the tests no code can name one (the names exist
//! only under `cfg(test)` or chain-econ's `test-values`). A settle table is
//! reached only by its rule set, a `SettlePrices` variant given to
//! `SettleRules::new`, and chain-econ cannot see chain-tx's `Rules` to pick
//! one itself. So the scan pins the variants' names and `SettleRules::new(`
//! to their one caller, chain-exec's `Params::settle_rules_with`, which maps the
//! rule set in force to a variant, and the variants to chain-econ's two
//! `Prices::of`, daily's and switch's, which map a variant to its settle
//! and switch tables; `SettleRules::new` takes both from one variant.
//!
//! This test reads the non-test sources of chain-tx, chain-econ,
//! chain-state and chain-exec (comments, string contents and every
//! `#[cfg(test)]` item and module left out; a module in `name.rs` or
//! `name/mod.rs` alike, keyed `name.rs`) and fails on:
//! - an integer constant, public or private, defined from a price table;
//! - a public base price (the read and commit prices the tables are built
//!   from, and chain-econ's rule-version-1 `from_reads`);
//! - chain-tx's `from_reads` with a literal read price, its third argument;
//! - a table (`Prices::V1`, `Prices::L`, `Self::V1`, `Self::L`), a
//!   rule-version-1 constructor, by name, called or not (`Rules::v1`,
//!   `Params::v1`, `Self::v1`, `Params::v1_at`), an accessor that names a
//!   table (`Prices::table(`, `RuleSet::for_tests(`,
//!   `for_3_2_system_rules(`), a settle table's rule set
//!   (`SettlePrices::V1`, `SettlePrices::L`), the settle rules'
//!   constructor (`SettleRules::new(`), a price table named outright
//!   (`PriceTable::V1`, `PriceTable::L`), a definition put in force
//!   (`Rules::define`, `define(`), a write of `Rules::rule_set` or
//!   `Rules::price_table` (a field, its shorthand or an assignment) or a
//!   base price named outside
//!   the tables, except at the sites `SITES` lists, each with the tokens it
//!   names;
//! - a `Default` for a price table or a rule set (`impl Default` or
//!   `derive(Default)`), which would pick a table for its caller;
//! - an alias of a price table or a rule set (`use … Prices as …`,
//!   `type … = …Prices`), or a `use` of a priced type's own names
//!   (`use …SettlePrices::*`, `use …SettlePrices::{V1, L}`), which the
//!   token checks would not see;
//! - an integer constant, public or private, that looks like a price
//!   outside the tables: in a price module (a `work`, `prices` or `cost`
//!   file or inline module), with a price's name (`_RU`, `_WORK`, `_READ`
//!   and the like), or with a literal value of a price table, unless
//!   `SAME_IN_BOTH` lists it, a price 5.4 gives one value in both rule
//!   sets; the base prices, which the tables are built from, aside.
//!
//! The tests of each crate name the tables freely: a test that means rule
//! version 1 says `Prices::V1`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The crates scanned. chain-exec's sources are scanned wherever its
/// lib.rs declares its `prices` module (chain-exec R8 on), in either
/// layout; tx-v2 carries an older chain-exec, with no such module, that its
/// merges replace (`chain_exec_is_old`). A crate with SITES entries that
/// goes unscanned otherwise fails.
const CRATES: [&str; 4] = ["chain-tx", "chain-econ", "chain-state", "chain-exec"];

/// Each crate's base prices: the names only the price tables may use.
/// chain-tx's `from_reads` takes its read price, so it is not one.
const BASE: [(&str, &[&str]); 4] = [
    ("chain-tx", &["READ_RU", "ABSENT_RU", "COMMIT_RU", "OLD_READ_RU", "OLD_COMMIT_RU"]),
    ("chain-econ", &["READ_RU", "OLD_READ_RU", "VEST_READ_RU", "from_reads"]),
    ("chain-state", &[]),
    ("chain-exec", &[]),
];

/// The items that are price tables: the base prices may appear only in
/// them (and in `use` lines and their own definitions), and a table may
/// name another (`auth: auth::Prices::V1`).
const TABLES: [&str; 4] = ["V1", "L", "W1", "from_reads"];

/// A base price under a public name: (crate, file, name, base price). A row
/// whose cost lines fix its reads at the cold read prices in every table,
/// the AI row's (P61 1.17), takes them by these names; each is defined as
/// its base price alone, `pub const NAME: u64 = BASE;`, and `SAME_IN_BOTH`
/// lists it.
const BASE_NAMED: [(&str, &str, &str, &str); 2] =
    [("chain-tx", "work.rs", "COLD_PRESENT_READ", "READ_RU"), ("chain-tx", "work.rs", "COLD_ABSENT_READ", "ABSENT_RU")];

/// Where code outside the tables names a table or a rule-version-1
/// constructor, with the tokens it names, in order: (crate, file, item,
/// tokens). Each is a choice of table by a rule set or by the spec, or a
/// constructor that names rule version 1 as its own result; none is a
/// default for a caller. A choice names both tables, so one that names
/// either twice fails.
const SITES: &[(&str, &str, &str, &[&str])] = &[
    // Only the synthetic clock's first rule. All later slots are priced
    // through the schedule. The production build omits the entire module.
    ("chain-tx", "actions.rs", "clock_genesis", &["Rules::v1"]),
    // `Prices::of`, private to work: a price table's prices, which
    // `Rules::prices` (the rule set's `price_table`),
    // `Prices::for_3_2_system_rules` (3.2's system rules, at rule version
    // 1 by design) and the tests' `Prices::table` read.
    (
        "chain-tx",
        "work.rs",
        "of",
        &["PriceTable::V1", "Self::V1", "PriceTable::L", "Self::L", "PriceTable::W1", "Self::W1"],
    ),
    ("chain-tx", "work.rs", "for_3_2_system_rules", &["PriceTable::V1"]),
    // A rule set kind's first price table, for the tests' `Prices::table`.
    ("chain-tx", "rules.rs", "price_table", &["PriceTable::V1", "PriceTable::L"]),
    // Entry 0's rule set, its parameters over rule version 1's definitions
    // (`Rules::from_params`), and a schedule's first rule set, rule set L's
    // on its own schedule and rule version 1's on any other
    // (`Schedule::push`): each names its rule set, and its prices follow.
    // `Schedule::push` also puts the definition of a rule version an entry
    // changes to in force (`Rules::define`, which sets the price table).
    ("chain-tx", "params.rs", "from_params", &["Rules::v1"]),
    ("chain-tx", "schedule.rs", "push", &["Rules::v1", "define("]),
    // The test helper applies the actual definition of each intervening
    // row to the preceding clock, just as Schedule::push does.
    ("chain-tx", "schedule.rs", "rules_before_switch_at", &["define("]),
    // 3.2's system rules, which price at rule version 1 by design: the
    // worst system day, 7.5's walk at a seat and over the roster, the
    // sweep's day and the system commit.
    ("chain-tx", "rules.rs", "worst_system_day", &["for_3_2_system_rules("]),
    ("chain-tx", "rules.rs", "seat_walk", &["for_3_2_system_rules("]),
    ("chain-tx", "rules.rs", "roster_walk", &["for_3_2_system_rules("]),
    ("chain-tx", "rules.rs", "sweep_day_work", &["for_3_2_system_rules("]),
    ("chain-tx", "rules.rs", "system_commit_records", &["for_3_2_system_rules("]),
    // And the joint count from rule version 13 (P61 3.2): one block's count
    // step by step, its unit kinds, and its unit prices, which chain-econ's
    // and chain-exec's tests hold to their own tables.
    ("chain-tx", "commit_joint.rs", "block_steps", &["for_3_2_system_rules("]),
    ("chain-tx", "commit_joint.rs", "kinds", &["for_3_2_system_rules("]),
    ("chain-tx", "commit_joint.rs", "v1", &["for_3_2_system_rules("]),
    // And 7.5's best-effort walk's unit, which 3.2's capacity rule under
    // vestRule 2 prices so too (rule version 3).
    ("chain-tx", "rules.rs", "off_roster_unit", &["for_3_2_system_rules("]),
    // The two that make a rule set (the field's doc): each writes its own;
    // rule set L's names its price table, and rule version 1's takes its
    // row's (`Rules::define`).
    ("chain-tx", "rules.rs", "v1", &[RULE_SET_WRITE, "define("]),
    ("chain-tx", "rules.rs", "with_later_ops", &[RULE_SET_WRITE, PRICE_TABLE_WRITE, "PriceTable::L"]),
    // A rule version's definition: `Rules::define` puts its price table in
    // force, rule version 1's row names rule version 1's table and rule
    // version 6's its own (P61 1.14, 5.4), and the definition's digest
    // encodes the table.
    ("chain-tx", "versions.rs", "define", &[PRICE_TABLE_WRITE]),
    ("chain-tx", "versions.rs", "rule_version_1", &["PriceTable::V1"]),
    ("chain-tx", "versions.rs", "rule_version_6", &["PriceTable::W1"]),
    ("chain-tx", "versions.rs", "digest", &["PriceTable::V1", "PriceTable::L", "PriceTable::W1"]),
    // And rule set L for a test schedule's logs, with rule version 3's keys
    // registered at 3 and 4 (`Schedule::new_l_logs`): rule set L's prices.
    ("chain-tx", "rules.rs", "with_later_ops_logs", &[RULE_SET_WRITE]),
    // And rule version 6's rule set for the tests before the table holds
    // its row (`Rules::row6_preview`): rule version 1's values with row 6's
    // definition, whose price table it takes.
    ("chain-tx", "rules.rs", "row6_preview", &["Rules::v1"]),
    ("chain-tx", "rules.rs", "into_row6_preview", &[RULE_SET_WRITE, "define("]),
    // And rule version 7's (`Rules::row7_preview`): row 6's preview with
    // the table's row 7's definition, whose price table it takes.
    ("chain-tx", "rules.rs", "row7_preview", &["Rules::v1"]),
    ("chain-tx", "rules.rs", "into_row7_preview", &["define("]),
    // And the pTDH row over row 8's (`Rules::ptdh_preview`): row 7's
    // preview with row 8's definition and `ptdh::open`, whose price table
    // it takes, with its own registry.
    ("chain-tx", "rules.rs", "ptdh_preview", &["Rules::v1"]),
    ("chain-tx", "rules.rs", "into_ptdh_preview", &[RULE_SET_WRITE, "define("]),
    // And the created assets' (`Rules::assets_preview`): the pTDH row's
    // preview with `assets::open` over its definition, whose
    // price table it keeps.
    ("chain-tx", "rules.rs", "assets_preview", &["define("]),
    // And row 9's (`Rules::row9_preview`): row 7's preview with the
    // table's row 9's definition, whose price table it takes.
    ("chain-tx", "rules.rs", "row9_preview", &["Rules::v1"]),
    ("chain-tx", "rules.rs", "into_row9_preview", &["define("]),
    // And the shared accounts row alone (`Rules::multisig_preview`): the
    // pTDH row's preview with `multisig::open` over its definition, whose
    // price table it keeps.
    ("chain-tx", "rules.rs", "multisig_preview", &["Rules::v1"]),
    ("chain-tx", "rules.rs", "into_multisig_preview", &["define("]),
    // And the identity control row's (`Rules::control_preview`, and
    // `control_row9_preview` over the table's row 9): a preview with
    // `control::open` over its definition (`with_control`), whose price
    // table it keeps.
    ("chain-tx", "rules.rs", "control_preview", &["Rules::v1"]),
    ("chain-tx", "rules.rs", "with_control", &["define("]),
    // And the pTDH classes (`Rules::with_ptdh_classes`): `ptdh_classes::open`
    // over a rule set's definition, whose price table it keeps.
    ("chain-tx", "rules.rs", "with_ptdh_classes", &["define("]),
    // And the proposals row's (`Rules::proposals_preview`): the shared
    // accounts row's preview with `proposals::open`, the same price table.
    ("chain-tx", "rules.rs", "proposals_preview", &["Rules::v1"]),
    ("chain-tx", "rules.rs", "into_proposals_preview", &["define("]),
    // And proposal actions' (`Rules::proposal_actions_preview`, rule
    // version 15, proposed): the table's rows through row 15 with their
    // entries, each row's definition and price table, and
    // `proposal_actions::open` over row 15
    // (`with_proposal_actions_test_only`), whose price table it keeps.
    ("chain-tx", "rules.rs", "proposal_actions_preview", &["Rules::v1", "define("]),
    ("chain-tx", "rules.rs", "with_proposal_actions_test_only", &["define("]),
    // And the AI row's operations (`Rules::ai_preview`, P61 1.17): row
    // 9's preview with `ai::open` over its definition, whose price table
    // it keeps, and row 9's registry at any rule version (its rule set's
    // `AI_OVER_ROW_9`).
    ("chain-tx", "rules.rs", "ai_preview", &["Rules::v1"]),
    ("chain-tx", "rules.rs", "into_ai_preview", &[RULE_SET_WRITE, "define("]),
    // And the model list's (`Rules::ai_models_preview`, 6529 AI's part A):
    // the AI row's preview with `ai_models::open` over its definition,
    // whose price table it keeps, and the list's registry.
    ("chain-tx", "rules.rs", "ai_models_preview", &["Rules::v1"]),
    ("chain-tx", "rules.rs", "into_ai_models_preview", &[RULE_SET_WRITE, "define("]),
    // And rule version 11's failing closed (`Rules::with_fail_closed`):
    // `fail_closed::open` over a rule set's definition, whose price table
    // it keeps.
    ("chain-tx", "rules.rs", "with_fail_closed", &["define("]),
    // And one key a merge (`Rules::with_merge_key_once`): `merge_key_once::open`
    // over a rule set's definition, whose price table it keeps.
    ("chain-tx", "rules.rs", "with_merge_key_once", &["define("]),
    // And the created assets' (`Rules::assets_preview`): the pTDH row's
    // preview with `assets::open` over its definition, whose
    // price table it keeps.
    ("chain-tx", "rules.rs", "assets_preview", &["define("]),
    // And rule version 12's refusal of a mode-2 sponsor with rules
    // (`Rules::with_mode2_no_rules`): `sponsor::open_mode2_no_rules` over a
    // rule set's definition, whose price table it keeps.
    ("chain-tx", "rules.rs", "with_mode2_no_rules", &["define("]),
    // And the validator seat's (`Rules::seat_preview`): `validator_seat::open`
    // over the control preview's definition (`with_seat`), whose price table
    // it keeps.
    ("chain-tx", "rules.rs", "with_seat", &["define("]),
    // And the payment wait cap (`Rules::with_delay_cap`): `delay_cap::open`
    // over a rule set's definition, whose price table it keeps.
    ("chain-tx", "rules.rs", "with_delay_cap", &["define("]),
    // And the helper rule (`Rules::with_helpers_never_count`):
    // `member_helpers::open` over a rule set's definition, whose price table
    // it keeps.
    ("chain-tx", "rules.rs", "with_helpers_never_count", &["define("]),
    // And the shared cancel rule (`Rules::with_shared_cancels_waiting`):
    // `shared_cancels::open` over a rule set's definition, whose price
    // table it keeps.
    ("chain-tx", "rules.rs", "with_shared_cancels_waiting", &["define("]),
    // And the seat's reads in the exit's and the keyed merge's admission
    // (`Rules::with_seat_unbind_admission`): `seat_admission::open` over a
    // rule set's definition, whose price table it keeps.
    ("chain-tx", "rules.rs", "with_seat_unbind_admission", &["define("]),
    // And co-signing through a wallet's own rules (`cosign::opened`, rule
    // version 17): `cosign::open` over a rule set's definition, whose price
    // table it keeps, with its key's value set directly.
    ("chain-tx", "cosign.rs", "opened", &["define("]),
    // And champion key creation (`champion_keys::opened`, rule version 18):
    // `champion_keys::open` over a rule set's definition, whose price table
    // it keeps.
    ("chain-tx", "champion_keys.rs", "opened", &["define("]),
    // And the decision export (`decisions_export::opened`, rule version 18):
    // `decisions_export::open` over a rule set's definition, whose price
    // table it keeps.
    ("chain-tx", "decisions_export.rs", "opened", &["define("]),
    // And the decision export and the delivery jobs (`delivery::opened`, rule
    // version 18, P61 1.28 and 1.31): `decisions_export::open` and
    // `delivery::open` over a rule set's definition, whose price table it
    // keeps.
    ("chain-tx", "delivery.rs", "opened", &["define("]),
    // And messaging devices (`mls_devices::opened`, rule version 18):
    // `mls_devices::open` over a rule set's definition, whose price table
    // it keeps.
    ("chain-tx", "mls_devices.rs", "opened", &["define("]),
    // And the champions' (`champions::opened`, test-only): `champions::open` over a rule set's definition.
    ("chain-tx", "champions.rs", "opened", &["define("]),
    // And contract wallets' approvals (`approvals::opened`, rule version
    // 18): `approvals::open` over a rule set's definition, whose price table
    // it keeps, with its keys' values set directly.
    ("chain-tx", "approvals.rs", "opened", &["define("]),
    // And the 6529 NFT's content changes (`content::opened`, rule version 18,
    // test-only): `content::open` over a rule set's definition, whose price
    // table it keeps; its rule version stays as it was.
    ("chain-tx", "content.rs", "opened", &["define("]),
    // And a contract wallet's delegate (`wallet_delegates::opened`, rule
    // version 19, test-only): `approvals::opened`, then
    // `wallet_delegates::open` over that rule set's definition, whose price
    // table it keeps.
    ("chain-tx", "wallet_delegates.rs", "opened", &["define("]),
    // And rule version 8's handle limits over row 7 (`Rules::handles_preview`,
    // as P61's rv8 vectors run them): a rule version 7 rule set's own
    // definition again, so its price table, with the limits' registry.
    ("chain-tx", "rules.rs", "with_handles_over_row_7", &[RULE_SET_WRITE, "define("]),
    // And P65's own rule set (`Rules::ptdh_over_row_7`, as P65's vectors
    // run it): a rule version 7 rule set's own definition with
    // `ptdh::open`, so its price table, with pTDH's registry.
    ("chain-tx", "rules.rs", "ptdh_over_row_7", &[RULE_SET_WRITE, "define("]),
    // And the 6529 NFT's (`Rules::nft_preview`), the same way.
    ("chain-tx", "rules.rs", "nft_preview", &["define("]),
    // And its held sends' (`Rules::nft_held_preview`), over it.
    ("chain-tx", "rules.rs", "nft_held_preview", &["define("]),
    // And the identity extras over it, as P61's rule version 10 vectors run
    // the five (`identity_extras::reference_rules`): that rule set's own
    // definition with `identity_extras::open`, so its price table.
    ("chain-tx", "identity_extras.rs", "reference_rules", &["define("]),
    // And escrow's (`escrow::opened`, test-only): a rule set with escrow's
    // definition, whose price table it keeps, and its entry's values.
    ("chain-tx", "escrow.rs", "opened", &["define("]),
    // And the fee sponsors' (`sponsor::opened`, test-only): a rule set with
    // their definition, whose price table it keeps, and its entry's values.
    ("chain-tx", "sponsor.rs", "opened", &["define("]),
    // And held transfers' (`held_transfers::opened`, test-only): a rule set
    // with held transfers' definition, whose price table it keeps, and its
    // entry's values.
    ("chain-tx", "held_transfers.rs", "opened", &["define("]),
    // And batch payments' (`batch::opened`, test-only): a rule set with
    // batch payments' definition over it, whose price table it keeps.
    ("chain-tx", "batch.rs", "opened", &["define("]),
    // And the Ethereum input's (`Rules::eth_input_preview`, P61 rule
    // version 13): the pTDH row's preview with `eth_input::open` over its
    // definition, whose price table it keeps.
    ("chain-tx", "rules.rs", "eth_input_preview", &["Rules::v1"]),
    ("chain-tx", "rules.rs", "into_eth_input_preview", &["define("]),
    // And the market's (`Rules::market_preview`), over the held sends'.
    ("chain-tx", "rules.rs", "market_preview", &["define("]),
    // And 6529 AI's paid channels' (`Rules::ai_channels_preview`, rule
    // version 15): the table's rows through row 15 with their entries, each
    // row's definition and price table, then `ai_channels::open` over row
    // 15, whose price table it keeps, on its own registry tag.
    ("chain-tx", "rules.rs", "ai_channels_preview", &["Rules::v1", "define(", RULE_SET_WRITE, "define("]),
    // And founder-run champions' (`Rules::champions_preview`, rule version
    // 17): the table's rows through row 16 with their entries, each row's
    // definition and price table, then `champions::open` over row 16, whose
    // price table it keeps, on its own registry tag.
    ("chain-tx", "rules.rs", "champions_preview", &["Rules::v1", "define(", RULE_SET_WRITE, "define("]),
    // And the decision export's (`Rules::export_preview`, rule version 18):
    // the table's rows through row 17 with their entries, each row's
    // definition and price table, then `decisions_export::open` over row
    // 17, whose price table it keeps, on its own registry tag.
    ("chain-tx", "rules.rs", "export_preview", &["Rules::v1", "define(", RULE_SET_WRITE, "define("]),
    // And the outbox registered over it (`Rules::outbox_preview`): the
    // export's preview, its price table, on its own registry tag.
    ("chain-tx", "rules.rs", "outbox_preview", &[RULE_SET_WRITE]),
    // And the pools' (`Rules::pools_preview`, rule version 19): the
    // export's preview with `pools::open` over its definition, whose price
    // table it keeps, on its own registry tag.
    ("chain-tx", "rules.rs", "pools_preview", &[RULE_SET_WRITE, "define("]),
    // And private groups (`private_groups::opened` and
    // `private_groups::preview`, rule version 18, test-only):
    // `private_groups::open` over a rule set's definition, whose price table
    // it keeps; the preview puts it in force over the pTDH row's preview
    // with the passkey wallets and the messaging devices.
    ("chain-tx", "private_groups.rs", "opened", &["define("]),
    ("chain-tx", "private_groups.rs", "preview", &["define("]),
    // And the families that open at rule version 18
    // (`Rules::eth_lines_preview`, `Rules::into_bridge_preview`, P61 1.24
    // to 1.26): the Ethereum input's preview with the listed contracts'
    // values, and `assets::open` and `bridge::open` over its definition,
    // whose price table it keeps.
    ("chain-tx", "rules.rs", "eth_lines_preview", &["Rules::v1"]),
    ("chain-tx", "rules.rs", "into_bridge_preview", &["define("]),
    // And submission edits' (`Rules::with_submission_edit`, rule version 17):
    // a rule set's own definition with `submission_edit::open`, so its price
    // table and its registry.
    ("chain-tx", "rules.rs", "with_submission_edit", &["define("]),
    // And curation's (`Rules::with_curation`): a rule set's own definition
    // with `curation::open`, so its price table and its registry.
    ("chain-tx", "rules.rs", "with_curation", &["define("]),
    // chain-econ's `Prices::of`, visible to daily alone and called by
    // `SettleRules::new` alone: a settle table, by its rule set.
    ("chain-econ", "daily.rs", "of", &["SettlePrices::V1", "SettlePrices::L"]),
    // `switch::work::Prices::of`, visible to chain-econ alone and called by
    // `SettleRules::new` alone: the switch's table, by the same rule set.
    ("chain-econ", "switch.rs", "of", &["SettlePrices::V1", "SettlePrices::L"]),
    // chain-exec's `Params::settle_rules_with`, the one caller of
    // `SettleRules::new` outside the tests, behind `settle_rules`,
    // `settle_rules_in` (vestRule 2's linear rule from the schedule, D181)
    // and `settle_tables`: the rule set's price table mapped to its settle
    // prices by an exhaustive match, then the settle rules.
    (
        "chain-exec",
        "params.rs",
        "settle_rules_with",
        &[
            "PriceTable::V1",
            "SettlePrices::V1",
            "PriceTable::L",
            "SettlePrices::L",
            "PriceTable::W1",
            "SettlePrices::V1",
            "SettleRules::new(",
        ],
    ),
    // chain-exec's `Prices::from_tx`: a price table's execution prices.
    ("chain-exec", "prices.rs", "from_tx", &["PriceTable::V1", "PriceTable::L", "PriceTable::W1"]),
    // `Params::v1` and `Params::v1_at`: rule version 1's rule set, named.
    ("chain-exec", "params.rs", "v1", &["Rules::v1"]),
    ("chain-exec", "params.rs", "v1_at", &["Rules::v1"]),
    // chain-exec's own `Prices::table`, for its tests and the cost bench,
    // over chain-tx's: built only under `cfg(test)` or test-clock, which
    // CI's normal build (`--workspace --exclude chain-fuzz`) compiles out.
    ("chain-exec", "prices.rs", "table", &["Prices::table("]),
];

/// Public prices 5.4 gives one value in both rule sets, and the public
/// counts and sizes beside them in the price modules: (crate, file, name).
const SAME_IN_BOTH: &[(&str, &str, &str)] = &[
    // Delayed large payments (P61, rule version 17): the section's own
    // figures, one value in every rule set that opens it, its reads at the
    // cold read price (`work::COLD_PRESENT_READ`).
    ("chain-tx", "holds.rs", "PERMUTATION_RU"),
    ("chain-tx", "holds.rs", "HOLD_COMPUTE_RU"),
    ("chain-tx", "holds.rs", "HOLD_END_RU"),
    ("chain-tx", "holds.rs", "HOLD_END_COMPUTE_RU"),
    ("chain-tx", "holds.rs", "ENVELOPE_ZERO_RU"),
    ("chain-tx", "holds.rs", "ENVELOPE_P_RU"),
    // Contract wallets' approvals (P61, rule version 18): the section's own
    // figures, one value in every rule set that opens it, its reads at the
    // cold read price: a keyType-3 entry's sigWork, APPROVAL_PROVE's opWork
    // and APPROVAL_PROVEN_END's price.
    ("chain-tx", "approvals.rs", "SIG_WORK"),
    ("chain-tx", "approvals.rs", "PROVE_OP_WORK"),
    ("chain-tx", "approvals.rs", "PROVEN_END_RU"),
    // A contract wallet's delegate (P61, rule version 19): the section's own
    // figures, one value in every rule set that opens it, its reads at the
    // cold read price: a keyType-24 entry's sigWork and the two operations'
    // opWork.
    ("chain-tx", "wallet_delegates.rs", "SIG_WORK"),
    ("chain-tx", "wallet_delegates.rs", "OP_WORK"),
    // chain-tx's work: sigWork, the policy read, the state bounds and the
    // extras of 5.4's table; 1.13's delivery prices; the handlers' worst
    // state.
    ("chain-tx", "work.rs", "SECP256K1_SIG_WORK"),
    ("chain-tx", "work.rs", "ED25519_SIG_WORK"),
    ("chain-tx", "work.rs", "P256_SIG_WORK"),
    ("chain-tx", "work.rs", "WEBAUTHN_SIG_WORK"),
    ("chain-tx", "work.rs", "POLICY_READ_PER_BYTE"),
    ("chain-tx", "work.rs", "POLICY_VALUE_MAX_BYTES"),
    ("chain-tx", "work.rs", "POLICY_READ_MAX"),
    ("chain-tx", "work.rs", "ENVELOPE_STATE_BYTES"),
    ("chain-tx", "work.rs", "CONTRACT_ENVELOPE_STATE_BYTES"),
    ("chain-tx", "work.rs", "LEAF_OVERHEAD"),
    ("chain-tx", "work.rs", "IDENTITY_PER_EXTRA_WALLET"),
    ("chain-tx", "work.rs", "DELIVERY_READ"),
    ("chain-tx", "work.rs", "CLAIMABLE_MOVE"),
    ("chain-tx", "work.rs", "INCIDENT_MOVE"),
    ("chain-tx", "work.rs", "DELIVERY_LISTS"),
    ("chain-tx", "work.rs", "MAX_ROUTE_RECIPIENTS_CEILING"),
    ("chain-tx", "work.rs", "TRANSFER_PENDS"),
    ("chain-tx", "work.rs", "PAYOUT_PER_ACCOUNT"),
    ("chain-tx", "work.rs", "CLAIM_PER_ITEM"),
    ("chain-tx", "work.rs", "APPROVE_PER_APPROVAL"),
    ("chain-tx", "work.rs", "EXECUTE_PER_READ"),
    ("chain-tx", "work.rs", "PER_MERGED_ALIAS"),
    ("chain-tx", "work.rs", "RATING_PER_CAP_WALLET"),
    ("chain-tx", "work.rs", "KEEP_STARTS_ROUND"),
    ("chain-tx", "work.rs", "PER_MEMBER"),
    ("chain-tx", "work.rs", "SUBSET_CHARGE"),
    ("chain-tx", "work.rs", "PROPOSAL_ITEM_WORK"),
    ("chain-tx", "work.rs", "PURGE_PER_APPROVER"),
    ("chain-tx", "work.rs", "MAX_WALLETS_CEILING"),
    ("chain-tx", "work.rs", "CLAIM_HANDLER_STATE_BYTES"),
    ("chain-tx", "work.rs", "TRANSFER_HANDLER_STATE_BYTES"),
    ("chain-tx", "work.rs", "KEEP_HANDLER_STATE_BYTES"),
    ("chain-tx", "work.rs", "POLICY_REWRITE_GROWTH_BYTES"),
    ("chain-tx", "work.rs", "LEAVE_HANDLER_STATE_BYTES"),
    // The identity control rule: a pending change's record sizes, and its
    // due item's read count, the same wherever a rule set runs it.
    ("chain-tx", "work.rs", "CONTROL_CHANGE_STATE_BYTES"),
    ("chain-tx", "work.rs", "CONTROL_DUE_READS"),
    ("chain-tx", "work.rs", "CONTROL_DUE_COMMON_READS"),
    ("chain-tx", "work.rs", "CONTROL_DUE_WALLET_RULE_READS"),
    ("chain-tx", "work.rs", "CONTROL_DUE_REMOVE_READS"),
    ("chain-tx", "work.rs", "CONTROL_DUE_FIRST_POLICY_READS"),
    ("chain-tx", "work.rs", "CONTROL_DUE_WALLET_RECORDS"),
    ("chain-tx", "work.rs", "WALLET_RECORD_DUE_READ"),
    ("chain-tx", "work.rs", "CONTROL_MAX_CLASS_RULES"),
    ("chain-tx", "work.rs", "POLICY_RECORD_MOST_BYTES"),
    // A flagged change's record sizes (rule version 19), the same wherever
    // a rule set runs it.
    ("chain-tx", "work.rs", "PENDING_TERMS_BYTES"),
    ("chain-tx", "work.rs", "PENDING_TERM_BYTES"),
    ("chain-tx", "work.rs", "POLICY_DUE_QUEUE_BYTES"),
    // The most terms a flagged change holds (rule version 19), a count the
    // same wherever a rule set runs it.
    ("chain-tx", "work.rs", "FLAGGED_TERMS_MOST"),
    // The validator seat (rule version 12): an unbinding's one read of
    // ValidatorSeat, the record's size and VALIDATOR_SEAT_SET's compute, the
    // same wherever a rule set runs it.
    ("chain-tx", "work.rs", "SEAT_UNBIND_READS"),
    ("chain-tx", "work.rs", "SEAT_STATE_BYTES"),
    ("chain-tx", "work.rs", "SEAT_OP_COMPUTE"),
    // Rule version 6's queue item compute and rating reduction (1.14, 5.4),
    // which 3.2's commit rule reads at rule version 1's read price; its
    // rater checked and import unit, which `W1` alone prices (chain-exec's
    // `Prices::from_tx`, the import).
    ("chain-tx", "work.rs", "V6_ITEM_COMPUTE"),
    ("chain-tx", "work.rs", "V6_RATING_REDUCED"),
    ("chain-tx", "work.rs", "V6_RATER_CHECKED"),
    ("chain-tx", "work.rs", "V6_IMPORT_UNIT"),
    // A client's margin over step 9's bound, guidance, the same in every
    // rule set.
    ("chain-tx", "work.rs", "CLIENT_WORK_MARGIN"),
    // The cold read prices by name, for a row that fixes its reads at them
    // in every table (`BASE_NAMED`): the AI row's.
    ("chain-tx", "work.rs", "COLD_PRESENT_READ"),
    ("chain-tx", "work.rs", "COLD_ABSENT_READ"),
    // 3.2's least maxTxWork, from 5.4's prices that are the same in both;
    // and its least under the [7] keys, from the worst VOTE_SET of waves,
    // groups and decisions (5.4), which rule set L does not run.
    ("chain-tx", "rules.rs", "MIN_MAX_TX_WORK"),
    ("chain-tx", "rules.rs", "ROW7_MIN_MAX_TX_WORK"),
    // And the same floor at any stateRuPerByte: the worst
    // SETTLEMENT_REQUEST's base and its bytes' multiplier (P61 3.2).
    ("chain-tx", "rules.rs", "ROW7_MIN_TX_WORK_BASE"),
    ("chain-tx", "rules.rs", "ROW7_MIN_TX_WORK_PER_STATE_RU"),
    // And its least with the pTDH row beside the [7] keys (P65 11), from
    // the same VOTE_SET with pTDH's reads.
    ("chain-tx", "rules.rs", "PTDH_MIN_MAX_TX_WORK"),
    // And rule version 11's (3.2 [11]): what a passkey wallet with its own
    // policy adds, from sigWork and the policy read, the same in both, and
    // the floor and base that follow.
    ("chain-tx", "rules.rs", "PASSKEY_POLICY_WALLET_WORK"),
    ("chain-tx", "rules.rs", "ROW11_MIN_MAX_TX_WORK"),
    ("chain-tx", "rules.rs", "ROW11_MIN_TX_WORK_BASE"),
    // chain-econ: a wallet's incident move and the ns rate (daily::work);
    // 7.5's two compute rows, a unit's further day of vesting
    // and 7.4's closed form; 1.13's AWARD_DELIVERY_SET, delivery reads,
    // moves and binding.
    ("chain-econ", "daily.rs", "INCIDENT_MOVE"),
    ("chain-econ", "daily.rs", "NS_PER_RU_TENTHS"),
    ("chain-econ", "daily.rs", "DAY_VEST"),
    ("chain-econ", "daily.rs", "CLOSED_FORM"),
    // 7.4 under vestRule 2 (D181): the linear step's compute rows, a unit's
    // first day, a further day and a run of days.
    ("chain-econ", "daily.rs", "VEST_COMPUTE"),
    ("chain-econ", "daily.rs", "LINEAR_DAY"),
    ("chain-econ", "daily.rs", "LINEAR_RANGE"),
    ("chain-econ", "delivery.rs", "SET"),
    ("chain-econ", "delivery.rs", "LIST"),
    ("chain-econ", "delivery.rs", "READ"),
    ("chain-econ", "delivery.rs", "MOVE"),
    ("chain-econ", "delivery.rs", "BINDING"),
    ("chain-econ", "delivery.rs", "MERGE_STEP_2"),
    // chain-exec: compute and proof costs on no L_PRICES row (the 5.4
    // audit's list): the binding's costs, the merge's steps, the cap's and
    // the scan's checks, an item and a namespace's cleanup.
    ("chain-exec", "bindings.rs", "MERGE_READ"),
    ("chain-exec", "bindings.rs", "PROOF"),
    ("chain-exec", "bindings.rs", "RECORD"),
    ("chain-exec", "bindings.rs", "UNBINDING"),
    ("chain-exec", "bindings.rs", "MERGE"),
    ("chain-exec", "bindings/merge.rs", "BALANCE"),
    ("chain-exec", "bindings/merge.rs", "GRANT_READ"),
    ("chain-exec", "bindings/merge.rs", "GRANT_REVOKE"),
    ("chain-exec", "bindings/merge.rs", "ROUTES"),
    ("chain-exec", "bindings/merge.rs", "RATING"),
    ("chain-exec", "bindings/merge.rs", "RATING_READ"),
    ("chain-exec", "bindings/merge.rs", "ALIASES"),
    ("chain-exec", "bindings/merge.rs", "HANDLE"),
    ("chain-exec", "bindings/merge.rs", "CLOSE"),
    // P61, identity merges (rule version 10): the units the section prices
    // on rule set L's basis, the same wherever a rule set runs the merges.
    ("chain-exec", "bindings/merge.rs", "LEFTOVER"),
    ("chain-exec", "bindings/merge.rs", "LEFTOVER_NUMBER"),
    ("chain-exec", "bindings/merge.rs", "WAVE_READ"),
    ("chain-exec", "bindings/merge.rs", "STATEMENT_SLOT"),
    ("chain-exec", "bindings/merge.rs", "CLEARING"),
    ("chain-exec", "bindings/merge.rs", "SEAT_READ"),
    ("chain-exec", "bindings/merge.rs", "SEAT_DELETE"),
    // And 3.2's count of step 3's unit (`merges::commit`), chain-exec's
    // `work::GRANT_READ` again: 1.32's units table gives a GRANT number's
    // read one figure, 3,000, wherever the merges run (the draft rules line
    // 16404), and 5.4 keeps it under a rule set with
    // devices (line 43227 there).
    ("chain-tx", "merges.rs", "GRANT_READ"),
    ("chain-exec", "ratings/cap.rs", "CAP_WALLET_WORK"),
    ("chain-exec", "ratings/scan.rs", "RATER_CHECK_WORK"),
    ("chain-exec", "ratings/scan.rs", "RATING_REDUCED_WORK"),
    // P61 1.14 and 5.4: an identity import unit's compute, the same wherever
    // a rule set has the import.
    ("chain-exec", "import.rs", "IMPORT_UNIT_RU"),
    // P61 "Handle corrections: rule version 13": a
    // handle correction's unit, the import unit and two reads at a
    // present read's price, 8,400 wherever a rule set has the kind.
    ("chain-exec", "import/handle_fix.rs", "UNIT_RU"),
    ("chain-exec", "work.rs", "ITEM_WORK"),
    ("chain-exec", "work.rs", "NAMESPACE_CLEANUP_WORK"),
    // P61 rule version 10: the manager test's existence test for the
    // holder's AccountPolicy, 5.4's size step at the record's largest, one
    // price in every table, as the managers' opWork is.
    ("chain-tx", "identity_extras.rs", "MANAGER_PROTECTION_TEST"),
    // P61 1.17: the AI row's reads, compute [E], signature prices and
    // handler state, the same in every rule set (chain-tx work/ai.rs).
    ("chain-tx", "work/ai.rs", "ENVELOPE"),
    ("chain-tx", "work/ai.rs", "REGISTER_READS"),
    ("chain-tx", "work/ai.rs", "REGISTER_COMPUTE"),
    ("chain-tx", "work/ai.rs", "UPDATE_READS"),
    ("chain-tx", "work/ai.rs", "UPDATE_COMPUTE"),
    ("chain-tx", "work/ai.rs", "REGISTER_STATE_BYTES"),
    ("chain-tx", "work/ai.rs", "UPDATE_STATE_BYTES"),
    ("chain-tx", "work/ai.rs", "GRANT_READS"),
    ("chain-tx", "work/ai.rs", "GRANT_COMPUTE"),
    ("chain-tx", "work/ai.rs", "GRANT_START"),
    ("chain-tx", "work/ai.rs", "GRANT_PER_KEY"),
    ("chain-tx", "work/ai.rs", "GRANT_RECOVERY"),
    ("chain-tx", "work/ai.rs", "GRANT_OWNER_READ"),
    ("chain-tx", "work/ai.rs", "GRANT_ANCHOR_READ"),
    ("chain-tx", "work/ai.rs", "GRANT_POLICY_READ"),
    ("chain-tx", "work/ai.rs", "GRANT_PROOF"),
    ("chain-tx", "work/ai.rs", "GRANT_RETIRE_READ"),
    ("chain-tx", "work/ai.rs", "GRANT_STATE_PER_PROOF"),
    // 6529 AI's part A: the model list's reads, compute [E] and record
    // sizes, the same in every rule set (chain-tx work/ai_models.rs).
    ("chain-tx", "work/ai_models.rs", "ENVELOPE"),
    ("chain-tx", "work/ai_models.rs", "COMPUTE"),
    ("chain-tx", "work/ai_models.rs", "REGISTER_READS"),
    ("chain-tx", "work/ai_models.rs", "REGISTER_START"),
    ("chain-tx", "work/ai_models.rs", "WITHDRAW_START"),
    ("chain-tx", "work/ai_models.rs", "ENTRY_MOST_BYTES"),
    ("chain-tx", "work/ai_models.rs", "NUMBER_BYTES"),
    ("chain-tx", "work/ai_models.rs", "REGISTER_WORST_STATE"),
    // 6529 AI's paid channels (rule version 15): their reads, compute,
    // hashing and key checks [E], record sizes and the settle item's flat
    // price from the system budget, the same in every rule set (chain-tx
    // work/ai_channels.rs).
    ("chain-tx", "work/ai_channels.rs", "ENVELOPE"),
    ("chain-tx", "work/ai_channels.rs", "COMPUTE"),
    ("chain-tx", "work/ai_channels.rs", "HASH"),
    ("chain-tx", "work/ai_channels.rs", "KEY_CHECKS"),
    ("chain-tx", "work/ai_channels.rs", "PUSH"),
    ("chain-tx", "work/ai_channels.rs", "SIG_65"),
    ("chain-tx", "work/ai_channels.rs", "SIG_64"),
    ("chain-tx", "work/ai_channels.rs", "OPEN_START"),
    ("chain-tx", "work/ai_channels.rs", "CLAIM_START"),
    ("chain-tx", "work/ai_channels.rs", "CLOSE_START"),
    ("chain-tx", "work/ai_channels.rs", "CHANNEL_BYTES"),
    ("chain-tx", "work/ai_channels.rs", "BALANCE_BYTES"),
    ("chain-tx", "work/ai_channels.rs", "PUSH_BYTES"),
    ("chain-tx", "work/ai_channels.rs", "OPEN_WORST_STATE"),
    ("chain-tx", "work/ai_channels.rs", "CLAIM_WORST_STATE"),
    ("chain-tx", "work/ai_channels.rs", "CLOSE_WORST_STATE"),
    ("chain-tx", "work/ai_channels.rs", "SETTLE_PRICE"),
    ("chain-tx", "work/ai_channels.rs", "SETTLE_RECORDS"),
    // Founder-run champions (rule version 17): their envelope, reads,
    // compute and record sizes, step 9's checks, the rating branch and the
    // daily pass's unit, the same in every rule set (chain-tx
    // work/champions.rs).
    ("chain-tx", "work/champions.rs", "ENVELOPE"),
    ("chain-tx", "work/champions.rs", "CAP_READS"),
    ("chain-tx", "work/champions.rs", "CHECKS_COMPUTE"),
    ("chain-tx", "work/champions.rs", "CREATE_READS"),
    ("chain-tx", "work/champions.rs", "CREATE_ABSENT"),
    ("chain-tx", "work/champions.rs", "CONSENT_SIG"),
    ("chain-tx", "work/champions.rs", "CREATE_COMPUTE"),
    ("chain-tx", "work/champions.rs", "UPDATE_COMPUTE"),
    ("chain-tx", "work/champions.rs", "CREATE_START"),
    ("chain-tx", "work/champions.rs", "UPDATE_READS"),
    ("chain-tx", "work/champions.rs", "UPDATE_START"),
    ("chain-tx", "work/champions.rs", "STORE_START"),
    ("chain-tx", "work/champions.rs", "CHECKS"),
    ("chain-tx", "work/champions.rs", "CHECKS_ZERO"),
    ("chain-tx", "work/champions.rs", "BRANCH"),
    ("chain-tx", "work/champions.rs", "PASS_UNIT"),
    ("chain-tx", "work/champions.rs", "PASS_RECORDS"),
    ("chain-tx", "work/champions.rs", "CHAMPION_BYTES"),
    ("chain-tx", "work/champions.rs", "CHAMPION_AT_BYTES"),
    ("chain-tx", "work/champions.rs", "CHAMPION_SCAN_BYTES"),
    ("chain-tx", "work/champions.rs", "PRINCIPAL_FLAG_BYTES"),
    ("chain-tx", "work/champions.rs", "RECEIVABLE_V2_BYTES"),
    ("chain-tx", "work/champions.rs", "CREATE_WORST_STATE"),
    ("chain-tx", "work/champions.rs", "STORE_WORST_STATE"),
    // Champion key creation (rule version 18): CHAMPION_RELEASE's opWork
    // and record size, and the term key's grant's reads, the release present
    // and the term's key absent at the cold read prices, and its record size;
    // and the one-key rule's reads, the release and the term before's key
    // present and the block's term's absent at the same prices; the same in
    // every rule set that runs it (chain-tx work/champions.rs).
    ("chain-tx", "work/champions.rs", "RELEASE_START"),
    ("chain-tx", "work/champions.rs", "RELEASE_BYTES"),
    ("chain-tx", "work/champions.rs", "TERM_KEY_READS"),
    ("chain-tx", "work/champions.rs", "TERM_KEY_BYTES"),
    ("chain-tx", "work/champions.rs", "ONE_KEY_READS"),
    // And CHAMPION_LIST's envelope, its six reads present at the cold read
    // price, its compute, its opWork and its record's bytes besides the
    // bitmap, the same in every rule set that runs it.
    ("chain-tx", "work/champions.rs", "LIST_ENVELOPE"),
    ("chain-tx", "work/champions.rs", "LIST_READS"),
    ("chain-tx", "work/champions.rs", "LIST_COMPUTE"),
    ("chain-tx", "work/champions.rs", "LIST_START"),
    ("chain-tx", "work/champions.rs", "LIST_FIXED_BYTES"),
    // Messaging devices (rule version 18): MLS_DEVICE_SET's and
    // MLS_DEVICE_REMOVE's compute, the same in every rule set that opens
    // them (chain-tx mls_devices.rs).
    ("chain-tx", "mls_devices.rs", "SET_COMPUTE"),
    ("chain-tx", "mls_devices.rs", "REMOVE_COMPUTE"),
    // P65 12: pTDH's compute, record sizes, ceilings and read counts, the
    // same in every rule set that runs the pTDH row (chain-tx work/ptdh.rs).
    ("chain-tx", "work/ptdh.rs", "WALLET_ENVELOPE"),
    ("chain-tx", "work/ptdh.rs", "REVOKE_START"),
    ("chain-tx", "work/ptdh.rs", "END_SET_START"),
    ("chain-tx", "work/ptdh.rs", "SESSION_ENVELOPE"),
    ("chain-tx", "work/ptdh.rs", "OVERLAY_OP_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "DECODE_LARGE_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "DECODE_SMALL_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "WRITE_LARGE_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "WRITE_SMALL_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "DELETE_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "TX_WRITE_LARGE_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "TX_WRITE_SMALL_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "TX_DELETE_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "UNIT_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "GRANT_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "GRANT_ITEM_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "GRANT_GRANTEE_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "GRANT_ENTRY_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "WALK_ENTRY_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "REVOKE_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "END_SET_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "RATE_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "PROXIED_CHANGE_COMPUTE"),
    ("chain-tx", "work/ptdh.rs", "SCOPE_BYTES"),
    ("chain-tx", "work/ptdh.rs", "SCOPE_ITEM_BYTES"),
    ("chain-tx", "work/ptdh.rs", "GRANT_BYTES"),
    ("chain-tx", "work/ptdh.rs", "GRANT_AT_BYTES"),
    ("chain-tx", "work/ptdh.rs", "BY_GRANTEE_BYTES"),
    ("chain-tx", "work/ptdh.rs", "OUT_BYTES"),
    ("chain-tx", "work/ptdh.rs", "IN_BYTES"),
    ("chain-tx", "work/ptdh.rs", "HOLDER_BYTES"),
    ("chain-tx", "work/ptdh.rs", "NARROW_AT_BYTES"),
    ("chain-tx", "work/ptdh.rs", "LIST_BYTES"),
    ("chain-tx", "work/ptdh.rs", "LIST_COUNT_BYTES"),
    ("chain-tx", "work/ptdh.rs", "GRANTOR_AT_BYTES"),
    ("chain-tx", "work/ptdh.rs", "SCOPE_ITEMS_CEILING"),
    ("chain-tx", "work/ptdh.rs", "NARROW_SCOPES_CEILING"),
    ("chain-tx", "work/ptdh.rs", "OWNER_CASE_FIT"),
    ("chain-tx", "work/ptdh.rs", "REVOKE_ONCE_READS"),
    ("chain-tx", "work/ptdh.rs", "END_SET_STATE_BYTES"),
    ("chain-tx", "work/ptdh.rs", "RATE_READS"),
    ("chain-tx", "work/ptdh.rs", "VOTE_SET_READS"),
    ("chain-tx", "work/ptdh.rs", "RATING_SET_READS"),
    ("chain-tx", "work/ptdh.rs", "BINDING_READS"),
    ("chain-tx", "work/ptdh.rs", "UNBINDING_READS"),
    ("chain-tx", "work/ptdh.rs", "MASK_WRITE_COMPUTE"),
    // Rule version 12's created assets (catalogue F.1): envelopes, compute,
    // opWork and record sizes, the same in every rule set that runs them
    // (chain-tx work/asset.rs).
    ("chain-tx", "work/asset.rs", "WALLET_ENVELOPE"),
    ("chain-tx", "work/asset.rs", "ZERO_ENVELOPE"),
    ("chain-tx", "work/asset.rs", "CREATE_COMPUTE"),
    ("chain-tx", "work/asset.rs", "MINT_COMPUTE"),
    ("chain-tx", "work/asset.rs", "MINT_OVER_TRANSFER"),
    ("chain-tx", "work/asset.rs", "BURN_COMPUTE"),
    ("chain-tx", "work/asset.rs", "CREATE"),
    ("chain-tx", "work/asset.rs", "MINT"),
    ("chain-tx", "work/asset.rs", "BURN"),
    ("chain-tx", "work/asset.rs", "TRANSFER_EXTRA_READS"),
    ("chain-tx", "work/asset.rs", "ASSET_BYTES"),
    ("chain-tx", "work/asset.rs", "ASSET_META_BYTES"),
    ("chain-tx", "work/asset.rs", "BALANCE_BYTES"),
    ("chain-tx", "work/asset.rs", "NUMBER_BYTES"),
    ("chain-tx", "work/asset.rs", "CREATE_STATE_BYTES"),
    ("chain-tx", "work/asset.rs", "MINT_STATE_BYTES"),
    ("chain-tx", "work/asset.rs", "TRANSFER_STATE_BYTES"),
    // Rule version 12's 6529 NFT (catalogue NF1): opWork, read counts and
    // record sizes, the same in every rule set that runs them (chain-tx
    // work/nft.rs); its other reads are at the rule set's prices.
    ("chain-tx", "work/nft.rs", "COLLECTION_CREATE"),
    ("chain-tx", "work/nft.rs", "WORK_CREATE"),
    ("chain-tx", "work/nft.rs", "CLASS_ADD"),
    ("chain-tx", "work/nft.rs", "CREATOR_ACCEPT"),
    ("chain-tx", "work/nft.rs", "MINT"),
    ("chain-tx", "work/nft.rs", "TRANSFER"),
    ("chain-tx", "work/nft.rs", "BURN"),
    ("chain-tx", "work/nft.rs", "ACCEPT_OPENS"),
    ("chain-tx", "work/nft.rs", "REFUSE_READS"),
    ("chain-tx", "work/nft.rs", "MINT_ENTRY"),
    ("chain-tx", "work/nft.rs", "COLLECTION_BYTES"),
    ("chain-tx", "work/nft.rs", "BAN_BYTES"),
    ("chain-tx", "work/nft.rs", "WORK_BYTES"),
    ("chain-tx", "work/nft.rs", "CREATOR_BYTES"),
    ("chain-tx", "work/nft.rs", "COVENANT_BYTES"),
    ("chain-tx", "work/nft.rs", "POWER_BYTES"),
    ("chain-tx", "work/nft.rs", "SPLIT_BYTES"),
    ("chain-tx", "work/nft.rs", "SHARE_BYTES"),
    ("chain-tx", "work/nft.rs", "CLASS_BYTES"),
    ("chain-tx", "work/nft.rs", "UNIT_BYTES"),
    ("chain-tx", "work/nft.rs", "HOLDING_BYTES"),
    ("chain-tx", "work/nft.rs", "OWNED_BYTES"),
    ("chain-tx", "work/nft.rs", "SEAL_BYTES"),
    ("chain-tx", "work/nft.rs", "NUMBER_BYTES"),
    ("chain-tx", "work/nft.rs", "COUNTER_BYTES"),
    ("chain-tx", "work/nft.rs", "HOLDER_BYTES"),
    // Its held sends: the claim's opWork, a receipt's reads and compute,
    // and its records' sizes.
    ("chain-tx", "work/nft.rs", "RECEIPT_ACCEPT"),
    ("chain-tx", "work/nft.rs", "RECEIPT_OPEN_COMPUTE"),
    ("chain-tx", "work/nft.rs", "RECEIPT_END_COMPUTE"),
    ("chain-tx", "work/nft.rs", "RECEIPT_OPEN_READS"),
    ("chain-tx", "work/nft.rs", "RECEIPT_END_READS"),
    ("chain-tx", "work/nft.rs", "MINTER_READS"),
    // The heir rule's read counts (rule version 14, `Rules::heirs`), the
    // same reads in every table.
    ("chain-tx", "work/nft.rs", "HEIR_OPEN_READS"),
    ("chain-tx", "work/nft.rs", "HEIR_SIDE_READS"),
    ("chain-tx", "work/nft.rs", "RECEIPT_BYTES"),
    ("chain-tx", "work/nft.rs", "RECEIPT_COUNT_BYTES"),
    ("chain-tx", "work/nft.rs", "RECEIPT_STATE_BYTES"),
    // Rule version 18's content changes (`content`): record sizes, the same
    // in every rule set that runs them. Their opWork is `op_work`'s totals,
    // and the reads their handlers add are at the rule set's prices.
    ("chain-tx", "work/nft.rs", "STANDING_BYTES"),
    ("chain-tx", "work/nft.rs", "CONTENT_VERSION_BYTES"),
    ("chain-tx", "work/nft.rs", "CARE_BYTES"),
    ("chain-tx", "work/nft.rs", "HOLDING_VERSION_BYTES"),
    // Rule version 13's prices (P61 "Ethereum input", "Reading Ethereum by
    // proof"): its rows' read counts, compute, opWork, charges and record
    // sizes, the same in every rule set that runs them (chain-tx
    // work/eth.rs).
    ("chain-tx", "work/eth.rs", "ENVELOPE_PRESENT_READS"),
    ("chain-tx", "work/eth.rs", "ENVELOPE_ABSENT_READS"),
    ("chain-tx", "work/eth.rs", "INPUT_OWN_READS"),
    ("chain-tx", "work/eth.rs", "CHECKPOINT_PRESENT_READS"),
    ("chain-tx", "work/eth.rs", "CHECKPOINT_ABSENT_READS"),
    ("chain-tx", "work/eth.rs", "COMPUTE"),
    ("chain-tx", "work/eth.rs", "INPUT_START"),
    ("chain-tx", "work/eth.rs", "CHECKPOINT_START"),
    ("chain-tx", "work/eth.rs", "PER_NODE"),
    ("chain-tx", "work/eth.rs", "PER_BYTE"),
    ("chain-tx", "work/eth.rs", "CHECKPOINT_MAX_BYTES"),
    ("chain-tx", "work/eth.rs", "MAX_NODES"),
    ("chain-tx", "work/eth.rs", "INPUT_STATE_BYTES"),
    ("chain-tx", "work/eth.rs", "CHECKPOINT_STATE_BYTES"),
    ("chain-tx", "work/eth.rs", "PROOF_END_COMPUTE"),
    ("chain-tx", "work/eth.rs", "PROOF_END_READS"),
    ("chain-tx", "work/eth.rs", "PROOF_END_AGAIN_READS"),
    ("chain-tx", "work/eth.rs", "PROOF_END"),
    ("chain-tx", "work/eth.rs", "PROOF_END_AGAIN"),
    ("chain-tx", "work/eth.rs", "ETH_STEP"),
    ("chain-tx", "work/eth.rs", "ETH_ACCOUNT"),
    ("chain-tx", "work/eth.rs", "ETH_SLOT"),
    ("chain-tx", "work/eth.rs", "ETH_LOG"),
    ("chain-tx", "work/eth.rs", "ETH_LEAF_MOST"),
    ("chain-tx", "work/eth.rs", "ETH_HEADER"),
    ("chain-tx", "work/eth.rs", "ETH_INPUT"),
    ("chain-tx", "work/eth.rs", "ETH_TALLY"),
    ("chain-tx", "work/eth.rs", "ETH_ROUND_FIXED"),
    ("chain-tx", "work/eth.rs", "ETH_ROOT_AT"),
    ("chain-tx", "work/eth.rs", "ETH_CLEAN_MOST"),
    // Rule version 14's market (catalogue NF2): opWork, its parts, the
    // queue item's price and prepay, and record sizes, the same in every
    // rule set that runs them (chain-tx work/market.rs).
    ("chain-tx", "work/market.rs", "CREATE"),
    ("chain-tx", "work/market.rs", "CANCEL"),
    ("chain-tx", "work/market.rs", "CANCEL_COMPUTE"),
    ("chain-tx", "work/market.rs", "FILL"),
    ("chain-tx", "work/market.rs", "FILL_HOLD"),
    ("chain-tx", "work/market.rs", "FILL_BUYER"),
    ("chain-tx", "work/market.rs", "FILL_SELLER"),
    ("chain-tx", "work/market.rs", "FILL_PER_SHARE"),
    ("chain-tx", "work/market.rs", "CANCEL_ENTRY"),
    ("chain-tx", "work/market.rs", "EVENT"),
    ("chain-tx", "work/market.rs", "ORDER_END_WORK"),
    ("chain-tx", "work/market.rs", "ORDER_END_RUN"),
    ("chain-tx", "work/market.rs", "ORDER_END_PREPAY"),
    ("chain-tx", "work/market.rs", "ORDER_BYTES"),
    ("chain-tx", "work/market.rs", "MAKER_ORDERS_BYTES"),
    ("chain-tx", "work/market.rs", "FILL_BYTES"),
    ("chain-tx", "work/market.rs", "FILL_LIST_BYTES"),
    ("chain-tx", "work/market.rs", "FILL_LIST_AT_BYTES"),
    ("chain-tx", "work/market.rs", "ESCROW_BYTES"),
    ("chain-tx", "work/market.rs", "QUEUE_BYTES"),
    ("chain-tx", "work/market.rs", "HOLDER_BYTES"),
    // The prices of the families that open at rule version 18 (P61 1.24
    // "Listed contracts on the Ethereum input", 1.25 "Outbox", 1.26
    // "Bridge"): their rows, charges and state bounds, the same in every
    // rule set that runs them (chain-tx work/bridge.rs).
    ("chain-tx", "work/bridge.rs", "LINE_READS"),
    ("chain-tx", "work/bridge.rs", "LISTING_READS"),
    ("chain-tx", "work/bridge.rs", "OPENING_WRITES"),
    ("chain-tx", "work/bridge.rs", "APPEND_READS"),
    ("chain-tx", "work/bridge.rs", "MAKE_LINE_READS"),
    ("chain-tx", "work/bridge.rs", "ITEM"),
    ("chain-tx", "work/bridge.rs", "EVENT"),
    ("chain-tx", "work/bridge.rs", "COMPLETION"),
    ("chain-tx", "work/bridge.rs", "ESCROW_MOST"),
    ("chain-tx", "work/bridge.rs", "GATEWAY_MOST"),
    ("chain-tx", "work/bridge.rs", "REGISTER_MOST"),
    ("chain-tx", "work/bridge.rs", "CHECK"),
    ("chain-tx", "work/bridge.rs", "END"),
    ("chain-tx", "work/bridge.rs", "CONSUMED"),
    ("chain-tx", "work/bridge.rs", "PREPAY_TIMES"),
    ("chain-tx", "work/bridge.rs", "APPEND_STATE_BYTES"),
    ("chain-tx", "work/bridge.rs", "LOCK_START"),
    ("chain-tx", "work/bridge.rs", "BURN_START"),
    ("chain-tx", "work/bridge.rs", "REFUND_START"),
    ("chain-tx", "work/bridge.rs", "BURNED"),
    ("chain-tx", "work/bridge.rs", "DEPOSITED"),
    ("chain-tx", "work/bridge.rs", "DEPOSIT_REFUNDED"),
    ("chain-tx", "work/bridge.rs", "LIMIT_SET"),
    ("chain-tx", "work/bridge.rs", "HOOK"),
    ("chain-tx", "work/bridge.rs", "TRANSFER_STATE_BYTES"),
    ("chain-tx", "work/bridge.rs", "REFUND_STATE_BYTES"),
    // Rule version 18's decision export and delivery jobs (P61 1.31,
    // "Work"): the same in every rule set that runs them (chain-tx
    // work/delivery.rs). Line role 6's handler at its most stays the
    // outbox's `REGISTER_MOST`, which counts `CONSUMED_JOBS`.
    ("chain-tx", "work/delivery.rs", "JOB_EXECUTED"),
    ("chain-tx", "work/delivery.rs", "JOB_RETURN"),
    ("chain-tx", "work/delivery.rs", "JOBS_ITEM"),
    ("chain-tx", "work/delivery.rs", "CLAIM_END_ITEM"),
    ("chain-tx", "work/delivery.rs", "RELAYER_NUMBER"),
    ("chain-tx", "work/delivery.rs", "CONSUMED_JOBS"),
    ("chain-tx", "work/delivery.rs", "EXPORT_START"),
    ("chain-tx", "work/delivery.rs", "FUND_START"),
    ("chain-tx", "work/delivery.rs", "CLAIM"),
    ("chain-tx", "work/delivery.rs", "SETTLE_JOB"),
    ("chain-tx", "work/delivery.rs", "JOB_PREPAY"),
    ("chain-tx", "work/delivery.rs", "FIRST_JOB_PREPAY"),
    ("chain-tx", "work/delivery.rs", "EXPORT_STATE_BYTES"),
    ("chain-tx", "work/delivery.rs", "FUND_STATE_BYTES"),
    ("chain-tx", "work/delivery.rs", "FUND_FIRST_STATE_BYTES"),
    ("chain-tx", "work/delivery.rs", "CLAIM_STATE_BYTES"),
    ("chain-tx", "work/delivery.rs", "NUMBER_COUNTER_BYTES"),
    ("chain-tx", "work/delivery.rs", "SETTLE_STATE_BYTES"),
    ("chain-tx", "work/delivery.rs", "RESULT_EXPORT_BYTES"),
    ("chain-tx", "work/delivery.rs", "DELIVERY_JOB_BYTES"),
    ("chain-tx", "work/delivery.rs", "ENTRY_JOBS_ONE_BYTES"),
    ("chain-tx", "work/delivery.rs", "BALANCE_BYTES"),
    ("chain-tx", "work/delivery.rs", "ADDRESS_NUMBER_BYTES"),
    ("chain-tx", "work/delivery.rs", "QUEUE_ITEM_BYTES"),
    ("chain-tx", "work/delivery.rs", "QUEUE_BUCKET_BYTES"),
    ("chain-tx", "work/delivery.rs", "QUEUE_BYTES"),
    // Rule version 19's pools (P61 "Pools", its Prices; the catalogue's
    // F.4): reads, compute, opWork and record sizes, the same in every rule
    // set that runs them (chain-tx work/pool.rs).
    ("chain-tx", "work/pool.rs", "CREATE_READS"),
    ("chain-tx", "work/pool.rs", "ADD_READS"),
    ("chain-tx", "work/pool.rs", "REMOVE_READS"),
    ("chain-tx", "work/pool.rs", "SWAP_READS"),
    ("chain-tx", "work/pool.rs", "CREATE_COMPUTE"),
    ("chain-tx", "work/pool.rs", "LIQUIDITY_COMPUTE"),
    ("chain-tx", "work/pool.rs", "SWAP_COMPUTE"),
    ("chain-tx", "work/pool.rs", "CREATE"),
    ("chain-tx", "work/pool.rs", "ADD"),
    ("chain-tx", "work/pool.rs", "REMOVE"),
    ("chain-tx", "work/pool.rs", "SWAP"),
    ("chain-tx", "work/pool.rs", "POOL_BYTES"),
    ("chain-tx", "work/pool.rs", "POOL_PAIR_BYTES"),
    ("chain-tx", "work/pool.rs", "SWAP_BYTES"),
    ("chain-tx", "work/pool.rs", "SWAP_LIST_BYTES"),
    ("chain-tx", "work/pool.rs", "SWAP_LIST_AT_BYTES"),
    ("chain-tx", "work/pool.rs", "SHARE_ASSET_BYTES"),
    ("chain-tx", "work/pool.rs", "CREATE_STATE_BYTES"),
    ("chain-tx", "work/pool.rs", "ADD_STATE_BYTES"),
    ("chain-tx", "work/pool.rs", "REMOVE_STATE_BYTES"),
    ("chain-tx", "work/pool.rs", "SWAP_STATE_BYTES"),
];

const INTEGERS: [&str; 6] = ["u8", "u16", "u32", "u64", "u128", "usize"];
/// The constructors are matched as names, with or without a call, so a
/// function value (`.map(Rules::v1)`) is seen too; the accessors that pick
/// a table outright (`Prices::table(`, the tests', `RuleSet::for_tests(`,
/// `for_3_2_system_rules(`, 3.2's) count as tables outside the tests.
const TABLE_TOKENS: [&str; 20] = [
    "Prices::V1",
    "Prices::L",
    "Prices::W1",
    "PriceTable::V1",
    "PriceTable::L",
    "PriceTable::W1",
    "Self::V1",
    "Self::L",
    "Self::W1",
    "Rules::v1",
    "Params::v1",
    "Self::v1",
    "Params::v1_at",
    "SettlePrices::V1",
    "SettlePrices::L",
    "SettleRules::new(",
    "Prices::table(",
    "RuleSet::for_tests(",
    "for_3_2_system_rules(",
    "define(",
];
/// A write of `Rules::rule_set`, which would copy one `Rules`' set into
/// another (rules.rs's doc at the field): a struct literal's field
/// (`rule_set:`, or the shorthand `rule_set,` / `rule_set }`), or an
/// assignment (`.rule_set =`). Pinned in `SITES` to `Rules::v1` and
/// `Rules::with_later_ops`; the field's declaration, `pub rule_set:`, is
/// not one.
const RULE_SET_WRITE: &str = "rule_set:";
/// A write of `Rules::price_table`, the table a rule set prices at, which
/// would move one rule set's prices onto another: as `RULE_SET_WRITE`, a
/// field, its shorthand or an assignment. Pinned in `SITES` to
/// `Rules::with_later_ops`, rule set L's, and `Rules::define`, which puts a
/// rule version's definition in force (chain-tx versions.rs).
const PRICE_TABLE_WRITE: &str = "price_table:";
/// The types a `Default` or an alias of would pick or hide a table: every
/// `…Prices`, and the rule sets that carry one.
const PRICED: [&str; 3] = ["SettleRules", "Rules", "Params"];
const PRICE_MODULES: [&str; 3] = ["work", "prices", "cost"];
const PRICE_SUFFIXES: [&str; 10] =
    ["_RU", "_WORK", "_READ", "_READS", "_COMMIT", "_WRITE", "_CREDIT", "_PENDS", "_MOVE", "_PRICE"];
const PRICE_NAMES: [&str; 13] = [
    "READ", "ABSENT", "COMMIT", "CREDIT", "SETTLED", "FOLD", "CHUNK", "ACCOUNT", "BLOCK", "SWITCH", "NUMBER", "GRANT",
    "MOVE",
];
/// The integer types a price has; a smaller one is a kind or a count, and
/// only a price module's are all checked.
const PRICE_TYPES: [&str; 2] = ["u64", "u128"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

fn sources(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(sources(&p));
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
    out.sort();
    out
}

fn ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// A source with its comments taken out and its string and character
/// literals emptied, line for line.
fn clean(text: &str) -> Vec<String> {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        let (ch, next) = (c[i], c.get(i + 1).copied());
        if ch == '/' && next == Some('/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && next == Some('*') {
            let mut depth = 0;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    (depth, i) = (depth + 1, i + 2);
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    (depth, i) = (depth - 1, i + 2);
                    if depth == 0 {
                        break;
                    }
                } else {
                    if c[i] == '\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        let starts_word = i == 0 || !ident(c[i - 1]) || (c[i - 1] == 'b' && (i < 2 || !ident(c[i - 2])));
        if ch == 'r' && starts_word {
            let mut j = i + 1;
            let mut hashes = 0;
            while c.get(j) == Some(&'#') {
                (hashes, j) = (hashes + 1, j + 1);
            }
            if c.get(j) == Some(&'"') {
                out.push_str("\"\"");
                j += 1;
                while j < c.len() {
                    if c[j] == '"' && (0..hashes).all(|k| c.get(j + 1 + k) == Some(&'#')) {
                        j += 1 + hashes;
                        break;
                    }
                    if c[j] == '\n' {
                        out.push('\n');
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        if ch == '"' {
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' {
                    i += 1;
                }
                if i < c.len() && c[i] == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            out.push_str("\"\"");
            i += 1;
            continue;
        }
        if ch == '\'' {
            if next == Some('\\') {
                let mut j = i + 3;
                while j < c.len() && c[j] != '\'' {
                    j += 1;
                }
                out.push_str("''");
                i = j + 1;
                continue;
            }
            if next.is_some() && c.get(i + 2) == Some(&'\'') {
                out.push_str("''");
                i += 3;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out.lines().map(String::from).collect()
}

/// A module a line declares, `mod NAME;` or `mod NAME {`, with or without
/// `pub`: (its name, whether it is a file of its own).
fn mod_line(t: &str) -> Option<(String, bool)> {
    let mut t = t.trim_start();
    if let Some(r) = t.strip_prefix("pub ") {
        t = r;
    } else if t.starts_with("pub(") {
        t = t.split_once(") ")?.1;
    }
    let r = t.strip_prefix("mod ")?;
    let name: String = r.chars().take_while(|c| ident(*c)).collect();
    let rest = r[name.len()..].trim();
    match rest {
        ";" => Some((name, true)),
        _ if rest.starts_with('{') => Some((name, false)),
        _ => None,
    }
}

/// A line of non-test code: its number, its text, the inline modules it
/// sits in, and whether it is in an `impl` block.
struct Line {
    n: usize,
    text: String,
    module: Vec<String>,
    in_impl: bool,
}

/// A cleaned source's non-test lines, and the modules it declares
/// test-only in files of their own (`#[cfg(test)] mod NAME;`).
fn non_test(lines: &[String]) -> (Vec<Line>, Vec<String>) {
    let (mut out, mut test_mods) = (Vec::new(), Vec::new());
    let (mut depth, mut mods, mut impls) = (0i64, Vec::<(String, i64)>::new(), Vec::<i64>::new());
    // After `#[cfg(test)]`: the item sought (`begun` once its first line
    // is seen), or its block, skipped while the depth is above the one it
    // began at.
    let (mut seeking, mut begun, mut skip_above) = (false, false, None::<i64>);
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        let net = line.matches('{').count() as i64 - line.matches('}').count() as i64;
        if let Some(d) = skip_above {
            depth += net;
            if depth <= d {
                skip_above = None;
            }
            continue;
        }
        if seeking {
            if !begun && (t.is_empty() || t.starts_with("#[")) {
                continue;
            }
            if let Some((name, true)) = mod_line(t).filter(|_| !begun) {
                (seeking, test_mods) = (false, [test_mods, vec![name]].concat());
                continue;
            }
            let first = t.find(['{', ';', '}']);
            match first.map(|k| t.as_bytes()[k]) {
                Some(b'{') => {
                    (seeking, begun) = (false, false);
                    let d = depth;
                    depth += net;
                    if depth > d {
                        skip_above = Some(d);
                    }
                    continue;
                }
                Some(b';') => {
                    (seeking, begun) = (false, false);
                    continue;
                }
                // the enclosing block ends: the item was a field or an arm
                // on the lines before
                Some(_) => (seeking, begun) = (false, false),
                // a field or an arm of its own line
                None if !begun && t.ends_with(',') => {
                    seeking = false;
                    continue;
                }
                None => {
                    begun = true;
                    continue;
                }
            }
        }
        if t == "#[cfg(test)]" {
            seeking = true;
            continue;
        }
        let opened = mod_line(t).filter(|(_, file)| !file).map(|(name, _)| name);
        let module = mods.iter().map(|m| m.0.clone()).collect();
        out.push(Line { n: i + 1, text: line.clone(), module, in_impl: !impls.is_empty() });
        let before = depth;
        depth += net;
        if let Some(name) = opened {
            mods.push((name, depth));
        }
        if (t.starts_with("impl ") || t.starts_with("impl<")) && depth > before {
            impls.push(depth);
        }
        while mods.last().is_some_and(|m| depth < m.1) {
            mods.pop();
        }
        while impls.last().is_some_and(|d| depth < *d) {
            impls.pop();
        }
    }
    (out, test_mods)
}

/// The byte offsets of `token` in `line` as a whole name, or a path ending
/// in it: not inside a longer name on either side (a token ending in `(`
/// is a call, whatever follows).
fn offsets(line: &str, token: &str) -> Vec<usize> {
    let b = line.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    line.match_indices(token)
        .map(|(i, _)| i)
        .filter(|&i| {
            let before = i == 0 || !word(b[i - 1]);
            let after = token.ends_with('(') || b.get(i + token.len()).is_none_or(|c| !word(*c));
            before && after
        })
        .collect()
}

fn uses(line: &str, token: &str) -> usize {
    offsets(line, token).len()
}

/// The offsets of `line`'s writes of `Rules::rule_set` (`RULE_SET_WRITE`):
/// a field `rule_set:` not declared `pub`, the shorthand `rule_set` before
/// `,` or `}` not after a `.`, or `.rule_set =` (not `==`).
fn rule_set_writes(line: &str) -> Vec<usize> {
    field_writes(line, "rule_set")
}

/// The offsets of `line`'s writes of field `field`, as `rule_set_writes`
/// reads `rule_set`'s.
fn field_writes(line: &str, field: &str) -> Vec<usize> {
    let b = line.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let len = field.len();
    line.match_indices(field)
        .map(|(i, _)| i)
        .filter(|&i| i == 0 || !word(b[i - 1]))
        .filter(|&i| b.get(i + len).is_none_or(|c| !word(*c)))
        .filter(|&i| {
            let before = line[..i].trim_end();
            let after = line[i + len..].trim_start();
            if before.ends_with('.') {
                after.starts_with('=') && !after.starts_with("==")
            } else if after.starts_with(':') && !after.starts_with("::") {
                !before.ends_with("pub")
            } else {
                after.starts_with(',') || after.starts_with('}')
            }
        })
        .collect()
}

/// An item a line starts: (public, kind, name), for `fn`, `const fn`,
/// `const` and `static`, with or without `pub`.
fn item(line: &str) -> Option<(bool, &'static str, String)> {
    let mut t = line.trim_start();
    let mut public = false;
    if let Some(r) = t.strip_prefix("pub ") {
        (t, public) = (r, true);
    } else if let Some(r) = t.strip_prefix("pub(crate) ").or_else(|| t.strip_prefix("pub(super) ")) {
        t = r;
    }
    for kind in ["const fn ", "fn ", "const ", "static "] {
        if let Some(r) = t.strip_prefix(kind) {
            let name: String = r.chars().take_while(|c| ident(*c)).collect();
            return Some((public, kind.trim_end(), name));
        }
    }
    None
}

fn priced_type(name: &str) -> bool {
    name.ends_with("Prices") || PRICED.contains(&name)
}

/// A priced type whose own names a `use` line imports (`SettlePrices::*`,
/// `SettlePrices::{V1, L}`, `SettlePrices::V1`): the name before a `::`.
/// Only an enum's variants can be imported from a type, and once imported
/// bare they escape the token checks.
fn names_of_priced(line: &str) -> Option<String> {
    line.match_indices("::")
        .map(|(k, _)| line[..k].rsplit(|c: char| !ident(c)).next().unwrap_or("").to_string())
        .find(|ty| priced_type(ty))
}

fn price_name(name: &str) -> bool {
    PRICE_SUFFIXES.iter().any(|s| name.ends_with(s)) || PRICE_NAMES.contains(&name)
}

/// The decimal integer literals of a cleaned line, by value: whole tokens
/// of digits and underscores, an integer suffix allowed; not a hex, octal
/// or binary literal, a float, or digits inside a name.
fn literals(line: &str) -> Vec<u128> {
    let b = line.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() && (i == 0 || !(word(b[i - 1]) || b[i - 1] == b'.')) {
            let start = i;
            while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
                i += 1;
            }
            let digits = &line[start..i];
            let radix = digits == "0" && matches!(b.get(i), Some(b'x' | b'o' | b'b'));
            let float = b.get(i) == Some(&b'.') && b.get(i + 1).is_some_and(|c| c.is_ascii_digit());
            let suffix_start = i;
            while i < b.len() && word(b[i]) {
                i += 1;
            }
            let suffix = &line[suffix_start..i];
            let integer_suffix = suffix.is_empty()
                || ["u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize"]
                    .contains(&suffix);
            if !radix && !float && integer_suffix {
                if let Ok(v) = digits.replace('_', "").parse() {
                    out.push(v);
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

fn literal(rhs: &str) -> Option<u128> {
    let v = rhs.trim().trim_end_matches(';').trim();
    let v = v.trim_end_matches("u64").trim_end_matches("u128").trim_end_matches("u32");
    (!v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || c == '_'))
        .then(|| v.replace('_', "").parse().ok())
        .flatten()
}

/// A source file under its crate's src, and its non-test lines.
type Source = (String, Vec<Line>);
/// A crate's name and its sources.
type Crate = (String, Vec<Source>);

/// A crate's non-test sources.
fn crate_sources(krate: &str) -> Vec<Source> {
    let dir = root().join(krate).join("src");
    let mut test_only: Vec<PathBuf> = Vec::new();
    let mut files = Vec::new();
    for path in sources(&dir) {
        let text = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
        let (lines, mods) = non_test(&clean(&text));
        let stem = path.file_stem().unwrap().to_string_lossy().to_string();
        let base = match stem.as_str() {
            "mod" | "lib" | "main" => path.parent().unwrap().to_path_buf(),
            _ => path.parent().unwrap().join(&stem),
        };
        for m in mods {
            test_only.push(base.join(format!("{m}.rs")));
            test_only.push(base.join(&m));
        }
        files.push((path, lines));
    }
    files
        .into_iter()
        .filter(|(p, _)| !test_only.iter().any(|t| p == t || p.starts_with(t)))
        .map(|(p, l)| (key(&p.strip_prefix(&dir).unwrap().to_string_lossy().replace('\\', "/")), l))
        .collect()
}

/// A source's key: its path under src, a module's `name/mod.rs` read as
/// `name.rs`, so either layout is the same module.
fn key(path: &str) -> String {
    match path.strip_suffix("/mod.rs") {
        Some(dir) => format!("{dir}.rs"),
        None => path.to_string(),
    }
}

/// The modules a crate's lib.rs declares, of any visibility.
fn lib_modules(krate: &str) -> Vec<String> {
    let text = std::fs::read_to_string(root().join(krate).join("src/lib.rs")).unwrap().replace("\r\n", "\n");
    clean(&text).iter().filter_map(|l| mod_line(l.trim()).map(|(name, _)| name)).collect()
}

/// chain-exec as tx-v2 carries it, from before its price tables: its
/// lib.rs declares no `prices` module. Such a tree with a price or settle
/// module on disk in either layout fails rather than go unscanned.
fn chain_exec_is_old() -> bool {
    let declared = lib_modules("chain-exec").iter().any(|m| m == "prices");
    let src = root().join("chain-exec/src");
    let on_disk: Vec<&str> =
        ["prices.rs", "prices", "settle.rs", "settle"].into_iter().filter(|p| src.join(p).exists()).collect();
    assert!(
        declared || on_disk.is_empty(),
        "chain-exec's src holds {on_disk:?} and its lib.rs declares no prices module: it would go unscanned"
    );
    !declared
}

/// The values a price table gives that differ between the rule sets: rule
/// version 1's, and rule set L's of 10,000 RU or more (a smaller one is
/// every count's value too): chain-tx's tables, and every `from_reads`
/// price of the sources at both read prices.
fn price_values(all: &[Crate]) -> BTreeSet<u128> {
    use chain_tx::rules::RuleSetKind;
    use chain_tx::work::Prices;
    let (v, l) = (*Prices::table(RuleSetKind::V1), *Prices::table(RuleSetKind::L));
    let (a, b) = (v.auth(), l.auth());
    let pairs = [
        (v.read(), l.read()),
        (v.absent(), l.absent()),
        (v.commit(), l.commit()),
        (v.transfer_op_work(), l.transfer_op_work()),
        (v.route_read(), l.route_read()),
        (v.route_per_recipient(), l.route_per_recipient()),
        (v.credit(), l.credit()),
        (v.credit_pends(), l.credit_pends()),
        (v.tdh_apply(), l.tdh_apply()),
        (a.read(), b.read()),
        (a.commit(), b.commit()),
        (a.cap_wallet(), b.cap_wallet()),
        (a.grant(), b.grant()),
        (a.bound_item(), b.bound_item()),
        (a.bound_wallet(), b.bound_wallet()),
        (a.bound_named(), b.bound_named()),
        (a.bound_taken(), b.bound_taken()),
        (a.bound_walked(), b.bound_walked()),
        (a.bound_limited(), b.bound_limited()),
    ];
    let mut out = BTreeSet::new();
    let mut add = |v1: u128, l: u128| {
        if v1 != l {
            out.insert(v1);
            if l >= 10_000 {
                out.insert(l);
            }
        }
    };
    for (x, y) in pairs {
        add(u128::from(x), u128::from(y));
    }
    for (_, files) in all {
        for (_, lines) in files {
            for line in lines {
                for (k, _) in line.text.match_indices("from_reads(") {
                    let args: Vec<Option<u128>> = line.text[k + 11..].split([',', ')']).take(2).map(literal).collect();
                    if let [Some(old), Some(compute)] = args[..] {
                        if old > compute && (old - compute) % 500 == 0 {
                            add(compute + (old - compute) / 500 * u128::from(v.read()), old);
                        }
                    }
                }
            }
        }
    }
    // Rule version 6's table (`W1`): each opWork it re-derives, its own
    // side alone, as rule set L's of 10,000 RU or more.
    let w1 = chain_tx::rules::Rules::row6_preview([0; 32]);
    assert_eq!(w1.price_table, chain_tx::rules::PriceTable::W1);
    for (op, w) in w1.prices().opened() {
        if chain_tx::work::base_op_work_at(*op, &v) != Some(*w) && *w >= 10_000 {
            out.insert(u128::from(*w));
        }
    }
    out
}

/// A site: (file, item, the tokens it names in order).
type Site = (String, String, Vec<&'static str>);

/// The breaches of one crate's sources, and the table sites it uses.
fn scan(krate: &str, files: &[Source], values: &BTreeSet<u128>) -> (Vec<String>, Vec<Site>) {
    let base = BASE.iter().find(|(c, _)| *c == krate).unwrap().1;
    let (mut bad, mut sites) = (Vec::new(), Vec::<Site>::new());
    for (file, lines) in files {
        let stem = file.rsplit('/').next().unwrap().trim_end_matches(".rs");
        let (mut at, mut in_use) = (String::new(), false);
        for (idx, l) in lines.iter().enumerate() {
            let (line, n) = (l.text.as_str(), l.n);
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            // A `use` line, or a line of a `use` block over several.
            let starts_use = t.starts_with("use ") || t.starts_with("pub use ") || t.starts_with("pub(crate) use ");
            let is_use = starts_use || in_use;
            in_use = is_use && !t.contains(';');
            // A Default for a price table or a rule set, by hand or derived
            // on the struct below.
            if let Some(r) = t.strip_prefix("impl Default for ") {
                let ty: String = r.chars().take_while(|c| ident(*c)).collect();
                if priced_type(&ty) {
                    bad.push(format!("{krate} {file}:{n}: a Default for {ty}, which picks a table for its caller"));
                }
            }
            if t.starts_with("#[derive(") && t.contains("Default") {
                let next = lines[idx + 1..].iter().map(|x| x.text.trim()).find(|x| !x.starts_with("#["));
                let ty = next
                    .and_then(|x| x.split_once("struct "))
                    .map(|(_, r)| r.chars().take_while(|c| ident(*c)).collect::<String>());
                if let Some(ty) = ty.filter(|ty| priced_type(ty)) {
                    bad.push(format!("{krate} {file}:{n}: a derived Default for {ty}, which picks a table"));
                }
            }
            // An alias of a price table or a rule set.
            if is_use {
                let aliased = t
                    .split([',', '{', '}', ';'])
                    .filter_map(|part| part.split_once(" as ").map(|(a, _)| a.trim()))
                    .map(|a| a.rsplit("::").next().unwrap().to_string())
                    .find(|a| priced_type(a));
                if let Some(a) = aliased {
                    bad.push(format!("{krate} {file}:{n}: an alias of {a}, which the checks would not see"));
                }
                if let Some(ty) = names_of_priced(t) {
                    bad.push(format!("{krate} {file}:{n}: a use of {ty}'s own names, which the checks would not see"));
                }
            }
            // A type alias; an `impl`'s associated type (`type Target`) is
            // not one.
            if let Some(r) = t.strip_prefix("type ").or_else(|| t.strip_prefix("pub type ")).filter(|_| !l.in_impl) {
                let rhs = r.split_once('=').map(|(_, x)| x.trim().trim_end_matches(';')).unwrap_or("");
                let last = rhs.rsplit("::").next().unwrap_or("");
                if priced_type(last) {
                    bad.push(format!("{krate} {file}:{n}: an alias of {last}, which the checks would not see"));
                }
            }
            let mut const_flagged = false;
            if let Some((public, kind, name)) = item(line) {
                at = name.clone();
                if public && base.contains(&name.as_str()) {
                    bad.push(format!("{krate} {file}:{n}: a public base price, {name}"));
                }
                // A public integer constant: its definition, to its `;`.
                let typed = line.split_once(':').map(|(_, r)| r.trim_start());
                let of = |types: &[&str]| typed.is_some_and(|t| types.iter().any(|i| t.starts_with(&format!("{i} "))));
                let (integer, priced) = (of(&INTEGERS), of(&PRICE_TYPES));
                // Any integer constant, public or private, but the base
                // prices, which the tables are built from.
                if kind == "const" && integer && !TABLES.contains(&name.as_str()) && !base.contains(&name.as_str()) {
                    let mut def = line.to_string();
                    for more in &lines[idx + 1..] {
                        if def.contains(';') {
                            break;
                        }
                        def.push_str(&more.text);
                    }
                    let rhs = def.split_once('=').map(|(_, r)| r).unwrap_or("");
                    if TABLE_TOKENS.iter().any(|t| uses(&def, t) > 0) {
                        bad.push(format!("{krate} {file}:{n}: a constant copied from a price table, {name}"));
                    }
                    let module =
                        PRICE_MODULES.contains(&stem) || l.module.iter().any(|m| PRICE_MODULES.contains(&m.as_str()));
                    let value = literal(rhs).filter(|v| values.contains(v));
                    let listed = SAME_IN_BOTH.iter().any(|(c, f, x)| *c == krate && f == file && *x == name);
                    if (module || (priced && (price_name(&name) || value.is_some()))) && !listed {
                        let why = match (module, value) {
                            (true, _) => "in a price module".to_string(),
                            (_, Some(v)) => format!("with a price table's value, {v}"),
                            _ => "with a price's name".to_string(),
                        };
                        bad.push(format!(
                            "{krate} {file}:{n}: a price {name} {why} outside the tables, not in SAME_IN_BOTH"
                        ));
                        const_flagged = true;
                    }
                }
            }
            if is_use {
                if TABLE_TOKENS.iter().any(|t| uses(line, t) > 0) {
                    bad.push(format!("{krate} {file}:{n}: a price table re-exported: {t}"));
                }
                continue;
            }
            let in_table = TABLES.contains(&at.as_str());
            // Every integer literal of a price table's value outside the
            // tables, in a body as in a constant (`const fn x() -> u64 {
            // 22_700 }`, a match arm, a call's argument): it names a rule
            // set's price as surely as a constant would. The base constants'
            // own definitions are left out, and a constant the check above
            // has named once.
            let base_def = item(line).is_some_and(|(_, _, d)| base.contains(&d.as_str()));
            if !in_table && !base_def && !const_flagged {
                for v in literals(line).into_iter().filter(|v| values.contains(v)) {
                    bad.push(format!(
                        "{krate} {file}:{n}: a literal of a price table's value, {v}, outside the tables (in {at})"
                    ));
                }
            }
            // chain-tx's `from_reads(old, compute, read)` with a literal read
            // price: rule version 1's 3,700 or L's 500 named outright, not the
            // rule set's.
            for (k, _) in line.match_indices("from_reads(") {
                let args: Vec<&str> = line[k + 11..].split([',', ')']).take(3).collect();
                if let Some(third) = args.get(2).filter(|a| literal(a).is_some()) {
                    bad.push(format!("{krate} {file}:{n}: from_reads with a literal read price,{third} (in {at})"));
                }
            }
            for name in base {
                let defines = item(line).is_some_and(|(_, _, d)| d == *name);
                let named = BASE_NAMED.iter().any(|(c, f, x, b)| {
                    *c == krate && f == file && b == name && t == format!("pub const {x}: u64 = {b};")
                });
                if uses(line, name) > 0 && !in_table && !defines && !named {
                    bad.push(format!("{krate} {file}:{n}: the base price {name} outside the price tables (in {at})"));
                }
            }
            let defined = item(line).map(|(_, _, d)| d);
            let mut found: Vec<(usize, &'static str)> = TABLE_TOKENS
                .iter()
                .filter(|t| defined.as_deref() != Some(t.trim_end_matches('(').rsplit("::").next().unwrap()))
                .flat_map(|t| offsets(line, t).into_iter().map(move |i| (i, *t)))
                .collect();
            found.extend(rule_set_writes(line).into_iter().map(|i| (i, RULE_SET_WRITE)));
            found.extend(field_writes(line, "price_table").into_iter().map(|i| (i, PRICE_TABLE_WRITE)));
            found.sort();
            if !found.is_empty() && !in_table {
                let tokens = found.into_iter().map(|(_, t)| t);
                match sites.iter_mut().find(|(f, a, _)| f == file && *a == at) {
                    Some(s) => s.2.extend(tokens),
                    None => sites.push((file.clone(), at.clone(), tokens.collect())),
                }
            }
        }
    }
    (bad, sites)
}

#[test]
fn no_public_price_defaults_to_rule_version_1() {
    let crates: Vec<&str> = CRATES.into_iter().filter(|c| *c != "chain-exec" || !chain_exec_is_old()).collect();
    let all: Vec<Crate> = crates.iter().map(|c| (c.to_string(), crate_sources(c))).collect();
    let values = price_values(&all);
    let mut bad = Vec::new();
    // Every crate with SITES entries is scanned, but chain-exec as tx-v2
    // carries it, and each has its pinned files.
    for &(krate, file, _, _) in SITES {
        let scanned = all.iter().find(|(c, _)| c == krate);
        match scanned {
            None if krate == "chain-exec" && chain_exec_is_old() => {}
            None => bad.push(format!("{krate}: SITES pins {file} and the crate is not scanned")),
            Some((_, files)) if !files.iter().any(|(f, _)| f == file) => {
                bad.push(format!("{krate}: SITES pins {file}, which is not among its scanned sources"))
            }
            Some(_) => {}
        }
    }
    for (krate, files) in &all {
        let (b, sites) = scan(krate, files, &values);
        bad.extend(b);
        let want: Vec<Site> = SITES
            .iter()
            .filter(|s| s.0 == krate)
            .map(|(_, f, a, t)| (f.to_string(), a.to_string(), t.to_vec()))
            .collect();
        for s in &sites {
            if !want.contains(s) {
                bad.push(format!("{krate} {}: {} names {:?} outside the tables", s.0, s.1, s.2));
            }
        }
        for w in &want {
            if !sites.contains(w) {
                bad.push(format!("{krate} {}: SITES lists {} naming {:?}, and the source differs", w.0, w.1, w.2));
            }
        }
        // Each base price's public name: defined, as its base price alone,
        // and listed as one value in both rule sets.
        for (c, f, x, b) in BASE_NAMED.iter().filter(|s| s.0 == krate) {
            let want = format!("pub const {x}: u64 = {b};");
            let found = files.iter().any(|(file, lines)| file == f && lines.iter().any(|l| l.text.trim() == want));
            if !found || !SAME_IN_BOTH.iter().any(|(sc, sf, sx)| sc == c && sf == f && sx == x) {
                bad.push(format!("{c} {f}: BASE_NAMED's {x} is not `{want}`, listed in SAME_IN_BOTH"));
            }
        }
        for (c, f, x) in SAME_IN_BOTH.iter().filter(|s| s.0 == krate) {
            let found = files.iter().any(|(file, lines)| {
                file == f && lines.iter().any(|l| item(&l.text).is_some_and(|(_, k, n)| k == "const" && n == *x))
            });
            if !found {
                bad.push(format!("{c} {f}: SAME_IN_BOTH lists {x}, which is not a constant there"));
            }
        }
    }
    assert!(bad.is_empty(), "prices that default to rule version 1:\n{}", bad.join("\n"));
}

/// Outside the four crates the scan reads, no non-test code anywhere under
/// crates/ writes a rule set's price table or puts a definition in force:
/// `Rules::price_table` is a public field and `Rules::define` a public
/// function, and either would move one rule set's prices onto another.
/// Every crate's non-test sources, read as the scan reads them.
#[test]
fn no_crate_sets_a_price_table_but_chain_tx() {
    let mut bad = Vec::new();
    let mut crates: Vec<String> = std::fs::read_dir(root())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("src").is_dir())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    crates.sort();
    assert!(crates.len() > CRATES.len() && crates.iter().any(|c| c == "chain-node"), "{crates:?}");
    for krate in crates.iter().filter(|c| !CRATES.contains(&c.as_str())) {
        for (file, lines) in crate_sources(krate) {
            for l in &lines {
                if !field_writes(&l.text, "price_table").is_empty() || uses(&l.text, "define(") > 0 {
                    bad.push(format!("{krate} {file}:{}: {}", l.n, l.text.trim()));
                }
            }
        }
    }
    assert!(bad.is_empty(), "a price table set outside chain-tx:\n{}", bad.join("\n"));
}

/// Every `opened` helper of chain-tx, which puts a definition in force over
/// a rule set for a test, is test-only: each line of chain-tx's sources,
/// read as raw text, that starts `pub fn opened(` once trimmed has
/// `#[cfg(any(test, feature = "test-clock"))]` on the line directly above
/// it, a feature no normal build turns on (tests/test_features_scope.rs).
/// Each SITES row of an `opened` names a file with exactly one, and there
/// are at least as many as those rows, so an empty scan fails.
#[test]
fn every_opened_helper_is_test_only() {
    const CFG: &str = "#[cfg(any(test, feature = \"test-clock\"))]";
    let dir = root().join("chain-tx/src");
    let (mut found, mut bad) = (Vec::new(), Vec::new());
    for path in sources(&dir) {
        let file = key(&path.strip_prefix(&dir).unwrap().to_string_lossy().replace('\\', "/"));
        let text = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            if !l.trim().starts_with("pub fn opened(") {
                continue;
            }
            found.push(file.clone());
            let above = i.checked_sub(1).and_then(|j| lines.get(j)).map(|a| a.trim());
            if above != Some(CFG) {
                bad.push(format!("{file}:{}: `pub fn opened(` without {CFG} directly above it", i + 1));
            }
        }
    }
    let rows: Vec<&str> = SITES.iter().filter(|s| s.0 == "chain-tx" && s.2 == "opened").map(|s| s.1).collect();
    for f in &rows {
        let n = found.iter().filter(|g| g.as_str() == *f).count();
        if n != 1 {
            bad.push(format!("{f}: SITES pins its `opened`, and it holds {n} `pub fn opened(`"));
        }
    }
    let (n, want) = (found.len(), rows.len());
    assert!(want > 0 && n >= want, "{n} `pub fn opened(` for {want} SITES rows of an `opened`");
    assert!(bad.is_empty(), "an opened helper outside the tests:\n{}", bad.join("\n"));
}

/// The scan's parts on lines of their own.
#[test]
fn the_scan_reads_lines_as_rust() {
    let c = clean("let s = \"a // b { Prices::V1\"; // c Prices::V1\nlet ch = '{'; 'a: loop {} /* x\ny */ z");
    assert_eq!(c, ["let s = \"\"; ", "let ch = ''; 'a: loop {} ", " z"]);
    assert_eq!(clean("r#\"Rules::v1(\"# + 1"), ["\"\" + 1"]);
    assert_eq!(uses("x + work::Prices::V1.read + Prices::L.credit", "Prices::V1"), 1);
    assert_eq!(uses("Prices::L_PRICES + Prices::LEN", "Prices::L"), 0);
    assert_eq!(uses("SettleRules::v1() + Rules::v1(n)", "Rules::v1("), 1);
    // A settle table's rule set is not chain-tx's table, nor the reverse.
    let seam = "chain_econ::daily::SettlePrices::V1 + SettlePrices::L + daily::SettleRules::new(v, p)";
    assert_eq!((uses(seam, "Prices::V1"), uses(seam, "Prices::L")), (0, 0));
    assert_eq!(
        (uses(seam, "SettlePrices::V1"), uses(seam, "SettlePrices::L"), uses(seam, "SettleRules::new(")),
        (1, 1, 1)
    );
    assert_eq!(uses("work::Prices::V1", "SettlePrices::V1"), 0);
    // A use of a priced type's own names, and uses that import none.
    for l in ["use chain_econ::daily::SettlePrices::*;", "use daily::SettlePrices::{V1, L};", "    SettlePrices::V1,"] {
        assert_eq!(names_of_priced(l).as_deref(), Some("SettlePrices"), "{l}");
    }
    for l in
        ["use chain_econ::daily::{SettlePrices, SettleRules};", "use super::work::Prices;", "use crate::prices::of;"]
    {
        assert_eq!(names_of_priced(l), None, "{l}");
    }
    assert_eq!(offsets("Prices::LEN + Prices::L", "Prices::L"), [14]);
    assert_eq!(uses("OLD_READ_RU + READ_RU", "READ_RU"), 1);
    assert_eq!(item("    pub(crate) const fn from_reads(old: u64)"), Some((false, "const fn", "from_reads".into())));
    assert_eq!(item("pub const CREDIT: u64 = 1;"), Some((true, "const", "CREDIT".into())));
    assert_eq!(item("    let x = 1;"), None);
    assert_eq!(
        (key("prices/mod.rs"), key("bindings/merge.rs"), key("prices.rs")),
        ("prices.rs".to_string(), "bindings/merge.rs".to_string(), "prices.rs".to_string())
    );
    assert_eq!(literal(" 22_700;"), Some(22_700));
    assert_eq!(literals("const fn s() -> u64 { 22_700 }"), [22_700]);
    assert_eq!(literals("1 => 3_700u64, _ => x2 + 0x10 + 1.5"), [1, 3_700]);
    assert_eq!(literals("a.0 + v3_700 + 0b11 + 7_u32"), [7]);
    assert_eq!(literal(" 3_000 + X;"), None);
    // Test items and test modules are left out, the code around them kept.
    let src: Vec<String> = [
        "pub fn a() {}",
        "#[cfg(test)]",
        "mod fixture;",
        "struct S {",
        "    #[cfg(test)]",
        "    seen: u8,",
        "    kept: u8,",
        "}",
        "#[cfg(test)]",
        "fn helper(",
        "    x: u8,",
        ") -> u8 {",
        "    Prices::V1.read",
        "}",
        "pub mod work {",
        "    pub const X: u64 = 1;",
        "}",
        "#[cfg(test)]",
        "mod tests {",
        "    fn t() { Prices::V1; }",
        "}",
        "pub fn b() {}",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (lines, mods) = non_test(&src);
    let kept: Vec<(usize, Vec<String>)> = lines.iter().map(|l| (l.n, l.module.clone())).collect();
    let w = vec!["work".to_string()];
    assert_eq!(
        kept,
        [(1, vec![]), (4, vec![]), (7, vec![]), (8, vec![]), (15, vec![]), (16, w.clone()), (17, w), (22, vec![])]
    );
    assert_eq!(mods, ["fixture"]);
}
