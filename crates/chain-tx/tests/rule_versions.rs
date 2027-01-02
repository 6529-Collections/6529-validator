//! The first chain's rule versions as a table (`chain_tx::versions`): what a
//! rule version defines that no key carries, the keys it registers and its
//! entry's params.
//!
//! - Rule versions 1 to 4 and the switch behave as before the table, field
//!   for field: `Rules::v1`, the registry, the entries' params and every
//!   rule set a schedule of today's shapes builds equal the old
//!   construction, kept here as the oracle.
//! - Each shipped definition's digest is pinned: a shipped row never
//!   changes.
//! - The table keeps its own rules (`table_faults`: an operation type
//!   stays open, an [L] key stays registered, a new key is set by its
//!   entry, a change to an open operation raises `minTxRuleVersion`, a
//!   feature's operations come with its keys), and a table that breaks each
//!   is caught.
//! - A test's own row opens operations from its activation, and only
//!   there: a schedule built `with_definitions` admits AWARD_DELIVERY_SET
//!   and AWARD_CLAIM for an address account from rule version 5's entry,
//!   and the first chain's table, on the same entries, still refuses them.

mod common;

use std::collections::BTreeSet;
use std::sync::OnceLock;

use chain_tx::codes;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::ids::{self, NETWORK_ID_VALIDATOR_2 as NET};
use chain_tx::ops::{self, code, Op};
use chain_tx::params::{self, Param, INTEGER_KEYS, KEYS_V3, KEYS_V4};
use chain_tx::rules::{PriceTable, RuleSet, RuleSetKind, Rules, DAY_MS, FIRST_CHAIN_SWITCH_RULE_VERSION};
use chain_tx::schedule::{rule_entry, Entry, Schedule};
use chain_tx::testing::Wallet;
use chain_tx::versions::{self, Definition, FIRST_CHAIN};
use chain_tx::{admit, SignedTx, TxHeader};
use common::switch_map;

/// The genesis day of rule version 1's values (`issuanceStartDay`).
const N0: u64 = 20_769;
const SLOTS_A_DAY: u64 = DAY_MS / 30_000;

/// `Rules::v1` as it was built before the table (rc.24, rules.rs:687-709):
/// rule set L's values with rule version 1's six definition fields, its four
/// value overrides and rule version 1's kind, whose prices were rule
/// version 1's.
fn old_v1(net: B32) -> Rules {
    Rules {
        ops: vec![(code::BALANCE_TRANSFER, 1)],
        principal_zero_ops: vec![code::BALANCE_TRANSFER],
        principal_zero_only_ops: vec![code::BALANCE_TRANSFER],
        transfer_recipient_kinds: vec![ops::RECIPIENT_ADDRESS],
        transfer_memo: false,
        pending_credits: false,
        fault_exclusion_from: 0,
        safety_exclusion: 0,
        system_work_bps: 1_000,
        padded_vote_bytes: 466,
        rule_set: RuleSet::for_tests(RuleSetKind::V1),
        price_table: PriceTable::V1,
        ..Rules::with_later_ops(net)
    }
}

#[test]
fn rules_v1_is_built_as_before() {
    for net in [NET, [0; 32], [7; 32]] {
        assert_eq!(Rules::v1(net), old_v1(net));
    }
    let v1 = Rules::v1(NET);
    assert_eq!(v1.price_table, PriceTable::V1);
    assert_eq!(Rules::with_later_ops(NET).price_table, PriceTable::L);
    assert!(!v1.identities() && Rules::with_later_ops(NET).identities());
}

/// Every key 3.2 names, as params.rs's `keys_all` lists them: the integer
/// keys, feesVest, incidentLadder, currencyAsset, the twelve section caps
/// and the two fee resources.
fn keys_all() -> Vec<u16> {
    let mut k: Vec<u16> = INTEGER_KEYS.iter().map(|x| x.0).collect();
    k.extend([
        params::FEES_VEST,
        params::INCIDENT_LADDER,
        params::CURRENCY_ASSET,
        params::IMPORT_FILE_HASH,
        params::WAVES_IMPORT_FILE_HASH,
        params::HANDLE_FIX_FILE_HASH,
    ]);
    k.extend((1..=12u16).map(|n| params::SECTION_CAP_BASE + n));
    k.extend([params::FEE_RESOURCE_BASE + 1, params::FEE_RESOURCE_BASE + 2]);
    k.sort_unstable();
    k
}

/// The registry before the table, as rc.25 wrote it by hand
/// (params.rs's four ranges) for rule versions 1 and 2, 3, 4
/// and 5; rule version 6, row 6, those and `KEYS_ROW6` (P61 1.14); rule
/// version 7, row 7, those and `KEYS_ROW7` (P61 1.15); rule version 8, row
/// 8, those and `KEYS_HANDLES` (P61 3.2's [8]); rule version 9, row 9,
/// those and `KEYS_ROW9` (P61 1.9's [L] keys and 1.29's everydayReserve);
/// rule version 10, row 10, those and `KEYS_ROW10` (1.36's and 1.32's [L]
/// keys, the pTDH row's seven, P65 11); rule version 11, row 11, those and
/// `KEYS_ROW11_ADDED`; rule version 12, row 12, those and `KEYS_ROW12_ADDED`
/// (created assets' and the 6529 NFT's); rule version 13, row 13, those and
/// `KEYS_ROW13_ADDED` (the handle corrections' and the Ethereum input's);
/// rule version 14, row 14, those and `KEYS_ROW14_ADDED` (the market's
/// two); rule version 15, row 15, those and `KEYS_ROW15_ADDED` (proposal
/// actions' gate key and the paid channels' five); rule version 16, row 16,
/// the same; rule version 17, row 17, those and `KEYS_ROW17_ADDED` (delayed
/// large payments' three and walletCosignFromRuleVersion); rule version 18,
/// row 18, those and `KEYS_ROW18_ADDED` (the approvals', the bridge's, the
/// decision export's and delivery jobs', the outbox's and the listed
/// contracts'), and the switch after it, 19, the same.
fn old_registry(v: u32) -> Vec<u16> {
    use params::{is_v3_key as v3, is_v4_key as v4, is_v5_key as v5};
    // Rule version 6's [6] and rule version 7's [7] keys are no rc.25
    // version's, nor the created assets' and the 6529 NFT's, which row 12
    // registers (`KEYS_ROW12_ADDED`), nor rule version 13's [13]
    // (`KEYS_ETHIN`), nor the [18] keys of the families that open at rule
    // version 18 (`KEYS_ETHLINES`, `KEYS_OUTBOX`, `KEYS_BRIDGE`), nor the
    // decision export's and the delivery jobs' (`KEYS_DELIVERY`), nor the
    // approvals', which row 18 registers (`KEYS_ROW18_ADDED`).
    // Row 11 registers escrow's, the fee sponsors', held transfers' and the
    // identity control row's keys (`KEYS_ROW11_ADDED`).
    let all = keys_all().into_iter().filter(|k| {
        !params::is_later_key(*k)
            && !params::is_v6_key(*k)
            && !params::is_v7_key(*k)
            && !params::is_ptdh_key(*k)
            && !params::is_escrow_key(*k)
            && !params::is_sponsor_key(*k)
            && !params::is_held_key(*k)
            && !params::is_handles_key(*k)
            && *k != 0x0696
            && !params::is_asset_key(*k)
            && !params::is_ai_models_key(*k)
            && !params::KEYS_ETHIN.contains(k)
            && !params::KEYS_ETHLINES.contains(k)
            && !params::KEYS_OUTBOX.contains(k)
            && !params::KEYS_BRIDGE.contains(k)
            && !params::KEYS_DELIVERY.contains(k)
            && !params::is_wallet_rules_key(*k)
            && !params::is_control_key(*k)
            && !params::is_handle_fix_key(*k)
            && !params::is_proposal_actions_key(*k)
            && !params::is_ai_channels_key(*k)
            && !chain_tx::holds::is_holds_key(*k)
            && !params::is_cosign_key(*k)
            && !params::is_approvals_key(*k)
            // Only the rehearsal adds the four NETWORK keys and the two pool keys.
            && !matches!(*k,0x0654|0x0803|0x0804|0x0b6f|0x0d01|0x0d02|0x0d03|0x0d04|0x0d05|0x0d06|0x0d09|0x0d0a|0x0d0b|0x0d0c|0x0d0d|0x0d0e|0x0d0f|0x0d11|0x0d12|0x0d13|0x0d14|0x0d16|0x0d17|0x0d18|0x1027|0x1030|0x1031|0x1032|0x1033|0x1034|0x1035|0x1036|0x1039|0x103b|0x103c|0x103d|0x1040|0x1041|0x1042|0x1048|0x1049|0x104a|0x104b|0x104d|0x1068|0x1069)
            && !params::KEYS_NETWORK.contains(k)
            && !params::KEYS_POOLS.contains(k)
    });
    match v {
        1 | 2 => all.filter(|k| !v3(*k) && !v4(*k) && !v5(*k)).collect(),
        3 => all.filter(|k| !v4(*k) && !v5(*k)).collect(),
        4 => all.filter(|k| !v5(*k)).collect(),
        5 => all.collect(),
        6 => {
            let mut k: Vec<u16> = all.chain(params::KEYS_ROW6).collect();
            k.sort_unstable();
            k
        }
        7 => {
            let mut k: Vec<u16> = all.chain(params::KEYS_ROW6).chain(params::KEYS_ROW7).collect();
            k.sort_unstable();
            k
        }
        8 => {
            let mut k: Vec<u16> =
                all.chain(params::KEYS_ROW6).chain(params::KEYS_ROW7).chain(params::KEYS_HANDLES).collect();
            k.sort_unstable();
            k
        }
        9 => {
            let mut k: Vec<u16> = all
                .chain(params::KEYS_ROW6)
                .chain(params::KEYS_ROW7)
                .chain(params::KEYS_HANDLES)
                .chain(params::KEYS_ROW9)
                .collect();
            k.sort_unstable();
            k
        }
        10 => {
            let mut k: Vec<u16> = all
                .chain(params::KEYS_ROW6)
                .chain(params::KEYS_ROW7)
                .chain(params::KEYS_HANDLES)
                .chain(params::KEYS_ROW9)
                .chain(params::KEYS_PROPOSALS)
                .chain(params::KEYS_MERGES)
                .chain(params::KEYS_PTDH)
                .collect();
            k.sort_unstable();
            k
        }
        11 => {
            let mut k: Vec<u16> = all
                .chain(params::KEYS_ROW6)
                .chain(params::KEYS_ROW7)
                .chain(params::KEYS_HANDLES)
                .chain(params::KEYS_ROW9)
                .chain(params::KEYS_PROPOSALS)
                .chain(params::KEYS_MERGES)
                .chain(params::KEYS_PTDH)
                .chain(params::KEYS_ROW11_ADDED)
                .collect();
            k.sort_unstable();
            k
        }
        12 => {
            let mut k: Vec<u16> = all
                .chain(params::KEYS_ROW6)
                .chain(params::KEYS_ROW7)
                .chain(params::KEYS_HANDLES)
                .chain(params::KEYS_ROW9)
                .chain(params::KEYS_PROPOSALS)
                .chain(params::KEYS_MERGES)
                .chain(params::KEYS_PTDH)
                .chain(params::KEYS_ROW11_ADDED)
                .chain(params::KEYS_ROW12_ADDED)
                .collect();
            k.sort_unstable();
            k
        }
        13 => {
            let mut k: Vec<u16> = all
                .chain(params::KEYS_ROW6)
                .chain(params::KEYS_ROW7)
                .chain(params::KEYS_HANDLES)
                .chain(params::KEYS_ROW9)
                .chain(params::KEYS_PROPOSALS)
                .chain(params::KEYS_MERGES)
                .chain(params::KEYS_PTDH)
                .chain(params::KEYS_ROW11_ADDED)
                .chain(params::KEYS_ROW12_ADDED)
                .chain(params::KEYS_ROW13_ADDED)
                .collect();
            k.sort_unstable();
            k
        }
        14 => {
            let mut k = old_registry(13);
            k.extend(params::KEYS_ROW14_ADDED);
            k.sort_unstable();
            k
        }
        15 | 16 => {
            let mut k = old_registry(14);
            k.extend(params::KEYS_ROW15_ADDED);
            k.sort_unstable();
            k
        }
        17 => {
            let mut k = old_registry(16);
            k.extend(params::KEYS_ROW17_ADDED);
            k.sort_unstable();
            k
        }
        18 => {
            let mut k = old_registry(17);
            k.extend(params::KEYS_ROW18_ADDED);
            k.sort_unstable();
            k
        }
        19..=FIRST_CHAIN_SWITCH_RULE_VERSION => {
            let mut k = old_registry(18);
            k.extend([
                0x0643, 0x0644, 0x0645, 0x0646, 0x0654, 0x0803, 0x0804, 0x0b6f, 0x0d01, 0x0d02, 0x0d03, 0x0d04, 0x0d05,
                0x0d06, 0x0d09, 0x0d0a, 0x0d0b, 0x0d0c, 0x0d0d, 0x0d0e, 0x0d0f, 0x0d11, 0x0d12, 0x0d13, 0x0d14, 0x0d16,
                0x0d17, 0x0d18, 0x1007, 0x1009, 0x1027, 0x1030, 0x1031, 0x1032, 0x1033, 0x1034, 0x1035, 0x1036, 0x1039,
                0x103b, 0x103c, 0x103d, 0x1040, 0x1041, 0x1042, 0x1048, 0x1049, 0x104a, 0x104b, 0x104d, 0x1068, 0x1069,
            ]);
            if v >= 20 {
                k.extend([
                    0x021d, 0x0b6d, 0x1052, 0x1053, 0x1054, 0x1055, 0x1056, 0x1060, 0x1061, 0x1062, 0x1063, 0x1064,
                    0x1065,
                ]);
            }
            if v >= 21 {
                k.push(0x0696);
            }
            k.sort_unstable();
            k
        }
        _ => vec![],
    }
}

// The 66 keys in section 3.2, independently of the arrays the registry uses.
#[test]
fn rule_18_adds_exactly_the_specified_keys() {
    let mut keys = Vec::from([0x0639, 0x063A, 0x063B, 0x0F20, 0x0F21, 0x0F22, 0x0F26]);
    keys.extend([0x0F40, 0x0F41, 0x0F42, 0x0F45, 0x0F46, 0x0F48, 0x0F49, 0x0F4A, 0x0F4B]);
    keys.extend(0x0F61..=0x0F68);
    keys.extend(0x0F71..=0x0F78);
    keys.extend([0x120A, 0x120B]);
    keys.extend(0x1221..=0x1240);
    assert_eq!(keys.len(), 66);
    assert_eq!(keys, params::KEYS_ROW18_ADDED);
}

#[test]
fn the_registry_is_the_old_ranges() {
    for v in 0..=FIRST_CHAIN_SWITCH_RULE_VERSION + 1 {
        assert_eq!(params::registered_keys(v), old_registry(v).as_slice(), "rule version {v}");
        assert_eq!(params::is_known_version(v), (1..=FIRST_CHAIN_SWITCH_RULE_VERSION).contains(&v), "rule version {v}");
    }
    assert_eq!(params::registered_keys(1).len(), 81, "3.2: rule version 1's 81 keys");
    assert_eq!(params::registered_keys(5).len(), 90, "rule version 5's six keys on rule version 4's 84");
    assert_eq!(params::registered_keys(6).len(), 101, "row 6's eleven on rule version 5's 90");
    assert_eq!(params::registered_keys(7).len(), 110, "row 7's nine on row 6's 101");
    assert_eq!(params::registered_keys(8).len(), 113, "row 8's three handle limits on row 7's 110");
    assert_eq!(params::registered_keys(9).len(), 118, "row 9's five on row 8's 113");
    assert_eq!(params::registered_keys(10).len(), 129, "row 10's eleven on row 9's 118");
    assert_eq!(params::registered_keys(11).len(), 141, "row 11's twelve on row 10's 129");
    assert_eq!(params::registered_keys(12).len(), 155, "row 12's fourteen on row 11's 141");
    assert_eq!(params::registered_keys(13).len(), 167, "row 13's twelve on row 12's 155");
    assert_eq!(params::registered_keys(14).len(), 167 + params::KEYS_ROW14_ADDED.len(), "row 14's on row 13's 167");
    assert_eq!(params::registered_keys(15).len(), 169 + params::KEYS_ROW15_ADDED.len(), "row 15's on row 14's 169");
    assert_eq!(params::registered_keys(16), params::registered_keys(15), "row 16 registers no key");
    assert_eq!(params::registered_keys(17).len(), 175 + params::KEYS_ROW17_ADDED.len(), "row 17's on row 16's 175");
    assert_eq!(params::registered_keys(18).len(), 179 + params::KEYS_ROW18_ADDED.len(), "row 18's on row 17's 179");
    assert_eq!(params::registered_keys(19).len(), 297);
    let mut next = params::registered_keys(19).to_vec();
    next.extend([
        0x021d, 0x0b6d, 0x1052, 0x1053, 0x1054, 0x1055, 0x1056, 0x1060, 0x1061, 0x1062, 0x1063, 0x1064, 0x1065,
    ]);
    next.sort_unstable();
    assert_eq!(params::registered_keys(20), next);
    assert_eq!(params::registered_keys(20).len(), 310);
    assert_eq!(params::registered_keys(21).len(), 311);
    assert_eq!(FIRST_CHAIN_SWITCH_RULE_VERSION, 22);
    let mut keys = old_registry(18);
    keys.extend(params::KEYS_NETWORK);
    keys.extend(params::KEYS_POOLS);
    keys.sort_unstable();
    assert_eq!(keys.len(), 251);
    for r in rehearsal_rows() {
        assert_eq!(r.registered(), keys.as_slice());
    }
}

#[test]
fn the_entries_params_are_as_before() {
    // rc.25's `rule_params`: rule version 2 none, 3 `RULE_V3_ENTRY` as
    // uint16s, 4 `RULE_V4_ENTRY` as a uint32, 5 `rule_v5_params` (its TDH
    // keys and the lower fee floors); row 6's, `membership::ENTRY` with
    // importFileHash zero; row 7's, `waves::ENTRY` with
    // wavesImportFileHash zero; row 8's, `handles::ENTRY`; row 9's, the
    // shared accounts row's and the wallet rules' (`multisig::ENTRY`,
    // everydayReserve); and row 10's, `ptdh::ENTRY` (its seven keys,
    // importRecordsPerBlock and maxVotesPerVoter), `proposals::ENTRY` and
    // `merges::ENTRY`, keys ascending.
    let e0 = Entry::new(1, Rules::v1(NET).params(), 0, N0 * DAY_MS);
    let mut es = vec![e0];
    let mut row9 = chain_tx::multisig::entry_params();
    row9.extend(chain_tx::wallet_rules::entry_params());
    let mut row10: Vec<Param> = chain_tx::ptdh::entry_params()
        .into_iter()
        .chain(chain_tx::proposals::entry_params())
        .chain(chain_tx::merges::entry_params())
        .collect();
    row10.sort_by_key(|p| p.0);
    assert_eq!(row10.len(), 13, "row 10's eleven keys, importRecordsPerBlock and maxVotesPerVoter");
    // Row 11's: escrow's, the fee sponsors', held transfers' at rule
    // version 11 and the identity control rule's, keys ascending.
    let mut row11: Vec<Param> = chain_tx::escrow::entry_params()
        .into_iter()
        .chain(chain_tx::sponsor::entry_params())
        .chain(chain_tx::held_transfers::entry_params_at(11))
        .chain(chain_tx::control::entry_params())
        .collect();
    row11.sort_by_key(|p| p.0);
    assert_eq!(row11.len(), 12, "row 11's twelve keys");
    // Row 12's: created assets', the 6529 NFT's and its held sends', and
    // importRecordsPerBlock 6,293 (uint32) and awardWalkDaysMax 1 (uint16),
    // keys ascending.
    let mut row12: Vec<Param> = chain_tx::assets::entry_params()
        .into_iter()
        .chain(chain_tx::nft::entry_params())
        .chain(chain_tx::nft_held::entry_params())
        .chain([(0x061D, 6_293u32.to_be_bytes().to_vec()), (0x090D, 1u16.to_be_bytes().to_vec())])
        .collect();
    row12.sort_by_key(|p| p.0);
    assert_eq!(row12.len(), 16, "row 12's fourteen keys, importRecordsPerBlock and awardWalkDaysMax");
    // Row 13's: handleFixFileHash at zero, no file named, and the Ethereum
    // input's keys with ethStart zero (the data cut sets the real file's
    // hash and the start).
    let row13: Vec<Param> =
        [vec![(params::HANDLE_FIX_FILE_HASH, vec![0; 32])], chain_tx::eth_input::entry_params()].concat();
    // Row 14's, the market's keys; row 15's, proposalFormsFromRuleVersion
    // at 15 and the paid channels' five keys; row 16's, none (3.3's
    // no-change day); row 17's, delayed large payments' three keys and
    // walletCosignFromRuleVersion at 17; row 18's, its five keyed families'
    // with approvalsContract zero, maxTxWork and ethAttestWindow.
    let want: [Vec<Param>; 17] = [
        vec![],
        chain_tx::schedule::RULE_V3_ENTRY.iter().map(|(k, v)| (*k, v.to_be_bytes().to_vec())).collect(),
        chain_tx::schedule::RULE_V4_ENTRY.iter().map(|(k, v)| (*k, v.to_be_bytes().to_vec())).collect(),
        chain_tx::schedule::rule_v5_params(),
        chain_tx::membership::entry_params([0; 32]),
        chain_tx::waves::entry_params([0; 32]),
        chain_tx::handles::entry_params(),
        row9,
        row10,
        row11,
        row12,
        row13,
        chain_tx::versions::row14_params(),
        chain_tx::versions::row15_params(),
        vec![],
        chain_tx::versions::row17_params(),
        chain_tx::versions::row18_params(),
    ];
    for (v, want) in (2..=18).zip(want) {
        let day = u32::try_from(N0).unwrap() + v - 1;
        let e = rule_entry(&Schedule::new(es.clone(), NET), v, Some(day)).unwrap();
        assert_eq!(e.params, want, "rule version {v}");
        es.push(chain_tx::schedule::with_eth_start(e, &chain_tx::schedule::TEST_ETH_START));
    }
    assert!(Schedule::new(es.clone(), NET).check().is_empty());
    let s = FIRST_CHAIN_SWITCH_RULE_VERSION;
    let next = rule_entry(&Schedule::new(es.clone(), NET), 19, Some(u32::try_from(N0).unwrap() + 18)).unwrap();
    assert_eq!(next.params, Rules::joint_entry());
    es.push(next);
    assert!(!Schedule::new(es.clone(), NET).check().is_empty());
    assert!(Schedule::new(es.clone(), ids::NETWORK_ID_CHAIN_1).check().is_empty());
    for v in 20..s {
        let day = u32::try_from(N0).unwrap() + v - 1;
        es.push(rule_entry(&Schedule::new(es.clone(), ids::NETWORK_ID_CHAIN_1), v, Some(day)).unwrap());
    }
    let switch = rule_entry(&Schedule::new(es, ids::NETWORK_ID_CHAIN_1), s, Some(u32::try_from(N0).unwrap() + s - 1));
    assert_eq!(switch, Err(format!("no entry for rule version {s}")), "the switch builds its own (3.6)");
}

// Fork only the private test clock after the exact carried prefix. The
// canonical and rehearsal switches retain distinct definitions.
fn rehearsal_rows() -> &'static [Rules; 2] {
    static ROWS: OnceLock<[Rules; 2]> = OnceLock::new();
    ROWS.get_or_init(|| {
        let mut rows = chain_tx::schedule::released_through_eighteen();
        let prior = Schedule::new(rows.clone(), [7; 32]);
        assert!(prior.check().is_empty());
        let last = rows.last().unwrap();
        assert_eq!(last.rule_version, 18);
        let before = prior.rules_at(last.activation_slot).unwrap();
        let slot = last.activation_slot + DAY_MS / u64::from(before.slot_ms);
        let t = last.activation_time_ms + DAY_MS;
        let delta = versions::row19_params();
        assert_eq!(delta, Rules::draft_entry());
        rows.push(Entry::new(19, delta, slot, t));
        assert!(!Schedule::new(rows.clone(), [7; 32]).check().is_empty());
        let preview = Schedule::rule19_devnet(rows.clone(), [7; 32]);
        assert!(preview.check().is_empty());
        assert_eq!(preview.rules_at(slot - 1), Some(before));
        let r = preview.rules_at(slot).unwrap();
        let mut switched = r.clone();
        let (next, at) = chain_tx::schedule::rows_to_switch(&mut rows, DAY_MS / u64::from(r.slot_ms));
        switched.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        switched.issuance_start_day = (at / DAY_MS) as u32;
        switched.currency_asset = ids::asset_6529();
        let old = r.params();
        let changed: Vec<_> = switched.params().into_iter().filter(|p| !old.contains(p)).collect();
        assert_eq!(changed.len(), 3);
        rows.push(Entry::new(FIRST_CHAIN_SWITCH_RULE_VERSION, changed, next, at));
        let replay = Schedule::rule19_devnet(rows, [7; 32]);
        assert!(replay.check().is_empty());
        let held = chain_tx::schedule::rules_before_switch(r);
        assert_eq!(replay.rules_at(next - 1), Some(&held));
        let after = replay.rules_at(next).unwrap();
        assert_eq!((r.version, after.version), (19, FIRST_CHAIN_SWITCH_RULE_VERSION));
        assert!(r.private_full_19() && after.private_full_19());
        [r.clone(), after.clone()]
    })
}

fn u(v: u128, len: usize) -> Vec<u8> {
    v.to_be_bytes()[16 - len..].to_vec()
}

/// A schedule of today's shapes, the live chain's: entry 0, a value entry,
/// rule versions 2 to 5 with value entries between. (Row 6 and the switch
/// after it put definitions in force no rc.25 rule set holds, so the old
/// fold can't be their oracle; rc.25's own schedule tests cover the
/// switch.)
fn todays_shapes() -> Vec<Entry> {
    let at = |d: u64| (d * SLOTS_A_DAY, (N0 + d) * DAY_MS);
    let e0 = Entry::new(1, Rules::v1(NET).params(), 0, N0 * DAY_MS);
    let mut es = vec![e0];
    let value = |es: &Vec<Entry>, d: u64, v: u32, window: u16| {
        let (slot, ms) = at(d);
        let _ = es;
        Entry::new(v, vec![(0x0604, u(u128::from(window), 2))], slot, ms)
    };
    es.push(value(&es, 1, 1, 20));
    for (d, v) in [(2, 2), (4, 3), (6, 4), (8, 5)] {
        let day = u32::try_from(N0 + d).unwrap();
        es.push(rule_entry(&Schedule::new(es.clone(), NET), v, Some(day)).unwrap());
        es.push(value(&es, d + 1, v, 24 + v as u16));
    }
    es
}

/// The rule sets before the table: entry 0's from `Rules::v1` with its
/// fee resources cleared, each later one the one before with the entry's
/// version and params (rc.24's `Tail::push`).
fn old_fold(entries: &[Entry]) -> Vec<Rules> {
    let mut r = old_v1(NET);
    r.fee_resources.clear();
    entries
        .iter()
        .map(|e| {
            r.version = e.rule_version;
            r.apply_params(&e.params).unwrap();
            r.clone()
        })
        .collect()
}

#[test]
fn a_schedule_of_todays_shapes_builds_the_same_rule_sets() {
    let es = todays_shapes();
    let sched = Schedule::new(es.clone(), NET);
    assert_eq!(sched.check(), Vec::<String>::new());
    let old = old_fold(&es);
    for (i, want) in old.iter().enumerate() {
        let got = sched.rules(i).unwrap();
        assert_eq!(got, want, "entry {i}, rule version {}", es[i].rule_version);
        assert!(!got.identities(), "entry {i}: no identities through the switch");
        assert_eq!(got.price_table, PriceTable::V1);
        assert_eq!(got.ops, vec![(code::BALANCE_TRANSFER, 1)]);
    }
    assert_eq!(sched.rules(es.len() - 1).unwrap().version, 5);
}

/// D270 excludes Network appeals, including forms of later versions.
#[test]
fn network_rules_exclude_reserved_appeal_operations() {
    for v in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let row = versions::definition(v).unwrap();
        for &(op, form) in &row.ops {
            assert!(!matches!(op, 0x1033 | 0x1111), "rule {v}, {op:04x}/{form}");
        }
    }
}

/// Rule versions 1 to 5 define what rule version 1 ran before the table,
/// held to the oracle, `old_v1`, not to `Rules::v1`, which the table
/// builds: none of them runs the award pair or IDENTITY_JOIN.
#[test]
fn every_definition_through_rule_version_5_is_rule_version_1s() {
    let v1 = Definition::of(&old_v1(NET));
    for v in 1..=5 {
        assert_eq!(versions::definition(v), Some(&v1), "rule version {v}");
    }
    assert!(v1.runs(code::BALANCE_TRANSFER, 1));
    for c in [code::AWARD_DELIVERY_SET, code::AWARD_CLAIM, code::IDENTITY_JOIN] {
        assert!(!v1.runs(c, 1), "0x{c:04X}");
    }
    // Row 6 opens the identity set, the delegations and the award pair
    // (1.14), and the switch keeps it.
    let six = versions::definition(6).unwrap();
    for c in [
        code::IDENTITY_CREATE,
        code::IDENTITY_JOIN,
        code::DELEGATION_SET,
        code::AWARD_DELIVERY_SET,
        code::AWARD_CLAIM,
        code::BALANCE_TRANSFER,
    ] {
        assert!(six.runs(c, 1), "0x{c:04X}");
    }
    assert!(!six.runs(code::PENDING_CLAIM, 1) && !six.pending_credits);
    // Row 7 opens the waves, groups and decisions over it (1.15, 1.16), and
    // the switch keeps it.
    let seven = versions::definition(7).unwrap();
    assert!(six.ops.iter().all(|o| seven.ops.contains(o)));
    for c in [code::GROUP_CREATE, code::WAVE_CREATE, code::DECISION_CREATE, code::VOTE_SET, code::SETTLEMENT_REQUEST] {
        assert!(seven.runs(c, 1) && !six.runs(c, 1), "0x{c:04X}");
    }
    // Row 8's handle limits are keyed: its definition is row 7's.
    assert_eq!(versions::definition(8), Some(seven));
    // Row 9 opens the shared accounts, passkeys and wallet rules over it
    // (P61 1.9, 1.29).
    let nine = versions::definition(9).unwrap();
    assert!(seven.ops.iter().all(|o| nine.ops.contains(o)));
    assert_ne!(nine, seven);
    // Row 10 opens proxy TDH (P65), proposals (1.12), the identity merges
    // (1.32), the profile statements, the identity extras (1.39) and 6529
    // AI's providers (1.17) over row 9, and the switch keeps it.
    let ten = versions::definition(10).unwrap();
    assert!(nine.ops.iter().all(|o| ten.ops.contains(o)));
    let opened: Vec<u16> = [
        &chain_tx::ptdh::OPS[..],
        &chain_tx::proposals::OPS[..],
        &chain_tx::merges::OPS[..],
        &chain_tx::statements::OPS[..],
        &chain_tx::identity_extras::OPS[..],
        &chain_tx::ai::OPS[..],
    ]
    .concat();
    assert_eq!(opened.len(), 19);
    for c in opened.iter().copied() {
        assert!(ten.runs(c, 1) && !nine.runs(c, 1) && !seven.runs(c, 1), "0x{c:04X}");
    }
    assert_eq!(ten.ops.len(), nine.ops.len() + opened.len(), "row 10 opens those and no other");
    // Row 11 opens escrow (1.33), the fee sponsors (1.34), held transfers
    // (1.35), the identity control rule (1.40), one key a merge (1.32) and
    // failing closed (1.36) over row 10, and the switch keeps it.
    let eleven = versions::definition(11).unwrap();
    assert!(ten.ops.iter().all(|o| eleven.ops.contains(o)));
    assert_ne!(eleven, ten);
    assert!(eleven.escrow_prize && eleven.held_transfers && eleven.control_rule);
    assert!(eleven.merge_key_once && eleven.fail_closed);
    assert!(!ten.escrow_prize && !ten.held_transfers && !ten.control_rule && !ten.merge_key_once && !ten.fail_closed);
    // Row 12 opens created assets (1.18), the 6529 NFT and its held sends
    // (1.22), the identity's validator seat, the model list, pTDH classes,
    // the wait cap, the vote take-back, strict wallet records and no mode 2
    // sponsor with rules over row 11, and the switch keeps it.
    let twelve = versions::definition(12).unwrap();
    assert!(eleven.ops.iter().all(|o| twelve.ops.contains(o)));
    for c in [
        code::ASSET_CREATE,
        code::NFT_MINT,
        code::RECEIPT_ACCEPT,
        code::VALIDATOR_SEAT_SET,
        code::MODEL_REGISTER,
        code::MODEL_WITHDRAW,
    ] {
        assert!(twelve.runs(c, 1) && !eleven.runs(c, 1), "0x{c:04X}");
    }
    assert!(twelve.ptdh_classes && twelve.delay_cap && twelve.vote_take_back);
    assert!(twelve.wallet_record_strict && twelve.mode2_no_rules);
    assert!(!eleven.ptdh_classes && !eleven.delay_cap && !eleven.vote_take_back);
    assert!(!eleven.wallet_record_strict && !eleven.mode2_no_rules);
    assert!(twelve.wallet_signer_ops.len() > eleven.wallet_signer_ops.len(), "the AI row's wallet signers");
    assert_ne!(versions::definition(13), Some(twelve), "row 13 opens the handle corrections and more");
    assert_ne!(versions::definition(15), versions::definition(14), "row 15 opens proposal actions and the channels");
    assert_eq!(versions::definition(16), versions::definition(15), "row 16 keeps row 15");
    assert_ne!(versions::definition(17), versions::definition(16), "row 17 opens edits, holds, champions, co-signing");
    assert_ne!(versions::definition(18), versions::definition(17), "row 18 opens the bridge, devices, approvals, more");
    assert_ne!(versions::definition(19), versions::definition(18));
    assert_ne!(versions::definition(20), versions::definition(19));
    let [draft, switch] = rehearsal_rows();
    assert_ne!(&Definition::of(draft), versions::definition(18).unwrap());
    assert_eq!(Definition::of(draft), Definition::of(switch));
    assert_eq!(versions::definition(FIRST_CHAIN_SWITCH_RULE_VERSION + 1), None);
}

/// Each shipped definition's digest (`Definition::digest`), rule set L's
/// beside them. A shipped row never changes: a change here is a new rule
/// version's row, not an edit of these.
#[test]
fn the_shipped_definitions_are_pinned() {
    const V1: &str = "07b88c07b810beb482f229845ae76da24d28a3d242ae986001cb6e1674b96317";
    const ROW6: &str = "87e0b5752572f3300b18e918143d8264aa09265acb0af2781b2bfbb25c6cf107";
    // Row 7, rc.28's code cut (not shipped yet: pinned at the first green
    // build of the waves integration), moved by the identity balance model
    // (P61 1.15, 6.3): its transfers take an ADDRESS recipient alone.
    const ROW7: &str = "288b1761f6d03a6c2bd42670cc5caa06c58364f7bb6dd324335c46f4675de96b";
    // Row 9, 0.31.0's row: shared accounts, passkeys and rules on any
    // wallet.
    const ROW9: &str = "4ca3c519356993bf004818ac723e9403cc24b383ba0b70cf483b3ffbdadc3b0f";
    // Row 10, 0.31.1's row (rule version 10, Fri 4 Dec): proxy TDH,
    // proposals, the identity merges, the profile statements, the identity
    // extras and 6529 AI's providers over row 9.
    const ROW10: &str = "3088ea706473cd61701fdb102b5e27257a9ecee69fc7915dbd46db363bd949b3";
    // Row 11, 0.31.2's row (rule version 11, Sat 5 Dec).
    const ROW11: &str = "193fd0240e868e5dd33bfbb08c40ee3aed2d855d7c2ee5191b96a31c902f0c5b";
    // Row 12, 0.31.5's row (rule version 12).
    const ROW12: &str = "abb898e6ea3e079ca2bd9132f90eb939d2aaef8096d81f7217d2987e9746829e";
    // Row 13, 0.31.6's row (rule version 13).
    const ROW13: &str = "4e1c90732a08a5de40a7d0cc91a67ce2214c937024d4078388db6b04a80c8bbe";
    const ROW14: &str = "9b6980cb71e89f57e9b5ac5e7a16cbee3198992d34c56f618d8c920c1a780bc2";
    // Row 15, 0.31.7's row (rule version 15): proposal actions and the paid
    // channels over row 14.
    const ROW15: &str = "5bc596b5bcc29de2a9f58afa263a91a592e9499f26c38bdfa5c9c22d8acb5aa0";
    // Row 17, 0.31.14's row (rule version 17): submission edits, delayed
    // large payments, founder-run champions and co-signing over row 16.
    const ROW17: &str = "035fa4a89120b608d99eebd8dd00127bb5508a6695ca19dd938fce58f105c6e8";
    // Row 18 adds the listed contracts, approvals, the bridge and private groups.
    const ROW18: &str = "cd6744e843ea9782e2f734bfeb75fb5ee5cb402188ad7f82d5507d0d5ed71e05";
    const L: &str = "c9c5c9e90168549dcf2ba58ba2095d0a55eae7c1c84b7fa382f209cd242def67";
    let hex = |b: B32| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    for v in 1..=5 {
        assert_eq!(hex(versions::definition(v).unwrap().digest()), V1, "rule version {v}");
    }
    assert_eq!(hex(versions::definition(6).unwrap().digest()), ROW6, "rule version 6");
    assert_eq!(hex(versions::definition(7).unwrap().digest()), ROW7, "rule version 7");
    // Row 8's handle limits are keyed, so its definition and digest are
    // row 7's; it is pinned with them by the release that carries its
    // entry (0.30.0).
    assert_eq!(hex(versions::definition(8).unwrap().digest()), ROW7, "rule version 8");
    let row9 = hex(versions::definition(9).unwrap().digest());
    assert_eq!(row9, ROW9, "rule version 9");
    assert_ne!(row9, ROW7);
    let row10 = hex(versions::definition(10).unwrap().digest());
    assert_eq!(row10, ROW10, "rule version 10");
    assert_ne!(row10, ROW7);
    assert_ne!(row10, row9);
    // Row 11, 0.31.2's row (rule version 11, Sat 5 Dec): escrow, the fee
    // sponsors, held transfers, the identity control rule, one key a merge
    // and failing closed over row 10. The switch keeps it.
    let row11 = hex(versions::definition(11).unwrap().digest());
    assert_eq!(row11, ROW11, "rule version 11");
    assert_ne!(row11, row10);
    // Row 12, 0.31.5's row (rule version 12): created assets,
    // the 6529 NFT, the validator seat, the model list, pTDH classes, the
    // wait cap, the vote take-back, strict wallet records and no mode 2
    // sponsor with rules over row 11. The switch keeps it.
    let row12 = hex(versions::definition(12).unwrap().digest());
    assert_eq!(row12, ROW12, "rule version 12");
    assert_ne!(row12, row11);
    // Row 13, 0.31.6's row (rule version 13): the handle corrections, the
    // bounded settle start and the marks' clean-up, the shared cancel rule
    // and the helper rule over row 12. The switch keeps it.
    let row13 = hex(versions::definition(13).unwrap().digest());
    assert_eq!(row13, ROW13, "rule version 13");
    assert_ne!(row13, row12);
    // Row 14, 0.31.6's second row (rule version 14): the seat count, the
    // 6529 NFT market and heirs over row 13.
    let row14 = hex(versions::definition(14).unwrap().digest());
    assert_eq!(row14, ROW14, "rule version 14");
    assert_ne!(row14, row13);
    // Row 15, 0.31.7's row (rule version 15): shared account rule changes by
    // proposal and member approvals, and 6529 AI's paid channels, over row
    // 14.
    let row15 = hex(versions::definition(15).unwrap().digest());
    assert_eq!(row15, ROW15, "rule version 15");
    assert_ne!(row15, row14);
    // Row 16, 0.31.9's row (rule version 16), 3.3's no-change day: its
    // definition and digest are row 15's, as row 8's are row 7's.
    assert_eq!(hex(versions::definition(16).unwrap().digest()), ROW15, "rule version 16");
    // Row 17, 0.31.14's row (rule version 17): submission edits, delayed
    // large payments, founder-run champions, and co-signing through a
    // wallet's own rules with the take-back that sticks, over row 16.
    let row17 = hex(versions::definition(17).unwrap().digest());
    assert_eq!(row17, ROW17, "rule version 17");
    assert_ne!(row17, row15);
    // The switch keeps the next definition, leaving row 18 pinned.
    let row18 = hex(versions::definition(18).unwrap().digest());
    assert_eq!(row18, ROW18, "rule version 18");
    assert_ne!(row18, row17);
    for v in 19..=FIRST_CHAIN_SWITCH_RULE_VERSION {
        // Prove the exact changes from the earlier joint profile. The wallet,
        // zero-principal and grant lists are independent of the signed forms.
        let current = versions::definition(19).unwrap();
        let held = versions::definition(v).unwrap();
        if v > 19 {
            assert_eq!(held.ops.len(), 308);
            assert!(held.ops.starts_with(&current.ops));
            assert!(held.wallet_only_ops.starts_with(&current.wallet_only_ops));
            assert!(held.principal_zero_ops.starts_with(&current.principal_zero_ops));
            assert!(held.principal_zero_only_ops.starts_with(&current.principal_zero_only_ops));
            assert_eq!(
                hex(held.digest()),
                "de3e0ada5a8b2987fb449e8fc04737ef20bd0d3a3e9f1e6821a62150a1e5c9a4",
                "rule version {v}"
            );
            let mut historical = held.clone();
            historical.ops.truncate(current.ops.len());
            historical.wallet_only_ops.truncate(current.wallet_only_ops.len());
            historical.principal_zero_ops.truncate(current.principal_zero_ops.len());
            historical.principal_zero_only_ops.truncate(current.principal_zero_only_ops.len());
            assert_eq!(&historical, current, "all other rule fields must be inherited");
        }
        let mut prior = current.clone();
        let direct = [(0x1112, 3), (0x1103, 3), (0x1103, 4)];
        let ballots = [(0x1113, 1), (0x1113, 2), (0x1114, 1)];
        assert_eq!(prior.ops.len(), 213);
        assert_eq!(prior.wallet_only_ops.len(), 188);
        assert_eq!(prior.ops.pop(), Some((0x110d, 2)));
        assert_eq!(prior.ops.drain(205..208).collect::<Vec<_>>(), direct);
        assert_eq!(prior.ops.drain(194..197).collect::<Vec<_>>(), ballots);
        assert_eq!(prior.wallet_only_ops.drain(185..).collect::<Vec<_>>(), [0x110d, 0x1113, 0x1114]);
        assert_eq!(prior.wallet_only_ops.remove(183), 0x1112);
        assert_eq!(&prior.grant_ops[9..], &[0x1103, 0x1136]);
        assert_eq!(prior.grant_ops.remove(9), 0x1103);
        let op_at = prior.ops.iter().position(|&p| p == (0x101b, 1)).unwrap() + 1;
        assert_eq!(prior.ops.remove(op_at), (0x1020, 1));
        let remove = |list: &mut Vec<u16>| {
            let at = list.iter().position(|&c| c == 0x101b).unwrap() + 1;
            assert_eq!(list.remove(at), 0x1020);
            at
        };
        let wallet_at = remove(&mut prior.wallet_only_ops);
        let zero_at = remove(&mut prior.principal_zero_ops);
        let only_at = remove(&mut prior.principal_zero_only_ops);
        // The three earlier additions have fixed positions in both lists.
        let i = prior.ops.iter().position(|&p| p == (0x144e, 1)).unwrap() + 1;
        let j = prior.wallet_only_ops.iter().position(|&op| op == 0x144e).unwrap() + 1;
        let sequence = [0x1106, 0x1107, 0x1108, 0x110a, 0x110b, 0x110c, 0x1110, 0x1427];
        let forms = sequence.map(|op| (op, if op == 0x1107 { 2 } else { 1 }));
        assert_eq!(&prior.ops[i..i + forms.len()], &forms);
        assert_eq!(&prior.wallet_only_ops[j..j + sequence.len()], &sequence);
        for offset in [6, 1, 0] {
            assert_eq!(prior.ops.remove(i + offset), forms[offset]);
            assert_eq!(prior.wallet_only_ops.remove(j + offset), sequence[offset]);
        }
        // The original draft predates binding release and mixed requests.
        // Pin its complete definition and the exact positions of both changes.
        assert_eq!(prior.ops.len(), 202);
        assert_eq!(prior.wallet_only_ops.len(), 180);
        assert_eq!(
            hex(prior.digest()),
            "376554697b754203374f397f17a2373acdfd4253178fed3d2c23c39a92a5c344",
            "rule version {v} with binding release and mixed requests"
        );
        let mut draft = prior.clone();
        assert_eq!(draft.ops[191], (0x0b08, 2));
        assert_eq!(draft.wallet_only_ops[173], 0x1427);
        let additions = [(0x1446, 1), (0x1415, 2), (0x0702, 1)];
        let wallets = [0x1446, 0x0702];
        assert_eq!(draft.ops.drain(192..195).collect::<Vec<_>>(), additions);
        assert_eq!(draft.wallet_only_ops.drain(174..176).collect::<Vec<_>>(), wallets);
        assert_eq!(draft.ops.len(), 199);
        assert_eq!(draft.wallet_only_ops.len(), 178);
        assert_eq!(
            hex(draft.digest()),
            "ba3f1fd63528fd78cbdf6396571f37f61168c6f53b2671546832e504998dac2b",
            "rule version {v} before binding release and mixed requests"
        );
        for (offset, pair) in additions.into_iter().enumerate() {
            draft.ops.insert(192 + offset, pair);
        }
        for (offset, op) in wallets.into_iter().enumerate() {
            draft.wallet_only_ops.insert(174 + offset, op);
        }
        assert_eq!(draft, prior);
        for offset in [0, 1, 6] {
            prior.ops.insert(i + offset, forms[offset]);
            prior.wallet_only_ops.insert(j + offset, sequence[offset]);
        }
        assert_eq!(
            hex(prior.digest()),
            "c9b2695747768fecc13678dc7fa0711d26b2b53d4f41b7e0af3eacf6a8bcfbab",
            "rule version {v} before the final additions"
        );
        prior.ops.insert(op_at, (0x1020, 1));
        prior.wallet_only_ops.insert(wallet_at, 0x1020);
        prior.principal_zero_ops.insert(zero_at, 0x1020);
        prior.principal_zero_only_ops.insert(only_at, 0x1020);
        prior.grant_ops.insert(9, 0x1103);
        prior.wallet_only_ops.insert(183, 0x1112);
        prior.wallet_only_ops.extend([0x110d, 0x1113, 0x1114]);
        prior.ops.splice(194..194, ballots);
        prior.ops.splice(205..205, direct);
        prior.ops.push((0x110d, 2));
        assert_eq!(&prior, current);
        assert_eq!(prior.digest(), current.digest());
        assert_eq!(
            hex(current.digest()),
            "e87b36dd707ad38e80ebf3cd73e50943a2df44ba6c00b1f80ae81d40ae5fd369",
            "rule version {v}"
        );
    }
    const ROW19: &str = "0545d5dfc516ffe8a8d894d05c5794ca63208a935230334a3042a78dbbe86c07";
    for r in rehearsal_rows() {
        let current = Definition::of(r);
        // The standalone rehearsal registers each body at version one.
        // Prove only the anchor and the finding extended this earlier list.
        let mut previous = current.clone();
        for (after, added) in [(0x1113, 0x1114), (0x101b, 0x1020)] {
            let op = previous.ops.iter().position(|&p| p == (after, 1)).unwrap() + 1;
            let wallet = previous.wallet_only_ops.iter().position(|&c| c == after).unwrap() + 1;
            assert_eq!(previous.ops.remove(op), (added, 1));
            assert_eq!(previous.wallet_only_ops.remove(wallet), added);
        }
        for list in [&mut previous.principal_zero_ops, &mut previous.principal_zero_only_ops] {
            let i = list.iter().position(|&c| c == 0x101b).unwrap() + 1;
            assert_eq!(list.remove(i), 0x1020);
        }
        assert_eq!(hex(previous.digest()), ROW19, "prior rehearsal rule version {}", r.version);
        assert_eq!(
            hex(current.digest()),
            "15801843208c7d20cccaaa3424cc226b075eebf0d258ce8b1346d0aa556fcf6a",
            "rehearsal rule version {}",
            r.version
        );
    }
    assert_eq!(hex(Definition::later().digest()), L, "rule set L");
}

/// A field of the definition that the digest writes only where it is set
/// (`Definition::digest`), set or cleared.
type Flag = fn(&mut Definition, bool);

/// The fields rows 6 to 12 added, the shipped rows' (`identity_extras` as a
/// byte, `held_money`, `wallet_signer_ops` as its codes, `fail_closed`,
/// `control_rule`, `merge_key_once`, `escrow_prize`, `held_transfers`,
/// `ptdh_classes`, `wallet_record_strict`, `mode2_no_rules`,
/// `vote_take_back`, `delay_cap`, each other one as its name's length and
/// its name): every set of them is checked.
const SHIPPED_FLAGS: [Flag; 13] = [
    |d, on| d.identity_extras = on,
    |d, on| d.held_money = on,
    |d, on| d.wallet_signer_ops = if on { vec![code::PROVIDER_REGISTER] } else { Vec::new() },
    |d, on| d.fail_closed = on,
    |d, on| d.control_rule = on,
    |d, on| d.merge_key_once = on,
    |d, on| d.escrow_prize = on,
    |d, on| d.held_transfers = on,
    |d, on| d.ptdh_classes = on,
    |d, on| d.wallet_record_strict = on,
    |d, on| d.mode2_no_rules = on,
    |d, on| d.vote_take_back = on,
    |d, on| d.delay_cap = on,
];

/// The fields later rows add, from rule version 13 (`helpers_never_count`,
/// `shared_cancels_wait`, `settle_start_bounded` (P61 7.5) and
/// `handle_fixes` (P61 "Handle corrections: rule version 13")), and rule
/// version 14's (`seat_unbind_admission`, proposed, and `heirs`, the heir
/// rule, P61 1.23), rule version 15's `proposal_actions`
/// (`proposal_actions::open`), and rule version 17's `payment_holds`
/// (`holds::open`), `champions` (`champions::open`) and `wallet_cosign`
/// (`cosign::open`), and rule version 18's champion key creation,
/// `champion_keys` (`champion_keys::open`), its strict Escrow read,
/// `escrow_read_strict` (`escrow_record::open`), and contract wallets'
/// approvals, `eth_approvals` (`approvals::open`), each as its name's
/// length and its name: each alone and each pair is checked, with the
/// shipped ones. A row that adds a flag adds it here, at its place in the
/// order `Definition::digest` writes them.
const LATER_FLAGS: [Flag; 13] = [
    |d, on| d.helpers_never_count = on,
    |d, on| d.shared_cancels_wait = on,
    |d, on| d.settle_start_bounded = on,
    |d, on| d.handle_fixes = on,
    |d, on| d.seat_unbind_admission = on,
    |d, on| d.heirs = on,
    |d, on| d.proposal_actions = on,
    |d, on| d.payment_holds = on,
    |d, on| d.champions = on,
    |d, on| d.wallet_cosign = on,
    |d, on| d.champion_keys = on,
    |d, on| d.escrow_read_strict = on,
    |d, on| d.eth_approvals = on,
];

/// On every row, no two flag sets hash as one, over the sets that matter:
/// with every flag at rest, every set of the shipped rows' flags (2^13), and
/// each later flag alone and with any one other; and every set a row can
/// reach, the row's own flags with each non-empty set of later flags, and
/// every shipped flag with each such set. A digest seen twice is the same
/// set of flags both times. The digest writes each later flag by its name,
/// in one fixed order (definition_flags.rs pins it).
#[test]
fn each_set_of_later_flags_has_its_own_digest() {
    use std::collections::HashMap;
    let all: Vec<Flag> = SHIPPED_FLAGS.iter().chain(LATER_FLAGS.iter()).copied().collect();
    let n_shipped = SHIPPED_FLAGS.len();
    for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION {
        let row = versions::definition(v).unwrap();
        let mut at_rest = row.clone();
        all.iter().for_each(|f| f(&mut at_rest, false));
        // Which flags `d` sets, a bit each in `all`'s order.
        let mask_of = |d: &Definition| -> u64 {
            (0..all.len())
                .filter(|&i| {
                    let mut t = d.clone();
                    all[i](&mut t, false);
                    t != *d
                })
                .fold(0, |m, i| m | 1 << i)
        };
        let mut seen: HashMap<B32, u64> = HashMap::new();
        // Holds digest x to the one flag set it has; whether it is new.
        let mut put = |d: &Definition, what: &str| -> bool {
            let (x, m) = (d.digest(), mask_of(d));
            match seen.insert(x, m) {
                Some(prev) => {
                    assert_eq!(prev, m, "rule version {v}: {what}: flag sets {prev:#b} and {m:#b} hash as one");
                    false
                }
                None => true,
            }
        };
        let with = |on: &[usize]| {
            let mut d = at_rest.clone();
            on.iter().for_each(|&i| all[i](&mut d, true));
            d
        };
        let mut shipped = 0u32;
        for set in 0..(1u32 << n_shipped) {
            let on: Vec<usize> = (0..n_shipped).filter(|i| (set >> i) & 1 == 1).collect();
            shipped += u32::from(put(&with(&on), "a shipped set"));
        }
        assert_eq!(shipped, 1 << n_shipped, "rule version {v}: two shipped sets hash as one");
        for i in n_shipped..all.len() {
            put(&with(&[i]), "a later flag alone");
            for j in (0..all.len()).filter(|&j| j != i) {
                put(&with(&[i, j]), "a later flag with another");
            }
        }
        for l in 1..(1u64 << LATER_FLAGS.len()) {
            let later_on = |d: &mut Definition| {
                LATER_FLAGS.iter().enumerate().for_each(|(j, f)| f(d, (l >> j) & 1 == 1));
            };
            let mut own = row.clone();
            later_on(&mut own);
            put(&own, "the row's own flags with later ones");
            let mut full = at_rest.clone();
            SHIPPED_FLAGS.iter().for_each(|f| f(&mut full, true));
            later_on(&mut full);
            put(&full, "every shipped flag with later ones");
        }
    }
}

/// The table's rules (the module's doc) over a table of definitions (rule
/// version 1 first, the switch last), each row's registered keys and its
/// entry's params; what it breaks, empty when it keeps them.
fn table_faults(defs: &[&Definition], keys: &[&[u16]], entries: &[Option<Vec<Param>>]) -> Vec<String> {
    let mut bad = Vec::new();
    let types = |d: &Definition| d.ops.iter().map(|o| o.0).collect::<BTreeSet<u16>>();
    let later = |k: &[u16]| k.iter().copied().filter(|x| params::is_later_key(*x)).collect::<BTreeSet<u16>>();
    for i in 1..defs.len() {
        let (was, now, v) = (defs[i - 1], defs[i], i + 1);
        // An operation type, once open, stays open at some opVersion.
        if !types(was).is_subset(&types(now)) {
            bad.push(format!("rule version {v}: closes an operation type"));
        }
        // An [L] key, once registered, stays registered.
        if !later(keys[i - 1]).is_subset(&later(keys[i])) {
            bad.push(format!("rule version {v}: unregisters an [L] key"));
        }
        // Every key a row adds is set by its entry.
        let set: BTreeSet<u16> = entries[i].iter().flatten().map(|p| p.0).collect();
        let added = keys[i].iter().filter(|k| !keys[i - 1].contains(k));
        if entries[i].is_some() && added.clone().any(|k| !set.contains(k)) {
            bad.push(format!("rule version {v}: registers a key its entry doesn't set"));
        }
        // A change to what an admitted operation does raises
        // minTxRuleVersion to the version (1.5: an accepted older rule
        // version means the same), or, by 1.5's exception, gates it: the
        // held-transfers row registers heldFromRuleVersion (0x065C) and its
        // entry sets it to the row's version, so step 9 refuses each
        // transfer signed below it whose credit would now be held (0x290E;
        // the coordinator accepted the narrow gate on 29 November).
        // Of the definition's fields only pending credits and held
        // transfers change what an admitted BALANCE_TRANSFER does: a credit
        // to an address that never signed pends, or is held, instead of
        // landing, or the reverse. A list
        // that widens (a recipient kind, a principal-zero operation, a fee
        // mode) admits transactions no earlier rule version admitted, and
        // one that narrows refuses some, as an expired one is refused;
        // neither changes what an admitted one does. A change inside a
        // handler is the family's to state; this can't see it.
        let changes = types(was).contains(&code::BALANCE_TRANSFER)
            && types(now).contains(&code::BALANCE_TRANSFER)
            && (was.pending_credits != now.pending_credits || was.held_transfers != now.held_transfers);
        let raises = entries[i].iter().flatten().any(|p| p.0 == 0x0601 && p.1 == (v as u32).to_be_bytes());
        let held = params::HELD_FROM_RULE_VERSION;
        let gates = now.held_transfers
            && keys[i].contains(&held)
            && entries[i].iter().flatten().any(|p| p.0 == held && p.1 == (v as u32).to_be_bytes());
        if changes && !raises && !gates {
            bad.push(format!("rule version {v}: changes what an open operation means and keeps minTxRuleVersion"));
        }
        // Proposal actions (rule version 15, proposed) give PROPOSAL_APPROVE
        // and PROPOSAL_EXECUTE at opVersion 1 a meaning over the new
        // records: by 1.5's exception their row registers
        // proposalFormsFromRuleVersion (0x0649) and its entry sets it to the
        // row's version, so step 9 refuses each one signed below it (0x2215).
        let actions = !was.proposal_actions
            && now.proposal_actions
            && (was.runs(code::PROPOSAL_APPROVE, 1) || was.runs(code::PROPOSAL_EXECUTE, 1));
        let forms = params::PROPOSAL_FORMS_FROM_RULE_VERSION;
        let gates_forms = keys[i].contains(&forms)
            && entries[i].iter().flatten().any(|p| p.0 == forms && p.1 == (v as u32).to_be_bytes());
        if actions && !raises && !gates_forms {
            bad.push(format!("rule version {v}: opens proposal actions and gates no opVersion 1 form"));
        }
    }
    for (i, d) in defs.iter().enumerate() {
        let v = i + 1;
        let has = |k: u16| keys[i].contains(&k);
        if d.pending_credits && ![0x060C, 0x060D, 0x060E, 0x0612].into_iter().all(has) {
            bad.push(format!("rule version {v}: pending credits without their keys"));
        }
        if d.runs(code::IDENTITY_CREATE, 1) && !has(params::MAX_WALLETS_PER_IDENTITY) {
            bad.push(format!("rule version {v}: IDENTITY_CREATE without maxWalletsPerIdentity"));
        }
        if d.runs(code::RATING_SET, 1) && ![0x0608, 0x0609].into_iter().all(has) {
            bad.push(format!("rule version {v}: RATING_SET without its keys"));
        }
        // Rule version 11's families with their own keys, so each key's gate
        // in chain-tx's proposed.rs is a checked fact: the fee sponsors'
        // (FEE_SPONSOR_SET, or a sponsored fee mode for any signer),
        // escrow's (any of its operations) and held transfers'.
        let sponsored = d.fee_modes.iter().chain(&d.pre_identity_fee_modes).any(|m| matches!(m, 1 | 2));
        if (d.runs(code::FEE_SPONSOR_SET, 1) || sponsored) && !params::KEYS_SPONSOR.into_iter().all(has) {
            bad.push(format!("rule version {v}: fee sponsors without their keys"));
        }
        if chain_tx::escrow::OPS.iter().any(|c| d.runs(*c, 1)) && !params::KEYS_ESCROW.into_iter().all(has) {
            bad.push(format!("rule version {v}: an escrow operation without its keys"));
        }
        if d.held_transfers && !has(params::HELD_FROM_RULE_VERSION) {
            bad.push(format!("rule version {v}: held transfers without heldFromRuleVersion"));
        }
        if d.proposal_actions && !has(params::PROPOSAL_FORMS_FROM_RULE_VERSION) {
            bad.push(format!("rule version {v}: proposal actions without proposalFormsFromRuleVersion"));
        }
        // Proposal actions count a shared account's members by rule version
        // 13's helper rule (P61 1.36, "A contact counts for no member
        // wallet"; the rule version 15 section's "Helpers on S's
        // operations"): their row holds it, as `member_helpers::open` sets
        // it, and copies none of its own.
        if d.proposal_actions && !d.helpers_never_count {
            bad.push(format!("rule version {v}: proposal actions without rule version 13's helper rule"));
        }
        // Held transfers, once a row sets them, stay: a later row that
        // cleared them would leave open items whose expiry then stops the
        // block (chain-exec's money::expire refuses an address sender).
        if i > 0 && defs[i - 1].held_transfers && !d.held_transfers {
            bad.push(format!("rule version {v}: clears held transfers a row before it set"));
        }
        // Batch payments run over held transfers (P61 "Batch payments":
        // the opening row's definition opens BATCH_TRANSFER over rule
        // version 11's held transfers; chain-exec's handler has that one
        // path and stops the block without them).
        if d.runs(code::BATCH_TRANSFER, 1) && !d.held_transfers {
            bad.push(format!("rule version {v}: BATCH_TRANSFER without held transfers"));
        }
    }
    bad
}

/// A table as `table_faults` reads it: each rule version's definition,
/// registered keys and entry params, rule version 1 first.
type Table = (Vec<&'static Definition>, Vec<&'static [u16]>, Vec<Option<Vec<Param>>>);

/// The first chain's table as `table_faults` reads it.
fn first_chain() -> Table {
    let vs = 1..=FIRST_CHAIN_SWITCH_RULE_VERSION;
    (
        vs.clone().map(|v| versions::definition(v).unwrap()).collect(),
        vs.clone().map(params::registered_keys).collect(),
        vs.map(versions::entry_params).collect(),
    )
}

#[test]
fn the_first_chains_table_keeps_its_rules() {
    let (defs, keys, entries) = first_chain();
    assert_eq!(defs.len(), FIRST_CHAIN.len() + 1, "the rows and the switch");
    assert_eq!(table_faults(&defs, &keys, &entries), Vec::<String>::new());
    // The rows' keys are the registry's: rule version 3 adds KEYS_V3, 4
    // KEYS_V4, 5 KEYS_V5, and the switch nothing.
    assert_eq!(FIRST_CHAIN[2].keys_added, &KEYS_V3[..]);
    assert_eq!(FIRST_CHAIN[3].keys_added, &KEYS_V4[..]);
    assert_eq!(FIRST_CHAIN[4].keys_added, &params::KEYS_V5[..]);
    assert_eq!(FIRST_CHAIN[5].keys_added, &params::KEYS_ROW6[..]);
    assert_eq!(FIRST_CHAIN[6].keys_added, &params::KEYS_ROW7[..]);
    assert_eq!(FIRST_CHAIN[7].keys_added, &params::KEYS_HANDLES[..]);
    assert_eq!(FIRST_CHAIN[8].keys_added, &params::KEYS_ROW9[..]);
    assert_eq!(FIRST_CHAIN[9].keys_added, &params::KEYS_ROW10[..]);
    assert_eq!(FIRST_CHAIN[10].keys_added, &params::KEYS_ROW11_ADDED[..]);
    assert_eq!(FIRST_CHAIN[11].keys_added, &params::KEYS_ROW12_ADDED[..]);
    assert_eq!(FIRST_CHAIN[12].keys_added, &params::KEYS_ROW13_ADDED[..]);
    assert_eq!(FIRST_CHAIN[13].keys_added, &params::KEYS_ROW14_ADDED[..]);
    assert_eq!(FIRST_CHAIN[14].keys_added, &params::KEYS_ROW15_ADDED[..]);
    assert!(FIRST_CHAIN[15].keys_added.is_empty(), "row 16 adds none");
    assert_eq!(FIRST_CHAIN[16].keys_added, &params::KEYS_ROW17_ADDED[..]);
    assert_eq!(keys[keys.len() - 1], keys[keys.len() - 2]);
}

#[test]
fn a_table_that_breaks_a_rule_is_caught() {
    let (defs, keys, entries) = first_chain();
    let v1 = defs[0].clone();
    let with = |f: &dyn Fn(&mut Definition)| {
        let mut d = v1.clone();
        f(&mut d);
        d
    };
    let check = |next: &Definition, k: &[u16], e: Option<Vec<Param>>| {
        let ds = [defs[0], next];
        table_faults(&ds, &[keys[0], k], &[None, e])
    };
    // Closing BALANCE_TRANSFER.
    let closed = with(&|d| d.ops = vec![(code::AWARD_CLAIM, 1)]);
    assert!(check(&closed, keys[0], Some(vec![]))[0].contains("closes an operation type"));
    // A new key its entry doesn't set.
    let mut more = keys[0].to_vec();
    more.push(0x0613);
    more.sort_unstable();
    assert!(check(&v1, &more, Some(vec![]))[0].contains("its entry doesn't set"));
    // Pending credits on a transfer without the raise, and without the keys.
    let pending = with(&|d| d.pending_credits = true);
    let got = check(&pending, keys[0], Some(vec![]));
    assert!(got.iter().any(|f| f.contains("keeps minTxRuleVersion")), "{got:?}");
    assert!(got.iter().any(|f| f.contains("pending credits without their keys")), "{got:?}");
    let raised = check(&pending, keys[0], Some(vec![(0x0601, 2u32.to_be_bytes().to_vec())]));
    assert!(!raised.iter().any(|f| f.contains("keeps minTxRuleVersion")), "{raised:?}");
    // Or the narrow gate (1.5's exception): held transfers with
    // heldFromRuleVersion registered and set to the row's version. Without
    // the flag, or at another version, it is still caught.
    let held_key = params::HELD_FROM_RULE_VERSION;
    let mut with_key = keys[0].to_vec();
    with_key.push(held_key);
    with_key.sort_unstable();
    let gate = |v: u32| Some(vec![(held_key, v.to_be_bytes().to_vec())]);
    let held = with(&|d| chain_tx::held_transfers::open(d));
    let gated = check(&held, &with_key, gate(2));
    assert!(!gated.iter().any(|f| f.contains("keeps minTxRuleVersion")), "{gated:?}");
    let wrong = check(&held, &with_key, gate(3));
    assert!(wrong.iter().any(|f| f.contains("keeps minTxRuleVersion")), "{wrong:?}");
    let unflagged = check(&pending, &with_key, gate(2));
    assert!(unflagged.iter().any(|f| f.contains("keeps minTxRuleVersion")), "{unflagged:?}");
    // Rule version 11's own keys: each family without them is caught, and
    // with them is not.
    let keys_and = |extra: &[u16]| {
        let mut k = keys[0].to_vec();
        k.extend_from_slice(extra);
        k.sort_unstable();
        k
    };
    let faults_of = |d: &Definition, k: &[u16]| check(d, k, Some(vec![]));
    let has_fault = |f: &[String], s: &str| f.iter().any(|x| x.contains(s));
    let sponsor = with(&|d| chain_tx::sponsor::open(d));
    let mode2_only = with(&|d| d.fee_modes.push(2));
    for d in [&sponsor, &mode2_only] {
        assert!(has_fault(&faults_of(d, keys[0]), "fee sponsors without their keys"), "{:?}", d.fee_modes);
        let k = keys_and(&params::KEYS_SPONSOR);
        assert!(!has_fault(&faults_of(d, &k), "fee sponsors without their keys"), "{:?}", d.fee_modes);
    }
    let escrow = with(&|d| chain_tx::escrow::open(d));
    assert!(has_fault(&faults_of(&escrow, keys[0]), "an escrow operation without its keys"));
    assert!(!has_fault(&faults_of(&escrow, &keys_and(&params::KEYS_ESCROW)), "an escrow operation without"));
    assert!(has_fault(&faults_of(&held, keys[0]), "held transfers without heldFromRuleVersion"));
    assert!(!has_fault(&faults_of(&held, &with_key), "held transfers without heldFromRuleVersion"));
    // Held transfers, once set, are never cleared by a later row.
    let cleared =
        table_faults(&[defs[0], &held, defs[0]], &[keys[0], &with_key, &with_key], &[None, gate(2), Some(vec![])]);
    assert!(cleared.iter().any(|f| f.contains("clears held transfers")), "{cleared:?}");
    // BATCH_TRANSFER opened without held transfers is caught; over them it
    // is not.
    let batch = with(&|d| chain_tx::batch::open(d));
    assert!(has_fault(&faults_of(&batch, keys[0]), "BATCH_TRANSFER without held transfers"));
    let over_held = with(&|d| {
        chain_tx::held_transfers::open(d);
        chain_tx::batch::open(d);
    });
    let got = check(&over_held, &with_key, gate(2));
    assert!(!has_fault(&got, "BATCH_TRANSFER without held transfers"), "{got:?}");
    // Proposal actions (rule version 15, proposed): over a row that runs
    // PROPOSAL_APPROVE and PROPOSAL_EXECUTE at opVersion 1, opening them
    // without the gate, or without its key, is caught; with
    // proposalFormsFromRuleVersion registered and set to the row's version
    // it is not.
    let forms_key = params::PROPOSAL_FORMS_FROM_RULE_VERSION;
    let with_forms = keys_and(&[forms_key]);
    let proposals = with(&|d| chain_tx::proposals::open(d));
    let actions = with(&|d| {
        chain_tx::proposals::open(d);
        chain_tx::proposal_actions::open(d);
    });
    let between = |e: Option<Vec<Param>>, k: &[u16]| {
        table_faults(&[defs[0], &proposals, &actions], &[keys[0], keys[0], k], &[None, Some(vec![]), e])
    };
    let forms_gate = |v: u32| Some(vec![(forms_key, v.to_be_bytes().to_vec())]);
    assert!(has_fault(&between(Some(vec![]), &with_forms), "gates no opVersion 1 form"));
    assert!(has_fault(&between(forms_gate(2), &with_forms), "gates no opVersion 1 form"), "another version");
    assert!(has_fault(&between(forms_gate(3), keys[0]), "proposal actions without proposalFormsFromRuleVersion"));
    let gated_forms = between(forms_gate(3), &with_forms);
    assert!(!has_fault(&gated_forms, "gates no opVersion 1 form"), "{gated_forms:?}");
    assert!(!has_fault(&gated_forms, "without proposalFormsFromRuleVersion"), "{gated_forms:?}");
    // Without rule version 13's helper rule beneath them, gated and keyed,
    // proposal actions are caught; over it (`member_helpers::open`) they
    // are not.
    let no_helper_rule = "rule version 3: proposal actions without rule version 13's helper rule";
    assert!(gated_forms.iter().any(|f| f == no_helper_rule), "{gated_forms:?}");
    let helped = with(&|d| {
        chain_tx::proposals::open(d);
        chain_tx::member_helpers::open(d);
        chain_tx::proposal_actions::open(d);
    });
    let ks = [keys[0], keys[0], &with_forms[..]];
    let over_it = table_faults(&[defs[0], &proposals, &helped], &ks, &[None, Some(vec![]), forms_gate(3)]);
    assert_eq!(over_it, Vec::<String>::new());
    // A widening keeps it: transfers to principals and from them, beside
    // the address account's.
    let wider = with(&|d| {
        d.transfer_recipient_kinds = vec![ops::RECIPIENT_PRINCIPAL, ops::RECIPIENT_ADDRESS];
        d.principal_zero_only_ops.clear();
    });
    assert_eq!(check(&wider, keys[0], Some(vec![])), Vec::<String>::new());
    // Opening IDENTITY_CREATE without its key; opening an operation alone
    // keeps minTxRuleVersion (it changes no open operation).
    let ids_open = with(&|d| d.ops.push((code::IDENTITY_CREATE, 1)));
    assert_eq!(
        check(&ids_open, keys[0], Some(vec![])),
        ["rule version 2: IDENTITY_CREATE without maxWalletsPerIdentity"]
    );
    let awards = with(&|d| d.ops.extend([(code::AWARD_DELIVERY_SET, 1), (code::AWARD_CLAIM, 1)]));
    assert_eq!(check(&awards, keys[0], Some(vec![])), Vec::<String>::new());
    // An [L] key unregistered.
    let (k1, k2) = (more.clone(), keys[0].to_vec());
    let ds = [defs[0], defs[0], defs[0]];
    let f = table_faults(&ds, &[keys[0], &k1, &k2], &[None, Some(vec![(0x0613, vec![16])]), Some(vec![])]);
    assert_eq!(f, ["rule version 3: unregisters an [L] key"]);
    let _ = entries;
}

/// The test row's rule version: the switch's number, the first after the
/// table's last row, which registers no key of its own, so an entry at it
/// needs no params.
const S: u32 = FIRST_CHAIN_SWITCH_RULE_VERSION;

/// A test's own rule version S, after the table's last row: that row's
/// definition with PENDING_CLAIM open, signed by an address account with
/// principal zero (1.3, 1.10). No row opens it; only
/// `Schedule::with_definitions` reads this.
fn opens_awards(v: u32) -> Option<&'static Definition> {
    static ROW: OnceLock<Definition> = OnceLock::new();
    if v != S {
        return versions::definition(v);
    }
    Some(ROW.get_or_init(|| {
        let mut d = versions::definition(S - 1).unwrap().clone();
        d.ops.push((code::PENDING_CLAIM, 1));
        d.principal_zero_ops.push(code::PENDING_CLAIM);
        d
    }))
}

fn wallet() -> Wallet {
    Wallet::from_seed(b"plumbing address account")
}

/// An address account's signed transaction of `op` at rule version `rv`.
fn signed(op: &Op, rv: u32, not_before: u64) -> Vec<u8> {
    let w = wallet();
    let header = TxHeader {
        rule_version: rv,
        principal: ZERO32,
        key_type: 1,
        key_id: w.key_id(),
        not_before,
        expires_at: not_before + 3_600_000,
        fee_mode: 3,
        max_fee: 10u128.pow(18),
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NET,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    tx.encode().unwrap()
}

/// Entry 0 and each row's entry after it on the days after it (rule
/// versions 2 to S - 1, `rule_entry`).
fn through_the_last_row() -> Vec<Entry> {
    through_row(S - 1)
}

/// Entry 0 and each row's entry through rule version `last`, a day apart:
/// row 6's checks read the schedule as it ends at row 6, whatever rows
/// follow it in the table. The Ethereum input's entry, once a row carries
/// it, with an ethStart (its own is zero, which 3.2 refuses).
fn through_row(last: u32) -> Vec<Entry> {
    use chain_tx::schedule::{with_eth_start, TEST_ETH_START};
    let mut es = vec![Entry::new(1, Rules::v1(NET).params(), 0, N0 * DAY_MS)];
    for v in 2..=last {
        let day = u32::try_from(N0).unwrap() + v - 1;
        es.push(with_eth_start(rule_entry(&Schedule::new(es.clone(), NET), v, Some(day)).unwrap(), &TEST_ETH_START));
    }
    es
}

/// E29 (the safety audit's must, rule version 10): the composed row 10
/// governs a bound wallet's principal-zero DELEGATION_SET of a MONEY use
/// case (`Rules::bound_delegations_governed`), and row 9 does not. If row
/// 10 ever loses PROPOSAL_CREATE or identity policies, this fails, so the
/// rule can't turn off unnoticed.
#[test]
fn row_10_governs_a_bound_wallets_money_delegations() {
    let at = |v: u32| {
        let es = through_row(v);
        let last = es.len() - 1;
        Schedule::new(es, NET).rules(last).unwrap().clone()
    };
    let nine = at(9);
    assert_eq!(nine.version, 9);
    assert!(!nine.bound_delegations_governed(), "row 9");
    let ten = at(10);
    assert_eq!(ten.version, 10);
    assert!(ten.identity_policies(), "row 10 keeps identity policies");
    assert!(ten.runs(code::PROPOSAL_CREATE, 1), "row 10 runs proposals");
    assert!(ten.bound_delegations_governed(), "row 10");
}

/// Row 11 opens PENDING_CLAIM (held transfers, P61 1.35) from its
/// entry's activation: before it step 1 refuses one (1.3: 0x0107), from it
/// the rule set in force admits it, signed at rule version 10 or 11, and
/// a value entry after it keeps row 11's definition.
#[test]
fn a_rule_version_opens_its_operations_from_its_activation() {
    let mut es = through_row(10);
    let day = u32::try_from(N0).unwrap() + 11;
    let e11 = rule_entry(&Schedule::new(es.clone(), NET), 11, Some(day)).unwrap();
    let (five_at, t) = (e11.activation_slot, e11.activation_time_ms);
    es.push(e11);
    // And a value entry after it, keeping rule version 11.
    let later = five_at + SLOTS_A_DAY;
    es.push(Entry::new(11, vec![(0x0604, 20u16.to_be_bytes().to_vec())], later, t + DAY_MS));
    let shipped = Schedule::new(es, NET);
    assert_eq!(shipped.check(), Vec::<String>::new());

    let set = Op::PendingClaim(ops::PendingClaim { pending_ids: vec![[0x31; 32]] });
    let claim = Op::PendingClaim(ops::PendingClaim { pending_ids: vec![[0x31; 32], [0x32; 32]] });
    let transfer = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id: ids::asset_fake6529(),
        amount: 10u128.pow(18),
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: address_word(&[0x42; 20]),
        memo: ZERO32,
    });
    let before = shipped.rules_at(five_at - 1).unwrap();
    let after = shipped.rules_at(five_at).unwrap();
    assert_eq!((before.version, after.version), (10, 11));
    for op in [&set, &claim] {
        let bytes = signed(op, 10, t);
        // Before the activation, step 1 refuses it before the body (1.3:
        // 0x0107).
        assert_eq!(SignedTx::decode_admitted(&bytes, before).unwrap_err().code, codes::UNKNOWN_VERSION);
        assert_eq!(admit(&bytes, before).unwrap_err().code, codes::UNKNOWN_VERSION);
        // From it: admitted, principal zero included (steps 1 to 6).
        let a = admit(&bytes, after).unwrap_or_else(|r| panic!("{:?} admitted at rule version 11: {r:?}", op.code()));
        assert_eq!(a.op.code(), op.code());
        // Signed at rule version 11 too.
        admit(&signed(op, 11, t), after).unwrap();
    }
    // The transfer is admitted on both sides, as before.
    let tb = signed(&transfer, 10, t);
    admit(&tb, before).unwrap();
    admit(&tb, after).unwrap();
    // The definition is the version's, not the slot's: every entry of rule
    // version 11 carries it, the value entry after it too, and its keys are
    // the registry's.
    assert!(after.runs(code::PENDING_CLAIM, 1) && !before.runs(code::PENDING_CLAIM, 1));
    let value = shipped.rules_at(later).unwrap();
    assert_eq!((value.version, value.nonce_window), (11, 20));
    assert_eq!(Definition::of(value), Definition::of(after));
    admit(&signed(&claim, 11, t + DAY_MS), value).unwrap();
    assert_eq!(after.registered(), params::registered_keys(11));
    assert_eq!(after.price_table, versions::definition(11).unwrap().prices);
    assert_eq!(after.price_table, PriceTable::W1, "row 6's");
}

#[test]
fn a_rule_set_l_schedule_keeps_rule_set_ls_definition() {
    // Rule set L's schedules raise the version with no row: the vectors run
    // rule set L at rule versions 1 to 3 with its whole [L] table.
    let e0 = Entry::new(1, Rules::with_later_ops(NET).params(), 0, N0 * DAY_MS);
    let e1 = Entry::new(2, vec![], SLOTS_A_DAY, (N0 + 1) * DAY_MS);
    let s = Schedule::new_l(vec![e0, e1], NET);
    assert_eq!(Definition::of(s.rules(1).unwrap()), *Definition::later());
    assert!(s.rules(1).unwrap().identities());
}

/// An entry of a rule version the release doesn't know puts rule version
/// 1's definition in force (`Tail::push`), as it reads rule version 1's
/// keys (`Rules::keys_in_force`) and the reference rule version 1's
/// operations: after a test row that opens operations, it closes them.
/// Rule version S + 1 is unknown here.
#[test]
fn an_unknown_rule_version_reads_as_rule_version_1() {
    let mut es = through_the_last_row();
    let (s_day, i) = (u64::from(S), S as usize - 1);
    es.push(Entry::new(S, vec![], s_day * SLOTS_A_DAY, (N0 + s_day) * DAY_MS));
    es.push(Entry::new(S + 1, vec![], (s_day + 1) * SLOTS_A_DAY, (N0 + s_day + 1) * DAY_MS));
    assert!(!params::is_known_version(S + 1));
    let test = Schedule::with_definitions(es.clone(), NET, opens_awards);
    let shipped = Schedule::new(es, NET);
    assert!(test.rules(i).unwrap().runs(code::PENDING_CLAIM, 1));
    assert_eq!(Definition::of(test.rules(i + 1).unwrap()), *versions::definition(1).unwrap());
    assert!(!test.rules(i + 1).unwrap().runs(code::PENDING_CLAIM, 1));
    assert_eq!(Definition::of(shipped.rules(i + 1).unwrap()), *versions::definition(1).unwrap());
    // A version that falls (refused by 3.4 rule 3) puts the lower
    // version's definition in force.
    let fall = Entry::new(S - 1, vec![], (s_day + 2) * SLOTS_A_DAY, (N0 + s_day + 2) * DAY_MS);
    let mut es = test.entries().to_vec();
    es.truncate(i + 1);
    es.push(fall);
    let fell = Schedule::with_definitions(es, NET, opens_awards);
    assert!(fell.check().iter().any(|f| f.contains("rule version stays or goes up by one")));
    assert_eq!(Definition::of(fell.rules(i + 1).unwrap()), *versions::definition(S - 1).unwrap());
}

/// Rule set L at a rule version its registry doesn't know (0, or 4 and up,
/// `params::registered_keys_l`) keeps its [L] features and rules, as
/// `RuleSet::is_l` gave them and as the reference reads an unknown rule
/// version (rule version 1's keys of the same registry): identities, and
/// 3.2's [L]-key faults, here maxRepReads's.
#[test]
fn rule_set_l_keeps_its_l_rules_at_an_unknown_rule_version() {
    let mut l = Rules::with_later_ops(NET);
    l.max_rep_reads = 0;
    let mut es = vec![Entry::new(1, l.params(), 0, N0 * DAY_MS)];
    for v in 2..=4u64 {
        es.push(Entry::new(v as u32, vec![], (v - 1) * SLOTS_A_DAY, (N0 + v - 1) * DAY_MS));
    }
    let s = Schedule::new_l(es, NET);
    let four = s.rules(3).unwrap();
    assert_eq!((four.version, four.registered()), (4, &[][..]), "rule set L's registry doesn't know 4");
    assert!(four.identities());
    let faults = s.check();
    assert!(faults.contains(&"entry 3: maxRepReads from 1 to 256".to_string()), "{faults:?}");
    assert!(faults.contains(&"entry 0: maxRepReads from 1 to 256".to_string()), "{faults:?}");
}

/// An operation of type `c` with an empty body, for its admission prices.
fn bare(c: u16) -> Op {
    let z = [0u8; 32];
    match c {
        code::IDENTITY_CREATE => Op::IdentityCreate(ops::IdentityCreate {
            legacy_id: [0; 16],
            handle: String::new(),
            profile_doc_cid: vec![],
        }),
        code::PROFILE_REPLACE => Op::ProfileReplace(ops::ProfileReplace { expected_version: 0, doc_cid: vec![] }),
        code::HANDLE_CLAIM => {
            Op::HandleClaim(ops::HandleClaim { handle: String::new(), expected_current: String::new() })
        }
        code::NONCE_SKIP => Op::NonceSkip(ops::NonceSkip { key_id: z, lane: 0, new_next: 0 }),
        code::CAPABILITY_GRANT => Op::CapabilityGrant(ops::CapabilityGrant {
            grantee_kind: 0,
            grantee: z,
            grantee_key_type: 0,
            grantee_public_key: vec![],
            ops: vec![],
            flags: 0,
            scopes: vec![],
            budgets: vec![],
            not_before: 0,
            expires_at: 0,
            accept_mode: 0,
        }),
        code::CAPABILITY_REVOKE => {
            Op::CapabilityRevoke(ops::CapabilityRevoke { grant_id: z, expected_version: 0, p2p_seq_cutoff: 0 })
        }
        code::RATING_SET => Op::RatingSet(ops::RatingSet {
            matter: 0,
            target_kind: 0,
            target: z,
            category: z,
            category_name: String::new(),
            value: 0,
            prior_version: 0,
        }),
        code::IDENTITY_JOIN => Op::IdentityJoin(ops::IdentityJoin { wallet: [0; 20] }),
        code::IDENTITY_REMOVE => Op::IdentityRemove(ops::IdentityRemove { wallet: [0; 20] }),
        code::DELEGATION_SET => Op::DelegationSet(ops::DelegationSet {
            collection: [0; 20],
            delegate: [0; 20],
            use_case: 0,
            all_tokens: 0,
            token_id: z,
            expiry: 0,
        }),
        code::DELEGATION_REVOKE => Op::DelegationRevoke(ops::DelegationRevoke {
            scope: 0,
            holder: z,
            collection: [0; 20],
            delegate: [0; 20],
            use_case: 0,
            all_tokens: 0,
            token_id: z,
        }),
        code::BALANCE_TRANSFER => Op::BalanceTransfer(ops::BalanceTransfer {
            asset_id: z,
            amount: 0,
            recipient_kind: ops::RECIPIENT_ADDRESS,
            recipient: z,
            memo: z,
        }),
        code::AWARD_DELIVERY_SET => Op::AwardDeliverySet(ops::AwardDeliverySet { mode: 0 }),
        // The reference's rv6Prices body for the claim: its admission
        // opWork carries 1.13's payout bound at one credit.
        code::AWARD_CLAIM => Op::AwardClaim(ops::AwardClaim { amount: 0, max_credits: 1 }),
        _ => panic!("0x{c:04X}: not an operation rule version 6 prices"),
    }
}

/// Compare the Rule 6 prices (`PriceTable::W1`, P61 1.14 and 5.4)
/// with `rv6Prices` in `vectors/spec/rv6-vectors.json`. The scheduled
/// rule set opens each operation at its derived
/// opWork, from its worst envelope, its reads and its compute; its
/// admission opWork; and step 9's bound with one secp256k1 signature
/// (IDENTITY_JOIN's two) and the envelope's worst state. BALANCE_TRANSFER
/// at rule version 1's. The system budget's prices, and 8.9's worst day at
/// row 6's values. Rule versions 1 to 5 keep rule version 1's table.
#[test]
fn row_6s_prices_are_the_references() {
    use chain_tx::header::{SigEntry, ROLE_JOINER, ROLE_SIGNER};
    use chain_tx::work::{self, V6Signer};
    let path = format!("{}/vectors/spec/rv6-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let x = &v["rv6"]["rv6Prices"];
    let n = |j: &serde_json::Value| j.as_u64().unwrap_or_else(|| panic!("not a number: {j}"));
    let es = through_row(6);
    let sched = Schedule::new(es.clone(), NET);
    for (i, e) in es.iter().enumerate() {
        let want = if e.rule_version >= 6 { PriceTable::W1 } else { PriceTable::V1 };
        assert_eq!(sched.rules(i).unwrap().price_table, want, "rule version {}", e.rule_version);
    }
    let r = sched.rules(es.len() - 1).unwrap().clone();
    assert_eq!(r.version, 6);
    let p = r.prices();
    assert_eq!((p.read(), p.absent()), (n(&x["readRu"]), n(&x["absentRu"])));
    let signer = |name: &str| match name {
        "wallet" => V6Signer::Wallet,
        "session" => V6Signer::Session,
        "zero" => V6Signer::Zero,
        _ => panic!("{name}"),
    };
    for who in ["wallet", "session", "zero"] {
        assert_eq!(signer(who).envelope(p.read(), p.absent()), n(&x["envelope"][who]), "{who}");
    }
    let rows = x["operations"].as_array().unwrap();
    let code_of =
        |o: &serde_json::Value| u16::from_str_radix(o["opType"].as_str().unwrap().trim_start_matches("0x"), 16);
    let mut listed: Vec<u16> =
        rows.iter().map(|o| code_of(o).unwrap()).filter(|c| *c != code::BALANCE_TRANSFER).collect();
    let mut opened: Vec<u16> = p.opened().iter().map(|(c, _)| *c).collect();
    listed.sort();
    opened.sort();
    assert_eq!(opened, listed, "the operations W1 re-derives");
    assert_eq!(rows.len(), 14);
    for o in rows {
        let (c, name) = (code_of(o).unwrap(), o["name"].as_str().unwrap());
        let op = bare(c);
        assert!(r.runs(c, 1), "{name}: rule version 6 runs it");
        assert_eq!(work::base_op_work_in(c, &r), Some(n(&o["opWork"])), "{name}: opWork");
        assert_eq!(work::admission_op_work(&op, &r), Some(n(&o["admissionOpWork"])), "{name}: admission opWork");
        let sig = |role| SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
        let sigs = match c {
            code::IDENTITY_JOIN => vec![sig(ROLE_SIGNER), sig(ROLE_JOINER)],
            _ => vec![sig(ROLE_SIGNER)],
        };
        assert_eq!(work::signatures_work(&sigs), Some(n(&o["sigWork"])), "{name}: sigWork");
        let state = work::ENVELOPE_STATE_BYTES + work::handler_bound_bytes_under(&op, &r);
        assert_eq!(state, n(&o["stateBytes"]), "{name}: state bytes");
        assert_eq!(work::admission_bound(&op, &sigs, &r, false), Some(n(&o["workBound"])), "{name}: step 9's bound");
        let Some(signers) = o["signers"].as_array() else {
            assert_eq!(c, code::BALANCE_TRANSFER, "{name}: no parts");
            continue;
        };
        // The opWork from its parts: the worst envelope of who may sign,
        // its own reads and its compute.
        // The award pair, principal zero's alone, reads its own records and
        // no envelope's (the reference's V6_AWARD).
        let worst = match c {
            code::AWARD_DELIVERY_SET | code::AWARD_CLAIM => Some(0),
            _ => signers.iter().map(|s| signer(s.as_str().unwrap()).envelope(p.read(), p.absent())).max(),
        };
        assert_eq!(worst, Some(n(&o["envelope"])), "{name}: envelope");
        let own = n(&o["presentReads"]) * p.read() + n(&o["absentReads"]) * p.absent();
        assert_eq!(n(&o["envelope"]) + own + n(&o["compute"]), n(&o["opWork"]), "{name}: parts");
    }
    // The system budget's prices: the queue's items and the rating scan
    // (chain-exec's `Prices::of` maps W1 to these), and an import unit.
    let s = &x["system"];
    assert_eq!(p.v6_grant_end(), n(&s["grantEnd"]));
    assert_eq!(p.v6_grant_end(), n(&s["namespaceCleanup"]));
    assert_eq!(p.v6_handle_cooldown_end(), n(&s["handleCooldownEnd"]));
    assert_eq!(work::V6_RATER_CHECKED, n(&s["raterChecked"]));
    assert_eq!(p.cap_wallet(), n(&s["raterCheckedPerWallet"]));
    assert_eq!(p.v6_rating_reduced(), n(&s["ratingReduced"]));
    assert_eq!(work::V6_IMPORT_UNIT, n(&s["importUnit"]));
    // 8.9's budget days at row 6's values (3.2's system rules, at rule
    // version 1's prices whatever the table).
    let b = &x["budgetDays"];
    let (worst, day) = r.worst_system_day();
    assert_eq!(u64::from(r.system_work_bps), n(&b["systemWorkBps"]));
    assert_eq!((r.system_day_budget(), worst), (u128::from(n(&b["dayBudget"])), u128::from(n(&b["worstDay"]))));
    let parts = &b["parts"];
    assert_eq!(
        [day.settle, day.raise, day.sweep, day.scan_outside_the_rule],
        [&parts["settle"], &parts["raise"], &parts["sweep"], &parts["scanOutsideTheRule"]].map(|j| u128::from(n(j))),
    );
    assert_eq!((n(&parts["bindingStep"]), n(&parts["queue"])), (0, 0));
    let (u, ru) = (&parts["raiseUnit"], day.raise_unit);
    assert_eq!(
        [ru.accounts, ru.reads, ru.writes, ru.work],
        [n(&u["accounts"]), n(&u["reads"]), n(&u["writes"]), n(&u["work"])]
    );
    assert_eq!(r.least_system_work_bps().map(u64::from), Some(n(&b["leastSystemWorkBps"])));
}

/// Section 1.14 applies across entries. Once an entry sets a nonzero
/// `importFileHash`, every later entry must keep that hash. After the
/// Rule 6 entry, which has a zero hash, a
/// value entry setting a hash is valid (the data cut's entry), and one that
/// keeps it, by setting it again or not at all; one that sets another hash
/// or zero is refused.
#[test]
fn the_import_file_hash_stays_once_set() {
    let es = through_row(6);
    let last = es.last().unwrap().clone();
    assert_eq!((last.rule_version, last.params.clone()), (6, chain_tx::membership::entry_params([0; 32])));
    let at = |k: u64, params: Vec<Param>| {
        Entry::new(6, params, last.activation_slot + k * SLOTS_A_DAY, last.activation_time_ms + k * DAY_MS)
    };
    let hash = |h: B32| vec![(params::IMPORT_FILE_HASH, h.to_vec())];
    let (a, b) = ([0xA1; 32], [0xB2; 32]);
    let check = |more: Vec<Entry>| Schedule::new([es.clone(), more].concat(), NET).check();
    let n = es.len();
    assert_eq!(check(vec![at(1, hash(a))]), Vec::<String>::new(), "zero to a hash");
    assert_eq!(check(vec![at(1, hash(a)), at(2, hash(a))]), Vec::<String>::new(), "kept, set again");
    assert_eq!(check(vec![at(1, hash(a)), at(2, vec![])]), Vec::<String>::new(), "kept, not set");
    let stays = format!("entry {}: importFileHash stays once it is not zero (1.14)", n + 1);
    let want = std::slice::from_ref(&stays);
    assert_eq!(check(vec![at(1, hash(a)), at(2, hash(b))]), want, "another hash");
    assert_eq!(check(vec![at(1, hash(a)), at(2, hash([0; 32]))]), want, "zero again");
    let sched = Schedule::new([es.clone(), vec![at(1, hash(a))]].concat(), NET);
    assert_eq!(sched.rules(n).unwrap().import_file_hash, a);
}

/// rv6Registry's schedule, its invalid schedules, the commit rule and the
/// system budget (the reference's `rv6_registry`, P61 1.14 and 3.2).
///
/// - `schedule`: the module's rule versions 1 to 6, a day apart, row 6's
///   entry with importFileHash the module's file. Each row's entry here
///   (`rule_entry`) has the reference's paramsHash, and row 6's entry with
///   that hash, at the reference's slot and time, its leaf.
/// - `invalidSchedules`: each schedule through `Schedule::check`, which
///   gives the case's failures, in its order. The one reaching the
///   module's switch (rule version 7, after row 6) is checked on the
///   crate's table, row 7 before the switch at 8 (`common::switch_map`).
///   The two for 3.2's [8] rule (rule version 8's handle limits) name
///   their own registry, `registered`: rule version 7 rule version 6's
///   keys, and 8 those and the handle limits' three, the handle limits
///   over row 7 as P61's vectors run them, not the crate's rows 7 and 8.
///   Each is checked on that registry: the keys are rule version 6's and
///   `KEYS_HANDLES`, and the last entry's params on the handle limits over
///   row 7 (`Rules::handles_preview`) give its one fault.
/// - `commitRule`: 3.2's records at rule version 6 (`system_commit_records`)
///   part for part, and the most importRecordsPerBlock the 2% rule holds
///   at row 6's other values.
/// - `systemBudget`: 8.9's worst day and the day's budget at rule version 6.
#[test]
fn row_6s_registry_schedules_and_commit_rule() {
    use chain_tx::hash::unhex;
    let path = format!("{}/vectors/spec/rv6-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let x = &v["rv6"]["rv6Registry"];
    let n = |j: &serde_json::Value| j.as_u64().unwrap_or_else(|| panic!("not a number: {j}"));
    let b32 = |j: &serde_json::Value| -> B32 { unhex(j.as_str().unwrap()).unwrap().try_into().unwrap() };
    let hex_u16 =
        |j: &serde_json::Value| u16::from_str_radix(j.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let entry = |e: &serde_json::Value| {
        let params: Vec<Param> = e["params"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (hex_u16(&p["key"]), unhex(p["value"].as_str().unwrap()).unwrap()))
            .collect();
        Entry::new(n(&e["ruleVersion"]) as u32, params, n(&e["activationSlot"]), n(&e["activationTimeMs"]))
    };

    // The schedule: this release's rows, and row 6 with the module's file.
    let ours = through_row(6);
    let theirs = x["schedule"].as_array().unwrap();
    assert_eq!(ours.len(), theirs.len());
    let file_hash = b32(&v["rv6"]["file"]["keccak256"]);
    for (i, (e, t)) in ours.iter().zip(theirs).enumerate() {
        assert_eq!(u64::from(e.rule_version), n(&t["ruleVersion"]), "entry {i}");
        let params = match e.rule_version {
            6 => chain_tx::membership::entry_params(file_hash),
            _ => e.params.clone(),
        };
        let at = Entry::new(e.rule_version, params, n(&t["activationSlot"]), n(&t["activationTimeMs"]));
        assert_eq!(at.params_hash, b32(&t["paramsHash"]), "entry {i}: paramsHash");
        assert_eq!(at.leaf(), b32(&t["leaf"]), "entry {i}: leaf");
    }

    // The invalid schedules, each one's failures in order.
    let cases = x["invalidSchedules"].as_array().unwrap();
    assert_eq!(cases.len(), 35);
    let (mut bad, mut on_crate, mut on_registry) = (Vec::new(), Vec::new(), 0);
    for c in cases {
        let es: Vec<Entry> = c["entries"].as_array().unwrap().iter().map(entry).collect();
        let want: Vec<String> =
            c["failures"].as_array().unwrap().iter().map(|f| f.as_str().unwrap().to_string()).collect();
        if let Some(reg) = c.get("registered") {
            on_registry += 1;
            let keys = |v: &str| -> Vec<u16> { reg[v].as_array().unwrap().iter().map(hex_u16).collect() };
            let mut eight: Vec<u16> = params::registered_keys(6).iter().copied().chain(params::KEYS_HANDLES).collect();
            eight.sort_unstable();
            assert_eq!(keys("7"), params::registered_keys(6), "{}: rule version 7's registry", c["name"]);
            assert_eq!(keys("8"), eight, "{}: rule version 8's registry", c["name"]);
            let last = es.last().unwrap();
            assert_eq!((es.len(), last.rule_version), (8, 8), "{}", c["name"]);
            let mut r = Rules::handles_preview(NET);
            r.apply_params(&last.params).unwrap();
            let got: Vec<String> = r.faults().iter().map(|f| format!("entry 7: {f}")).collect();
            if got != want {
                bad.push(format!("{}: {got:?}, the reference's {want:?}", c["name"].as_str().unwrap()));
            }
            continue;
        }
        if switch_map::first_past(&es).is_some() {
            on_crate.push(c["name"].as_str().unwrap());
        }
        let want = switch_map::failures(&es, &want);
        let mapped = switch_map::to_crate(&es, NET);
        let net = switch_map::mapped_domain(&mapped, NET);
        let got = Schedule::new(mapped, net).check();
        if got != want {
            bad.push(format!("{}: {got:?}, the reference's {want:?}", c["name"].as_str().unwrap()));
        }
    }
    assert!(bad.is_empty(), "{} of 35:\n{}", bad.len(), bad.join("\n"));
    assert_eq!(on_crate, ["the switch to $6529 at rule version 7, after rule version 6: valid"]);
    assert_eq!(on_registry, 2, "3.2's [8] rule's two cases");

    // 3.2's commit rule at rule version 6.
    let sched = Schedule::new(ours.clone(), NET);
    let r6 = sched.rules(ours.len() - 1).unwrap().clone();
    assert_eq!(r6.version, 6);
    let c = &x["commitRule"];
    let (records, p) = r6.system_commit_records();
    let parts = &c["parts"];
    assert_eq!(
        [
            p.chunked,
            p.raise,
            p.scan,
            p.sweep,
            p.off_roster,
            p.renewal_marks,
            p.shared,
            p.rating_scan,
            p.queue,
            p.membership_day,
            p.import,
            p.attest_clean_up,
        ],
        [
            "chunked",
            "raise",
            "scan",
            "sweep",
            "offRoster",
            "renewalMarks",
            "shared",
            "ratingScan",
            "queue",
            "membershipDay",
            "import",
            "attestCleanUp",
        ]
        .map(|k| n(&parts[k])),
        "the commit rule's parts"
    );
    assert_eq!(records, n(&c["records"]));
    let (left, most) = (n(&c["recordsLeft"]), n(&c["mostImportRecordsPerBlock"]));
    assert_eq!((records + left, u64::from(r6.import_records_per_block) + left), (n(&c["recordsAtTwoPercent"]), most));
    let with = |k: u64| Rules { import_records_per_block: u32::try_from(k).unwrap(), ..r6.clone() };
    assert!(with(most).commit_rule_holds(), "importRecordsPerBlock {most} within 2%");
    assert!(!with(most + 1).commit_rule_holds(), "importRecordsPerBlock {} past 2%", most + 1);

    // 8.9's budget day at rule version 6.
    let b = &x["systemBudget"];
    let (worst, day) = r6.worst_system_day();
    assert_eq!((r6.system_day_budget(), worst), (u128::from(n(&b["dayBudget"])), u128::from(n(&b["worstDay"]))));
    let (u, ru) = (&b["raiseUnit"], day.raise_unit);
    assert_eq!(
        [ru.accounts, ru.reads, ru.writes, ru.work],
        [n(&u["accounts"]), n(&u["reads"]), n(&u["writes"]), n(&u["work"])]
    );
}

/// rejoinWaitMs (0x061C) is row 6's key alone, so `Rules::v1`'s default for
/// it (a day since the owner's ruling of 22 Nov, 30 days before) is read by
/// no live rule version. Rule versions 1 to 5 neither register the key nor
/// hold it in force, so native membership, the only reader of the value in
/// execution (IDENTITY_CREATE's native path and IDENTITY_JOIN, which no row
/// before 6 opens), is off; their params and paramsHash, and so their
/// schedule entries and leaves, are the same under either default; and the
/// definitions' digests (`the_shipped_definitions_are_pinned`) read no rule
/// set value at all. Row 6 registers it and sets it in its own entry.
#[test]
fn the_rejoin_waits_default_is_read_by_no_live_rule_version() {
    let es = through_row(6);
    let sched = Schedule::new(es.clone(), NET);
    let mut live = 0;
    for (i, e) in es.iter().enumerate().filter(|(_, e)| e.rule_version <= 5) {
        let r = sched.rules(i).unwrap();
        let v = e.rule_version;
        assert!(!params::registered_keys(v).contains(&params::REJOIN_WAIT_MS), "rule version {v} registers it");
        assert!(!r.keys_in_force().contains(&params::REJOIN_WAIT_MS), "rule version {v} holds it");
        assert!(!r.native_membership(), "rule version {v}");
        assert!(!r.runs(code::IDENTITY_JOIN, 1), "rule version {v} opens IDENTITY_JOIN");
        // Its entry carries no rejoinWaitMs, so the entry's paramsHash and
        // leaf don't read the field.
        assert!(e.params.iter().all(|(k, _)| *k != params::REJOIN_WAIT_MS), "rule version {v}'s entry");
        for old in [30 * DAY_MS, DAY_MS, 365 * DAY_MS] {
            let x = Rules { rejoin_wait_ms: old, ..r.clone() };
            assert_eq!(x.params(), r.params(), "rule version {v}: its params");
            assert_eq!(x.faults(), r.faults(), "rule version {v}: its faults");
        }
        live += 1;
    }
    assert_eq!(live, 5);
    // Entry 0's params are rule version 1's rule set's: the same, and the
    // same paramsHash, under either default.
    let v1 = Rules::v1(NET);
    for old in [30 * DAY_MS, DAY_MS] {
        let x = Rules { rejoin_wait_ms: old, ..v1.clone() };
        assert_eq!(x.params(), v1.params(), "entry 0's params");
        assert_eq!(params::params_hash(&x.params()), es[0].params_hash, "entry 0's paramsHash");
    }
    // Row 6 registers the key and its entry sets a day.
    let r6 = sched.rules(es.len() - 1).unwrap();
    assert_eq!(r6.version, 6);
    assert!(params::registered_keys(6).contains(&params::REJOIN_WAIT_MS) && r6.native_membership());
    assert_eq!(r6.rejoin_wait_ms, DAY_MS);
    let row6_entry = &es.last().unwrap().params;
    assert!(row6_entry.contains(&(params::REJOIN_WAIT_MS, DAY_MS.to_be_bytes().to_vec())), "row 6's entry sets it");
}

/// 3.2's [11] floor on maxTxWork (`Rules::row11_max_tx_work_rule`): row 7's
/// worst SETTLEMENT_REQUEST, 5,790,164 + 1,509 x stateRuPerByte, signed by
/// a passkey wallet with its own policy, which adds 45,000 sigWork and a
/// 48,240 policy read: at least 5,960,000 and 5,883,404 + 1,509 x s where
/// the rule set holds a key of row 11. Rows 1 to 10 hold none, so they
/// keep their floors; row 11 and the switch after it take it
/// (`row_11s_keys_gate_rule_version_11s_rules`).
#[test]
fn rule_version_11s_max_tx_work_floor() {
    use chain_tx::rules::{
        PASSKEY_POLICY_WALLET_WORK, ROW11_MIN_MAX_TX_WORK, ROW11_MIN_TX_WORK_BASE, ROW7_MIN_TX_WORK_BASE,
        ROW7_MIN_TX_WORK_PER_STATE_RU,
    };
    use chain_tx::wallet_rules::WALLET_POLICY_READ_MAX;
    use chain_tx::work::{SECP256K1_SIG_WORK, WEBAUTHN_SIG_WORK};
    // The arithmetic.
    assert_eq!((WEBAUTHN_SIG_WORK - SECP256K1_SIG_WORK, WALLET_POLICY_READ_MAX), (45_000, 48_240));
    assert_eq!(PASSKEY_POLICY_WALLET_WORK, 93_240);
    assert_eq!(ROW11_MIN_TX_WORK_BASE, ROW7_MIN_TX_WORK_BASE + 93_240);
    assert_eq!(ROW11_MIN_TX_WORK_BASE, 5_883_404);
    assert_eq!(ROW7_MIN_TX_WORK_BASE + ROW7_MIN_TX_WORK_PER_STATE_RU * 50, 5_865_614, "row 7's worst at s = 50");
    assert_eq!(ROW11_MIN_TX_WORK_BASE + ROW7_MIN_TX_WORK_PER_STATE_RU * 50, 5_958_854, "with the passkey wallet");
    assert_eq!(ROW11_MIN_MAX_TX_WORK, 5_960_000);
    let at = |s: u32, w: u64| {
        let mut r = Rules::v1(NET);
        r.state_ru_per_byte = s;
        r.max_tx_work = w;
        r
    };
    assert_eq!(at(50, 0).row11_min_max_tx_work(), 5_960_000, "the flat floor binds at s = 50");
    assert_eq!(at(51, 0).row11_min_max_tx_work(), 5_960_363, "the formula from s = 51");
    // At least [7]'s floor at every s, so the floor that replaces it from
    // row 11 refuses every rule set [7]'s refused: one maxTxWork fault.
    for s in [0, 1, 50, 51, 52, 100, 1_000, 65_535] {
        let r = at(s, 0);
        assert!(r.row11_min_max_tx_work() >= r.row7_min_max_tx_work(), "s = {s}");
        let w = r.row7_min_max_tx_work() - 1;
        assert!(at(s, w).row11_max_tx_work_rule(true).is_some(), "s = {s}");
    }
    // The edges, for a rule set that holds a key of row 11.
    let why = "maxTxWork at least 5,960,000 and 5,883,404 + 1,509 x stateRuPerByte from rule version 11, so a passkey wallet with a policy fits 5.4's worst transactions";
    assert_eq!(at(50, 5_959_999).row11_max_tx_work_rule(true), Some(why));
    assert_eq!(at(50, 5_960_000).row11_max_tx_work_rule(true), None);
    assert_eq!(at(51, 5_960_362).row11_max_tx_work_rule(true), Some(why));
    assert_eq!(at(51, 5_960_363).row11_max_tx_work_rule(true), None);
    // One that holds none has no such floor.
    assert_eq!(at(50, 5_959_999).row11_max_tx_work_rule(false), None);
    // No row up to 10 registers a key of row 11, and none is an [L] key,
    // which rule set L holds at every rule version.
    for v in 1..=10 {
        let reg = params::registered_keys(v);
        assert!(params::KEYS_ROW11.iter().all(|k| !reg.contains(k)), "rule version {v}");
    }
    let l = params::registered_keys_l(1);
    assert!(params::KEYS_ROW11.iter().all(|k| !l.contains(k)), "rule set L");
    // So a rule set of row 7, 9 or 10 at the old floors keeps no fault.
    for r in [Rules::row7_preview(NET), Rules::ptdh_preview(NET)] {
        assert!(r.faults().iter().all(|f| f != why), "{:?}", r.faults());
    }
}

/// 3.2 [11]'s cap on stateRuPerByte (`Rules::row11_state_ru_rule`): at
/// most 51 where the rule set holds a key of row 11, nothing where it holds
/// none. Up to the cap, the worst transactions that grow faster than the
/// floor's 1,509 x s fit it (PTDH_GRANT's, `work::ptdh`'s
/// the_owner_case_fits_rule_version_11_up_to_its_cap).
#[test]
fn rule_version_11s_state_ru_per_byte_cap() {
    use chain_tx::rules::{PASSKEY_POLICY_WALLET_WORK, ROW11_MAX_STATE_RU_PER_BYTE};
    assert_eq!(ROW11_MAX_STATE_RU_PER_BYTE, 51);
    let why = "stateRuPerByte at most 51 from rule version 11, so the maxTxWork floor holds 5.4's worst transactions";
    let at = |s: u32| {
        let mut r = Rules::v1(NET);
        r.state_ru_per_byte = s;
        r
    };
    assert_eq!(at(51).row11_state_ru_rule(true), None);
    assert_eq!(at(52).row11_state_ru_rule(true), Some(why));
    assert_eq!(at(1_000).row11_state_ru_rule(true), Some(why));
    assert_eq!(at(52).row11_state_ru_rule(false), None);
    // At the cap the floor is the formula's.
    assert_eq!(at(51).row11_min_max_tx_work(), 5_960_363);
    // PROPOSAL_APPROVE at 48 approvals from a submitter with a policy, the
    // vectors' 5,723,328 at s = 50 with 48 x 440 + 236 = 21,356 state bytes:
    // signed by a passkey wallet with its own policy, 5,816,568 at s = 50,
    // 5,837,924 at the cap, and over the floor only from s = 58.
    let approve = |s: u64| 5_723_328 - 50 * 21_356 + PASSKEY_POLICY_WALLET_WORK + s * 21_356;
    assert_eq!((48 * 440 + 236, approve(50), approve(51)), (21_356, 5_816_568, 5_837_924));
    assert!(approve(51) <= at(51).row11_min_max_tx_work());
    assert!(approve(57) <= at(57).row11_min_max_tx_work() && approve(58) > at(58).row11_min_max_tx_work());
    // The 16-signer identity POLICY_SET with passkeys, 5,271,116 + 4,356 x
    // s (5,488,916 at s = 50): over the floor only from s = 216.
    let policy_set = |s: u64| 5_271_116 + 4_356 * s;
    assert_eq!(policy_set(50), 5_488_916);
    assert!(policy_set(215) <= at(215).row11_min_max_tx_work() && policy_set(216) > at(216).row11_min_max_tx_work());
    // s = 52 under row 10's keys (the pTDH row over rows 7 and 8): no new
    // fault, and [7]'s floor at 52 is max(5,870,000, 5,868,632).
    let mut r = Rules::ptdh_preview(NET);
    r.state_ru_per_byte = 52;
    r.max_tx_work = 5_870_000;
    assert_eq!(r.row7_min_max_tx_work(), 5_870_000);
    let floor11 = "maxTxWork at least 5,960,000";
    assert!(r.faults().iter().all(|f| f != why && !f.starts_with(floor11)), "{:?}", r.faults());
}

/// Row `v`'s rule set as the composed table builds it: entry 0, then each
/// row's entry (`rule_entry`) a day apart, read at row `v`'s first slot.
fn rules_at_row(v: u32) -> Rules {
    let mut es = vec![Entry::new(1, Rules::v1(NET).params(), 0, N0 * DAY_MS)];
    for w in 2..=v {
        let day = u32::try_from(N0).unwrap() + w - 1;
        let e = rule_entry(&Schedule::new(es.clone(), NET), w, Some(day)).unwrap();
        es.push(e);
    }
    let at = es.last().unwrap().activation_slot;
    Schedule::new(es, NET).rules_at(at).unwrap().clone()
}

/// Row 11's keys gate rule version 11's rules (3.2 [11]):
/// (a) KEYS_ROW11 is row 11's own first keys;
/// (b) no row up to 10 holds one, and neither does rule set L;
/// (c) row 11, every row after it and the switch (the last row's keys)
///     hold one;
/// (d) the composed row 11 refuses 5,959,999 and takes 5,960,000 at
///     stateRuPerByte 50, and orders [11]'s two faults as the reference
///     does. [7]'s floor gives way to [11]'s; the pTDH row's stays.
#[test]
fn row_11s_keys_gate_rule_version_11s_rules() {
    const FLOOR7: &str = "maxTxWork at least 5,870,000 and 5,790,164 + 1,509 x stateRuPerByte with the [7] keys, so 5.4's worst transactions fit";
    const FLOOR11: &str = "maxTxWork at least 5,960,000 and 5,883,404 + 1,509 x stateRuPerByte from rule version 11, so a passkey wallet with a policy fits 5.4's worst transactions";
    const CAP11: &str =
        "stateRuPerByte at most 51 from rule version 11, so the maxTxWork floor holds 5.4's worst transactions";
    const PTDH_FLOOR: &str =
        "maxTxWork at least 5,870,000 with the pTDH row and the [7] keys, so the worst VOTE_SET fits (P65 11)";
    assert!(FIRST_CHAIN.len() >= 11, "row 11 is composed");
    let held = |keys: &[u16]| params::KEYS_ROW11.iter().any(|k| keys.contains(k));
    // (a) Row 11's own first keys, not one family's: each is new at 11.
    let before = params::registered_keys(10);
    let first: Vec<u16> = params::registered_keys(11).iter().copied().filter(|k| !before.contains(k)).collect();
    assert!(params::KEYS_ROW11.iter().all(|k| first.contains(k)), "{first:04X?}");
    // (b) None up to row 10, nor rule set L at any rule version.
    for v in 1..=10 {
        assert!(!held(params::registered_keys(v)), "rule version {v}");
    }
    for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION {
        assert!(!held(params::registered_keys_l(v)), "rule set L at {v}");
    }
    // (c) Row 11, every row after it, and the switch, the last row's keys.
    for v in 11..=FIRST_CHAIN_SWITCH_RULE_VERSION {
        assert!(held(params::registered_keys(v)), "rule version {v}");
    }
    // (d) The composed row 11. Row 11 is over the pTDH row, so it also
    // holds 0x0680 and the [7] keys, and the pTDH floor applies.
    assert!(params::registered_keys(11).contains(&0x0680));
    let ours = |r: &Rules| -> Vec<String> { r.faults().into_iter().filter(|f| f == FLOOR11 || f == CAP11).collect() };
    let mut r = rules_at_row(11);
    r.state_ru_per_byte = 50;
    r.max_tx_work = 5_959_999;
    assert_eq!(ours(&r), [FLOOR11]);
    r.max_tx_work = 5_960_000;
    assert_eq!(ours(&r), Vec::<String>::new());
    // Below 5,870,000, [7]'s floor stays silent and [11]'s fires. The pTDH
    // row's floor is a rule of its own and still fires, after it.
    r.max_tx_work = 5_869_999;
    let all = r.faults();
    assert_eq!(ours(&r), [FLOOR11]);
    assert!(!all.iter().any(|f| f == FLOOR7), "{all:?}");
    assert!(all.iter().any(|f| f == PTDH_FLOOR), "{all:?}");
    let at = |m: &str| all.iter().position(|f| f == m).unwrap();
    assert!(at(FLOOR11) < at(PTDH_FLOOR), "{all:?}");
    // stateRuPerByte: the floor's own value at 51 and 52, and the order.
    r.state_ru_per_byte = 51;
    r.max_tx_work = 5_960_363;
    assert_eq!(ours(&r), Vec::<String>::new());
    r.state_ru_per_byte = 52;
    r.max_tx_work = 5_961_872;
    assert_eq!(ours(&r), [CAP11]);
    r.max_tx_work = 5_961_871;
    assert_eq!(ours(&r), [FLOOR11, CAP11]);
}

/// Row 17 opens submission edits (P61 "Submission edits: rule version
/// 17"): a bound wallet's SUBMISSION_EDIT, signed at each rule version, is
/// refused at step 1 with 0x0107, detail 0, before its body, by the
/// composed rule set of every row from 1 to 16, and admitted by row 17's.
/// No rule set before row 17's runs it; row 17's does, and the switch
/// keeps it. A row 17 without `submission_edit::open`, or an earlier row
/// with it, fails here.
#[test]
fn row_17_opens_submission_edits() {
    let w = wallet();
    let edit = Op::SubmissionEdit(chain_tx::wave_ops::SubmissionEdit {
        entry_id: [0x5e; 32],
        expected_version: 1,
        manifest_hash: [0x4d; 32],
        content_cid: [&[0x01, 0x55, 0x12, 0x20][..], &[0x4c; 32]].concat(),
    });
    let bytes = |rv: u32| {
        let header = TxHeader {
            rule_version: rv,
            principal: [0x51; 32],
            key_type: 1,
            key_id: w.key_id(),
            not_before: N0 * DAY_MS,
            expires_at: N0 * DAY_MS + 3_600_000,
            fee_mode: 3,
            max_fee: 10u128.pow(18),
            max_work: 1_000_000,
            ..TxHeader::default()
        };
        let mut tx = SignedTx {
            network_id: NET,
            header,
            op_type: edit.code(),
            op_version: 1,
            body: edit.to_value(),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures = vec![w.entry(&id)];
        tx.encode().unwrap()
    };
    let at = |v: u32| {
        let es = through_row(v);
        let last = es.len() - 1;
        Schedule::new(es, NET).rules(last).unwrap().clone()
    };
    for v in 1..chain_tx::submission_edit::RULE_VERSION {
        let r = at(v);
        assert_eq!(r.version, v);
        assert!(!r.submission_edit(), "rule version {v} runs no edit");
        let e = admit(&bytes(v), &r).map(|_| ()).unwrap_err();
        assert_eq!((e.code, e.detail), (codes::UNKNOWN_VERSION, 0), "rule version {v}: step 1");
    }
    let r17 = at(17);
    assert_eq!(r17.version, 17);
    assert!(r17.submission_edit(), "row 17 runs it");
    assert!(chain_tx::submission_edit::faults(&r17).is_empty(), "over rule version 7's decisions");
    let a = admit(&bytes(17), &r17).unwrap_or_else(|e| panic!("row 17 refuses an edit: {e:?}"));
    assert_eq!(a.op, edit, "admitted as signed");
    let switch = versions::definition(FIRST_CHAIN_SWITCH_RULE_VERSION).unwrap();
    assert!(switch.runs(code::SUBMISSION_EDIT, 1), "the switch keeps row 17's");
}

/// Row 18 opens its families on the composed schedule ("Champion key
/// creation on the chain: rule version 18 (placeholder)", the draft rules
/// line 29506: rule version 18 opens the listed
/// contracts, the outbox, the bridge, decision export, delivery jobs,
/// messaging devices, private groups and 6529 Approvals v2 on Ethereum,
/// among others; and line 14475, the strict Escrow read). Each family's own
/// gate is off in the rule set that rows 1 to 17 compose and on in row
/// 18's, and step 1's test (`accepts_op`, then `approvals::runs`) takes
/// each operation the row opens from 18 and none before. Row 18 keeps
/// champion key creation shut, its section's 18 a placeholder
/// (line 29492), and APPROVAL_PROVE refused at step 1 while
/// `approvalsContract` is zero (line 30636). The switch keeps
/// it all. A row 18 without one family's `open`, or an earlier row with
/// it, fails here.
#[test]
fn row_18_opens_its_families_and_keeps_champion_keys_shut() {
    use chain_tx::{approvals, batch, bridge, champion_keys, content, curation, decisions_export, delivery};
    use chain_tx::{mls_devices, private_groups};
    let at = |v: u32| {
        let es = through_row(v);
        let last = es.len() - 1;
        Schedule::new(es, NET).rules(last).unwrap().clone()
    };
    let gates = |r: &Rules| -> Vec<(&'static str, bool)> {
        vec![
            ("the content changes", r.content()),
            ("the listed contracts", r.eth_lines()),
            ("the outbox", r.registered().contains(&params::OUTBOX_VALUE_REGISTER)),
            ("the bridge", r.bridge()),
            ("decision export", r.decision_export()),
            ("the strict Escrow read", r.escrow_read_strict),
            ("delivery jobs", r.delivery()),
            ("batch payments", r.runs(code::BATCH_TRANSFER, 1)),
            ("messaging devices", r.devices()),
            ("6529 Approvals v2", r.eth_approvals()),
            ("curation", r.curation()),
            ("private groups", r.private_groups()),
        ]
    };
    let opened: Vec<u16> = content::OPS
        .iter()
        .chain(&bridge::OPS)
        .chain(&decisions_export::OPS)
        .chain(&delivery::OPS)
        .chain(&[code::BATCH_TRANSFER])
        .chain(&mls_devices::OPS)
        .chain(&curation::OPS)
        .chain(&private_groups::OPS)
        .copied()
        .collect();
    assert_eq!(opened.len(), 25);
    assert_eq!(
        [
            content::OPENING_RULE_VERSION,
            batch::OPENING_RULE_VERSION,
            curation::RULE_VERSION,
            private_groups::RULE_VERSION
        ],
        [18; 4]
    );
    let step1 = |r: &Rules, c: u16| r.accepts_op(c, 1) && approvals::runs(r, c, 1);
    for v in 1..18 {
        let r = at(v);
        assert_eq!(r.version, v);
        for (family, on) in gates(&r) {
            assert!(!on, "rule version {v}: {family}");
        }
        for c in opened.iter().chain(&[code::APPROVAL_PROVE]).chain(&champion_keys::OPS) {
            assert!(!r.runs(*c, 1) && !step1(&r, *c), "rule version {v}: 0x{c:04X}");
        }
        assert!(!r.champion_keys(), "rule version {v}");
    }
    let r18 = at(18);
    assert_eq!(r18.version, 18);
    for (family, on) in gates(&r18) {
        assert!(on, "row 18: {family}");
    }
    for c in &opened {
        assert!(step1(&r18, *c), "row 18 takes 0x{c:04X} at step 1");
    }
    assert_eq!(r18.delivery_open, 1, "the entry's deliveryOpen: the export and the fund start");
    assert!(r18.runs(code::APPROVAL_PROVE, 1) && !step1(&r18, code::APPROVAL_PROVE), "approvalsContract is zero");
    assert!(!approvals::prove_open(&r18) && !approvals::contract_wallets(&r18));
    assert!(!r18.champion_keys(), "row 18 keeps champion key creation shut");
    for c in &champion_keys::OPS {
        assert!(!r18.runs(*c, 1) && !step1(&r18, *c), "row 18: 0x{c:04X}");
    }
    assert_eq!(r18.faults(), Vec::<String>::new());
    let switch = versions::definition(FIRST_CHAIN_SWITCH_RULE_VERSION).unwrap();
    for c in opened.iter().chain(&[code::APPROVAL_PROVE]) {
        assert!(switch.runs(*c, 1), "the switch keeps 0x{c:04X}");
    }
    assert!(switch.escrow_read_strict && switch.eth_approvals && switch.champion_keys && switch.wallet_delegates);
    assert_eq!(champion_keys::OPS, [0x1136, 0x1137]);
    for r in rehearsal_rows() {
        let d = Definition::of(r);
        assert!(d.escrow_read_strict && d.eth_approvals && d.champion_keys);
        for &c in opened.iter().chain(&[code::APPROVAL_PROVE]) {
            assert!(d.runs(c, 1), "rehearsal keeps 0x{c:04X}");
        }
        for c in champion_keys::OPS {
            assert!(switch.runs(c, 1));
            assert!(r.accepts_op(c, 1));
        }
    }
}
