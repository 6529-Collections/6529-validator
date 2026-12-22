//! Every part of the chain spec's vectors (`vectors/spec/chain-spec-vectors.json`,
//! the release) that some test reads, section by section, and the tags the
//! code names. A part no test reads fails here by name, unless a pending
//! list names it with the item that will read it: the lists are the to-do,
//! and a part leaves one only for the read list, once a test reads it.
//! Section 7's own check is chain-econ's spec_settle_logs
//! `every_part_is_read`; sections 1, 2 and 4 are read where their tests
//! name them.
//!
//! Each read part names one test file that reads it, relative to
//! `crates/`, and that file's code, its comments taken out, must still
//! index it (`["part"]`) and its section. A part name that is also a key
//! anywhere else in the vectors (`shared`, derived from them) needs both on
//! one line, `["section"]["part"]`, or the section's own helper,
//! `section_n()["part"]`. A tag the code names gives a source file whose
//! code still names it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::OnceLock;

use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn crate_file(rel: &str) -> String {
    let p: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", rel].iter().collect();
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Rust source with its comments taken out: `//` to the line's end and
/// `/* */`, nested, each outside a string or char literal. Strings, raw
/// strings (`r"..."`, `r#"..."#`, and `br` for bytes) and char literals
/// stay as written, and each line keeps its place, so a comment never
/// counts as code that reads a part.
fn code_of(text: &str) -> String {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            '/' if c.get(i + 1) == Some(&'/') => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            '/' if c.get(i + 1) == Some(&'*') => {
                let mut depth = 0;
                while i < c.len() {
                    if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                        depth += 1;
                        i += 2;
                    } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                        depth -= 1;
                        i += 2;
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
            }
            'r' if (c.get(i + 1) == Some(&'"') || c.get(i + 1) == Some(&'#')) && raw_start(&c, i) => {
                // A raw string: r"..." or r#"..."#, or br"..." or br#"..."#
                // (its b already copied), its body copied whole.
                let mut j = i + 1;
                let mut hashes = 0;
                while c.get(j) == Some(&'#') {
                    hashes += 1;
                    j += 1;
                }
                if c.get(j) != Some(&'"') {
                    out.push(c[i]);
                    i += 1;
                    continue;
                }
                let close: Vec<char> = std::iter::once('"').chain(std::iter::repeat_n('#', hashes)).collect();
                let mut k = j + 1;
                while k < c.len() && c[k..].iter().take(close.len()).ne(close.iter()) {
                    k += 1;
                }
                let end = (k + close.len()).min(c.len());
                out.extend(&c[i..end]);
                i = end;
            }
            '"' => {
                let start = i;
                i += 1;
                while i < c.len() && c[i] != '"' {
                    i += if c[i] == '\\' { 2 } else { 1 };
                }
                let end = (i + 1).min(c.len());
                out.extend(&c[start..end]);
                i = end;
            }
            '\'' => {
                // A char literal ('x', '\n', '"'), copied; else a lifetime.
                let len = if c.get(i + 1) == Some(&'\\') {
                    c[i + 2..].iter().position(|&x| x == '\'').map(|p| p + 3)
                } else if c.get(i + 2) == Some(&'\'') {
                    Some(3)
                } else {
                    None
                };
                let end = (i + len.unwrap_or(1)).min(c.len());
                out.extend(&c[i..end]);
                i = end;
            }
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    out
}

/// Whether the `r` at `i` opens a raw string's prefix: no identifier
/// character before it, or a `b` that has none before it.
fn raw_start(c: &[char], i: usize) -> bool {
    let ident = |x: char| x.is_alphanumeric() || x == '_';
    match i {
        0 => true,
        _ if c[i - 1] == 'b' => i == 1 || !ident(c[i - 2]),
        _ => !ident(c[i - 1]),
    }
}

/// The section part names that are also a key anywhere else in the
/// vectors, in another section or inside any part, its own included: a
/// test indexing one must name its section on the same line. Derived from
/// the vectors, so a name a new vector repeats joins it.
fn shared() -> &'static BTreeSet<String> {
    static SHARED: OnceLock<BTreeSet<String>> = OnceLock::new();
    SHARED.get_or_init(|| {
        fn count(v: &Value, n: &mut BTreeMap<String, usize>) {
            match v {
                Value::Object(m) => m.iter().for_each(|(k, x)| {
                    *n.entry(k.clone()).or_default() += 1;
                    count(x, n);
                }),
                Value::Array(a) => a.iter().for_each(|x| count(x, n)),
                _ => {}
            }
        }
        let v = vectors();
        let mut n = BTreeMap::new();
        count(&v, &mut n);
        let sections = v.as_object().unwrap().iter().filter(|(k, _)| k.parse::<u8>().is_ok());
        sections.filter_map(|(_, s)| s.as_object()).flat_map(|s| s.keys()).filter(|k| n[*k] > 1).cloned().collect()
    })
}

/// Whether `code` reads `section`'s `part`: the part indexed and the
/// section too, and for a shared name the two together on one line, or
/// the section's helper with the part.
fn reads(code: &str, section: &str, part: &str) -> bool {
    let (p, s) = (format!("[\"{part}\"]"), format!("[\"{section}\"]"));
    if !shared().contains(part) {
        return code.contains(&p) && code.contains(&s);
    }
    let helper = format!("section_{section}()[\"{part}\"]");
    code.lines().any(|l| l.contains(&format!("{s}{p}")) || l.contains(&helper))
}

/// One section's parts: every part read or pending, none both, none
/// listed that the vectors lack, each read part still indexed where it is
/// named.
fn parts(section: &str, read: &[(&str, &str)], pending: &[(&str, &str)]) {
    let v = vectors();
    let names: BTreeSet<&str> = v[section].as_object().unwrap().keys().map(|k| k.as_str()).collect();
    let read_names: BTreeSet<&str> = read.iter().map(|(p, _)| *p).collect();
    let pending_names: BTreeSet<&str> = pending.iter().map(|(p, _)| *p).collect();
    assert_eq!(read_names.len(), read.len(), "section {section}: a part read twice");
    assert_eq!(pending_names.len(), pending.len(), "section {section}: a part pending twice");
    let both: Vec<&&str> = read_names.intersection(&pending_names).collect();
    assert!(both.is_empty(), "section {section}: read and pending: {both:?}");
    let listed: BTreeSet<&str> = read_names.union(&pending_names).copied().collect();
    let unread: Vec<&&str> = names.difference(&listed).collect();
    assert!(unread.is_empty(), "section {section}: read by no test and in no pending list: {unread:?}");
    let gone: Vec<&&str> = listed.difference(&names).collect();
    assert!(gone.is_empty(), "section {section}: listed, not in the vectors: {gone:?}");
    for (part, file) in read {
        assert!(reads(&code_of(&crate_file(file)), section, part), "{file} no longer reads {section}.{part}");
    }
}

/// Section 3's parts some test reads: (part, the file).
const READ_3: &[(&str, &str)] = &[
    ("keys", "chain-tx/tests/spec_rules_work.rs"),
    ("ruleSetV1", "chain-econ/tests/fee_market.rs"),
    ("laterKeys", "chain-tx/tests/spec_rules_work.rs"),
    ("entry0", "chain-econ/tests/fee_market.rs"),
    ("ruleScheduleRoot", "chain-tx/tests/spec_schedule.rs"),
    ("threeEntries", "chain-tx/tests/spec_rules_work.rs"),
    ("leastSystemWorkBps", "chain-tx/tests/spec_system_budget.rs"),
    ("systemCommit", "chain-tx/tests/spec_system_budget.rs"),
    ("sweepFirst", "chain-tx/tests/spec_system_budget.rs"),
    ("settleLag", "chain-tx/tests/spec_system_budget.rs"),
    ("invalidSchedules", "chain-exec/tests/spec_switch.rs"),
    ("seatsEdge", "chain-tx/tests/spec_schedule.rs"),
    ("validatorKeysEdge", "chain-tx/tests/spec_schedule.rs"),
    ("rv11WalletFits", "chain-tx/tests/spec_schedule.rs"),
    ("entryFloors", "chain-tx/tests/spec_schedule.rs"),
    ("releaseList", "chain-tx/tests/spec_schedule.rs"),
    ("switchEntry", "chain-exec/tests/spec_switch.rs"),
    ("switchAdmission", "chain-exec/tests/spec_switch.rs"),
    ("switchStep9", "chain-econ/tests/spec_switch.rs"),
    ("currencySwitchLog", "chain-econ/tests/spec_award_logs.rs"),
    ("switchDayBoundary", "chain-exec/tests/spec_awards.rs"),
    ("deletionSize", "chain-econ/tests/spec_switch.rs"),
    ("switchNoCounters", "chain-econ/tests/spec_switch.rs"),
    ("deletionWalk", "chain-econ/tests/spec_switch.rs"),
    ("switchAuthorizations", "chain-tx/tests/spec_switch.rs"),
    ("v1Switch", "chain-econ/tests/spec_switch.rs"),
    ("keysV3", "chain-tx/tests/spec_rules_work.rs"),
    ("keysV5", "chain-tx/tests/spec_rules_work.rs"),
    ("ruleV5Entry", "chain-tx/tests/spec_rules_work.rs"),
    ("registered", "chain-tx/tests/spec_rules_work.rs"),
    ("ruleV3Entry", "chain-tx/tests/spec_system_budget.rs"),
    ("keysV4", "chain-tx/tests/spec_rules_work.rs"),
    ("ruleV4Entry", "chain-tx/tests/schedule_cut.rs"),
    ("ruleV5Floors", "chain-tx/tests/spec_schedule.rs"),
];

/// Section 3's parts no test reads yet: (part, who will).
const PENDING_3: &[(&str, &str)] = &[];

/// Section 5's parts some test reads: (part, the file).
const READ_5: &[(&str, &str)] = &[
    ("tdhDailyApply", "chain-tx/tests/list_acc.rs"),
    ("opWork", "chain-exec/tests/spec_section5.rs"),
    ("opWorkExtra", "chain-exec/tests/spec_section5.rs"),
    ("sigWork", "chain-exec/tests/spec_section5.rs"),
    ("policyRead", "chain-econ/tests/fee_market.rs"),
    ("claimAdmission", "chain-exec/tests/spec_money.rs"),
    ("reductions", "chain-exec/tests/spec_section5.rs"),
    ("ratingScan", "chain-exec/tests/spec_section5.rs"),
    ("ratingScanWithLeaves", "chain-exec/tests/spec_section5.rs"),
    ("ratingScanWallets", "chain-exec/tests/spec_section5.rs"),
    ("ratingScanSkipsDays", "chain-exec/tests/spec_section5.rs"),
    ("cap", "chain-exec/tests/spec_section5.rs"),
    ("splitRule", "chain-exec/tests/spec_split.rs"),
    ("largeCluster", "chain-exec/tests/spec_split.rs"),
    ("step9Order", "chain-econ/tests/fee_market.rs"),
    ("adoption", "chain-exec/tests/spec_handlers.rs"),
    ("tdhApplyRules", "chain-exec/tests/spec_section5.rs"),
    ("admissionWork", "chain-tx/tests/spec_rules_work.rs"),
    ("worstFits", "chain-tx/tests/spec_rules_work.rs"),
    ("keepLeaveAdmission", "chain-exec/tests/spec_section5.rs"),
    ("handlers", "chain-exec/tests/spec_handlers.rs"),
    ("handlerCodes", "chain-exec/tests/spec_handlers.rs"),
    ("revokeStateless", "chain-tx/tests/chain_spec_vectors.rs"),
    ("grantStateless", "chain-tx/tests/chain_spec_vectors.rs"),
    ("v1Log", "chain-exec/tests/spec_switch.rs"),
    ("chainIds", "chain-exec/tests/spec_section5.rs"),
    ("midDayGenesis", "chain-exec/tests/spec_section5.rs"),
    ("v1LogMore", "chain-exec/tests/v1_log.rs"),
];

/// Section 5's parts no test reads yet: (part, who will).
const PENDING_5: &[(&str, &str)] = &[(
    "tdhDayLists",
    "chain-node lane (routed by the coordinator): 5.7's day lists, no test of chain-exec's tdh reads them",
)];

/// Section 6's parts some test reads: (part, the file).
const READ_6: &[(&str, &str)] = &[
    ("feePool", "chain-exec/tests/spec_fees.rs"),
    ("proposerBucket", "chain-exec/tests/spec_fees.rs"),
    ("feeCap", "chain-econ/tests/spec_fees.rs"),
    ("feeResources", "chain-econ/tests/spec_fees.rs"),
    ("baseFeeSteps", "chain-econ/tests/replay.rs"),
    ("ruleChanges", "chain-exec/tests/spec_fees.rs"),
    ("ruleChangeSchedule", "chain-econ/tests/spec_fees.rs"),
    ("field13", "chain-exec/tests/spec_fees.rs"),
    ("charges", "chain-econ/tests/fee_market.rs"),
    ("feeLog", "chain-econ/tests/fee_market.rs"),
    ("mixedBlock", "chain-exec/tests/spec_fees.rs"),
    ("coverageOrder", "chain-exec/tests/spec_fees.rs"),
    ("keepLeaveDue", "chain-econ/tests/fee_market.rs"),
    ("commonFees", "chain-tx/tests/spec_rules_work.rs"),
    ("mempoolWindow", "chain-tx/tests/chain_spec_vectors.rs"),
    ("versions", "chain-tx/tests/chain_spec_vectors.rs"),
    ("fivePlusOne", "chain-tx/tests/chain_spec_vectors.rs"),
];

/// Section 6's parts no test reads yet: (part, who will).
const PENDING_6: &[(&str, &str)] = &[];

/// Section 8's parts some test reads: (part, the file).
const READ_8: &[(&str, &str)] = &[
    ("grantJoin", "chain-tx/tests/rule_version_2.rs"),
    ("codes", "chain-tx/tests/spec_consensus.rs"),
    ("logRules", "chain-exec/tests/spec_consensus.rs"),
    ("genesis", "chain-exec/tests/spec_consensus.rs"),
    ("genesisGrantRoster", "chain-exec/tests/genesis_grants.rs"),
    ("valueSizes", "chain-state/tests/spec_section4.rs"),
    ("privateFork", "chain-exec/tests/spec_worlds.rs"),
    ("probation", "chain-exec/tests/spec_worlds.rs"),
    ("firstDay", "chain-exec/tests/spec_consensus.rs"),
    ("anchorActivity", "chain-exec/tests/spec_consensus.rs"),
    ("boundaries", "chain-exec/tests/spec_consensus.rs"),
    ("authorization", "chain-exec/tests/spec_consensus.rs"),
    ("keyMove", "chain-tx/tests/spec_consensus.rs"),
    ("mergeEnds", "chain-exec/tests/spec_consensus.rs"),
    ("roster", "chain-exec/tests/spec_worlds.rs"),
    ("seats", "chain-exec/tests/spec_worlds.rs"),
    ("weightZero", "chain-exec/tests/spec_worlds.rs"),
    ("admission", "chain-exec/tests/spec_worlds.rs"),
    ("fixWork", "chain-exec/tests/spec_gap.rs"),
    ("gapRecovery", "chain-exec/tests/spec_gap.rs"),
    ("gapShortcut", "chain-exec/tests/spec_gap.rs"),
    ("fixEntries", "chain-exec/tests/spec_entries.rs"),
    ("gapAdvanceIncremental", "chain-exec/tests/spec_gap.rs"),
    ("keptRoster", "chain-exec/tests/spec_consensus.rs"),
    ("lapseSweep", "chain-exec/tests/m4_lapse.rs"),
    ("placedCheck", "chain-exec/tests/spec_worlds.rs"),
    ("renewalBlock", "chain-exec/tests/m4_lapse.rs"),
    ("keptNaming", "chain-exec/tests/spec_worlds.rs"),
    ("unbindingWeight", "chain-exec/tests/spec_worlds.rs"),
    ("mergeWeight", "chain-exec/tests/spec_worlds.rs"),
    ("scanClamp", "chain-exec/tests/spec_worlds.rs"),
    ("retention", "chain-exec/tests/spec_consensus.rs"),
    ("cap", "chain-exec/tests/spec_consensus.rs"),
    ("committees", "chain-exec/tests/spec_consensus.rs"),
    ("proposerCheck", "chain-exec/tests/spec_consensus.rs"),
    ("proposerLiveness", "chain-exec/tests/spec_proposer.rs"),
    ("proposerBackup", "chain-exec/tests/spec_proposer.rs"),
    ("votes", "chain-exec/tests/spec_consensus.rs"),
    ("ffgLog", "chain-exec/tests/spec_consensus.rs"),
    ("epochProcessing", "chain-exec/tests/spec_consensus.rs"),
    ("gapLog", "chain-exec/tests/spec_consensus.rs"),
    ("certificate", "chain-exec/tests/spec_consensus.rs"),
    ("source", "chain-exec/tests/spec_worlds.rs"),
    ("sharedBudget", "chain-exec/tests/spec_worlds.rs"),
    ("earlyEpochs", "chain-exec/tests/spec_worlds.rs"),
    ("closedDay", "chain-exec/tests/spec_worlds.rs"),
    ("faults", "chain-exec/tests/spec_consensus.rs"),
    ("faultWork", "chain-exec/tests/spec_staged.rs"),
    ("staged", "chain-exec/tests/spec_staged.rs"),
    ("spreadFault", "chain-exec/tests/spec_worlds.rs"),
    ("crossFork", "chain-exec/tests/spec_worlds.rs"),
    ("checkpointAge", "chain-tx/tests/spec_consensus.rs"),
    ("faultKeyMove", "chain-exec/tests/spec_worlds.rs"),
    ("keyDropLog", "chain-exec/tests/spec_worlds.rs"),
    ("tipAtBinding", "chain-exec/tests/spec_worlds.rs"),
    ("faultMerged", "chain-exec/tests/spec_worlds.rs"),
    ("exclusionMoves", "chain-econ/tests/spec_settle.rs"),
    ("faultLag", "chain-exec/tests/spec_worlds.rs"),
    ("safety", "chain-exec/tests/spec_worlds.rs"),
    ("stopFollowing", "chain-exec/tests/spec_consensus.rs"),
    ("surround", "chain-exec/tests/spec_worlds.rs"),
    ("unrealized", "chain-exec/tests/spec_consensus.rs"),
    ("targetState", "chain-exec/tests/spec_worlds.rs"),
    ("v1Weight", "chain-exec/tests/spec_weight.rs"),
    ("v1Prices", "chain-econ/tests/spec_settle.rs"),
    ("v1BudgetDays", "chain-exec/tests/spec_prices.rs"),
];

/// Section 8's parts no test reads yet: (part, who will).
const PENDING_8: &[(&str, &str)] = &[
    ("forkChoice", "chain-node lane (routed by the coordinator): 8.8's traces, the node's fork choice"),
    ("poolItems", "chain-node lane (routed by the coordinator): 6.5's pool items, the node's pool"),
];

/// The tags the code names: (tag, a source file naming it).
const TAGS_NAMED: &[(&str, &str)] = &[
    ("6529.BlockRoot.v1", "chain-state/src/proof.rs"),
    ("6529.BlockHeaderFields.v1", "chain-tx/src/block.rs"),
    ("6529.ChainProposal.v1", "chain-tx/src/block.rs"),
    ("6529.ChainRandao.v1", "chain-exec/src/consensus/randao.rs"),
    ("6529.ChainRandaoAnchor.v1", "chain-exec/src/consensus/randao.rs"),
    ("6529.ChainRandaoMix.v1", "chain-exec/src/consensus/randao.rs"),
    ("6529.TxLeaf.v1", "chain-tx/src/envelope.rs"),
    ("6529.TdhCycleAcc.v1", "chain-exec/src/daily.rs"),
    ("6529.RuleParams.v1", "chain-tx/src/params.rs"),
    ("6529.RuleSchedule.v2", "chain-tx/src/schedule.rs"),
    ("6529.RuleScheduleRoot.v2", "chain-tx/src/schedule.rs"),
    ("6529.Ed25519Batch.v1", "chain-tx/src/sig.rs"),
    ("6529.AuthGrant.v1", "chain-exec/src/consensus/auth.rs"),
    ("6529.State.v2", "chain-state/src/commitment.rs"),
    ("6529.TxHistoryLeaf.v2", "chain-exec/src/end.rs"),
    ("6529.TxHistory.v2", "chain-exec/src/end.rs"),
    ("6529.KeyId.v1", "chain-tx/src/ids.rs"),
    ("6529.ObjectId.v1", "chain-tx/src/ids.rs"),
    ("6529.DerivedId.v1", "chain-tx/src/ids.rs"),
    ("6529.Network.v1", "chain-tx/src/ids.rs"),
    ("6529.Genesis.v1", "chain-tx/src/ids.rs"),
    ("6529.HistoryPin.v1", "chain-tx/src/ids.rs"),
    ("6529.StatePath.v1", "chain-state/src/tree.rs"),
    ("6529.StateLeaf.v1", "chain-state/src/tree.rs"),
    ("6529.StateNode.v1", "chain-state/src/tree.rs"),
    ("6529.AppStateRoot.v1", "chain-state/src/tree.rs"),
    ("6529.RegistrationRoot.v1", "chain-state/src/tree.rs"),
    ("6529.ChainGenesisFile.v1", "chain-state/src/anchor.rs"),
    ("6529.ChainGenesisFiles.v1", "chain-state/src/anchor.rs"),
    ("6529.TdhChange.v1", "chain-exec/src/tdh.rs"),
    ("6529.TdhChanges.v1", "chain-exec/src/tdh.rs"),
    ("6529.PolicyHash.v1", "chain-tx/src/shared.rs"),
    ("6529.TdhPair.v1", "chain-exec/src/tdh.rs"),
    ("6529.TdhPairs.v1", "chain-exec/src/tdh.rs"),
    ("6529.TdhActor.v1", "chain-exec/src/tdh.rs"),
    ("6529.TdhActors.v1", "chain-exec/src/tdh.rs"),
    ("6529.KeyBucket.v1", "chain-exec/src/money.rs"),
    ("6529.SystemAccount.v1", "chain-exec/src/fees.rs"),
    ("6529.ChainVote.v1", "chain-tx/src/consensus.rs"),
    ("6529.ChainKeyPoP.v1", "chain-tx/src/consensus.rs"),
    ("6529.ChainRosterLeaf.v1", "chain-exec/src/consensus/roster.rs"),
    ("6529.ChainRosterRoot.v1", "chain-exec/src/consensus/roster.rs"),
    ("6529.EvidencePart.v1", "chain-tx/src/consensus.rs"),
    ("6529.EvidenceFetchChunk.v1", "chain-tx/src/consensus.rs"),
    ("6529.EvidenceFetchList.v1", "chain-tx/src/consensus.rs"),
    ("6529.ChainCommittees.v1", "chain-exec/src/consensus/committees.rs"),
    ("6529.ChainShuffle.v1", "chain-exec/src/consensus/committees.rs"),
    ("6529.ChainProposer.v1", "chain-exec/src/consensus/committees.rs"),
    ("6529.ChainRosterSlot.v1", "chain-exec/src/consensus/committees.rs"),
    ("6529.RegistryDomain.v1", "chain-tx/src/consensus.rs"),
    ("6529.ChainRejoin.v1", "chain-tx/src/consensus.rs"),
];

/// The tags no code of these crates names yet: (tag, why or who will).
const TAGS_PENDING: &[(&str, &str)] = &[
    (
        "6529.TxResult.v1",
        "chain-node lane (routed by the coordinator): 2.4's results root, not computed in these crates",
    ),
    (
        "6529.TxResults.v1",
        "chain-node lane (routed by the coordinator): 2.4's results root, not computed in these crates",
    ),
    ("6529.BodyItem.v1", "chain-node lane (routed by the coordinator): 2.4's body root, not computed in these crates"),
    (
        "6529.BodySection.v1",
        "chain-node lane (routed by the coordinator): 2.4's body root, not computed in these crates",
    ),
    ("6529.BodyRoot.v1", "chain-node lane (routed by the coordinator): 2.4's body root, not computed in these crates"),
    (
        "6529.BodySectionLeaf.v1",
        "chain-node lane (routed by the coordinator): 2.4's body root, not computed in these crates",
    ),
    (
        "6529.ChainActivation.v1",
        "chain-node lane (routed by the coordinator): 3.5's chainActivationId, not computed in these crates",
    ),
];

#[test]
fn section_3s_parts() {
    parts("3", READ_3, PENDING_3);
}

#[test]
fn section_5s_parts() {
    parts("5", READ_5, PENDING_5);
}

#[test]
fn section_6s_parts() {
    parts("6", READ_6, PENDING_6);
}

/// 8.grantJoin's entries one level down (`gate.ruleVersion1`), or an
/// entry whole (`join`) where it has none, that some test reads: (entry,
/// the file).
const GRANT_JOIN_READ: &[(&str, &str)] = &[
    ("gate.ruleVersion1", "chain-tx/tests/rule_version_2.rs"),
    ("gate.afterSwitch", "chain-tx/tests/rule_version_2.rs"),
    ("seatAfterSwitch.switchDay", "chain-tx/tests/rule_version_2.rs"),
    ("seatAfterSwitch.fixDay", "chain-tx/tests/rule_version_2.rs"),
    ("seatAfterSwitch.fixSlot", "chain-tx/tests/rule_version_2.rs"),
    ("seatAfterSwitch.ruleVersion", "chain-tx/tests/rule_version_2.rs"),
    ("sizes.kind1Bytes", "chain-exec/tests/spec_grant_join.rs"),
    ("sizes.fix", "chain-exec/tests/spec_grant_join.rs"),
    ("sizes.block", "chain-exec/tests/spec_grant_join.rs"),
    ("sizes.kind2Bytes", "chain-tx/tests/grant_join_items.rs"),
    ("sizes.kind3Bytes", "chain-tx/tests/grant_join_items.rs"),
    ("registryDomain.family", "chain-exec/tests/genesis_grants.rs"),
    ("registryDomain.registryDomain", "chain-exec/tests/genesis_grants.rs"),
    ("registryDomain.kind1", "chain-exec/tests/genesis_grants.rs"),
    ("join", "chain-exec/tests/grant_join.rs"),
    ("chainLeave", "chain-exec/tests/grant_join.rs"),
    ("chainBeforeV2", "chain-exec/tests/grant_join.rs"),
    ("revokeRotate", "chain-exec/tests/grant_join.rs"),
    ("voidGrants", "chain-exec/tests/grant_join.rs"),
    ("gate.ruleVersion2", "chain-exec/tests/grant_join.rs"),
    ("gate.kind1AfterSwitch", "chain-exec/tests/grant_join.rs"),
    ("registryDomain.kind2", "chain-exec/tests/grant_join.rs"),
    ("sizes.rows", "chain-exec/tests/spec_grant_join.rs"),
    ("sizes.rejoinWorkAtV1", "chain-exec/tests/spec_grant_join.rs"),
    ("lapse", "chain-exec/tests/grant_join.rs"),
    ("rejoinRefusals", "chain-exec/tests/grant_join.rs"),
    ("chainRejoin", "chain-exec/tests/grant_join.rs"),
    ("listFull", "chain-exec/tests/grant_join.rs"),
    ("excluded", "chain-exec/tests/grant_join.rs"),
    ("sizes.kind2KeysAt64", "chain-exec/tests/spec_grant_join.rs"),
    ("sizes.approved64", "chain-exec/tests/spec_grant_join.rs"),
    ("refBlock", "chain-exec/tests/grant_join.rs"),
    ("mutations", "chain-exec/tests/grant_join.rs"),
    ("seatRefs.activation", "chain-exec/tests/grant_join.rs"),
    ("seatRefs.refBlockNumber", "chain-exec/tests/grant_join.rs"),
    ("seatRefs.authVersion", "chain-exec/tests/grant_join.rs"),
    ("seatRefs.authorizedAt", "chain-exec/tests/grant_join.rs"),
    ("seatRefs.missingFile", "chain-exec/tests/grant_join.rs"),
    ("seatRefs.principalEntry", "chain-exec/tests/grant_join.rs"),
    ("seatRefs.anchorChanged", "chain-exec/tests/grant_join.rs"),
    // Both seatSourcesRead fields, seatRefs' own and anchorChanged's one
    // level below it: `entries` reaches two levels and
    // `["seatSourcesRead"]` is in the file for either, so each is held to
    // its own index chain (`GRANT_JOIN_DEEP`).
    ("seatRefs.seatSourcesRead", "chain-exec/tests/grant_join.rs"),
    ("seatRefs.seats", "chain-exec/tests/grant_join.rs"),
    ("seatRefs.rosterDay", "chain-exec/tests/grant_join.rs"),
    ("seatRefs.roster", "chain-exec/tests/grant_join.rs"),
    ("seatOrder", "chain-exec/tests/grant_join.rs"),
    ("seatAfterSwitch.refBlockNumber", "chain-exec/tests/grant_join.rs"),
    ("seatAfterSwitch.authorizedAt", "chain-exec/tests/grant_join.rs"),
    ("seatAfterSwitch.seats", "chain-exec/tests/grant_join.rs"),
    ("seatAfterSwitch.seatSourcesRead", "chain-exec/tests/grant_join.rs"),
    ("seatAfterSwitch.roster", "chain-exec/tests/grant_join.rs"),
    ("sizes.activation", "chain-exec/tests/spec_gap.rs"),
];

/// 8.grantJoin's entries no test reads yet, an entry whole or one level
/// down: (entry, who will).
const GRANT_JOIN_PENDING: &[(&str, &str)] = &[
    ("sizes.proofs", "item 9: 8.3's proof bound with kind 2"),
    ("sizes.stateWorst", "item 9: AUTH's state work with kind 2"),
];

/// 8.genesisGrantRoster's entries some test reads: (entry, the file).
const GENESIS_GRANT_ROSTER_READ: &[(&str, &str)] = &[
    ("file", "chain-exec/tests/spec_consensus.rs"),
    ("tdhDay", "chain-exec/tests/spec_consensus.rs"),
    ("accounts", "chain-exec/tests/spec_consensus.rs"),
    ("anchor", "chain-exec/tests/spec_consensus.rs"),
    ("refusals", "chain-exec/tests/spec_consensus.rs"),
    ("mutation", "chain-exec/tests/spec_consensus.rs"),
    ("p53KeysCrate", "keys/tests/chain_grant.rs"),
    ("authVersionZero", "chain-exec/tests/genesis_grants.rs"),
    ("tdhDayAtGenesis", "chain-exec/tests/genesis_grants.rs"),
    ("dailyGrantsInV1", "chain-exec/tests/genesis_grants.rs"),
    ("wrongDomain", "chain-exec/tests/genesis_grants.rs"),
    ("emptyRoster", "chain-exec/tests/genesis_grants.rs"),
    ("unboundRoster", "chain-exec/tests/genesis_grants.rs"),
];

/// 8.genesisGrantRoster's entries no test reads yet: (entry, who will).
const GENESIS_GRANT_ROSTER_PENDING: &[(&str, &str)] =
    &[("selection", "chain-node lane (routed by the coordinator): the release tooling's grant_N selection")];

/// A section 8 part read in part: its entries, one level down where an
/// entry has one (`gate.ruleVersion1`), each covered by exactly one listed
/// name, read or pending, the name an entry whole or one level down; none
/// listed that the part lacks; each read name's file indexes the part and
/// every key of the name in its code.
fn entries(part: &str, read: &[(&str, &str)], pending: &[(&str, &str)]) {
    let v = vectors();
    let g = v["8"][part].as_object().unwrap_or_else(|| panic!("8.{part}"));
    let mut leaves = BTreeSet::new();
    for (k, x) in g {
        match x.as_object() {
            Some(o) => leaves.extend(o.keys().map(|k2| format!("{k}.{k2}"))),
            None => {
                leaves.insert(k.clone());
            }
        }
    }
    let covers = |name: &str, leaf: &str| leaf == name || leaf.starts_with(&format!("{name}."));
    let names: Vec<&str> = read.iter().chain(pending).map(|(n, _)| *n).collect();
    for leaf in &leaves {
        let by: Vec<&&str> = names.iter().filter(|n| covers(n, leaf)).collect();
        assert_eq!(by.len(), 1, "{part}.{leaf}: listed by {by:?}, once in all");
    }
    for name in &names {
        assert!(leaves.iter().any(|l| covers(name, l)), "{part}.{name}: listed, not in the vectors");
    }
    for (name, file) in read {
        let code = code_of(&crate_file(file));
        assert!(reads(&code, "8", part), "{file} no longer reads 8.{part}");
        for key in name.split('.') {
            assert!(code.contains(&format!("[\"{key}\"]")), "{file} no longer reads {part}.{name}");
        }
    }
}

/// Reads `entries` cannot tell apart, each held to its own index chain:
/// (the entry's path under the part, the file). The file must index the
/// path's last two keys one after the other, `["a"]["b"]`.
const GRANT_JOIN_DEEP: &[(&str, &str)] = &[
    ("seatRefs.seatSourcesRead", "chain-exec/tests/grant_join.rs"),
    ("seatRefs.anchorChanged.seatSourcesRead", "chain-exec/tests/grant_join.rs"),
];

/// Each of `deep`'s paths is in the vectors under `part`, and its file
/// indexes the path's last two keys in a row (`deep_read`).
fn deep_reads(part: &str, deep: &[(&str, &str)]) {
    let v = vectors();
    for (path, file) in deep {
        let at = path.split('.').fold(&v["8"][part], |x, k| &x[k]);
        assert!(!at.is_null(), "{part}.{path}: listed, not in the vectors");
        assert!(deep_read(&code_of(&crate_file(file)), path), "{file} does not read {part}.{path} itself");
    }
}

/// Whether `code` indexes `path`'s last two keys one after the other.
fn deep_read(code: &str, path: &str) -> bool {
    let keys: Vec<&str> = path.split('.').collect();
    let chain: String = keys[keys.len().saturating_sub(2)..].iter().map(|k| format!("[\"{k}\"]")).collect();
    code.contains(&chain)
}

/// 8.grantJoin, read in part by rule version 2 itself (item 7).
#[test]
fn grant_join_s_entries() {
    entries("grantJoin", GRANT_JOIN_READ, GRANT_JOIN_PENDING);
    deep_reads("grantJoin", GRANT_JOIN_DEEP);
}

#[test]
fn a_deep_read_is_its_own() {
    // A file that reads one seatSourcesRead does not read the other: the
    // checker holds each path to its own chain.
    let both = r#"let a = g["seatRefs"]["seatSourcesRead"]; let b = g["anchorChanged"]["seatSourcesRead"];"#;
    let one = r#"let a = g["seatRefs"]["seatSourcesRead"]; let x = &g["anchorChanged"]; let b = x["seatSourcesRead"];"#;
    for (path, _) in GRANT_JOIN_DEEP {
        assert!(deep_read(both, path), "{path}");
    }
    assert!(deep_read(one, "seatRefs.seatSourcesRead") && !deep_read(one, "seatRefs.anchorChanged.seatSourcesRead"));
}

/// 8.genesisGrantRoster, read but for the release tooling's selection.
/// The node's own start check, which calls chain-exec's
/// `verify_genesis_grants`, is the chain-node lane's.
#[test]
fn genesis_grant_roster_s_entries() {
    entries("genesisGrantRoster", GENESIS_GRANT_ROSTER_READ, GENESIS_GRANT_ROSTER_PENDING);
}

#[test]
fn section_8s_parts() {
    parts("8", READ_8, PENDING_8);
    // 8.unrealized is read through chain-exec's copy of it,
    // `vectors/fork-choice/unrealized.json`: its cases must be the part.
    let copy: Value = serde_json::from_str(&crate_file("chain-exec/vectors/fork-choice/unrealized.json")).unwrap();
    assert_eq!(copy["unrealized"], vectors()["8"]["unrealized"], "chain-exec's unrealized.json is 8.unrealized");
}

/// Every tag's hash is `H(name)` (appendix B), each tag is named by code
/// or pending, and a named tag's source file still names it.
#[test]
fn the_tags() {
    let v = vectors();
    let tags = v["tags"].as_object().unwrap();
    for (name, hash) in tags {
        let want = chain_tx::hash::unhex32(hash.as_str().unwrap()).unwrap();
        assert_eq!(chain_tx::hash::tag(name), want, "{name}");
    }
    let names: BTreeSet<&str> = tags.keys().map(|k| k.as_str()).collect();
    let named: BTreeSet<&str> = TAGS_NAMED.iter().map(|(t, _)| *t).collect();
    let pending: BTreeSet<&str> = TAGS_PENDING.iter().map(|(t, _)| *t).collect();
    assert!(named.is_disjoint(&pending), "a tag both named and pending");
    let listed: BTreeSet<&str> = named.union(&pending).copied().collect();
    let unnamed: Vec<&&str> = names.difference(&listed).collect();
    assert!(unnamed.is_empty(), "named by no code and in no pending list: {unnamed:?}");
    let gone: Vec<&&str> = listed.difference(&names).collect();
    assert!(gone.is_empty(), "listed, not in the vectors: {gone:?}");
    for (tag, file) in TAGS_NAMED {
        assert!(code_of(&crate_file(file)).contains(&format!("\"{tag}\"")), "{file} no longer names {tag}");
    }
}

/// The reader itself: a part or tag named only in a comment is not read,
/// a shared name needs its section on its line, and strings stay code.
#[test]
fn comments_are_not_code() {
    let src = "let a = 1; // [\"grantJoin\"] [\"8\"]\n/* [\"forkChoice\"] /* [\"8\"] */ */ let b = 2;\n";
    let code = code_of(src);
    assert!(!code.contains("grantJoin") && !code.contains("forkChoice"), "{code}");
    assert_eq!(code.lines().count(), src.lines().count(), "each line keeps its place");
    assert!(!reads(&code, "8", "grantJoin"));
    let kept = "let u = \"https://x\"; let t = r#\"//\"#; let q = '\"'; let v = v[\"8\"][\"poolItems\"];";
    assert_eq!(code_of(kept), kept, "strings, raw strings and char literals stay");
    assert!(reads(kept, "8", "poolItems"));
    // A shared name: its section on the same line, or the helper.
    assert!(!reads("let x = &v[\"5\"];\nlet c = &x[\"cap\"];", "5", "cap"));
    assert!(reads("let c = &v[\"5\"][\"cap\"];", "5", "cap"));
    assert!(reads("let c = section_5()[\"cap\"].clone();", "5", "cap"));
    assert!(!reads("let c = &v[\"8\"][\"cap\"];", "5", "cap"));
    // A name the vectors repeat elsewhere is shared too: 5.opWork, also a
    // key of section 1's cases, read through a split, is not read.
    assert!(!reads("let x = &v[\"5\"];\nlet t = &x[\"opWork\"];", "5", "opWork"));
    assert!(reads("let t = section_5()[\"opWork\"].clone();", "5", "opWork"));
    // Raw byte strings stay whole, and what follows them is read as code.
    let raw = "let t = br#\"a\"//\"#; let u = br\"\\\"; let w = r\"\\\";";
    assert_eq!(code_of(raw), raw);
    assert_eq!(code_of("let u = br\"\\\"; // [\"forkChoice\"]\n"), "let u = br\"\\\"; \n");
    // A raw identifier, r#name, opens no raw string.
    assert_eq!(code_of("let r#type = br\"x\"; // [\"8\"]\n"), "let r#type = br\"x\"; \n");
}

/// `shared` is the vectors': the hand list it replaced, and the six names
/// the review found read through a split, each also a key inside another
/// part; a name only its own section holds is not in it.
#[test]
fn the_shared_names_are_the_vectors() {
    let s = shared();
    let names = ["keys", "cap", "logRules", "admission"];
    let six = ["ruleScheduleRoot", "opWork", "sigWork", "ratingScan", "policyRead", "feeResources"];
    for name in names.iter().chain(&six) {
        assert!(s.contains(*name), "{name}");
    }
    for own in ["grantJoin", "poolItems", "forkChoice"] {
        assert!(!s.contains(own), "{own}");
    }
}
