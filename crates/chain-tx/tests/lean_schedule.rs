//! The Lean lane's model of the rule schedule's validity (P61 3.2 to 3.5;
//! the Lean lane's draft A on the reference, rule versions 5 and 6
//! and the switch at 7, `vectors/sm/schedule/schedule.json`,
//! written by `lean/validator/Validator/Chain/Schedule.lean` with
//! `ScheduleCost.lean` and `ScheduleValid.lean`; its row,
//! schedule-validity in `lean/MANIFEST.toml`, pins the reference,
//! the released chain-tx tests), read in place from the
//! repository's `vectors/sm`, which CI checks is what the Lean models
//! write; its SHA-256 is pinned here (`LEAN_SCHEDULE`).
//!
//! The file puts the first chain's switch at rule version 7, after rows 1
//! to 6; the crate's row 7, waves, groups and decisions, comes before it,
//! so its switch is 8. The sixteen schedules reaching the file's switch
//! are checked on the crate's table with their failures moved
//! (`common::switch_map`: row 7's entry where the file's first entry at or
//! past 7 was, every entry from there on a day later and its version past
//! row 7). Their bytes, paramsHash verdicts, counts and clock are checked
//! on the file's schedule as it is; row 7 changes no slot arithmetic.
//!
//! Its 335 schedules: the 212 of P61's vectors whose outcome the vectors
//! give, section 3's `entry0`, `threeEntries`, the twelve
//! `leastSystemWorkBps` rows, `systemCommit`'s edge, the eight `sweepFirst`
//! rows, the 163 `invalidSchedules` (the 149th the switch at rule
//! version 7 after rule version 5's and 6's entries, the 150th an empty
//! rule version 8 entry, and thirteen on rule version 5's keys and six
//! rules),
//! `seatsEdge` and `switchEntry`'s
//! `afterValueEntry`, section 5's `midDayGenesis`, section 7's eight
//! `linearVesting` schedules, section 8's five `proposerLiveness`
//! schedules and its ten `proposerBackup` schedules; and one hundred and
//! twenty-three of the model's own (`lean.*`), each checked against the reference,
//! fifteen of them rule version 4's at its rules' edges: backupDelayMs, at
//! the switch and beside the slot and window rules; slotsPerEpoch at 2, at
//! 1 after the switch, and at 1 before rule version 4 (valid) and then
//! under it (refused for the slots rule alone), and the slots rule beside
//! vestRule's; and an inherited backupDelayMs refused by a later entry
//! that cuts the boost window or raises blockSendMs, the rule read on the
//! rule set in force, not the entry's own keys.
//! Four pin 3.4 rule 6, a switch to $6529 keeping vestRule:
//! P61's 149th `invalidSchedules` case, a switch raising vestRule from 1
//! to 2; a switch at rule version 3 keeping it, valid
//! (`lean.switchAtRuleVersion3KeepsVestRule`); one raising it, refused for
//! issuanceStartDay then vestRule (`lean.switchAtRuleVersion3RaisesVestRule`);
//! and one changing it before its activation slot, refused for vestRule
//! then the slot (`lean.switchKeepsVestRuleBeforeSlot`).
//! Three sit at the edge of 3.4 rule 2: entry 0 at 21:56, one epoch before
//! a 22:00 rosterFixMs, valid; at 22:00 under a rosterFixMs of 22:02,
//! refused; and at 00:00 exactly one epoch before a 4-minute rosterFixMs,
//! valid.
//! Three make adjacent rules of 3.2 fail together, so their order is
//! pinned: FAULTS' cap and 8.5's parts rule, finality and floor, and the
//! fix and the active window.
//! Three pin the rule versions the registries know: rule set L knows 3
//! (`lean.registryLRuleVersion3`) and not 4
//! (`lean.registryLRuleVersion4Unregistered`), and rule version 1's
//! registry not 8 (`lean.ruleVersion8Unregistered`); and
//! `lean.firstChainRuleVersions` is the first chain's rule versions, 2 on
//! $fake6529, rule version 3's entry, rule version 4's entry
//! (backupDelayMs 15,000), rule version 5's entry (`RULE_V5_ENTRY`, TDH
//! agreement on the chain), rule version 6's entry (identities, 1.14),
//! and the switch to $6529 at 7.
//! Two sit at rule version 3's cost edges under vestRule 2, each rule
//! version 3's entry at the edge, valid, then an entry a step past it,
//! refused: systemWorkBps 968 then 967, the seat walk's VestEntries reads
//! setting the worst day (`lean.vestRule2BudgetEdge`), and voteDeadlineMs
//! 9,911 then 9,910, the two commit records vestRule 2 adds setting the
//! commit rule (`lean.vestRule2CommitEdge`).
//! Seven follow an entry 0 refused for a missing key (3.4), each refused
//! for that key alone or also for entry 1's rules that read no value of
//! entry 0: entry 1 setting currencyAsset to rule version 1's value
//! (`lean.afterMissingKeySwitch`); entry 1 setting issuanceStartDay a day
//! past rule version 1's with the currency kept, the switch rules not read
//! against entry 0 (`lean.afterMissingKeyIssuanceDay`); entry 1 setting
//! faultWindowDays 7, two above rule version 1's 5, not compared with
//! entry 0's (`lean.afterMissingKeyWindow`); entry 1 with rule version
//! 3's entry at rule version 3 and entry 0's time, still held to the
//! version step and the order of times (`lean.afterMissingKeyOwnRules`);
//! entry 1 with proposerBoostPct 101, minTxRuleVersion 2, a wrong
//! paramsHash and 30 s off a UTC day start, still held to its own 3.2
//! rules, minTxRuleVersion, its paramsHash and its day start
//! (`lean.afterMissingKeyOwnChecks`); entries 1 and 2 also missing it at
//! rule versions 2 and 3, and entry 3 lowering vestRule, setting
//! vestDivisor 91 and lowering voteInclusionEpochs while
//! proposerWindowEpochs is 4, none of rule version 3's three rules against
//! the entry before read (`lean.afterMissingKeyRuleVersion3`); and entry 1
//! lowering maxRosterKeys and maxCandidates, not checked against entry 0
//! (`lean.afterMissingKeyFalls`). chain-tx gives a missing key rule
//! version 1's value, so a case pins a guard here only when entry 1 moves
//! from that value: IssuanceDay pins the switch rules' and Window
//! faultWindowDays'.
//! Eight read a value an entry inherits, or rule versions out of their
//! place: a rule version 3 entry raising voteInclusionEpochs to 355,
//! valid, and to 356, refused for the proposer window's rule on the
//! proposerWindowEpochs it inherits (`lean.windowInheritedInclusion355`,
//! `lean.windowInheritedInclusion356`); a rule version 4 entry lowering
//! voteDeadlineMs to 15,000, refused for the backup's rule on the
//! backupDelayMs it inherits, and to 15,001, valid
//! (`lean.backupInheritedDeadline15000`, `lean.backupInheritedDeadline15001`);
//! a rule version 7 entry with proposerWindowEpochs 65 and vestRule 3,
//! refused for the window's rule and then vestRule's, rule version 3's
//! rules held at 7 (`lean.switchThenWindowAndVestRule`); a rule version 2
//! entry after rule version 3's, refused for the fall and for vestRule's
//! alone, rule version 2's rule set holding neither vestRule nor
//! proposerWindowEpochs (3.3), so chain-tx reads vestRule 1 and no window
//! there (`lean.fallToRuleVersion2`); vestDivisor 91 under an inherited
//! vestRule 2, refused for its range and then its change
//! (`lean.vestDivisor91Inherited`); and minTxRuleVersion 2 at rule
//! version 1 with tdhApplyFromMs a whole day, refused for the roster fix's
//! rule, tdhApplyFromMs's and then minTxRuleVersion's, after 3.2's list
//! (`lean.minTxAfterTdhApply`).
//! Six more at round 9: the window's rule at proposerWindowEpochs 0,
//! voteInclusionEpochs 360 refused and 359 valid
//! (`lean.windowZeroInclusion360`, `lean.windowZeroInclusion359`); a
//! switch at rule version 2 after rule version 3's entry, refused for the
//! version's fall, vestRule's, and the switch's rule version and vestRule
//! rules, vestRule read as 1 at rule version 2 both in the rule against
//! the entry before and in the switch's (`Rules::vest_rule`,
//! `lean.switchAtFallThenRuleVersion2`); vestRule 0, refused for its range
//! and then its fall (`lean.vestRuleZero`); and the best-effort walk's
//! rate under vestRule 2 at maxRosterKeys 13,794, refused, and 13,793,
//! valid (`lean.walkRateAtRoster13794`, `lean.walkRateAboveRoster13793`).
//! Eight more at round 10: entry 0's params decoded as the reference
//! decodes them, feesVest as the byte 0x02, "bool"
//! (`lean.feesVestByte2`), as 0x0200 (`lean.feesVestTwoBytes`, the known
//! difference below), and slotMs in 3 bytes, "short input"
//! (`lean.slotMsThreeBytes`); after a fall to rule version 2, whose rule
//! set holds no vestRule (3.3), the switch at rule version 3 refused for
//! the vestRule it doesn't keep, the entry before's read as 1
//! (`lean.switchAfterFallToRuleVersion2`), and vestDivisor 91 not held to
//! stay (`lean.vestDivisorAfterFallToRuleVersion2`); vestDivisor 0 under
//! an inherited vestRule 2, refused for its range, its positive rule and
//! its change, in that order (`lean.vestDivisorZeroLinear`); and an empty
//! rule version 8 entry after a rule version 7 entry refused for the
//! window's rule or the backup's, refused for vestRule's fall alone, no
//! rule of rule version 3 or 4 run at 8 on the values it inherits
//! (`lean.windowThenRuleVersion8`, `lean.backupThenRuleVersion8`).
//! Seven more at round 11: entry 0 at rule version 1's inclusive bounds
//! and at its lower ones, maxTxWork at TXS's RU maximum, valid
//! (`lean.v1AtInclusiveLimits`, `lean.v1AtLowerLimits`); at its exclusive
//! ones, refused for the slot's times, the fault window within
//! randaoKeepMs and CONTEXT's bytes, in that order, and not for
//! randaoKeepMs exactly an epoch (`lean.v1AtExclusiveLimits`); a later
//! entry at 12:00, an epoch boundary but not the day's start
//! (`lean.laterEntryAtNoon`); minTxRuleVersion 0
//! (`lean.minTxRuleVersionZero`); vestDivisor 1 under vestRule 2, valid
//! (`lean.vestDivisor1Linear`); and maxCandidates falling by one, from
//! 308,484 to 308,483 (`lean.maxCandidatesFallsByOne`).
//! Thirteen more at round 12, 3.2's bounds at their edges: slotMs 1 s,
//! offRosterWorkBps 10,000, and randaoKeepMs exactly the fault window's
//! least, valid, and 1 ms under it, refused (`lean.slotMsOneSecond`,
//! `lean.offRosterWorkBps10000`, `lean.randaoKeepAtFaultWindow`,
//! `lean.randaoKeepBelowFaultWindow`); TXS's bytes resource moved to
//! FAULTS, and its RU resource replaced by that bytes resource, each
//! refused for the resource kinds alone (`lean.bytesResourceInFaults`,
//! `lean.ruResourceReplacedByBytes`); VOTES' maxBytes one under a slot's
//! vote rounded up (`lean.voteItemRoundsUp`); rule version 3's entry
//! lowering voteInclusionEpochs as it turns the window on
//! (`lean.inclusionFallsAsWindowTurnsOn`); leaseMs 1 ms lower, maxCandidates
//! unchanged, valid (`lean.leaseOneMsLower`); 8.5's largest description at
//! 16 parts, valid, and 1 byte past, refused (`lean.descriptionAtEdge`,
//! `lean.descriptionPastEdge`); maxPayoutRecipients 0
//! (`lean.payoutRecipientsZero`); and fee resource 1's target and maximum
//! 0 (`lean.feeTargetZero`).
//! Five more at round 13: 3.2's budget rule and commit rule at exact
//! equality, the worst day at 70% of the day's budget and the commit at 2%
//! of the vote deadline, each valid, as both read "at most"
//! (`lean.budgetAtSeventyPercent`, `lean.commitAtTwoPercent`); maxRu 1 in
//! section 12, the last, and in section 1, each refused for that rule alone
//! (`lean.ruOutsideTxsSection12`, `lean.ruOutsideTxsSection1`); and a 30 s
//! slot with 7 slots an epoch, which divides the day while its 210 s epoch
//! doesn't (`lean.epochNotDividingDay`).
//! Three more at round 14, the last: a later entry at the next day's
//! start setting tdhApplyFromMs 0 and rosterFixMs 120,000, half an epoch,
//! valid, as entry 0's bound on rosterFixMs holds at entry 0 alone
//! (`lean.laterEntryLowersRosterFix`, in the file after
//! `lean.laterEntryAtNoon`); the fault window's accounts, 1 + (w + 1) / 3
//! rounded down, at its edge, valid (`lean.faultWindowAccountsRounding`);
//! and the system budget rounded down at systemWorkBps x maxRu / 10,000
//! before the slots multiply it, refused for the budget alone
//! (`lean.budgetRoundingOrder`).
//! Five more at round 15: the best-effort walk's share rounded once over
//! the whole product (`Rules::off_roster_share`), not from the rounded
//! block budget, its rate 14,916 a day over maxRosterKeys 14,915, valid
//! (`lean.walkShareRoundsOnce`), and rounded down, refused for the walk
//! rate (`lean.walkShareRoundsDown`); the commit's walk units from that
//! share, 13,791 records, refused for the commit rule
//! (`lean.commitShareRoundsOnce`), and capped at systemChunkItems, 683
//! records, valid (`lean.commitWalkUnitsCapped`); and rule versions 1 to
//! 8 after rule version 3's entry at vestRule 1, valid, vestRule reading
//! 1 on both sides of the unknown version's entry
//! (`lean.ruleVersion8AfterVestRule1`).
//! Two more at round 16, each refused for its rule alone: the walk rate
//! as the day's slots times the rounded share, over the walk's unit,
//! rounded down (`Rules::off_roster_rate`), 13,978 a day at a
//! maxRosterKeys of 13,978, refused for the walk rate
//! (`lean.walkRateRoundsShareFirst`), which one floor over the whole
//! product would pass; and the class-S raise counted as 1 + the block's
//! system budget / its unit's work where that work divides the budget,
//! 1 + 25 units of 81,400 RU, 13,811 commit records at a voteDeadlineMs
//! of 9,874, refused for the commit rule (`lean.commitRaiseUnitsDivide`,
//! `Rules::system_commit_records`), which the budget over the work
//! rounded up, without the first unit, would pass.
//! Three more at round 17: the block's system budget, systemWorkBps x
//! maxRu / 10,000, multiplied before it divides and rounded down once
//! (`Rules::system_work_ru`, P61 5.1), at the budget rule,
//! 1,779,491 RU a block at a maxRu of 17,794,910, the worst day within
//! 70% of 5,124,934,080, valid (`lean.dayBudgetMultipliesFirst`), and at
//! the commit, 1,953,600 RU at a maxRu of 19,536,000, 1 + 24 raise units
//! of 81,400, 13,793 records at a voteDeadlineMs of 9,860, refused for the
//! commit rule (`lean.commitBudgetMultipliesFirst`), each of which the
//! budget divided by 10,000 first would turn; and the commit's time
//! compared in ns (`Rules::commit_rule_holds`), 13,649 records,
//! 195,180,700 ns, over 2% of a voteDeadlineMs of 9,759 by 700 ns, refused
//! for the commit rule (`lean.commitTimeInNs`), which whole us rounded
//! down would pass.
//! Three more at rc.25 on rule version 5's six rules of 3.2 (8.10),
//! chain-tx's `Rules::faults` where the rule version registers 0x0A04,
//! beside P61's thirteen that refuse them: rule version 5's entry at
//! their upper and lower edges, valid (`lean.tdhKeysAtUpperEdges`,
//! `lean.tdhKeysAtLowerEdges`), and the floor above 1 between
//! tdhApplyFromMs's rule and minTxRuleVersion's
//! (`lean.tdhFloorAboveOne`).
//! Twenty-two more at rc.26 on rule version 6's rules (1.14), chain-tx's
//! `Rules::faults` and `Schedule::check`: row 6's entry at its [6] rules'
//! and its [L] bound's edges, valid (`lean.row6KeysAtEdges`,
//! `lean.row6KeysAtOtherEdges`, importRecordsPerBlock at 8,628, the most
//! the commit rule holds with rule version 6's parts); one past them,
//! refused in 3.2's order (`lean.row6KeysPastEdges`, `lean.row6KeysAbove`);
//! 8,629 import records, refused for the commit rule alone
//! (`lean.row6ImportPastCommit`), 16,384, the top of its range, for the
//! commit rule alone (`lean.row6ImportAtRangeTop`), and 16,385, for the
//! range and then the commit (`lean.row6ImportPastRange`); the six [L]
//! keys' bounds rule version 6 is the first to run, at their edges, valid
//! (`lean.row6LKeysAtEdges`), past them after the [L] rule and before
//! rejoinWaitMs's (`lean.row6LKeysPastEdges`), and above them
//! (`lean.row6LKeysAbove`), and under rule set L, whose rule sets hold
//! them (`lean.ruleSetLSessionKeysZero`); handleCooldownMs at exactly a
//! day and maxVoteAbs 1, valid (`lean.row6HandleCooldownOneDay`); the
//! attestation clean-up
//! counted at tdhAgreeMode 0, 8,629 import records refused
//! (`lean.row6CleanUpModeZero`), and not at rule version 5, valid
//! (`lean.ruleVersion5NoCleanUp`); and importFileHash across entries,
//! zero then set and set then kept, valid
//! (`lean.importFileHashZeroThenSet`, `lean.importFileHashKept`), set
//! twice or set then zero, refused (`lean.importFileHashSetTwice`,
//! `lean.importFileHashSetThenZero`), set by an entry lacking a key and
//! then changed, refused for the key alone
//! (`lean.importFileHashAfterMissingKey`), and set before empty entries of
//! rule versions 7 and 8, refused at the unknown rule version, whose rule
//! set holds no hash (`lean.importFileHashThenRuleVersion8`); and the two
//! rules' places, awardWalkDaysMax's failure between offRosterWorkBps's
//! and currencyAsset's (`lean.row6AwardWalkInOrder`)
//! and importFileHash's between the switch's rules and the activation slot
//! (`lean.importFileHashInOrder`).
//! Each replays here
//! through chain-tx's `Schedule::check` under the case's registry (`v1`,
//! `Schedule::new`; `L`, the test registry, `Schedule::new_l`), and its
//! failures are the model's, word for word and in order. The model takes
//! from the reference whether each entry's `paramsHash` is its params'
//! hash; chain-tx computes that hash, and its verdict is the file's: an
//! entry whose hash differs is the one the failures name. Each case's
//! entries of P61's are also the pinned spec vectors' at its `id`
//! (chain-tx's `vectors/spec`, the release), and for an invalid schedule its
//! failures; a `proposerLiveness` schedule, which the vectors give as the
//! entries after its base, is that base, the spec's `"3".entry0`, rule
//! version 2 from N0 + 1 and rule version 3's entry (`"3".ruleV3Entry`)
//! from N0 + 2, then those entries, their fields from the spec's vectors
//! and the later entries' paramsHash from chain-tx's `params_hash`
//! (`common::liveness_entries`), which the hash verdict above checks.
//!
//! `threeEntries`, `midDayGenesis`, `lean.slotsPerEpochClock` and
//! `lean.firstChainRuleVersions` carry the model's slot clock (3.4):
//! each slot row's start, epoch, cycle day, and the rule version, `slotMs`
//! and `blockMaxBytes` in force, and each time's slot in progress, or none
//! before entry 0. Each is chain-tx's own clock's, `Schedule`'s
//! `slot_start_ms`, `epoch`, `cycle_day`, `index_at`, `rules_at` and
//! `slot_at_ms`, field by field.
//!
//! Where the model and chain-tx differ, the case is listed with both
//! lists; neither side is changed here. The model's row is in
//! draft D, and the released chain-tx tests, whose schedule sections
//! are draft D's (only rule version 6's sections, section 1's
//! v1Admission and rule version 7's money log moved, and rule version 8's
//! handle keys came in, which no schedule case carries). No case differs but the one named in `KNOWN`:
//! feesVest as 0x0200, which the reference decodes as
//! a bool first, "bool", and chain-tx's params decode by its length
//! first, "trailing bytes". Both refuse the entry; only the words differ,
//! for a malformed bool no release builds. chain-tx's decode is to follow
//! the reference's order in a later release (the coordinator's ruling at
//! rc.22: no chain-tx line for a difference that changes no verdict). Its
//! entry comes out of `KNOWN` then: once chain-tx gives the file's words,
//! the tie fails until the entry is taken out.
//!
//! **The mutants** of the model's rule version 3 cases (rule version 4's
//! have none listed here), each planted alone in chain-tx, each failing
//! this file at that case alone:
//! - rule set L knowing rule version 4 (`registered_keys_l` up to 4):
//!   `lean.registryLRuleVersion4Unregistered`;
//! - the seat walk under vestRule 2 without its VestEntries reads
//!   (`Rules::seat_walk`), for the paying bucket, for the fold, or for
//!   both, so 967 would pass; or its fold reading them three times, not
//!   twice, so 968 would fail: `lean.vestRule2BudgetEdge`;
//! - the commit records without vestRule 2's two
//!   (`Rules::system_commit_records`), or without either one, the
//!   off-roster settle's or the shared one, so 9,910 would pass; or with a
//!   third, 13,862 records, so 9,911 would fail: `lean.vestRule2CommitEdge`;
//! - each of rule version 3's three rules against the entry before
//!   (`Schedule::check`: vestRule never falls, vestDivisor stays once
//!   vestRule is 2, voteInclusionEpochs never falls while
//!   proposerWindowEpochs is above 0) read after an entry missing a key,
//!   its `prev_keys` guard dropped: `lean.afterMissingKeyRuleVersion3`.

mod common;

use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::params::params_hash;
use chain_tx::schedule::{Entry, Schedule};
use common::{liveness_entries, spec_entry, switch_map};
use serde_json::Value;

/// The SHA-256 of the repository's `vectors/sm/schedule/schedule.json`
/// this replay was checked against: the Lean lane's draft A
/// (the reference), 335 cases, the model,
/// rule versions 5 and 6 and the switch at 7. When the Lean model writes the file
/// anew, check the replay and update this, `SOURCE` and the counts.
const LEAN_SCHEDULE: &str = "4cedfb822c8d7921f4085775ef45a1b413fc4798cca2051750bf88fae9fe85f4";
/// The Lean lane's commit whose file this replay was checked against.
const SOURCE: &str = "the pinned schedule input";

/// The cases whose failures chain-tx gives in other words than the file's
/// since rc.22, the verdict the same: each case's id and chain-tx's failures.
/// For each, chain-tx gives exactly these, both sides refuse, and the
/// words still differ from the file's. feesVest as 0x0200: the reference
/// reads the bool's byte before the bytes after it (`ce_decode_all`),
/// chain-tx's `set_param` the length first. The entry goes when a later
/// release's params decode reads the bool's byte first.
///
/// The pin ahead of the model (`PIN_AHEAD`) gives four more: chain-tx says
/// what the pin says, which the Lean model's file doesn't yet.
const KNOWN: &[(&str, &[&str])] = &[
    ("lean.feesVestTwoBytes", &["entry 0: trailing bytes"]),
    ("3.invalidSchedules[35]", PIN_AHEAD[0].1),
    ("3.invalidSchedules[43]", PIN_AHEAD[1].1),
    ("3.invalidSchedules[83]", PIN_AHEAD[2].1),
    ("3.invalidSchedules[84]", PIN_AHEAD[3].1),
];

/// The model's own cases below the pin's 7-day randaoKeepMs floor (3.2 at
/// the reference), whose failures predate it: chain-tx gives
/// the model's failures and that floor's after them. At
/// randaoKeepAtFaultWindow the model finds the schedule valid and chain-tx
/// refuses it for the floor alone. The entries go when the Lean model
/// holds the floor.
const FLOOR_AHEAD: [&str; 3] =
    ["lean.v1AtExclusiveLimits", "lean.randaoKeepAtFaultWindow", "lean.randaoKeepBelowFaultWindow"];

/// KNOWN DIVERGENCE, the pin ahead of the Lean model (the reference,
/// 3.2 and 8.5): the pin holds randaoKeepMs at least 7 days at
/// every entry ([35] and [43] gain that failure), and words
/// faultExclusionFrom's and safetyExclusion's rules without the question
/// they cited, now answered ([83] and [84]; the pin's [84] and [85]). Each
/// case's id, the pin's failures and the model's, as the file at `SOURCE`
/// has them. The entries go when the Lean model's file says what the pin
/// says.
const PIN_AHEAD: [(&str, &[&str], &[&str]); 4] = [
    (
        "3.invalidSchedules[35]",
        &[
            "entry 1: randaoKeepMs positive",
            "entry 1: the fault window bounded: (faultWindowDays + 1) days and two epochs within randaoKeepMs (8.1, 8.5)",
            "entry 1: randaoKeepMs at least an epoch",
            "entry 1: randaoKeepMs at least 604,800,000, 7 days (3.2)",
        ],
        &[
            "entry 1: randaoKeepMs positive",
            "entry 1: the fault window bounded: (faultWindowDays + 1) days and two epochs within randaoKeepMs (8.1, 8.5)",
            "entry 1: randaoKeepMs at least an epoch",
        ],
    ),
    (
        "3.invalidSchedules[43]",
        &[
            "entry 1: the fault window bounded: (faultWindowDays + 1) days and two epochs within randaoKeepMs (8.1, 8.5)",
            "entry 1: randaoKeepMs at least an epoch",
            "entry 1: randaoKeepMs at least 604,800,000, 7 days (3.2)",
        ],
        &[
            "entry 1: the fault window bounded: (faultWindowDays + 1) days and two epochs within randaoKeepMs (8.1, 8.5)",
            "entry 1: randaoKeepMs at least an epoch",
        ],
    ),
    (
        "3.invalidSchedules[83]",
        &["entry 1: faultExclusionFrom 0, 1 or 2 (8.5)"],
        &["entry 1: faultExclusionFrom 0, 1 or 2 (8.5, owner question C11)"],
    ),
    (
        "3.invalidSchedules[84]",
        &["entry 1: safetyExclusion 0 or 1 (8.5)"],
        &["entry 1: safetyExclusion 0 or 1 (8.5, owner question C11)"],
    ),
];

fn file() -> Value {
    use sha2::{Digest, Sha256};
    let path = format!("{}/../../vectors/sm/schedule/schedule.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).unwrap();
    let sha: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        sha, LEAN_SCHEDULE,
        "vectors/sm/schedule/schedule.json is the Lean lane's file at {SOURCE}, byte for byte"
    );
    serde_json::from_slice(&bytes).unwrap()
}

fn spec() -> Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// The set of an object's member names, sorted (serde_json's map is a
/// BTreeMap, so its keys come in order).
fn names(v: &Value) -> Vec<&str> {
    v.as_object().unwrap().keys().map(String::as_str).collect()
}

/// The file's ids, in its order: where each schedule is in P61's vectors,
/// then the model's own.
fn ids() -> Vec<String> {
    let mut out = vec!["3.entry0".to_string(), "3.threeEntries".to_string()];
    out.extend((0..12).map(|i| format!("3.leastSystemWorkBps[{i}]")));
    out.push("3.systemCommit.edge".into());
    out.extend((0..8).map(|i| format!("3.sweepFirst[{i}]")));
    out.extend((0..163).map(|i| format!("3.invalidSchedules[{i}]")));
    out.extend(["3.seatsEdge", "3.switchEntry.afterValueEntry", "5.midDayGenesis"].map(String::from));
    out.push("7.linearVesting.schedules.valid".into());
    out.extend((0..7).map(|i| format!("7.linearVesting.schedules.invalid[{i}]")));
    out.extend((0..5).map(|i| format!("8.proposerLiveness.schedules[{i}]")));
    out.extend((0..10).map(|i| format!("8.proposerBackup.schedules[{i}]")));
    out.extend(
        [
            "lean.entry0OneEpochBeforeFix",
            "lean.entry0UnderAnEpochBeforeFix",
            "lean.entry0DayStartOneEpochBeforeFix",
            "lean.faultsCapAndParts",
            "lean.finalityAndFloor",
            "lean.rosterFixAndActiveWindow",
            "lean.slotsPerEpochClock",
            "lean.firstChainRuleVersions",
            "lean.registryLRuleVersion3",
            "lean.registryLRuleVersion4Unregistered",
            "lean.ruleVersion8Unregistered",
            "lean.ruleSetLSessionKeysZero",
            "lean.vestRule2BudgetEdge",
            "lean.vestRule2CommitEdge",
            "lean.switchAtRuleVersion3KeepsVestRule",
            "lean.switchAtRuleVersion3RaisesVestRule",
            "lean.switchKeepsVestRuleBeforeSlot",
            "lean.afterMissingKeySwitch",
            "lean.afterMissingKeyIssuanceDay",
            "lean.afterMissingKeyWindow",
            "lean.afterMissingKeyOwnRules",
            "lean.afterMissingKeyOwnChecks",
            "lean.afterMissingKeyRuleVersion3",
            "lean.afterMissingKeyFalls",
            "lean.switchSetsBackup16000",
            "lean.switchSetsBackup500",
            "lean.backupZeroOneSlot",
            "lean.backupAtCutWindow",
            "lean.backupBelowCutWindow",
            "lean.backupThenSlots",
            "lean.backupThenVestRule",
            "lean.windowThenBackup",
            "lean.firstChainTwoSlots",
            "lean.switchThenOneSlot",
            "lean.oneSlotBeforeBackup",
            "lean.oneSlotThenBackup",
            "lean.backupInheritedCutWindow",
            "lean.backupInheritedSendRaised",
            "lean.slotsThenVestRule",
            "lean.windowInheritedInclusion355",
            "lean.windowInheritedInclusion356",
            "lean.backupInheritedDeadline15000",
            "lean.backupInheritedDeadline15001",
            "lean.switchThenWindowAndVestRule",
            "lean.fallToRuleVersion2",
            "lean.vestDivisor91Inherited",
            "lean.minTxAfterTdhApply",
            "lean.windowZeroInclusion360",
            "lean.windowZeroInclusion359",
            "lean.switchAtFallThenRuleVersion2",
            "lean.vestRuleZero",
            "lean.walkRateAtRoster13794",
            "lean.walkRateAboveRoster13793",
            "lean.feesVestByte2",
            "lean.feesVestTwoBytes",
            "lean.slotMsThreeBytes",
            "lean.switchAfterFallToRuleVersion2",
            "lean.vestDivisorAfterFallToRuleVersion2",
            "lean.vestDivisorZeroLinear",
            "lean.windowThenRuleVersion8",
            "lean.backupThenRuleVersion8",
            "lean.v1AtInclusiveLimits",
            "lean.v1AtLowerLimits",
            "lean.v1AtExclusiveLimits",
            "lean.laterEntryAtNoon",
            "lean.laterEntryLowersRosterFix",
            "lean.minTxRuleVersionZero",
            "lean.vestDivisor1Linear",
            "lean.maxCandidatesFallsByOne",
            "lean.slotMsOneSecond",
            "lean.offRosterWorkBps10000",
            "lean.randaoKeepAtFaultWindow",
            "lean.randaoKeepBelowFaultWindow",
            "lean.bytesResourceInFaults",
            "lean.ruResourceReplacedByBytes",
            "lean.voteItemRoundsUp",
            "lean.inclusionFallsAsWindowTurnsOn",
            "lean.leaseOneMsLower",
            "lean.descriptionAtEdge",
            "lean.descriptionPastEdge",
            "lean.payoutRecipientsZero",
            "lean.feeTargetZero",
            "lean.budgetAtSeventyPercent",
            "lean.commitAtTwoPercent",
            "lean.ruOutsideTxsSection12",
            "lean.ruOutsideTxsSection1",
            "lean.epochNotDividingDay",
            "lean.faultWindowAccountsRounding",
            "lean.budgetRoundingOrder",
            "lean.walkShareRoundsOnce",
            "lean.commitShareRoundsOnce",
            "lean.walkShareRoundsDown",
            "lean.commitWalkUnitsCapped",
            "lean.ruleVersion8AfterVestRule1",
            "lean.walkRateRoundsShareFirst",
            "lean.commitRaiseUnitsDivide",
            "lean.dayBudgetMultipliesFirst",
            "lean.commitBudgetMultipliesFirst",
            "lean.commitTimeInNs",
            "lean.tdhKeysAtUpperEdges",
            "lean.tdhKeysAtLowerEdges",
            "lean.tdhFloorAboveOne",
            "lean.row6KeysAtEdges",
            "lean.row6KeysAtOtherEdges",
            "lean.row6KeysPastEdges",
            "lean.row6KeysAbove",
            "lean.row6LKeysAtEdges",
            "lean.row6LKeysPastEdges",
            "lean.row6LKeysAbove",
            "lean.row6HandleCooldownOneDay",
            "lean.row6CleanUpModeZero",
            "lean.ruleVersion5NoCleanUp",
            "lean.row6ImportPastCommit",
            "lean.row6ImportPastRange",
            "lean.importFileHashZeroThenSet",
            "lean.importFileHashKept",
            "lean.importFileHashSetTwice",
            "lean.importFileHashSetThenZero",
            "lean.row6ImportAtRangeTop",
            "lean.importFileHashAfterMissingKey",
            "lean.importFileHashThenRuleVersion8",
            "lean.row6AwardWalkInOrder",
            "lean.importFileHashInOrder",
        ]
        .map(String::from),
    );
    out
}

/// A case's clock against chain-tx's own: each slot row's start, epoch,
/// cycle day and the rule version, `slotMs` and `blockMaxBytes` in force,
/// and each time's slot. Returns the rows checked, slots and times.
fn clock(id: &str, sched: &Schedule, k: &Value) -> (usize, usize) {
    assert_eq!(names(k), ["atMs", "slots"], "{id}: the set of the clock's fields");
    let slots = k["slots"].as_array().unwrap();
    for r in slots {
        assert_eq!(
            names(r),
            ["blockMaxBytes", "cycleDay", "epoch", "ruleVersion", "slot", "slotMs", "startMs"],
            "{id}: the set of a slot row's fields"
        );
        let slot = n(&r["slot"]);
        let i = sched.index_at(slot).unwrap_or_else(|| panic!("{id}: slot {slot} before entry 0"));
        let rules = sched.rules_at(slot).unwrap();
        assert_eq!(
            (
                sched.slot_start_ms(slot),
                sched.epoch(slot),
                sched.cycle_day(slot),
                u64::from(sched.entries()[i].rule_version),
                u64::from(rules.slot_ms),
                u64::from(rules.block_max_bytes),
            ),
            (
                Some(n(&r["startMs"])),
                Some(n(&r["epoch"])),
                Some(n(&r["cycleDay"])),
                n(&r["ruleVersion"]),
                n(&r["slotMs"]),
                n(&r["blockMaxBytes"]),
            ),
            "{id}: slot {slot}"
        );
    }
    let times = k["atMs"].as_array().unwrap();
    for r in times {
        assert_eq!(names(r), ["ms", "slot"], "{id}: the set of a time row's fields");
        let ms = n(&r["ms"]);
        assert!(r["slot"].is_u64() || r["slot"].is_null(), "{id}: a slot or null at {ms}");
        assert_eq!(sched.slot_at_ms(ms), r["slot"].as_u64(), "{id}: the slot at {ms}");
    }
    (slots.len(), times.len())
}

/// The pin's id for the Lean file's `id`. The model's file names section
/// 3's invalid schedules by their index; the pin
/// draft G inserts one at 71 (maxValidatorKeysPerAccount 64, a known
/// divergence the model doesn't hold yet), so from 71 on the pin's index is
/// one more.
fn pin_id(id: &str) -> String {
    match id.strip_prefix("3.invalidSchedules[").and_then(|r| r.strip_suffix(']')).and_then(|n| n.parse::<usize>().ok())
    {
        Some(n) if n >= 71 => format!("3.invalidSchedules[{}]", n + 1),
        _ => id.to_string(),
    }
}

/// The spec vectors' value at `id`, as `3.invalidSchedules[5]` names it.
fn at<'a>(spec: &'a Value, id: &str) -> &'a Value {
    id.split('.').fold(spec, |x, part| match part.split_once('[') {
        Some((k, i)) => &x[k][i.trim_end_matches(']').parse::<usize>().unwrap()],
        None => &x[part],
    })
}

/// The spec vectors' entries at `id`: a list, or entry 0 alone.
fn spec_entries(spec: &Value, id: &str) -> Vec<Value> {
    let x = at(spec, id);
    match (x.get("entries"), x.get("entry"), x.get("entry0")) {
        (Some(es), _, _) => es.as_array().unwrap().clone(),
        (None, Some(e), _) | (None, None, Some(e)) => vec![e.clone()],
        _ => panic!("{id}: no entries in the spec's vectors"),
    }
}

// These examples exercise the currency boundary at
// FIRST_CHAIN_SWITCH_RULE_VERSION. They do not schedule a change.
// Three Lean examples omit fields or set a deliberately wrong minimum.
// Check the extra rejection first. For each omitted switch, also run
// the original comparison after supplying just those three keys.
fn compare_joint(id: &str, mut entries: Vec<Entry>, mut want: Vec<String>) -> (Vec<String>, Vec<String>) {
    use chain_tx::ids::{asset_6529, asset_fake6529, NETWORK_ID_CHAIN_1};
    use chain_tx::rules::{DAY_MS, FIRST_CHAIN_SWITCH_RULE_VERSION as SWITCH};
    let mapped = Schedule::new(entries.clone(), NETWORK_ID_CHAIN_1);
    let omitted = matches!(id, "lean.ruleVersion8AfterVestRule1" | "lean.importFileHashThenRuleVersion8");
    if !omitted && id != "lean.importFileHashInOrder" {
        return (mapped.check(), want);
    }
    let i = (SWITCH - 1) as usize;
    let before = mapped.rules(i - 1).unwrap();
    let at = mapped.rules(i).unwrap();
    assert!(before.joint_19());
    assert_eq!(at.version, SWITCH);
    assert!(!at.joint_19());
    let extra = format!("entry {i}: invalid rights and allowances definition or parameters");
    if !omitted {
        assert_eq!(at.currency_asset, asset_6529());
        assert_eq!(at.min_tx_rule_version, 6);
        assert!(want.iter().any(|f| f.contains("sets minTxRuleVersion to its rule version")));
        want.insert(0, extra);
        return (mapped.check(), want);
    }
    assert_eq!(at.currency_asset, asset_fake6529());
    assert_eq!(at.min_tx_rule_version, before.min_tx_rule_version);
    assert_eq!(at.issuance_start_day, before.issuance_start_day);
    assert_eq!(mapped.check(), [vec![extra], want.clone()].concat());
    let row = &mut entries[i];
    assert_eq!(row.params_hash, params_hash(&row.params));
    let day = u32::try_from(row.activation_time_ms / DAY_MS).unwrap();
    for pair in [
        (0x0601, SWITCH.to_be_bytes().to_vec()),
        (0x0902, day.to_be_bytes().to_vec()),
        (chain_tx::params::CURRENCY_ASSET, asset_6529().to_vec()),
    ] {
        assert!(row.params.iter().all(|(key, _)| *key != pair.0));
        row.params.push(pair);
    }
    row.params.sort_by_key(|(key, _)| *key);
    row.params_hash = params_hash(&row.params);
    let with_switch = Schedule::new(entries, NETWORK_ID_CHAIN_1);
    assert!(with_switch.rules(i).unwrap().joint_19());
    (with_switch.check(), want)
}

#[test]
fn the_lean_schedule_vectors() {
    let f = file();
    let spec = spec();
    assert_eq!(names(&f), ["cases", "format", "machine", "version"], "the set of the envelope's members");
    assert_eq!((s(&f["format"]), s(&f["machine"]), n(&f["version"])), ("6529-sm-vectors/1", "schedule", 1));
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 335);
    let got_ids: Vec<&str> = cases.iter().map(|c| s(&c["id"])).collect();
    assert_eq!(got_ids, ids(), "the ids, in order");
    let (mut differ, mut valid, mut l, mut entries, mut failures, mut hash_off) = (Vec::new(), 0, 0, 0, 0, 0);
    let mut known = 0;
    let mut floor_ahead = 0;
    let mut clocks = Vec::new();
    let mut on_crate = Vec::new();
    for c in cases {
        let id = s(&c["id"]);
        // A clock on four cases alone.
        let clocked = ["3.threeEntries", "5.midDayGenesis", "lean.slotsPerEpochClock", "lean.firstChainRuleVersions"]
            .contains(&id);
        let fields: &[&str] = if clocked {
            &["clock", "entries", "expect", "id", "name", "registry", "testOnly"]
        } else {
            &["entries", "expect", "id", "name", "registry", "testOnly"]
        };
        assert_eq!(names(c), fields, "{id}: the set of a case's fields");
        assert_eq!(names(&c["expect"]), ["failures", "valid"], "{id}: the set of expect's fields");
        let want: Vec<String> = c["expect"]["failures"].as_array().unwrap().iter().map(|x| s(x).to_string()).collect();
        assert_eq!(c["expect"]["valid"].as_bool(), Some(want.is_empty()), "{id}: valid when there are no failures");
        // The registry: rule version 1's keys, or every key 3.2 names for
        // a test schedule (the four "[L] " cases, lean.registryLRuleVersion3,
        // lean.registryLRuleVersion4Unregistered and lean.ruleSetLSessionKeysZero).
        let test_only = match s(&c["registry"]) {
            "v1" => false,
            "L" => true,
            r => panic!("{id}: registry {r}"),
        };
        assert_eq!(c["testOnly"].as_bool(), Some(test_only), "{id}: testOnly is registry L");
        // P61's [L] cases, and the model's own that says so.
        let named_l = s(&c["name"]).starts_with("[L] ")
            || (id.starts_with("lean.") && s(&c["name"]).starts_with("the model's own: under rule set L,"));
        assert_eq!(test_only, named_l, "{id}: registry L is the [L] cases' and the model's under rule set L");
        let es: Vec<Entry> = c["entries"].as_array().unwrap().iter().map(spec_entry).collect();
        // The paramsHash verdict: chain-tx's hash of each entry's params
        // against the entry's, and the file's failures naming it.
        for (i, e) in es.iter().enumerate() {
            let ours = params_hash(&e.params) == e.params_hash;
            let theirs = !want.contains(&format!("entry {i}: paramsHash"));
            assert_eq!(ours, theirs, "{id}: entry {i}'s paramsHash verdict");
            hash_off += usize::from(!ours);
        }
        // P61's: the same schedule as the spec's vectors at the pin. The
        // model's own are named as such.
        if id.starts_with("lean.") {
            assert!(s(&c["name"]).starts_with("the model's own: "), "{id}");
        } else if id.starts_with("8.proposerLiveness.schedules[") {
            // The vector gives the entries after its base, and the file
            // the whole schedule.
            let x = at(&spec, id);
            assert_eq!(liveness_entries(&spec, x), es, "{id}: the base and the spec's entries");
            assert_eq!((&x["name"], &x["failures"]), (&c["name"], &c["expect"]["failures"]), "{id}: the spec's");
        } else {
            let pid = pin_id(id);
            assert_eq!(&spec_entries(&spec, &pid), c["entries"].as_array().unwrap(), "{id}: the spec's entries");
            if let Some(fs) = at(&spec, &pid).get("failures") {
                if id == "3.invalidSchedules[37]" || id == "3.invalidSchedules[71]" {
                    // KNOWN DIVERGENCE, pin ahead of code and Lean (8.1):
                    // the pin words the bound 1 to 63, the model 1 to 64.
                    assert_eq!(fs, &serde_json::json!(["entry 1: maxValidatorKeysPerAccount from 1 to 63: four days' adds fit the key list's 8-bit count (8.1)"]), "{id}: the pin's");
                    assert_eq!(
                        c["expect"]["failures"],
                        serde_json::json!([
                            "entry 1: maxValidatorKeysPerAccount from 1 to 64, an authorization's CE key list (8.1)"
                        ]),
                        "{id}: the model's"
                    );
                } else if let Some((_, pin, model)) = PIN_AHEAD.iter().find(|(k, _, _)| *k == id) {
                    assert_eq!(fs, &serde_json::json!(pin), "{id}: the pin's");
                    assert_eq!(c["expect"]["failures"], serde_json::json!(model), "{id}: the model's");
                } else {
                    assert_eq!(fs, &c["expect"]["failures"], "{id}: the spec's failures");
                }
            }
        }
        let sched = if test_only {
            Schedule::new_l(es.clone(), NETWORK_ID_VALIDATOR_2)
        } else {
            Schedule::new(es.clone(), NETWORK_ID_VALIDATOR_2)
        };
        if clocked {
            clocks.push((id, clock(id, &sched, &c["clock"])));
        }
        // Count the model before adding the release's extra switch error.
        valid += usize::from(want.is_empty());
        failures += want.len();
        // From the file's switch on, the crate's table.
        let (got, want) = match switch_map::first_past(&es) {
            None => (sched.check(), want),
            Some(_) => {
                assert!(!test_only, "{id}: rule set L doesn't reach the switch");
                on_crate.push(id);
                let crate_es = switch_map::to_crate(&es, NETWORK_ID_VALIDATOR_2);
                compare_joint(id, crate_es, switch_map::failures(&es, &want))
            }
        };
        match KNOWN.iter().find(|(k, _)| *k == id) {
            Some((_, words)) => {
                known += 1;
                assert_ne!(got, want, "{id}: chain-tx now gives the file's words; drop its KNOWN entry");
                assert_eq!(got, *words, "{id}: chain-tx's words, a known difference");
                assert!(!got.is_empty() && !want.is_empty(), "{id}: refused on both sides");
            }
            None if FLOOR_AHEAD.contains(&id) => {
                floor_ahead += 1;
                let floor = "entry 0: randaoKeepMs at least 604,800,000, 7 days (3.2)".to_string();
                let with_floor = [want.clone(), vec![floor]].concat();
                assert_eq!(got, with_floor, "{id}: the model's failures, then the pin's floor");
            }
            None if got != want => differ.push(format!("{id}: chain-tx {got:?}, the model {want:?}")),
            None => {}
        }
        l += usize::from(test_only);
        entries += es.len();
    }
    assert!(differ.is_empty(), "{} of 335 differ:\n{}", differ.len(), differ.join("\n"));
    assert_eq!(
        on_crate,
        [
            "3.invalidSchedules[148]",
            "3.invalidSchedules[149]",
            "3.invalidSchedules[161]",
            "3.invalidSchedules[162]",
            "lean.firstChainRuleVersions",
            "lean.ruleVersion8Unregistered",
            "lean.switchSetsBackup16000",
            "lean.switchSetsBackup500",
            "lean.firstChainTwoSlots",
            "lean.switchThenOneSlot",
            "lean.switchThenWindowAndVestRule",
            "lean.windowThenRuleVersion8",
            "lean.backupThenRuleVersion8",
            "lean.ruleVersion8AfterVestRule1",
            "lean.importFileHashThenRuleVersion8",
            "lean.importFileHashInOrder",
        ],
        "the cases reaching the file's switch"
    );
    assert_eq!(known, KNOWN.len(), "each known difference is a case of the file");
    assert_eq!(floor_ahead, FLOOR_AHEAD.len(), "each case below the pin's floor is a case of the file");
    assert_eq!((valid, cases.len() - valid, l), (71, 264, 7), "valid, invalid, registry L");
    assert_eq!((entries, failures, hash_off), (950, 371, 2), "entries, failures, paramsHash off");
    assert_eq!(
        clocks,
        [
            ("3.threeEntries", (14, 8)),
            ("5.midDayGenesis", (5, 8)),
            ("lean.slotsPerEpochClock", (13, 9)),
            ("lean.firstChainRuleVersions", (13, 12)),
        ],
        "the clocks' slot and time rows"
    );
}
