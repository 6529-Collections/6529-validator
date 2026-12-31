//! Founder-run champions' prices (rule version 17): each
//! operation priced as rule version 7 prices its operations, a wallet of
//! p's envelope at rule version 6's 22,000 (no WavesImport read), each own
//! read at 3,700 present or 2,400 absent, cap(c) at 5.5's 1,000 a bound
//! wallet (a champion has one), and compute, one figure in every rule set.
//! Every compute figure is [E], an estimate, until `cost_bench` measures
//! the handlers.
//!
//! - **CHAMPION_CREATE**'s opWork when its handler starts, 151,400: the
//!   envelope's; five reads present (the champion's Principal, its
//!   `BoundAt[(c, 0)]`, its wallet's Receivable, ChampionScan and the REP
//!   total), cap(c), and four absent (the Champion, the wallet's and the
//!   identity's AccountPolicy and `MergeWork[c]`); the consent's recovery
//!   at keyType 1's sigWork, 90,000; and compute 10,300. ChampionAt is
//!   written at a key no record holds, so it costs no read. A policy
//!   present fails before the recovery, below the bound. The founder's
//!   Principal is the envelope's read, so its FOUNDER flag costs none.
//! - **CHAMPION_UPDATE**'s, 35,400: the envelope's, the Champion and the
//!   REP total, cap(c), and compute 5,000.
//! - **STORE_ROOT_SET**'s, 30,700: the envelope's, the ChampionStore and
//!   compute 5,000.
//! - **CHAMPION_RELEASE**'s (rule version 18, `champion_keys`), 33,100:
//!   the envelope's, the Champion present, `ChampionRelease` absent and
//!   CHAMPION_UPDATE's compute, 5,000. Its new state is that one record,
//!   118 bytes. Its principal is the founder, so step 9's champion checks
//!   come on top only for a founder that is a champion, as for
//!   CHAMPION_UPDATE.
//! - **CHAMPION_LIST**'s (rule version 18, `champion_keys`), 61,900: the
//!   envelope's at its worst, a session key's, 27,000; the Champion,
//!   `ChampionRelease`, the day's Roster record, the roster entry, its
//!   address's AddressBinding and `ChampionListLast`, each present; the
//!   term's `ChampionTermKey` absent; and compute 10,300 [E]. Its new
//!   state is `ChampionListLast` at its most under the maxRosterKeys in
//!   force, 118 bytes and `ceil(keys / 8)` (`list_bytes`), which step 9's
//!   bound counts once (`admission_state`).
//! - **The term key's grant** (rule version 18, `term_key_grant`): a
//!   CAPABILITY_GRANT at a champion, its principal, with
//!   `granteeKeyType` 2 reads `ChampionRelease` present and the term's
//!   `ChampionTermKey` absent, 6,100, and writes that record, 178 bytes:
//!   its admission opWork rises by 6,100 and its least `maxWork` by
//!   15,000 at 50 RU a byte (`term_key_least`).
//! - **One key signs at a time** (rule version 18, `one_key`): a key-type-2
//!   key signing at a champion, its principal, reads `ChampionRelease`
//!   present, the block's term's `ChampionTermKey` absent and the term
//!   before's present, 9,800 at most. Step 9 isn't metered, so step 9's
//!   bound alone counts it, and the meter none.
//! - **Step 9's champion checks** (`CHECKS`), a champion's transaction
//!   and every STORE_ROOT_SET, 9,400: the Champion and the REP total,
//!   cap(c), and 1,000 of compute; 13,100 (`CHECKS_ZERO`) with the
//!   wallet's AddressBinding too, which finds the champion where the
//!   envelope doesn't read it: at principal zero, and from rule version
//!   17 at a shared account's principal, where a rule set that runs the
//!   champions without co-signing, which only a test composes
//!   (`Rules::champions_preview`), makes the read without charging it
//!   (chain-exec's `champions::binding_charged` decides, by the rule set
//!   at the block). The balances the daily cap measures after the handler
//!   are read outside the meter, as FeeSpend's. Every other transaction
//!   reads no record more: the marks ride on the Principal and the
//!   Receivable step 9 and the envelope read already.
//! - **The rating branch** (`BRANCH`), 4,700: RATING_SET's and PTDH_RATE's
//!   rating of a champion, of any matter, reads the Champion and
//!   cap(target) and runs the freeze rule.
//! - **The daily champion pass** (`PASS_UNIT`), system work after the
//!   rating scan, 13,100 RU and 1 record a champion: its ChampionAt entry,
//!   the Champion and the REP total, cap(c), and 1,000 of compute;
//!   ChampionScan is the step's shared record, once a block.
//! - **Step 9's bound** is the plain one, 5.4's, with the champion checks
//!   for a champion's transaction and for every STORE_ROOT_SET, at a
//!   champion or not, so its bound never depends on the flag: at a
//!   principal that is no champion its handler fails 0x100F, header field
//!   2 (`admission_checks`). For CHAMPION_LIST chain-exec's step 9 adds the
//!   list's new state at the maxRosterKeys in force (`admission_state`).
//!   The least `maxWork` that can't run out (`least_max_work`) adds the
//!   handler's worst new state to the plain bound, so for a list it is
//!   step 9's bound with no policy record.

use super::COLD_ABSENT_READ as ABSENT;
use super::COLD_PRESENT_READ as PRESENT;
use crate::header::SigEntry;
use crate::ops::{code, Op, TARGET_PRINCIPAL};
use crate::rules::Rules;

/// A wallet of p's envelope, rule version 6's 22,000 (5.4): no
/// WavesImport read.
pub const ENVELOPE: u64 = 22_000;
/// cap(c), the champion's TDH cap over its one bound wallet: 5.5's 1,000
/// a bound wallet.
pub const CAP_READS: u64 = super::RATING_PER_CAP_WALLET;
/// The champion checks' compute [E].
pub const CHECKS_COMPUTE: u64 = 1_000;
/// CHAMPION_CREATE's own reads present: the champion's Principal, its
/// `BoundAt[(c, 0)]`, its wallet's Receivable, ChampionScan and the REP
/// total, 18,500.
pub const CREATE_READS: u64 = 5 * PRESENT;
/// CHAMPION_CREATE's reads absent: the Champion, `AccountPolicy[ADDRESS
/// W]`, `AccountPolicy[c]` and `MergeWork[c]`, 9,600.
pub const CREATE_ABSENT: u64 = 4 * ABSENT;
/// The consent's recovery, keyType 1's sigWork.
pub const CONSENT_SIG: u64 = super::SECP256K1_SIG_WORK;
/// CHAMPION_CREATE's compute [E], PROFILE_REPLACE's.
pub const CREATE_COMPUTE: u64 = 10_300;
/// CHAMPION_UPDATE's and STORE_ROOT_SET's compute [E].
pub const UPDATE_COMPUTE: u64 = 5_000;
/// CHAMPION_CREATE's opWork when its handler starts: 151,400.
pub const CREATE_START: u64 = ENVELOPE + CREATE_READS + CAP_READS + CREATE_ABSENT + CONSENT_SIG + CREATE_COMPUTE;
/// CHAMPION_UPDATE's reads present: the Champion and the REP total.
pub const UPDATE_READS: u64 = 2 * PRESENT;
/// CHAMPION_UPDATE's opWork: the envelope's, its reads, cap(c) and the
/// compute, 35,400.
pub const UPDATE_START: u64 = ENVELOPE + UPDATE_READS + CAP_READS + UPDATE_COMPUTE;
/// STORE_ROOT_SET's: the envelope's, the ChampionStore and the compute,
/// 30,700.
pub const STORE_START: u64 = ENVELOPE + PRESENT + UPDATE_COMPUTE;
/// CHAMPION_RELEASE's (rule version 18): the envelope's, the Champion
/// present, `ChampionRelease` absent and CHAMPION_UPDATE's compute,
/// 33,100.
pub const RELEASE_START: u64 = ENVELOPE + PRESENT + ABSENT + UPDATE_COMPUTE;

/// Step 9's champion checks, a champion's transaction's and every
/// STORE_ROOT_SET's: the Champion and the REP total, each present, cap(c)
/// and the compute, 9,400.
pub const CHECKS: u64 = 2 * PRESENT + CAP_READS + CHECKS_COMPUTE;
/// The checks with the wallet's AddressBinding, which finds the champion
/// where the envelope doesn't read it, 13,100: at principal zero, and from
/// rule version 17 at a shared account's principal too. A rule set that
/// runs the champions without co-signing, which only a test composes
/// (`Rules::champions_preview`), reads it there and charges `CHECKS`.
pub const CHECKS_ZERO: u64 = CHECKS + PRESENT;
/// The rating branch: RATING_SET's and PTDH_RATE's rating of a champion,
/// of any matter, reads the Champion and cap(target), 4,700.
pub const BRANCH: u64 = PRESENT + CAP_READS;
/// The daily champion pass's unit from the system budget [E], one
/// champion: its ChampionAt entry, the Champion and the REP total, each
/// present, cap(c) and the checks' compute, 13,100. Starting and finishing
/// cost nothing, as the rating scan's.
pub const PASS_UNIT: u64 = 3 * PRESENT + CAP_READS + CHECKS_COMPUTE;
/// The records one unit writes: its Champion. ChampionScan is the step's
/// shared record, written once a block.
pub const PASS_RECORDS: u64 = 1;

/// Queue 3 checks the freeze interval and any held head, its position,
/// timer and lift marker. The daily champion pass has its own allowance.
pub const FREEZE_LAPSE: u64 = 26_100;

/// The Champion record's bytes: its 34-byte key, its 121-byte value and
/// 64, 219.
pub const CHAMPION_BYTES: u64 = 219;
/// A ChampionAt entry's: a 6-byte key, a 36-byte value and 64, 106.
pub const CHAMPION_AT_BYTES: u64 = 106;
/// ChampionScan's, written by the first champion: a 2-byte key, a 20-byte
/// value and 64, 86.
pub const CHAMPION_SCAN_BYTES: u64 = 86;
/// The Principal's growth at schemaVersion 2: its `flags` byte, the
/// champion's and a first founder's.
pub const PRINCIPAL_FLAG_BYTES: u64 = 1;
/// A Receivable at schemaVersion 2 the wallet had not (an imported wallet
/// that never signed): a 22-byte key, a 5-byte value and 64, 91.
pub const RECEIVABLE_V2_BYTES: u64 = 91;
/// CHAMPION_CREATE's worst new state: the Champion, its ChampionAt entry,
/// the first ChampionScan, the champion's flag byte, a first founder's
/// flag byte and a new Receivable, 504.
pub const CREATE_WORST_STATE: u64 =
    CHAMPION_BYTES + CHAMPION_AT_BYTES + CHAMPION_SCAN_BYTES + 2 * PRINCIPAL_FLAG_BYTES + RECEIVABLE_V2_BYTES;
/// A ChampionStore at its most: a 35-byte key, a 93-byte value with a
/// 64-byte CID and 64, 192. A later root rewrites it.
pub const STORE_WORST_STATE: u64 = 192;
/// CHAMPION_RELEASE's new state, its `ChampionRelease` record: a 34-byte
/// key, a 20-byte value (the slot and the time) and 64, 118.
pub const RELEASE_BYTES: u64 = 118;

/// From rule 19 a release also initializes the authenticated serving
/// history. The key, empty book and state record overhead charge once.
pub const SERVICE_BYTES: u64 = 34 + 4 + 32 + 32 + 8 + 8 + 2 + 64;

fn service_history(rules: &Rules) -> bool {
    matches!(rules.joint_version(), 19 | 20) && crate::champion_lifecycle::registration(rules)
}

/// The term key's grant's reads (rule version 18): the champion's
/// `ChampionRelease` present and its term's `ChampionTermKey` absent,
/// 6,100, whatever the reads find.
pub const TERM_KEY_READS: u64 = PRESENT + ABSENT;
/// Its new state, the `ChampionTermKey` record: a 38-byte key, a 76-byte
/// value (the keyId, the grantId and the time) and 64, 178.
pub const TERM_KEY_BYTES: u64 = 178;

/// What the term key's grant adds to CAPABILITY_GRANT's opWork at a
/// champion, its principal, under a rule set that runs champion key
/// creation (`Rules::champion_keys`): `TERM_KEY_READS` for a grant with
/// `granteeKeyType` 2, 0 for any other grant or operation. Step 9 adds it
/// to the bound and the meter at the champion's own principal; the rule
/// set at the block decides, whatever `ruleVersion` the header names.
pub fn term_key_grant(op: &Op, rules: &Rules) -> u64 {
    match op {
        Op::CapabilityGrant(o) if o.grantee_key_type == 2 && rules.champion_keys() => TERM_KEY_READS,
        _ => 0,
    }
}

/// What the term key's grant adds to the least `maxWork` step 9 admits:
/// its reads and its record at `stateRuPerByte`, 15,000 at 50; 0 where
/// `term_key_grant` is 0.
pub fn term_key_least(op: &Op, rules: &Rules) -> u64 {
    match term_key_grant(op, rules) {
        0 => 0,
        reads => reads.saturating_add(TERM_KEY_BYTES.saturating_mul(u64::from(rules.state_ru_per_byte))),
    }
}

/// The one-key rule's reads (rule version 18, "One key signs at a time"):
/// the champion's `ChampionRelease` present, the block's term's
/// `ChampionTermKey` absent and the term before's present, 9,800, whatever
/// the reads find (the draft rules).
pub const ONE_KEY_READS: u64 = PRESENT + ABSENT + PRESENT;

/// What the one-key rule adds to step 9's bound for a transaction signed
/// by a key of type `key_type` at a champion, its principal
/// (`at_champion`), under a rule set that runs champion key creation
/// (`Rules::champion_keys`): `ONE_KEY_READS` for key type 2, 0 otherwise.
/// Step 9 isn't metered, so the bound alone counts it: no meter adds it and
/// no fee charges it. The rule set at the block decides, whatever
/// `ruleVersion` the header names (the draft rules).
pub fn one_key(key_type: u8, at_champion: bool, rules: &Rules) -> u64 {
    if rules.champion_keys() && key_type == 2 && at_champion {
        ONE_KEY_READS
    } else {
        0
    }
}

/// CHAMPION_LIST's envelope (rule version 18), a session key's, its worst:
/// its SessionKey and Capability in place of the binding, 23,300, and the
/// wallet balance that pays when p's falls short, 3,700 more, 27,000. A
/// wallet of p and principal zero, whose envelopes read less, pay the same.
pub const LIST_ENVELOPE: u64 = 27_000;
/// CHAMPION_LIST's reads present: the Champion, `ChampionRelease`, the
/// day's Roster record, the roster entry, the entry's address's
/// AddressBinding, whichever way role 0 signs, and `ChampionListLast`,
/// 22,200.
pub const LIST_READS: u64 = 6 * PRESENT;
/// CHAMPION_LIST's compute [E], as the section counts it: the roster
/// entry's LT-sum proof and the bitmap. A node proves each roster list
/// whole before execution reads it, so the handler reads the entry and
/// hashes nothing; the figure stays.
pub const LIST_COMPUTE: u64 = 10_300;
/// CHAMPION_LIST's opWork when its handler starts, and at admission: the
/// envelope's, its reads, the term's `ChampionTermKey` absent and the
/// compute, 61,900.
pub const LIST_START: u64 = LIST_ENVELOPE + LIST_READS + ABSENT + LIST_COMPUTE;
/// Accepted list materialization. Count seven reads each for the start
/// and draw, the indexed predecessor and its two decisions, two lookups
/// per daily redraw after the first seven days of a thirty-day term,
/// and the five cut-finality reads. Count one weighted selection per seat and
/// one earlier exclusion check per distinct holder. The holder count
/// cannot exceed the seat count. No decoded key is assumed to survive.
pub(super) fn list_endorsements(rules: &Rules) -> Option<u64> {
    let prices = rules.prices();
    let p = prices.faults();
    let seats = crate::champion_keys::JOINT_SEATS as u64;
    let chronology = 1 + 2 + 2 * (30 - 7) + 5;
    let accesses = (7 + 7 + chronology + 2 * seats).checked_mul(prices.read())?;
    let key = p.key().checked_sub(p.vote())?.checked_add(p.signer())?;
    p.vote().checked_add(seats.checked_mul(key)?)?.checked_add(accesses)
}

/// `ChampionListLast`'s bytes besides its bitmap: a 34-byte key, the
/// value's 20 (its header, the window, the day and the bitmap's length)
/// and 64, 118.
pub const LIST_FIXED_BYTES: u64 = 118;

/// CHAMPION_LIST's worst new state at a roster bound of `keys` keys, the
/// maxRosterKeys in force: `ChampionListLast` created at its most, 118
/// bytes and `ceil(keys / 8)`; 1,843 at 13,796 keys and 4,118 at the
/// bound, 32,000.
pub fn list_bytes(keys: u16) -> u64 {
    LIST_FIXED_BYTES + u64::from(keys).div_ceil(8)
}

/// Step 9's champion checks for a champion's transaction, with the
/// wallet's AddressBinding charged (`binding`) or not: `CHECKS_ZERO` or
/// `CHECKS`. Rule version 17 charges it at principal zero and at a
/// shared account's principal ("Founder-run champions: rule version 17",
/// "Records and work", the draft rules);
/// the champions' preview, which runs them without co-signing, at
/// principal zero only. chain-exec's `champions::binding_charged`
/// decides, by the rule set at the block.
pub fn checks(binding: bool) -> u64 {
    if binding {
        CHECKS_ZERO
    } else {
        CHECKS
    }
}

/// Step 9's champion checks a transaction's admission counts, in its
/// bound and its meter alike: `checks` for a champion's transaction
/// (`champion_tx`), with the binding charged or not (`binding`), and
/// `CHECKS` for every STORE_ROOT_SET, a champion's or not, so its bound
/// never depends on the flag; 0 for any other. `binding` holds at
/// principal zero, and from rule version 17 at a shared account's
/// principal too; the champions' preview, without co-signing, holds it at
/// principal zero only (chain-exec's `champions::binding_charged`).
pub fn admission_checks(champion_tx: bool, op: &Op, binding: bool) -> u64 {
    if champion_tx {
        checks(binding)
    } else if matches!(op, Op::StoreRootSet(_)) {
        CHECKS
    } else {
        0
    }
}

/// The champions' opWork when the handler starts, or `None` for an
/// operation they do not add.
pub fn op_work(op_type: u16) -> Option<u64> {
    Some(match op_type {
        code::CHAMPION_CREATE => CREATE_START,
        code::CHAMPION_UPDATE => UPDATE_START,
        code::STORE_ROOT_SET => STORE_START,
        code::CHAMPION_RELEASE => RELEASE_START,
        code::CHAMPION_LIST => LIST_START,
        _ => return None,
    })
}

/// What the champions add to another operation's admission opWork under a
/// rule set that runs them: RATING_SET of a principal may run the rating
/// branch, `BRANCH`. The body doesn't show whether the target is a
/// champion, so every such rating counts it. 0 otherwise. PTDH_RATE counts
/// it through `rating_extra`.
pub fn admission_extra(op: &Op, rules: &Rules) -> u64 {
    match op {
        Op::RatingSet(o) => rating_extra(o.target_kind, rules),
        _ => 0,
    }
}

/// The rating branch's bound for a rating of target kind `target_kind`:
/// `BRANCH` for a principal under a rule set that runs the champions, 0
/// otherwise.
pub fn rating_extra(target_kind: u8, rules: &Rules) -> u64 {
    if rules.champions() && target_kind == TARGET_PRINCIPAL {
        BRANCH
    } else {
        0
    }
}

pub(super) fn closure(rules: &Rules) -> bool {
    amendments(rules) && rules.runs(crate::champion_lifecycle::DISSOLVE, 1)
}

pub(super) fn amendments(rules: &Rules) -> bool {
    rules.runs(crate::champion_lifecycle::CHARTER, 1) && crate::champion_lifecycle::registration(rules)
}

/// The handler's worst new state under `rules`: CHAMPION_LIST's counts
/// the maxRosterKeys in force (`list_bytes`). `None` for another
/// operation.
pub fn worst_state(op: &Op, rules: &Rules) -> Option<u64> {
    Some(match op {
        Op::ChampionCreate(_) if amendments(rules) => CREATE_WORST_STATE + 182,
        Op::ChampionCreate(_) => CREATE_WORST_STATE,
        Op::ChampionUpdate(_) => 0,
        Op::StoreRootSet(_) => STORE_WORST_STATE,
        Op::ChampionRelease(_) => RELEASE_BYTES + u64::from(service_history(rules)) * SERVICE_BYTES,
        Op::ChampionList(_) => list_bytes(rules.max_roster_keys),
        _ => return None,
    })
}

/// The new state step 9's bound counts for an operation besides
/// `admission_bound`, in RU: CHAMPION_LIST's `ChampionListLast` created at
/// its most under the maxRosterKeys in force (`list_bytes`), at
/// `stateRuPerByte`; 0 for any other operation. At 50 RU a byte that is
/// 92,150 at 13,796 keys and 205,900 at the bound, 32,000. Chain-exec's
/// step 9 adds it to its bound once (`tx::least_of`), and chain-api's
/// draft adds it the same way. `admission_bound` leaves it out;
/// `least_max_work` counts the same bytes once, as the handler's worst new
/// state (`worst_state`).
pub fn admission_state(op: &Op, rules: &Rules) -> u64 {
    match op {
        Op::ChampionRelease(_) if service_history(rules) => SERVICE_BYTES
            .saturating_mul(u64::from(rules.state_ru_per_byte))
            .saturating_add(rules.prices().read().saturating_mul(2)),
        Op::ChampionList(_) => list_bytes(rules.max_roster_keys).saturating_mul(u64::from(rules.state_ru_per_byte)),
        _ => 0,
    }
}

/// The least `maxWork` that can't run out for a wallet with no policy:
/// step 9's bound (`work::admission_bound`, the plain one), with the
/// champion checks for STORE_ROOT_SET, which carries them at any
/// principal, and the handler's worst new state at `stateRuPerByte`.
/// CHAMPION_CREATE, CHAMPION_UPDATE, CHAMPION_RELEASE and CHAMPION_LIST
/// need the checks on top when a champion founds, updates, releases or
/// sends a list. `None` for another operation, or one the rule set doesn't
/// price.
pub fn least_max_work(op: &Op, sigs: &[SigEntry], rules: &Rules) -> Option<u64> {
    let bound = super::admission_bound(op, sigs, rules, false)?;
    let checks = match op {
        Op::StoreRootSet(_) => CHECKS,
        Op::ChampionRelease(_) if service_history(rules) => rules.prices().read().saturating_mul(2),
        _ => 0,
    };
    let state = worst_state(op, rules)?.saturating_mul(u64::from(rules.state_ru_per_byte));
    Some(bound.saturating_add(checks).saturating_add(state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::champion_keys::ChampionRelease;
    use crate::champions::{ChampionCreate, ChampionUpdate, StoreRootSet};

    #[test]
    fn origin_and_amendment_read_and_storage_bounds_are_selected_together() {
        use crate::champion_lifecycle::CHARTER;
        use crate::work::{base_op_work_in, operation_base};
        let create = Op::ChampionCreate(ChampionCreate::default());
        let update = Op::ChampionUpdate(ChampionUpdate::default());
        let charter = Op::ChampionUpdate(ChampionUpdate {
            fields: crate::champions::UPDATE_CHARTER,
            charter_hash: [7; 32],
            ..Default::default()
        });
        let sig = SigEntry { role: crate::header::ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] };
        let mut r = Rules::v1(crate::ids::NETWORK_ID_CHAIN_1);
        for version in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.version = version;
            r.define(crate::versions::definition(version).unwrap());
            if let Some(params) = crate::versions::entry_params(version) {
                r.apply_params(&params).unwrap();
            }
            if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                r.currency_asset = crate::ids::asset_6529();
                r.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            }
            if version < 17 {
                assert!(!amendments(&r));
                continue;
            }
            let enabled = version >= 19;
            assert_eq!(amendments(&r), enabled);
            assert_eq!(r.accepts_op(CHARTER, 1), enabled);
            let extra = if enabled { 182 } else { 0 };
            assert_eq!(worst_state(&create, &r), Some(504 + extra));
            assert_eq!(worst_state(&update, &r), Some(0));
            assert_eq!(operation_base(&create, &r), Some(if enabled { 161_000 } else { 151_400 }));
            assert_eq!(operation_base(&update, &r), Some(if enabled { 42_800 } else { 35_400 }));
            assert_eq!(operation_base(&charter, &r), Some(if enabled { 46_500 } else { 35_400 }));
            assert_eq!(crate::work::admission_op_work(&charter, &r), operation_base(&charter, &r));
            let one = std::slice::from_ref(&sig);
            for (op, bytes) in [(&create, 504 + extra), (&update, 0), (&charter, 0)] {
                let bound = crate::work::admission_bound(op, one, &r, false).unwrap();
                assert_eq!(least_max_work(op, one, &r), Some(bound + bytes * u64::from(r.state_ru_per_byte)));
            }
            if enabled {
                assert_eq!(base_op_work_in(CHARTER, &r), Some(490_500));
                let notice = crate::champion_lifecycle::DISSOLVE;
                assert!(r.runs(notice, 1) && r.accepts_op(notice, 1));
                assert_eq!(base_op_work_in(notice, &r), Some(290_700));
                assert_eq!(base_op_work_in(notice, &r), 250_000u64.checked_add(11 * r.prices().read()));
                assert_eq!(crate::champion_lifecycle::state_bytes(notice), Some(1024));
                let mut absent = r.clone();
                absent.ops.retain(|entry| *entry != (notice, 1));
                assert!(!absent.accepts_op(notice, 1));
                assert_eq!(base_op_work_in(notice, &absent), None);
                assert_eq!(crate::champion_lifecycle::state_bytes(CHARTER), Some(1024));
                for wallets in 1..=16 {
                    for fixed in [12, 17] {
                        assert!(250_000 + (fixed + 3 * wallets) * r.prices().read() <= 490_500);
                    }
                }
                let mut missing = r.clone();
                missing.ops.retain(|entry| *entry != (CHARTER, 1));
                assert!(!amendments(&missing) && !missing.accepts_op(CHARTER, 1));
                assert_eq!(worst_state(&create, &missing), Some(504));
                assert_eq!(operation_base(&create, &missing), Some(151_400));
                assert_eq!(base_op_work_in(CHARTER, &missing), None);
            }
        }
    }

    /// The spec's figures: the starts, the checks, the branch, the pass's
    /// unit and the worst new state.
    #[test]
    fn the_specs_figures() {
        assert_eq!((CREATE_START, UPDATE_START, STORE_START, RELEASE_START), (151_400, 35_400, 30_700, 33_100));
        assert_eq!(CREATE_ABSENT, 9_600);
        assert_eq!((CHECKS, CHECKS_ZERO, BRANCH, PASS_UNIT, PASS_RECORDS), (9_400, 13_100, 4_700, 13_100, 1));
        assert_eq!((checks(false), checks(true)), (CHECKS, CHECKS_ZERO));
        assert_eq!(CAP_READS, 1_000);
        assert_eq!((CREATE_WORST_STATE, STORE_WORST_STATE), (504, 192));
        assert_eq!(op_work(code::CHAMPION_CREATE), Some(151_400));
        assert_eq!(op_work(code::CHAMPION_RELEASE), Some(33_100));
        assert_eq!(op_work(code::MODEL_WITHDRAW), None);
        let r = Rules::champions_preview([3; 32]);
        let create = Op::ChampionCreate(ChampionCreate::default());
        assert_eq!(worst_state(&create, &r), Some(504));
        assert_eq!(worst_state(&Op::ChampionUpdate(ChampionUpdate::default()), &r), Some(0));
        let store = Op::StoreRootSet(StoreRootSet::default());
        assert_eq!(worst_state(&store, &r), Some(192));
        let release = Op::ChampionRelease(ChampionRelease::default());
        assert_eq!(worst_state(&release, &r), Some(118));
        assert_eq!(admission_checks(false, &release, false), 0);
        // The checks: a champion's transaction's with the binding charged
        // or not, and every STORE_ROOT_SET's at any principal.
        let update = Op::ChampionUpdate(ChampionUpdate::default());
        assert_eq!(admission_checks(true, &update, false), CHECKS);
        assert_eq!(admission_checks(true, &update, true), CHECKS_ZERO);
        assert_eq!(admission_checks(false, &update, false), 0);
        assert_eq!(admission_checks(false, &create, false), 0);
        assert_eq!((admission_checks(false, &store, false), admission_checks(true, &store, false)), (CHECKS, CHECKS));
        assert_eq!(crate::work::base_op_work_in(code::CHAMPION_CREATE, &r), Some(151_400));
        assert_eq!(crate::work::base_op_work_in(code::STORE_ROOT_SET, &r), Some(30_700));
        let sigs = [SigEntry { role: crate::header::ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] }];
        let plain = crate::work::admission_bound(&store, &sigs, &r, false).unwrap();
        assert_eq!(least_max_work(&store, &sigs, &r), Some(plain + CHECKS + 192 * u64::from(r.state_ru_per_byte)));
        let plain = crate::work::admission_bound(&create, &sigs, &r, false).unwrap();
        assert_eq!(least_max_work(&create, &sigs, &r), Some(plain + 504 * u64::from(r.state_ru_per_byte)));
    }

    /// The spec's prices at stateRuPerByte 50 with one keyType 1
    /// signature: step 9's bound (admission, sigWork 90,000 and the
    /// envelope's 236 bytes) and the least maxWork, STORE_ROOT_SET's with
    /// the champion checks at any principal (admission 40,100).
    #[test]
    fn the_specs_bounds_at_50() {
        let r = Rules::champions_preview([3; 32]);
        assert_eq!(r.state_ru_per_byte, 50);
        let sigs = [SigEntry { role: crate::header::ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] }];
        let create = Op::ChampionCreate(ChampionCreate::default());
        let update = Op::ChampionUpdate(ChampionUpdate::default());
        let store = Op::StoreRootSet(StoreRootSet::default());
        let bound = |op: &Op| crate::work::admission_bound(op, &sigs, &r, false).unwrap();
        assert_eq!((bound(&create), bound(&update), bound(&store) + CHECKS), (253_200, 137_200, 141_900));
        assert_eq!(STORE_START + admission_checks(false, &store, false), 40_100);
        let least = |op: &Op| least_max_work(op, &sigs, &r).unwrap();
        assert_eq!((least(&create), least(&update), least(&store)), (278_400, 137_200, 151_500));
    }

    #[test]
    fn joint_list_pays_once_for_the_cold_draw() {
        for version in [19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let mut rules = Rules::v1(crate::ids::NETWORK_ID_CHAIN_1);
            for n in 1..=version {
                rules.version = n;
                rules.define(crate::versions::definition(n).unwrap());
                if let Some(entries) = crate::versions::entry_params(n) {
                    rules.apply_params(&entries).unwrap();
                }
            }
            let op = Op::ChampionList(Box::default());
            if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                rules.currency_asset = crate::ids::asset_6529();
                rules.issuance_start_day = 20_810;
                rules.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            }
            assert!(rules.joint_19(), "rule {version}");
            assert_eq!(list_endorsements(&rules), Some(1_775_376));
            let old = LIST_START + u64::from(closure(&rules)) * rules.prices().read();
            let base = old + 1_775_376;
            assert_eq!(super::super::operation_base(&op, &rules), Some(base));
            for (keys, bytes) in [(13_796, 1_843), (32_000, 4_118)] {
                rules.max_roster_keys = keys;
                for (key_type, cost) in [(1, 90_000), (2, 20_000), (5, 135_000), (6, 135_000)] {
                    let sigs = [SigEntry {
                        role: crate::header::ROLE_SIGNER,
                        key_type,
                        sig: vec![0; if key_type == 2 { 64 } else { 65 }],
                        proof: vec![],
                    }];
                    let expected = base + cost + (236 + bytes) * 50;
                    assert_eq!(least_max_work(&op, &sigs, &rules), Some(expected));
                    let policy = super::super::admission_bound(&op, &sigs, &rules, true).unwrap();
                    assert_eq!(policy + bytes * 50, expected + super::super::POLICY_READ_MAX);
                    assert!(policy + bytes * 50 < rules.max_tx_work);
                }
            }
        }
    }

    /// CHAMPION_LIST's figures (rule version 18): opWork 61,900, the
    /// envelope's 27,000, six reads present, the term key absent and
    /// compute 10,300, when its handler starts and at admission; its new
    /// state 118 bytes and `ceil(keys / 8)` at the maxRosterKeys in force,
    /// 1,843 at today's 13,796 and 4,118 at the bound, 32,000, a byte more
    /// from each key past a multiple of 8; and its least maxWork at
    /// stateRuPerByte 50 with no policy record, at today's keys and at the
    /// bound, for each signer the section prices: a keyType 1 wallet,
    /// keyType 5 or 6, and an Ed25519 session key.
    #[test]
    fn the_lists_figures() {
        use crate::champion_keys::ChampionList;
        assert_eq!((LIST_ENVELOPE, LIST_READS, LIST_COMPUTE, LIST_FIXED_BYTES), (27_000, 22_200, 10_300, 118));
        assert_eq!(LIST_START, 27_000 + 22_200 + 2_400 + 10_300);
        assert_eq!((LIST_START, op_work(code::CHAMPION_LIST)), (61_900, Some(61_900)));
        assert_eq!(LIST_FIXED_BYTES, 34 + (4 + 8 + 4 + 4) + 64);
        assert_eq!((list_bytes(13_796), list_bytes(32_000)), (1_843, 4_118));
        assert_eq!((list_bytes(0), list_bytes(13_800), list_bytes(13_801)), (118, 1_843, 1_844));
        let r = Rules::champions_preview([3; 32]);
        assert_eq!(r.max_roster_keys, 13_796);
        assert_eq!(crate::work::base_op_work_in(code::CHAMPION_LIST, &r), Some(61_900));
        let list = Op::ChampionList(Box::<ChampionList>::default());
        assert_eq!(worst_state(&list, &r), Some(1_843));
        let bound = Rules { max_roster_keys: 32_000, ..r.clone() };
        assert_eq!(worst_state(&list, &bound), Some(4_118));
        // The least maxWork: opWork, sigWork, the envelope's 236 bytes and
        // the new state, at 50 RU a byte. A keyType 1 wallet at today's keys
        // is 61,900 + 90,000 + 11,800 + 92,150.
        assert_eq!(r.state_ru_per_byte, 50);
        let one = SigEntry { role: crate::header::ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] };
        let signer = |key_type, len| [SigEntry { key_type, sig: vec![0; len], ..one.clone() }];
        for (what, sigs, today, at_bound) in [
            ("keyType 1", signer(1, 65), 255_850, 369_600),
            ("keyType 5", signer(5, 65), 300_850, 414_600),
            ("keyType 6", signer(6, 65), 300_850, 414_600),
            ("an Ed25519 session key", signer(2, 64), 185_850, 299_600),
        ] {
            assert_eq!(least_max_work(&list, &sigs, &r), Some(today), "{what}");
            assert_eq!(least_max_work(&list, &sigs, &bound), Some(at_bound), "{what} at the bound");
        }
        let small = Rules { max_roster_keys: 9, ..r };
        assert_eq!(worst_state(&list, &small), Some(120));
    }

    /// What step 9 counts for a list besides the plain bound: its new
    /// state at the maxRosterKeys in force, at 50 RU a byte 92,150 at
    /// today's 13,796 keys and 205,900 at the bound, 32,000; nothing for
    /// another operation. The plain bound leaves it out, so the least
    /// maxWork, the plain bound and the worst new state, counts it once.
    #[test]
    fn the_lists_admission_state() {
        use crate::champion_keys::ChampionList;
        let r = Rules::champions_preview([3; 32]);
        let list = Op::ChampionList(Box::<ChampionList>::default());
        assert_eq!(admission_state(&list, &r), 92_150);
        let bound = Rules { max_roster_keys: 32_000, ..r.clone() };
        assert_eq!(admission_state(&list, &bound), 205_900);
        assert_eq!(admission_state(&Op::ChampionRelease(ChampionRelease::default()), &r), 0);
        let sigs = [SigEntry { role: crate::header::ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] }];
        let plain = crate::work::admission_bound(&list, &sigs, &r, false).unwrap();
        assert_eq!(plain, 61_900 + 90_000 + 11_800, "the plain bound has no list state");
        assert_eq!(least_max_work(&list, &sigs, &r), Some(plain + admission_state(&list, &r)));
        assert_eq!(least_max_work(&list, &sigs, &r), Some(255_850));
    }

    /// The rating branch's bound: a rating of a principal under the
    /// champions only.
    #[test]
    fn the_rating_branch_in_admission() {
        let r = Rules::champions_preview([3; 32]);
        assert_eq!(rating_extra(TARGET_PRINCIPAL, &r), BRANCH);
        assert_eq!(rating_extra(crate::ops::TARGET_WAVE, &r), 0);
        let before = Rules::v1([3; 32]);
        assert_eq!(rating_extra(TARGET_PRINCIPAL, &before), 0);
    }

    /// The term key's grant (rule version 18): 6,100 RU of reads and a
    /// 178-byte record, 15,000 on the least maxWork at 50 RU a byte, for a
    /// grant with granteeKeyType 2 under a rule set that runs champion key
    /// creation; nothing for keyType 1, for another operation, or under
    /// rule version 17's rule set.
    #[test]
    fn the_term_key_grants_figures() {
        use crate::ops::{CapabilityGrant, GRANTEE_KEY};
        assert_eq!((TERM_KEY_READS, TERM_KEY_BYTES), (6_100, 178));
        assert_eq!(TERM_KEY_BYTES, 38 + 4 + (32 + 32 + 8) + 64);
        let champs = Rules::champions_preview([3; 32]);
        let r17 = crate::cosign::opened(Rules { version: crate::cosign::FROM_RULE_VERSION, ..champs }, 17);
        let r18 = crate::champion_keys::opened(Rules { version: crate::champion_keys::RULE_VERSION, ..r17.clone() });
        assert!(r18.champion_keys() && !r17.champion_keys());
        assert_eq!(r18.state_ru_per_byte, 50);
        let grant = |key_type| {
            Op::CapabilityGrant(CapabilityGrant {
                grantee_kind: GRANTEE_KEY,
                grantee: [7; 32],
                grantee_key_type: key_type,
                grantee_public_key: vec![],
                ops: vec![],
                flags: 0,
                scopes: vec![],
                budgets: vec![],
                not_before: 0,
                expires_at: 1,
                accept_mode: 1,
            })
        };
        assert_eq!((term_key_grant(&grant(2), &r18), term_key_least(&grant(2), &r18)), (6_100, 15_000));
        for (what, op, r) in [
            ("keyType 1", grant(1), &r18),
            ("another operation", Op::ChampionRelease(ChampionRelease::default()), &r18),
            ("rule version 17", grant(2), &r17),
        ] {
            assert_eq!((term_key_grant(&op, r), term_key_least(&op, r)), (0, 0), "{what}");
        }
    }

    /// The one-key rule (rule version 18): 9,800 RU of reads in step 9's
    /// bound, the release present, the block's term's key absent and the
    /// term before's present, for a key-type-2 key at a champion under a
    /// rule set that runs champion key creation; nothing for key type 1, at
    /// a principal that is no champion, or under rule version 17's rule set.
    #[test]
    fn the_one_key_rules_figures() {
        assert_eq!(ONE_KEY_READS, 3_700 + 2_400 + 3_700);
        assert_eq!(ONE_KEY_READS, 9_800);
        let champs = Rules::champions_preview([3; 32]);
        let r17 = crate::cosign::opened(Rules { version: crate::cosign::FROM_RULE_VERSION, ..champs }, 17);
        let r18 = crate::champion_keys::opened(Rules { version: crate::champion_keys::RULE_VERSION, ..r17.clone() });
        assert!(r18.champion_keys() && !r17.champion_keys());
        assert_eq!(one_key(2, true, &r18), 9_800);
        for (what, key_type, at_champion, r) in
            [("key type 1", 1, true, &r18), ("no champion", 2, false, &r18), ("rule version 17", 2, true, &r17)]
        {
            assert_eq!(one_key(key_type, at_champion, r), 0, "{what}");
        }
    }

    /// The records' sizes, from their fields.
    #[test]
    fn the_record_sizes() {
        assert_eq!(CHAMPION_BYTES, 34 + 4 + (32 + 32 + 16 + 4 + 16 + 1 + 8 + 8) + 64);
        assert_eq!(CHAMPION_AT_BYTES, 6 + 4 + 32 + 64);
        assert_eq!(CHAMPION_SCAN_BYTES, 2 + 4 + 16 + 64);
        assert_eq!(RECEIVABLE_V2_BYTES, 22 + 4 + 1 + 64);
        assert_eq!(STORE_WORST_STATE, 35 + 4 + (1 + 4 + 4 + 64 + 8 + 8) + 64);
        assert_eq!(RELEASE_BYTES, 34 + 4 + (8 + 8) + 64);
    }
}
