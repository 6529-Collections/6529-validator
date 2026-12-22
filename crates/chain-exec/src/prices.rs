//! Execution's own prices by rule set (CHAIN-SPEC 5.4, 5.3, 5.7, 8.1,
//! 8.4, 8.5): each a count of reads at 5.4's read
//! price, plus its compute, rebuilt from the 9 November figures by 5.4's
//! `from_reads`. Rule version 1 reads at 3,700 RU; rule set L, the
//! vectors' rule set for [L] text (appendix A), keeps the 9 November
//! figures, the reference's `prices.L_PRICES`. A caller takes
//! `Prices::of(rules)` for the rule set in force, never a bare number, so
//! one path prices both rule sets. The read and write figures, the
//! transaction prices (opWork, AUTH's work and bounds, TDH_DAILY_APPLY)
//! are chain-tx's (`Rules::prices`), and the settle's chain-econ's
//! (`SettleRules::work`).
//!
//! Two kinds of price (5.4): a consensus price decides what fits the system
//! budget (the roster scan, the class-S raise, the binding step and
//! MERGE_WORK's room); a performance statement prices
//! work outside every budget and changes no state (the roster fix, the
//! exact shortcut, a gap epoch's processing, FAULTS' state work). Under
//! 5.4's write rule only AUTH's, FAULTS' and VOTES' state work prices a
//! write: a system step's commit is outside RU in rule version 1
//! (`raise_write` 0), and rule set L's 9 November figures keep the price
//! they had.

use chain_tx::rules::{PriceTable, Rules};
use chain_tx::work::from_reads;

/// The roster fix by entries (8.1), a performance statement: each row its
/// reads and its compute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixPrices {
    /// An entry of the day before's roster, for the accounts it carries.
    previous: u64,
    /// A candidate: its CandidateAt entry read, and its rank.
    candidate: u64,
    /// An admitted account: its AccountKeys read.
    account: u64,
    /// Each NAMED key there, compute only: its order and slice, and a kept
    /// key's keyId and leaf.
    key: u64,
    /// Each admitted address account: its wallet's leaf, for its party.
    party: u64,
    /// Rule version 2's seat order (8.1, the
    /// reference's WORK_FIX_SEAT): a ValidatorAuth read for the seat's
    /// `authVersion`, an admitted address account of a cid of two or more.
    /// Rule version 1 reads none.
    seat: u64,
    /// Rule version 12's seat (P61 "Identity validator seat: rule version
    /// 12", the reference's WORK_FIX_SEAT_IDENTITY): from rule version 12,
    /// an admitted address account's AddressBinding, its identity's
    /// AccountPolicy and ValidatorSeat, a read each. Earlier rule versions
    /// read none.
    seat_identity: u64,
}

impl FixPrices {
    pub const fn previous(&self) -> u64 {
        self.previous
    }

    pub const fn candidate(&self) -> u64 {
        self.candidate
    }

    pub const fn account(&self) -> u64 {
        self.account
    }

    pub const fn key(&self) -> u64 {
        self.key
    }

    pub const fn party(&self) -> u64 {
        self.party
    }

    pub const fn seat_identity(&self) -> u64 {
        self.seat_identity
    }

    pub const fn seat(&self) -> u64 {
        self.seat
    }
}

/// The fix by records (`roster::fix_by_records`), the guards' oracle: a
/// candidate's records, its Incident, and each admitted account's whole
/// key list. Its previous-entry and party rows are the fix's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordsPrices {
    candidate: u64,
    incident: u64,
    key: u64,
    dropped: u64,
}

impl RecordsPrices {
    pub const fn candidate(&self) -> u64 {
        self.candidate
    }

    pub const fn incident(&self) -> u64 {
        self.incident
    }

    pub const fn key(&self) -> u64 {
        self.key
    }

    pub const fn dropped(&self) -> u64 {
        self.dropped
    }
}

/// [L] The binding step's and MERGE_WORK's prices (5.7, "Cost"), consensus
/// prices. The step's write prices (a binding, a record, a merge's start,
/// a proof) are compute and the same in both rule sets
/// (`bindings::cost`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingPrices {
    /// A changed address, in phase 1 and again in phase 2; plus a wallet
    /// read per other wallet of its cluster.
    changed: u64,
    /// A wallet the rule reads, once each: its leaf, binding and records.
    wallet: u64,
    /// The rule, per principal.
    principal: u64,
    /// A PRINCIPAL number in phase 3, the weekly check.
    number: u64,
    /// What must remain of the budget for a unit or a free step to start
    /// after the block's first unit, the binding step's and MERGE_WORK's.
    min_room: u64,
}

impl BindingPrices {
    pub const fn changed(&self) -> u64 {
        self.changed
    }

    pub const fn wallet(&self) -> u64 {
        self.wallet
    }

    pub const fn principal(&self) -> u64 {
        self.principal
    }

    pub const fn number(&self) -> u64 {
        self.number
    }

    pub const fn min_room(&self) -> u64 {
        self.min_room
    }
}

/// Execution's prices of one rule set. Its fields, and the fields of the
/// three tables it holds, are private to this module and read through
/// getters of the same names, as chain-tx's `work::Prices`' are: no code
/// outside prices.rs, in this crate or another, makes a table by a literal
/// or a struct update, or changes a price of a copy of one. It reads a rule
/// set's table (`Prices::of`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prices {
    /// A record read and a record written, AUTH's and FAULTS' state work
    /// (8.1, 8.5).
    read: u64,
    commit: u64,
    fix: FixPrices,
    records: RecordsPrices,
    /// The roster scan's step (a consensus price): 1,500 of compute and
    /// three reads; and each wallet its cap reads, two reads.
    scan_account: u64,
    scan_wallet: u64,
    /// The exact shortcut (8.1), a performance statement: gate 4's
    /// candidate, its entry read; an account's ValidatorAuth, for its
    /// active flag; each entry of gate 2's two lists at `fix.previous`.
    settled_candidate: u64,
    settled_account: u64,
    /// A gap epoch's epoch processing (8.4), a performance statement:
    /// three reads and 500 of compute.
    epoch_step: u64,
    /// A raise unit (8.5), a consensus price: FaultRaise, FaultDay and the
    /// roster entry; each read of the naming; and its writes, 0 under rule
    /// version 1's write rule (5.4).
    raise_unit: u64,
    raise_read: u64,
    raise_write: u64,
    /// The lapse sweep (8.1), a consensus price: each entry a step reaches,
    /// its CandidateAt read; each removal, the leaving ValidatorAuth, the
    /// list's last entry and the moved account's ValidatorAuth; and each
    /// LapseBits record a block reads. A fix that finds a pass under way
    /// reads every chunk to rewrite its marks, at `fix_chunk`.
    sweep_entry: u64,
    sweep_removal: u64,
    sweep_chunk: u64,
    fix_chunk: u64,
    binding: BindingPrices,
    /// The queue's items (5.8) and the rating scan (5.6), consensus prices
    /// from the system budget.
    items: ItemPrices,
    scan: ScanPrices,
}

/// The queue's item prices (5.8): GRANT_END's, and NAMESPACE_CLEANUP's,
/// which does GRANT_END's fold; HANDLE_COOLDOWN_END's; and every other
/// kind's but KEEP_DUE's and PROPOSAL_PURGE's, which their data sets
/// (`items::item_cost_at`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ItemPrices {
    grant_end: u64,
    handle_cooldown_end: u64,
    other: u64,
    /// The proposal items (P61 1.12): PROPOSAL_END, and PROPOSAL_PURGE's base
    /// and per approver (`handlers::proposal::purge_work_at`).
    proposal_end: u64,
    purge_base: u64,
    purge_per_approver: u64,
}

impl ItemPrices {
    pub const fn grant_end(&self) -> u64 {
        self.grant_end
    }

    pub const fn handle_cooldown_end(&self) -> u64 {
        self.handle_cooldown_end
    }

    pub const fn other(&self) -> u64 {
        self.other
    }

    pub const fn proposal_end(&self) -> u64 {
        self.proposal_end
    }

    pub const fn purge_base(&self) -> u64 {
        self.purge_base
    }

    pub const fn purge_per_approver(&self) -> u64 {
        self.purge_per_approver
    }
}

/// The rating scan's prices (5.6): a rater checked, each wallet its cap
/// reads, and a rating reduced (`ratings::scan::step_priced`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanPrices {
    rater_checked: u64,
    cap_wallet: u64,
    rating_reduced: u64,
}

impl ScanPrices {
    /// The 9 November figures, which rule version 1's and rule set L's
    /// tables keep (`ratings::scan`'s and `ratings::cap`'s constants, on
    /// no L_PRICES row).
    pub const NOVEMBER_9: ScanPrices = ScanPrices {
        rater_checked: crate::ratings::scan::RATER_CHECK_WORK,
        cap_wallet: crate::ratings::cap::CAP_WALLET_WORK,
        rating_reduced: crate::ratings::scan::RATING_REDUCED_WORK,
    };

    pub const fn rater_checked(&self) -> u64 {
        self.rater_checked
    }

    pub const fn cap_wallet(&self) -> u64 {
        self.cap_wallet
    }

    pub const fn rating_reduced(&self) -> u64 {
        self.rating_reduced
    }
}

impl Prices {
    const fn at(read: u64, commit: u64, raise_write: u64) -> Prices {
        Prices {
            read,
            commit,
            fix: FixPrices {
                previous: from_reads(500, 0, read),
                candidate: from_reads(1_000, 500, read),
                account: from_reads(500, 0, read),
                key: 500,
                party: from_reads(500, 0, read),
                seat: from_reads(500, 0, read),
                seat_identity: from_reads(500, 0, read),
            },
            records: RecordsPrices {
                candidate: from_reads(1_000, 0, read),
                incident: from_reads(500, 0, read),
                key: from_reads(1_500, 0, read),
                dropped: from_reads(1_000, 0, read),
            },
            scan_account: from_reads(3_000, 1_500, read),
            scan_wallet: from_reads(1_000, 0, read),
            settled_candidate: from_reads(500, 0, read),
            settled_account: from_reads(500, 0, read),
            epoch_step: from_reads(2_000, 500, read),
            raise_unit: from_reads(1_500, 0, read),
            raise_read: read,
            raise_write,
            sweep_entry: from_reads(500, 0, read),
            sweep_removal: from_reads(1_500, 0, read),
            sweep_chunk: from_reads(500, 0, read),
            fix_chunk: from_reads(500, 0, read),
            binding: BindingPrices {
                changed: from_reads(2_000, 0, read),
                wallet: from_reads(1_000, 0, read),
                principal: from_reads(3_000, 0, read),
                number: from_reads(1_000, 0, read),
                min_room: from_reads(3_000, 0, read),
            },
            items: ItemPrices {
                grant_end: crate::work::NAMESPACE_CLEANUP_WORK,
                handle_cooldown_end: crate::work::ITEM_WORK,
                other: crate::work::ITEM_WORK,
                proposal_end: chain_tx::work::PROPOSAL_ITEM_WORK,
                purge_base: chain_tx::work::PROPOSAL_ITEM_WORK,
                purge_per_approver: chain_tx::work::PURGE_PER_APPROVER,
            },
            scan: ScanPrices::NOVEMBER_9,
        }
    }

    /// Price table `table`'s prices from chain-tx's read and commit prices
    /// `p`: rule version 1's at 5.4's calibrated read price, a system step's
    /// writes outside RU; rule set L's, the 9 November basis, its raise
    /// pricing its writes; rule version 6's, rule version 1's with the
    /// queue's GRANT_END and NAMESPACE_CLEANUP at their 19 reads and
    /// HANDLE_COOLDOWN_END at its Handle's, each with `V6_ITEM_COMPUTE`
    /// (P61 1.14, 5.4; the reference's `V6_GRANT_END`, 75,300, and
    /// `V6_HANDLE_COOLDOWN_END`, 8,700), and the rating scan's rater at
    /// 14,100, each wallet its cap reads at the read price and a reduction
    /// at 40,500. No wildcard: a table added to `PriceTable` fails to
    /// compile here until it is mapped.
    fn from_tx(table: PriceTable, p: &chain_tx::work::Prices) -> Prices {
        match table {
            PriceTable::V1 => Prices::at(p.read(), p.commit(), 0),
            PriceTable::L => Prices::at(p.read(), p.commit(), p.commit()),
            PriceTable::W1 => Prices {
                items: ItemPrices {
                    grant_end: p.v6_grant_end(),
                    handle_cooldown_end: p.v6_handle_cooldown_end(),
                    other: crate::work::ITEM_WORK,
                    proposal_end: p.proposal_end(),
                    purge_base: p.purge_base(),
                    purge_per_approver: p.purge_per_approver(),
                },
                scan: ScanPrices {
                    rater_checked: chain_tx::work::V6_RATER_CHECKED,
                    cap_wallet: p.cap_wallet(),
                    rating_reduced: p.v6_rating_reduced(),
                },
                ..Prices::at(p.read(), p.commit(), 0)
            },
        }
    }

    /// The prices of the rule set in force, from its read and commit
    /// prices (`Rules::prices`): the one way to execution's prices.
    pub fn of(rules: &Rules) -> Prices {
        Prices::from_tx(rules.price_table, rules.prices())
    }

    /// Rule set `kind`'s table as `of` gives it under that rule set, for
    /// tests and the cost bench (the `test-clock` feature, chain-tx's
    /// `Prices::table`).
    #[cfg(any(test, feature = "test-clock"))]
    #[doc(hidden)]
    pub fn table(kind: chain_tx::rules::RuleSetKind) -> Prices {
        Prices::from_tx(kind.price_table(), chain_tx::work::Prices::table(kind))
    }

    pub const fn read(&self) -> u64 {
        self.read
    }

    pub const fn commit(&self) -> u64 {
        self.commit
    }

    pub const fn fix(&self) -> FixPrices {
        self.fix
    }

    pub const fn records(&self) -> RecordsPrices {
        self.records
    }

    pub const fn scan_account(&self) -> u64 {
        self.scan_account
    }

    pub const fn scan_wallet(&self) -> u64 {
        self.scan_wallet
    }

    pub const fn settled_candidate(&self) -> u64 {
        self.settled_candidate
    }

    pub const fn settled_account(&self) -> u64 {
        self.settled_account
    }

    pub const fn epoch_step(&self) -> u64 {
        self.epoch_step
    }

    pub const fn raise_unit(&self) -> u64 {
        self.raise_unit
    }

    pub const fn raise_read(&self) -> u64 {
        self.raise_read
    }

    pub const fn raise_write(&self) -> u64 {
        self.raise_write
    }

    pub const fn sweep_entry(&self) -> u64 {
        self.sweep_entry
    }

    pub const fn sweep_removal(&self) -> u64 {
        self.sweep_removal
    }

    pub const fn sweep_chunk(&self) -> u64 {
        self.sweep_chunk
    }

    pub const fn fix_chunk(&self) -> u64 {
        self.fix_chunk
    }

    pub const fn binding(&self) -> BindingPrices {
        self.binding
    }

    pub const fn items(&self) -> ItemPrices {
        self.items
    }

    pub const fn scan(&self) -> ScanPrices {
        self.scan
    }

    /// The exact shortcut's work (`fix_roster_settled`): gate 2's two
    /// lists, gate 4's candidates and an account's ValidatorAuth.
    pub fn settled_work(&self, lists: u64, candidates: u64, accounts: u64) -> u64 {
        self.fix.previous * lists + self.settled_candidate * candidates + self.settled_account * accounts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::rules::RuleSetKind;

    /// Rule set L's rows of the reference's `prices.L_PRICES` (the network
    /// draft A's prices.py, the vendored copy, lines 75 to 142) that
    /// execution prices, by name, against the table.
    #[test]
    fn rule_set_l_is_the_reference_table() {
        let l = Prices::table(chain_tx::rules::RuleSetKind::L);
        let rows: &[(&str, u64, u64)] = &[
            ("WORK_SCAN_ACCOUNT", 3_000, l.scan_account),
            ("WORK_SCAN_WALLET", 1_000, l.scan_wallet),
            ("WORK_FIX_PREVIOUS", 500, l.fix.previous),
            ("WORK_FIX_CANDIDATE", 1_000, l.fix.candidate),
            ("WORK_FIX_ACCOUNT", 500, l.fix.account),
            ("WORK_FIX_KEY", 500, l.fix.key),
            ("WORK_FIX_PARTY", 500, l.fix.party),
            ("WORK_FIX_SEAT", 500, l.fix.seat),
            ("WORK_FIX_SEAT_IDENTITY", 500, l.fix.seat_identity),
            ("RECORDS_FIX_CANDIDATE", 1_000, l.records.candidate),
            ("RECORDS_FIX_KEY", 1_500, l.records.key),
            ("RECORDS_FIX_DROPPED", 1_000, l.records.dropped),
            ("RECORDS_FIX_INCIDENT", 500, l.records.incident),
            ("WORK_READ", 500, l.read),
            ("WORK_COMMIT", 6_400, l.commit),
            ("WORK_SETTLED_CANDIDATE", 500, l.settled_candidate),
            ("WORK_SETTLED_ACCOUNT", 500, l.settled_account),
            ("WORK_EPOCH_STEP", 2_000, l.epoch_step),
            ("WORK_RAISE", 1_500, l.raise_unit),
            ("RAISE_READ", 500, l.raise_read),
            ("RAISE_WRITE", 6_400, l.raise_write),
            ("WORK_SWEEP_ENTRY", 500, l.sweep_entry),
            ("WORK_SWEEP_REMOVAL", 1_500, l.sweep_removal),
            ("WORK_SWEEP_CHUNK", 500, l.sweep_chunk),
            ("WORK_FIX_CHUNK", 500, l.fix_chunk),
            ("W_CHANGED", 2_000, l.binding.changed),
            ("W_WALLET", 1_000, l.binding.wallet),
            ("W_PRINCIPAL", 3_000, l.binding.principal),
            ("W_NUMBER", 1_000, l.binding.number),
            ("MIN_ROOM", 3_000, l.binding.min_room),
        ];
        for (name, want, got) in rows {
            assert_eq!(got, want, "rule set L's {name}");
        }
    }

    #[test]
    fn rule_version_1_at_c10c2bc() {
        // draft B's figures: the fix's rows at 3,700 (L 500, 1,000, 500, 500,
        // 500), the scan's step and wallet, the oracle's rows, and the raise.
        let v = Prices::table(chain_tx::rules::RuleSetKind::V1);
        let f = v.fix;
        assert_eq!((f.previous, f.candidate, f.account, f.key, f.party), (3_700, 4_200, 3_700, 500, 3_700));
        // Rule version 2's seat read at the read price.
        assert_eq!(f.seat, 3_700);
        // The write price, 6,900 (5.4's price at the
        // design size), 6,500.
        assert_eq!((v.read, v.commit), (3_700, 6_900));
        assert_eq!((v.scan_account, v.scan_wallet), (12_600, 7_400));
        let r = v.records;
        assert_eq!((r.candidate, r.incident, r.key, r.dropped), (7_400, 3_700, 11_100, 7_400));
        assert_eq!((v.raise_unit, v.raise_read, v.raise_write), (11_100, 3_700, 0));
        assert_eq!((v.epoch_step, v.settled_candidate, v.settled_account), (11_600, 3_700, 3_700));
        let b = v.binding;
        assert_eq!((b.changed, b.wallet, b.principal, b.number, b.min_room), (14_800, 7_400, 22_200, 7_400, 22_200));
        // Section 8.1 bounds the leaves of the group table under
        // rule version 1 (draft B): 308,484 candidates and 13,796 admitted
        // accounts of 16 NAMED keys each, the day before's 13,796 entries
        // and each one's party, a pass under way's 10 LapseBits records,
        // and the 17 distinct wallets the group table lists, each leaf at
        // the party row, 1,559,236,300; a one-key day 218,039,700.
        assert_eq!((v.sweep_entry, v.sweep_removal, v.sweep_chunk, v.fix_chunk), (3_700, 11_100, 3_700, 3_700));
        let account = f.account + 16 * f.key + f.party;
        let listed = crate::consensus::cap::listed_wallets(&crate::consensus::cap::groups_v1());
        assert_eq!(listed, 17);
        let groups = listed * f.party;
        assert_eq!(308_484 * f.candidate + 13_796 * (account + f.previous) + 10 * v.fix_chunk + groups, 1_559_236_300);
        assert_eq!(13_796 * (f.previous + f.candidate + f.account + f.key + f.party) + groups, 218_039_700);
    }

    #[test]
    fn the_rule_set_picks_the_table() {
        let mut r = Rules::v1([0; 32]);
        assert!(!r.rule_set.is_l());
        assert_eq!(Prices::of(&r), Prices::table(RuleSetKind::V1));
        assert_eq!(Prices::of(&Rules::with_later_ops([0; 32])), Prices::table(RuleSetKind::L));
        // The price table picks, not the rule set's kind: rule version 1's
        // values at rule set L's table take L's prices, and rule set L's
        // kind alone moves no price.
        r.rule_set = chain_tx::rules::RuleSet::for_tests(RuleSetKind::L);
        assert_eq!(Prices::of(&r), Prices::table(RuleSetKind::V1));
        r.price_table = chain_tx::rules::PriceTable::L;
        assert_eq!(Prices::of(&r), Prices::table(RuleSetKind::L));
        assert_ne!(Prices::table(RuleSetKind::V1), Prices::table(RuleSetKind::L));
    }

    /// Rule version 6's table (P61 1.14, 5.4; the reference's prices.py at
    /// the reference): rule version 1's, with the
    /// queue's GRANT_END and NAMESPACE_CLEANUP at 75,300
    /// (`V6_GRANT_END`), HANDLE_COOLDOWN_END at 8,700
    /// (`V6_HANDLE_COOLDOWN_END`), and the rating scan's rater at 14,100,
    /// each cap wallet at 3,700 and a reduction at 40,500. Rule version 1's
    /// and rule set L's keep the 9 November item and scan prices.
    #[test]
    fn rule_version_6s_table() {
        use chain_state::queue::{GRANT_END, HANDLE_COOLDOWN_END, NAMESPACE_CLEANUP};
        let w = Prices::of(&Rules::row6_preview([0; 32]));
        let v = Prices::table(RuleSetKind::V1);
        assert_eq!(Prices { items: v.items, scan: v.scan, ..w }, v, "every other price rule version 1's");
        let i = w.items();
        assert_eq!((i.grant_end(), i.handle_cooldown_end(), i.other()), (75_300, 8_700, 5_000));
        let s = w.scan();
        assert_eq!((s.rater_checked(), s.cap_wallet(), s.rating_reduced()), (14_100, 3_700, 40_500));
        for t in [v, Prices::table(RuleSetKind::L)] {
            let i = t.items();
            assert_eq!((i.grant_end(), i.handle_cooldown_end(), i.other()), (20_000, 5_000, 5_000));
            assert_eq!(t.scan(), ScanPrices::NOVEMBER_9);
            assert_eq!((t.scan.rater_checked, t.scan.cap_wallet, t.scan.rating_reduced), (3_000, 1_000, 22_000));
            for kind in [GRANT_END, HANDLE_COOLDOWN_END, NAMESPACE_CLEANUP, 0x0F30] {
                assert_eq!(crate::work::item_work_at(kind, &i), crate::work::item_work(kind), "0x{kind:04X}");
            }
        }
        assert_eq!(crate::work::item_work_at(GRANT_END, &i), 75_300);
        assert_eq!(crate::work::item_work_at(NAMESPACE_CLEANUP, &i), 75_300);
        assert_eq!(crate::work::item_work_at(HANDLE_COOLDOWN_END, &i), 8_700);
        // The import's unit, 1,000 (`V6_IMPORT_UNIT`).
        assert_eq!(crate::import::IMPORT_UNIT_RU, 1_000);
    }
}
