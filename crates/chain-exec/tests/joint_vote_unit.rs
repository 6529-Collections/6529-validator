//! The joint count's vote scan unit (chain-tx's `commit_joint::UnitWork`,
//! P61 3.2; 1.16's cut to 0, 8 records) is priced
//! as this crate's scan prices it (`decisions::Work::scan_cut_to_zero`) at
//! rule version 1's read and absent read, the prices 3.2's rules take.
//! The count keeps its own copy, as chain-tx cannot read this crate; a
//! change to either side fails here.

use chain_exec::decisions::Work;
use chain_tx::commit_joint::UnitWork;
use chain_tx::rules::RuleSetKind;
use chain_tx::work::Prices;

#[test]
fn the_joint_counts_vote_unit_is_the_scans_cut_to_zero() {
    let p = Prices::table(RuleSetKind::V1);
    assert_eq!(UnitWork::v1().vote_cut, Work::at(p.read(), p.absent()).scan_cut_to_zero);
}
