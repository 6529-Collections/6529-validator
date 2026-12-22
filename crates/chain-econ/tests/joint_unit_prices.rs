//! The joint count's unit prices (chain-tx's `commit_joint::UnitWork`, P61
//! 3.2, the reference's `settle.py` and `switch.py`)
//! are this crate's rule version 1 tables': the settle's
//! (`daily::work::Prices::V1`) and the switch deletion's
//! (`switch::work::Prices::V1`). The count keeps its own copy, as chain-tx
//! cannot read these tables; a change to either side fails here.

use chain_econ::daily::work::Prices as Settle;
use chain_econ::switch::work::Prices as Switch;
use chain_tx::commit_joint::UnitWork;

#[test]
fn the_joint_counts_settle_units_are_the_settle_tables() {
    let (w, s) = (UnitWork::v1(), Settle::V1);
    assert_eq!((w.account, w.bucket, w.fold, w.leave), (s.account(), s.settled(), s.fold(), s.leave()));
    assert_eq!(
        (w.vest_entries, w.linear_day, w.day_keyday, w.mode),
        (s.vest_entries(), s.linear_day(), s.day_keyday(), s.mode_read())
    );
}

#[test]
fn the_joint_counts_deletion_units_are_the_switch_tables() {
    let (w, d) = (UnitWork::v1(), Switch::V1);
    assert_eq!(
        (w.key_index, w.open_day, w.key_bucket, w.number),
        (d.key_index(), d.open_day(), d.key_bucket(), d.number())
    );
    assert_eq!(
        (w.queue_item, w.pending_check, w.pending_delete, w.deletion_vest),
        (d.queue_item(), d.pending_check(), d.pending_delete(), d.vest_entries())
    );
}
