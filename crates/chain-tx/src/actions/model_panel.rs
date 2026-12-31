//! The optional model calendar permits a reference to one panel.
//! The calendar pins the kind. A registrant supplies only the reference.
//! The existing panel hears the evidence. This list verifies no proofs.
#[cfg(feature = "test-clock")]
use super::clock_genesis;
use super::Rules;
use crate::ai_models::{self, ModelRegister};
#[cfg(feature = "test-clock")]
use crate::{
    params::{self, AUDIT_REF_MAX},
    schedule::{Entry, Schedule},
};
#[cfg(feature = "test-clock")]
use std::sync::OnceLock;

/// Only the complete calendar below can issue this marker.
#[cfg(feature = "test-clock")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Panel(());

/// The single active kind on this test clock is the existing audit panel.
pub const PANEL_KIND: u16 = 1;
pub const PROOF_KIND: u16 = 0x3005;

#[cfg(feature = "test-clock")]
fn entries() -> &'static [Entry] {
    static ROWS: OnceLock<Vec<Entry>> = OnceLock::new();
    ROWS.get_or_init(|| {
        let mut rows = super::calendar(&clock_genesis()).entries().to_vec();
        let last = rows.last_mut().unwrap();
        last.params.push((AUDIT_REF_MAX, vec![1]));
        last.params.sort_unstable_by_key(|p| p.0);
        last.params_hash = params::params_hash(&last.params);
        rows
    })
}

#[cfg(feature = "test-clock")]
pub fn calendar() -> Schedule {
    let schedule = Schedule::action_clock(entries().to_vec());
    assert!(schedule.check().is_empty());
    schedule
}

#[cfg(feature = "test-clock")]
pub(crate) fn select(rows: &[Entry]) -> Option<Panel> {
    // Ordinary prefixes never build the alternative calendar.
    let last = rows.last()?;
    if super::candidate(last.rule_version)
        && last.params.iter().any(|(key, _)| *key == AUDIT_REF_MAX)
        && rows == entries()
    {
        Some(Panel(()))
    } else {
        None
    }
}

/// The first chain accepts a reference only under the complete action
/// definition with its limit set to one. The separate test clock checks
/// the entire alternative calendar against the initial signed examples.
pub fn active(r: &Rules) -> bool {
    if r.audit_ref_max != 1 || !super::active(r) {
        return false;
    }
    #[cfg(feature = "test-clock")]
    if r.action_fixture {
        static PIN: OnceLock<Schedule> = OnceLock::new();
        return r.model_panel.is_some() && PIN.get_or_init(calendar).rules_at(u64::MAX) == Some(r);
    }
    r.network_id == crate::ids::NETWORK_ID_CHAIN_1 && r.registered().contains(&crate::params::AUDIT_REF_MAX)
}

/// Step 6 keeps the original field limit for an agent image and for an
/// upstream model, which has no public file set.
pub(crate) fn enabled(o: &ModelRegister, r: &Rules) -> bool {
    !o.audit_ref.is_empty() && o.kind == ai_models::kind::MODEL && !ai_models::is_upstream(o.engines) && active(r)
}

/// After checking the model and its base, test the whole reference against
/// the one available kind. The only decode mode on this clock is greedy.
pub fn accepts(o: &ModelRegister, r: &Rules) -> bool {
    let [a] = o.audit_ref.as_slice() else { return false };
    enabled(o, r)
        && a.commit_scheme == 1
        && a.max_context >= 256
        && a.decode_modes == 1
        && a.proof_kinds == [PANEL_KIND]
}
