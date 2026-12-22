//! This node's own signature in its record, from the step that signs.
//!
//! 7 Nov: a validator that signed late (isolated for hours, then the
//! majority root) showed its key as signed but not in the certificate,
//! and the page said "Your key isn't in it." The record's
//! `in_certificate` and the certificate's `ours` were worked out only by
//! the certificate pass, every 15 minutes, so for up to 15 minutes after
//! signing (30 when the vote was the account's first and grew the roster)
//! they were stale.

mod common;

use common::*;
use node_api::status::Outcome;
use node_api::Clock;
use protocol::messages::boundary;

/// After every step: a key the record shows as signed is in the record's
/// certificate, and that certificate is the node's own root.
fn own_signature_shown(sim: &Sim, i: usize, day: u32) -> bool {
    let r = sim.record(i, day);
    let Some(o) = r.keys.first() else { return false };
    if o.outcome != Outcome::Signed {
        return false;
    }
    let c = r.certificate.as_ref().unwrap_or_else(|| panic!("node {i}, cycle {day}: signed, no certificate: {r:?}"));
    assert!(o.in_certificate, "node {i}, cycle {day}: signed at {:?}, not in its certificate: {c:?}", o.signed_unix);
    assert!(c.ours, "node {i}, cycle {day}: its certificate is not its own root");
    assert_eq!(r.cycle_root.as_deref(), Some(c.cycle_root.as_str()));
    true
}

#[test]
fn a_late_signer_shows_its_key_in_the_certificate_in_the_step_it_signs() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    // Node 3 has the day's data three hours after the others: it signs
    // while it holds their votes. On D0 its vote is its account's first,
    // so the roster grows in the same step.
    specs[3].finality_delay = 3 * 3600;
    let mut sim = Sim::new("own-signature-late", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    for day in [D0, D0 + 1] {
        sim.run_until(boundary(day) + 2 * 3600, 600);
        let early = sim.record(3, day);
        assert!(early.keys.iter().all(|o| o.outcome != Outcome::Signed), "cycle {day}: node 3 signs later");
        let mut signed = false;
        while !signed && sim.clock.now() < boundary(day) + 5 * 3600 {
            sim.run_until(sim.clock.now() + 60, 60);
            signed = own_signature_shown(&sim, 3, day);
        }
        assert!(signed, "cycle {day}: node 3 signed");
    }
}

#[test]
fn a_lone_signature_of_its_own_is_in_its_certificate_at_once() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("own-signature-lone", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    // Node 3 hears nobody on D0 + 1: it holds only its own vote.
    sim.bus.set_links(&[3], &[0, 1, 2], false);
    sim.run_until(boundary(D0 + 1), 600);
    let mut signed = false;
    while !signed && sim.clock.now() < boundary(D0 + 1) + 3 * 3600 {
        sim.run_until(sim.clock.now() + 60, 60);
        signed = own_signature_shown(&sim, 3, D0 + 1);
    }
    assert!(signed, "node 3 signed");
    let c = sim.record(3, D0 + 1).certificate.unwrap();
    assert_eq!(c.signed_keys, 1, "its own signature only: {c:?}");
}
