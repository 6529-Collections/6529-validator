//! A grantor's narrow keys: its WAVE and DECISION `Out` records, listed in
//! PtdhNarrowAt (P65 sections 3 and 4). PTDH_GRANT walks them for the
//! decision cap and `decPeak`; the grant scan's recompute walks them for
//! each contest's total.
//!
//! A narrow decision total is a wave's `Out[WAVE(w)]` plus the largest
//! `Out[DECISION(d)]` of a decision d in w, or `Out[WAVE(w)]` alone when the
//! grantor holds no DECISION key in w, or the DECISION key alone when it
//! holds no WAVE key of w. A dead key counts 0: its decision ENDED or
//! ARCHIVED, or its wave CLOSED.

use std::collections::BTreeMap;

use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::hash::B32;
use chain_tx::wave_ops::{decision, wave};

use super::key;
use crate::error::ExecError;
use crate::typed::{self, Decision, PtdhNarrowAt, PtdhOut, Wave};

/// One narrow key as the walk read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NarrowKey {
    /// `key::WAVE` or `key::DECISION`.
    pub kind: u8,
    pub id: B32,
    /// The wave whose contests it counts in: a WAVE key's own id, a
    /// DECISION key's `Out.waveId`.
    pub wave: B32,
    pub out: PtdhOut,
    pub dead: bool,
}

impl NarrowKey {
    /// What it counts: its live amount, with its held amount when `held`,
    /// or 0 when it is dead.
    pub fn amount(&self, held: bool) -> u128 {
        if self.dead {
            return 0;
        }
        u128::from(self.out.amount) + if held { u128::from(self.out.held) } else { 0 }
    }
}

/// The reads a walk makes for each entry: its PtdhNarrowAt entry, its Out,
/// and its Decision or Wave.
pub const READS_PER_KEY: u64 = 3;

/// Walks `grantor`'s PtdhNarrowAt, entries 0 to `count - 1`, `count` the
/// summary's `narrowKeys`: each entry, its Out, and whether it is dead.
pub fn walk<V: StateView + ?Sized>(view: &V, grantor: &B32, count: u32) -> Result<Vec<NarrowKey>, ExecError> {
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count {
        let entry = keys::ptdh_narrow_at(grantor, i);
        let at = typed::get_present::<PtdhNarrowAt, _>(view, &entry, "a narrow key below narrowKeys")?;
        let o = typed::get_present::<PtdhOut, _>(
            view,
            &keys::ptdh_out(grantor, at.kind, &at.id),
            "a listed narrow key's Out",
        )?;
        let (wave, dead) = match at.kind {
            key::WAVE => (at.id, typed::get::<Wave, _>(view, &keys::wave(&at.id))?.status == wave::CLOSED),
            key::DECISION => {
                let st = typed::get::<Decision, _>(view, &keys::decision(&at.id))?.status;
                (o.wave_id, st == decision::ENDED || st == decision::ARCHIVED)
            }
            _ => return Err(ExecError::Invariant("a narrow key neither WAVE nor DECISION")),
        };
        out.push(NarrowKey { kind: at.kind, id: at.id, wave, out: o, dead });
    }
    Ok(out)
}

/// The largest DECISION amount among `keys` in wave `w`, dead ones 0.
pub fn largest_decision_in(keys: &[NarrowKey], w: &B32, held: bool) -> u128 {
    keys.iter().filter(|k| k.kind == key::DECISION && k.wave == *w).map(|k| k.amount(held)).max().unwrap_or(0)
}

/// Each wave's narrow total: its WAVE key's amount plus its largest
/// DECISION key's, dead keys 0.
pub fn wave_totals(keys: &[NarrowKey], held: bool) -> BTreeMap<B32, u128> {
    let mut waves: BTreeMap<B32, (u128, u128)> = BTreeMap::new();
    for k in keys {
        let e = waves.entry(k.wave).or_default();
        match k.kind {
            key::WAVE => e.0 += k.amount(held),
            _ => e.1 = e.1.max(k.amount(held)),
        }
    }
    waves.into_iter().map(|(w, (wave_key, largest))| (w, wave_key + largest)).collect()
}

/// The grantor's largest narrow decision total, dead keys 0: what an
/// UNLIMITED or ALL_DECISIONS grant's cap reads, and `decPeak` exactly
/// (`held` false).
pub fn largest_total(keys: &[NarrowKey], held: bool) -> u128 {
    wave_totals(keys, held).into_values().max().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(kind: u8, id: u8, wave: u8, amount: u64, held: u64, dead: bool) -> NarrowKey {
        NarrowKey { kind, id: [id; 32], wave: [wave; 32], out: PtdhOut { amount, held, ..PtdhOut::default() }, dead }
    }

    #[test]
    fn totals_by_wave() {
        let keys = [
            k(key::WAVE, 1, 1, 100, 10, false),
            k(key::DECISION, 2, 1, 50, 0, false),
            k(key::DECISION, 3, 1, 70, 5, false),
            // A decision with no WAVE key of its wave.
            k(key::DECISION, 4, 9, 300, 0, false),
            // Dead keys count 0.
            k(key::WAVE, 5, 5, 1_000, 0, true),
            k(key::DECISION, 6, 5, 20, 0, false),
        ];
        let t = wave_totals(&keys, true);
        assert_eq!(t[&[1; 32]], 110 + 75);
        assert_eq!(t[&[9; 32]], 300);
        assert_eq!(t[&[5; 32]], 20);
        assert_eq!(largest_total(&keys, true), 300);
        assert_eq!(largest_total(&keys, false), 300);
        assert_eq!(wave_totals(&keys, false)[&[1; 32]], 170);
        assert_eq!(largest_decision_in(&keys, &[1; 32], true), 75);
        assert_eq!(largest_decision_in(&keys, &[1; 32], false), 70);
        assert_eq!(largest_decision_in(&keys, &[7; 32], true), 0);
        assert_eq!(largest_total(&[], true), 0);
    }
}
