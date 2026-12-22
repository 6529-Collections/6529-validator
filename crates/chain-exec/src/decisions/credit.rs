//! A voter's credit in a decision (P61 1.16 "Credit"), read at a
//! transaction's position or a scan step:
//!
//! ```text
//! 1 TDH              cap(p) of 5.5 on Meta.tdhCycleCurrent
//! 4 REP, no creditor RatingTotal[(1 PRINCIPAL, p, 1 REP, creditParam)].sum
//! 4 REP, creditor c  Rating[(c, 1 REP, 1 PRINCIPAL, p, creditParam)].value
//! ```
//!
//! An absent record reads 0, and a value below 0 counts as 0. Sources 2,
//! 3 (the reference) and 5 are reserved in rule
//! version 7 (step 6 and the start check
//! refuse them), so no decision credits by them; under any row their
//! credit is 0 and reads nothing.
//!
//! From the pTDH row (P65 section 5, the reference draft A), source 1
//! reads `max(0, T - out) + in` (`ptdh::credit`). A credit then reads only
//! as far as the spending it is tested against, `need`, requires; without
//! the row `need` is unused.

use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::rules::Rules;

use super::{CREDIT_REP, CREDIT_TDH};
use crate::error::{ExecError, Fail};
use crate::ptdh::credit::{self as pcredit, Contest, Free, Own};
use crate::ptdh::signer;
use crate::ratings::cap;
use crate::tdh::TdhInputs;
use crate::typed::{self, Decision, Meta, Rating, RatingTotal};

/// The target kind and matter a REP credit reads (5.5).
const PRINCIPAL: u8 = 1;
const REP: u8 = 1;

/// What the rule set changes in a credit: the pTDH row, and whether P69's
/// `SignerChange` record is defined (P65 sections 1 and 9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rows {
    pub ptdh: bool,
    pub p69: bool,
}

impl Rows {
    pub fn of(rules: &Rules) -> Rows {
        Rows { ptdh: rules.ptdh(), p69: signer::defined(rules) }
    }

    /// Whether the credit of `source` is pTDH's: source 1's, from the row.
    pub fn ptdh_credit(self, source: u8) -> bool {
        self.ptdh && source == CREDIT_TDH
    }
}

/// The scan's reads raise no rule failure: anything else stops the block.
fn stop(f: Fail) -> ExecError {
    match f {
        Fail::Stop(e) => e,
        Fail::Rule(_) => ExecError::Invariant("a credit read raised a rule failure"),
    }
}

/// `credit(p, d)`: p's credit in decision `d_id`, `d` its record, unscaled.
/// From the pTDH row a TDH credit reads only as far as `need` requires.
pub fn credit<V: StateView + ?Sized>(
    view: &V,
    tdh: &dyn TdhInputs,
    p: &B32,
    d_id: &B32,
    d: &Decision,
    need: u128,
    rows: Rows,
) -> Result<u128, ExecError> {
    let c = &d.config;
    Ok(match c.credit_source {
        s if rows.ptdh_credit(s) => {
            let wallets = cap::bound_wallets(view, p)?;
            let all = cap::cap_wallets(view, tdh, &wallets)?;
            let t = match rows.p69 {
                true => {
                    let day = typed::get::<Meta, _>(view, &keys::meta())?.tdh_cycle_current;
                    let x = signer::read(view, p, day)?;
                    signer::t(view, tdh, &wallets, x.unread_mask, all)?
                }
                false => all,
            };
            let contest = Contest { wave: d.wave_id, decision: *d_id };
            let own = Own { t, factor: signer::FULL };
            pcredit::credit(&mut Free, view, p, &wallets, &contest, own, need).map_err(stop)?
        }
        CREDIT_TDH => cap::cap(view, tdh, p)?,
        CREDIT_REP => {
            let v = if c.creditor == ZERO32 {
                typed::get::<RatingTotal, _>(view, &keys::rating_total(PRINCIPAL, p, REP, &c.credit_param))?.sum
            } else {
                let k = keys::rating(&c.creditor, REP, PRINCIPAL, p, &c.credit_param);
                i128::from(typed::get::<Rating, _>(view, &k)?.value)
            };
            u128::try_from(v).unwrap_or(0)
        }
        _ => 0,
    })
}

/// p's pTDH credit in decision `d_id` part by part, with the factor VOTE_SET
/// scales it by (P65 sections 5 and 9), for the node's reads (sections 14
/// and 16): `None` unless the credit is pTDH's (`Rows::ptdh_credit`). T is
/// read as `credit` reads it; `Parts::credit` is `credit`'s value, unscaled.
pub fn ptdh_parts<V: StateView + ?Sized>(
    view: &V,
    tdh: &dyn TdhInputs,
    p: &B32,
    d_id: &B32,
    d: &Decision,
    rows: Rows,
) -> Result<Option<(pcredit::Parts, u32)>, ExecError> {
    if !rows.ptdh_credit(d.config.credit_source) {
        return Ok(None);
    }
    let wallets = cap::bound_wallets(view, p)?;
    let all = cap::cap_wallets(view, tdh, &wallets)?;
    let (t, factor) = match rows.p69 {
        true => {
            let day = typed::get::<Meta, _>(view, &keys::meta())?.tdh_cycle_current;
            let x = signer::read(view, p, day)?;
            (signer::t(view, tdh, &wallets, x.unread_mask, all)?, x.factor)
        }
        false => (all, signer::FULL),
    };
    let contest = Contest { wave: d.wave_id, decision: *d_id };
    Ok(Some((pcredit::parts(view, p, &wallets, &contest, t)?, factor)))
}

/// The records `credit` reads, for the scan's price: TDH's Principal and
/// each wallet its cap reads, or REP's one record (source 3 is reserved
/// from rule version 7, so a decision never holds it). From the pTDH row a
/// TDH credit reads the Principal and its wallets, P69's record where
/// defined, and P65 section 5's room test for its pTDH records, the most a
/// check can read.
pub fn reads<V: StateView + ?Sized>(view: &V, p: &B32, d: &Decision, rows: Rows) -> Result<u64, ExecError> {
    Ok(match d.config.credit_source {
        s if rows.ptdh_credit(s) => {
            1 + cap::wallets_read(view, p)? + u64::from(rows.p69) + pcredit::room_reads(view, p)?
        }
        CREDIT_TDH => 1 + cap::wallets_read(view, p)?,
        CREDIT_REP => 1,
        _ => 0,
    })
}

/// The scan's credit over the committed TDH lists.
pub struct OfState<'a> {
    pub tdh: &'a dyn TdhInputs,
    pub rows: Rows,
}

impl super::scan::ScanCredit for OfState<'_> {
    fn credit(
        &mut self,
        s: &dyn StateView,
        voter: &B32,
        d_id: &B32,
        d: &Decision,
        need: u128,
    ) -> Result<u128, ExecError> {
        credit(s, self.tdh, voter, d_id, d, need, self.rows)
    }

    fn reads(&mut self, s: &dyn StateView, voter: &B32, d: &Decision) -> Result<u64, ExecError> {
        reads(s, voter, d, self.rows)
    }
}
