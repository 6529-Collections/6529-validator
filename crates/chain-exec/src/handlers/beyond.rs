//! Rule 20 operations for roles, reach and accounts.
use super::Cx;
use crate::error::{ExecError, Fail};
use chain_state::state::StateWrite;
use chain_tx::schema::Value;
pub mod authority;
pub mod binding;
pub mod classes;
pub mod court;
pub(crate) mod draft;
pub use draft::draft_commitment;
pub mod fund;
pub mod machine;
pub mod public_mint;
pub mod roles;
pub(super) fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) {
        return Err(ExecError::unsupported_op(code).into());
    }
    match code {
        0x1801..=0x1809 => roles::run(s, cx, code, body),
        0x1840..=0x184b => court::run(s, cx, code, body),
        0x1880..=0x188e => fund::run(s, cx, code, body),
        _ => Err(ExecError::unsupported_op(code).into()),
    }?;
    draft::note(s, cx, code, body)
}

pub(super) fn run_extended(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) {
        return Err(ExecError::unsupported_op(code).into());
    }
    match code {
        0x0604 => {
            let (o, act) = chain_tx::beyond::submission(body).ok_or(ExecError::Invariant("missing submission act"))?;
            super::decisions::submission_create2(s, cx, &o, act)
        }
        0x1407 => authority::work_create(s, cx, body),
        0x1408 => {
            let op = chain_tx::beyond::mint(body).ok_or_else(|| Fail::field(chain_tx::codes::MALFORMED, 1))?;
            super::nft::issue_mint(s, cx, &op, Some(body))
        }
        0x1410 => draft::accept(s, cx, body),
        0x1411 | 0x1412 | 0x1415 => classes::run(s, cx, code, body),
        0x1431 | 0x1432 => machine::run(s, cx, code, body),
        0x1446 => binding::run(s, cx, code, body),
        0x1406 | 0x140b | 0x1437 => authority::office::run(s, cx, code, body),
        0x1452 | 0x1454 => fund::run(s, cx, code, body),
        _ => Err(ExecError::unsupported_op(code).into()),
    }?;
    draft::note(s, cx, code, body)
}
