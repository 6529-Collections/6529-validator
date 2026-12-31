//! BIND_RELEASE version 2 carries an explicit covenant authorization.
use super::Cx;
use crate::{error::Fail, handlers::nft_rights::release};
use chain_state::state::StateWrite;
use chain_tx::schema::Value;

pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    release::authorized(s, cx, code, body)
}

pub(super) fn cancel(
    pending: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: &chain_tx::hash::B32,
    ci: u8,
    body: &Value,
) -> Result<(), Fail> {
    release::cancel_authorized(pending, cx, id, ci, body)
}
