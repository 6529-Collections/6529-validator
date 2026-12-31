//! BIND_RELEASE v2 keeps the original signed fields and adds NFS.2 authority.
use crate::{
    binding_release::{self, Action, OPEN},
    codes::{self, Reject},
    header::TxHeader,
    rules::Rules,
    schema::{Fields, Ty, Value},
};

pub fn fields(code: u16) -> Option<Fields> {
    if code != OPEN {
        return None;
    }
    let mut f = crate::schema::binding_registry().fields("BindReleaseBody")?.clone();
    f.push(("auth", Ty::Struct("NftAuth")));
    Some(f)
}

pub fn bounds(code: u16) -> Option<(u64, u64)> {
    // The common envelope reserves the separate approval path.
    (code == OPEN).then_some((crate::work::NftQuotes::W1.rewrite, 1_024))
}

pub fn parse(code: u16, body: &Value, h: &TxHeader, r: &Rules) -> Result<Action, Reject> {
    if code != OPEN || !crate::actions::active(r) || !r.accepts_op(code, 2) {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    let f = body.as_struct().filter(|f| f.len() == 6).ok_or_else(|| Reject::new(codes::MALFORMED))?;
    let action = binding_release::check(code, &Value::Struct(f[..5].to_vec()), h, r)?;
    super::authority::from_body(body, 6)?;
    Ok(action)
}

pub fn check(code: u16, body: &Value, h: &TxHeader, r: &Rules) -> Result<(), Reject> {
    parse(code, body, h, r).map(|_| ())
}
