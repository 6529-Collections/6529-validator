//! Check the office on the same overlay as its effect. An authorization
//! used in a refused operation must remain usable.
use super::{actor, authorize, in_force, nft, own, Cx, Fail, Overlay, StateWrite, Value, Who, B32};
use chain_state::records::AccessError;
use chain_tx::{
    beyond::authority::office::{parse, Action},
    codes,
    content_ops::HOLDER_PATH,
    nft_ops::power,
};

pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    let action = parse(code, body, cx.header, cx.params)?;
    let mut pending = Overlay::new(&*s);
    apply(&mut pending, cx, code, body, &action)?;
    for (key, v) in pending.into_diff() {
        if let Some(bytes) = v { s.set(&key, bytes) } else { s.delete(&key) }.map_err(AccessError::State)?;
    }
    Ok(())
}

fn holder(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    w: &B32,
    k: u8,
    code: u16,
    body: &Value,
    field: u32,
) -> Result<(B32, B32), Fail> {
    let who = Who::Holder(k);
    authorize(s, cx, w, who, code, body, field)?;
    actor(s, cx, w, who)
}

fn apply(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value, action: &Action) -> Result<(), Fail> {
    use crate::signer::Signer;
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(codes::WALLET_ONLY_OP, 0)) };
    match action {
        Action::Renounce(o) => {
            let acting = if o.creator == HOLDER_PATH {
                holder(s, cx, &o.object_id, o.power, code, body, 5)?
            } else {
                // Standing is a creator's own right, never the party's.
                own(body, 5)?;
                in_force(s, cx, &o.object_id, o.power)?;
                (cx.header.principal, cx.header.key_id)
            };
            nft::content::renounce_inner(s, cx, o, Some(acting))
        }
        Action::Set(o) => {
            let acting = holder(s, cx, &o.work_id, power::EDIT, code, body, 7)?;
            nft::content::content_inner(s, cx, o, Some(acting))
        }
        Action::Conserve(x) => {
            if x.role == 1 {
                authorize(s, cx, &x.work, Who::Holder(power::CONSERVE), code, body, 13)?;
            } else {
                own(body, 13)?;
            }
            nft::works::conserve_authorized(s, cx, x, address)
        }
    }
}
