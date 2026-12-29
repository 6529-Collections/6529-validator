//! An attestor set's approvals for one act. Its members are always read
//! from the set that creation fixed. They never come from the caller.
use crate::{
    error::{ExecError, Fail},
    handlers::Cx,
    heirs, money,
    typed::{self, Principal},
};
use chain_state::{keys, records, state::StateView};
use chain_tx::{
    beyond::authority::{set_digest, Auth},
    codes::{self, Reject},
    hash::{B32, ZERO32},
    schema::Value,
    sig::recover_secp256k1,
};

pub(super) fn quorum(
    s: &dyn StateView,
    cx: &Cx<'_>,
    set: &B32,
    w: &B32,
    act: &B32,
    a: &Auth,
    field: u32,
) -> Result<(), Fail> {
    cx.meter.add(1_000 + 91_500 * a.approvals.len() as u64)?;
    let bad = |i| Fail::Rule(Reject::field(codes::SET_APPROVAL, field, i));
    let key = keys::attestor_set(set);
    if !records::exists(s, &key)? {
        return Err(bad(0));
    }
    let fields = records::read(s, &key)?;
    let corrupt = || ExecError::Invariant("invalid attestor set");
    let [Value::Uint(1), Value::Uint(threshold), _, _, Value::List(entries), _] = fields.as_slice() else {
        return Err(corrupt().into());
    };
    let members = entries.iter().map(Value::as_b32).collect::<Option<Vec<_>>>().ok_or_else(corrupt)?;
    if !(1..=members.len() as u128).contains(threshold)
        || members.contains(&ZERO32)
        || members.windows(2).any(|m| m[0] >= m[1])
    {
        return Err(corrupt().into());
    }
    let p = &cx.header.principal;
    let aliases = heirs::aliases(s, cx.params, p)?;
    let own = |m: &B32| m == p || aliases.contains(m);
    // Rule W-A checks *all* positions before attempting any recovery. An
    // identity standing for several merged members still has just one vote.
    for (i, (member, _)) in a.approvals.iter().enumerate() {
        if members.get(usize::from(*member)).is_none_or(own) {
            return Err(bad(i as u32 + 1));
        }
    }
    let digest = set_digest(&cx.params.network_id, set, w, act, a.valid_until_ms);
    for (i, (member, signature)) in a.approvals.iter().enumerate() {
        let index = i as u32 + 1;
        let address = recover_secp256k1(&digest, signature).map_err(|_| bad(index))?;
        let id = &members[usize::from(*member)];
        if money::bound_to(s, &address)? != Some(*id) {
            return Err(bad(index));
        }
        let principal: Principal = typed::get(s, &keys::principal(id))?;
        if principal.kind != Principal::PERSON
            || principal.status != Principal::ACTIVE
            || records::exists(s, &keys::account_policy(id))?
        {
            return Err(bad(index));
        }
    }
    if cx.block.time_ms >= a.valid_until_ms {
        return Err(Fail::field(0x100e, field));
    }
    if a.approvals.len() + usize::from(members.iter().any(own)) < *threshold as usize {
        return Err(bad(0));
    }
    Ok(())
}
