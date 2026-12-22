//! Private joint projection only. A registration grants no operational authority.
use super::*;

pub(crate) fn require_founder(s: &dyn StateWrite, id: &B32, founder: &B32) -> Result<(), Fail> {
    let k = keys::founder_resignation(id);
    let Some(bytes) = s.get(&k).map_err(AccessError::State)? else {
        return Ok(());
    };
    let row = records::decode_value_at(&k, &bytes).map_err(AccessError::from)?;
    if row != [Value::b32(founder)] {
        return Err(corrupt());
    }
    Err(Fail::field(codes::NOT_FOUNDER, 1))
}

pub(super) fn run(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    version: u32,
    code: u16,
    change: Change,
) -> Result<(), Fail> {
    let who = &cx.header.principal;
    let Signer::Wallet { address } = cx.signer else {
        return Err(Fail::field(codes::WALLET_ONLY_OP, 0));
    };
    let signer = typed::get::<Principal, _>(s, &keys::principal(who))?;
    if signer.status != Principal::ACTIVE || signer.kind != Principal::PERSON || signer.is_champion() {
        return Err(Fail::field(codes::PRINCIPAL_INACTIVE, 0));
    }
    if signer.anchor != *address || cx.header.key_id != address_word(address) {
        return Err(Fail::field(codes::KEY_NOT_BOUND, 0));
    }
    let rec = typed::get::<Champion, _>(s, &keys::champion(id))?;
    let target = typed::get::<Principal, _>(s, &keys::principal(id))?;
    if rec.founder == [0; 32] || !target.is_champion() || target.status != Principal::ACTIVE {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    if let Change::Resign = change {
        if *who != rec.founder {
            return Err(Fail::field(codes::NOT_FOUNDER, 1));
        }
        if version != 0 {
            return Err(Fail::field(codes::STALE_VERSION, 2));
        }
        require_founder(s, id, who)?;
        records::write(s, &keys::founder_resignation(id), vec![Value::b32(who)])?;
        return Ok(());
    }

    let Change::Role(enabled) = change else {
        return Err(corrupt());
    };
    if enabled {
        super::dissolution::require_open(s, &cx.params.rules, id)?;
    }
    let k = match code {
        ch::RUNNER => keys::runner_opt_in(id, who),
        ch::WATCHER => keys::watcher(id, who),
        ch::EXECUTOR => keys::executor(id, who),
        _ => return Err(corrupt()),
    };
    let row = records::read(s, &k)?;
    let [Value::Uint(v), Value::Uint(from), Value::Uint(before), Value::Uint(after)] = row.as_slice() else {
        return Err(corrupt());
    };
    let epoch = cx.block.time_ms / DAY_MS;
    if *before > 1
        || *after > 1
        || *from > u128::from(epoch + 1)
        || (*v == 0 && (*before != 0 || *after != 0 || *from != 0))
    {
        return Err(corrupt());
    }
    if *v != u128::from(version) || version == u32::MAX {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if *after == u128::from(enabled) {
        return Err(Fail::field(codes::NO_CHANGE, 3));
    }
    if code == ch::RUNNER && enabled {
        let account = address_word(address);
        let provider = typed::get::<Provider, _>(s, &keys::provider(&account))?;
        if provider.status != ai_ops::status::ACTIVE
            || provider.offers & ai_ops::offer::VM == 0
            || provider.keys.is_empty()
        {
            return Err(Fail::field(codes::TARGET_INACTIVE, 3));
        }
        let mut found = false;
        for index in provider.keys {
            let key = typed::get::<typed::ServingKey, _>(s, &keys::serving_key(&account, index))?;
            if key.public_key == [0; 32] || key.active_from > cx.block.time_ms || key.retired_at != 0 {
                continue;
            }
            let owner = typed::get::<typed::ServingKeyOwner, _>(s, &keys::serving_key_owner(&key.public_key))?;
            if owner.provider != account || owner.key_index != index {
                return Err(Fail::field(codes::TARGET_INACTIVE, 3));
            }
            found = true;
            break;
        }
        if !found {
            return Err(Fail::field(codes::TARGET_INACTIVE, 3));
        }
    }
    // Multiple updates today never change the effective value for today.
    let now = if *from <= u128::from(epoch) { *after } else { *before };
    records::write(
        s,
        &k,
        vec![
            Value::Uint(*v + 1),
            Value::Uint(u128::from(epoch + 1)),
            Value::Uint(now),
            Value::Uint(u128::from(enabled)),
        ],
    )?;
    Ok(())
}
