//! Private diagnostic of the public, time-locked closure rule. The notice
//! records an obligation. It confers no right to transfer, settle or sign.
use super::*;

const HEAD: u16 = 0xe158;
const ORIGIN: u16 = 0xe159;
const NOTICE: u16 = 0xe15c;
const ZERO: B32 = [0; 32];

fn held() -> Fail {
    Fail::field(codes::TARGET_INACTIVE, 1)
}

fn disclosure(s: &dyn StateWrite, id: &B32, version: u32) -> Result<Life, Fail> {
    let data = read(s, &key(HISTORY, id, &version.to_be_bytes()))?.ok_or_else(held)?;
    let life = Life::decode(&data)?;
    if life.version != version || life.dissolved {
        return Err(held());
    }
    Ok(life)
}

// Check the creation consent, not merely the charter stored by a later update.
// The current writer can change the posting limit alone on a mutable charter.
// No later protected amendment or in-band resignation has an approved writer.
fn proof(s: &dyn StateWrite, id: &B32, record: &Champion, life: &Life) -> Result<(Vec<u8>, B32), Fail> {
    let origin = read(s, &key(ORIGIN, id, &[]))?.ok_or_else(held)?;
    let mut bytes = origin.as_slice();
    let founder: B32 = take(&mut bytes)?;
    let original: B32 = take(&mut bytes)?;
    let cap = u128::from_be_bytes(take(&mut bytes)?);
    if !bytes.is_empty() {
        return Err(corrupt());
    }
    if founder == ZERO || founder != record.founder || original == ZERO || life.charter != record.charter_hash {
        return Err(held());
    }
    let head = read(s, &key(HEAD, id, &[]))?.ok_or_else(held)?;
    let mut bytes = head.as_slice();
    let protected = u32::from_be_bytes(take(&mut bytes)?);
    let version = u32::from_be_bytes(take(&mut bytes)?);
    let present: B32 = take(&mut bytes)?;
    let first: B32 = take(&mut bytes)?;
    if !bytes.is_empty() {
        return Err(corrupt());
    }
    if protected != 1 || version != life.version || first != original || present != life.charter || life.resigned {
        return Err(held());
    }
    let first = disclosure(s, id, 1)?;
    if first.charter != original
        || first.resigned
        || first.rules.per_day > cap
        || first.rules.destination == *id
        || first.rules.recipient == *id
        || first.rules.elector == *id
        || life.rules.per_day > record.daily_out_cap
        || (version > 1 && !first.rules.mutable)
        || disclosure(s, id, version)? != *life
    {
        return Err(held());
    }
    let mut allowed = first.rules;
    allowed.post_limit = life.rules.post_limit;
    if allowed != life.rules {
        return Err(held());
    }
    Ok((head, original))
}

pub(super) fn notify(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, version: u32) -> Result<(), Fail> {
    let rules = &cx.params.rules;
    if !ch::registration(rules) || !rules.runs(ch::CHARTER, 1) || !rules.accepts_op(ch::DISSOLVE, 1) {
        return Err(Fail::field(codes::UNKNOWN_VERSION, 0));
    }
    let Signer::Wallet { address } = cx.signer else {
        return Err(Fail::field(codes::WALLET_ONLY_OP, 0));
    };
    // Any wallet admitted under the ordinary identity and wallet policies
    // can report a public deadline. Step 9 also enforces any Champion's
    // own freeze, pause and daily spending rules before fees are reserved.
    let who = &cx.header.principal;
    let signer = typed::get::<Principal, _>(s, &keys::principal(who))?;
    if signer.kind != Principal::PERSON || signer.status != Principal::ACTIVE {
        return Err(Fail::field(codes::PRINCIPAL_INACTIVE, 0));
    }
    if *address == [0; 20]
        || cx.header.key_id != address_word(address)
        || typed::get::<typed::AddressBinding, _>(s, &keys::address_binding(address))?.principal_id != *who
    {
        return Err(Fail::field(codes::KEY_NOT_BOUND, 0));
    }
    let target = typed::get::<Principal, _>(s, &keys::principal(id))?;
    let receipt = key(NOTICE, id, &[]);
    if *id == ZERO
        || !target.is_champion()
        || target.kind != Principal::PERSON
        || target.status != Principal::ACTIVE
        || read(s, &receipt)?.is_some()
    {
        return Err(held());
    }
    let mut record = typed::get::<Champion, _>(s, &keys::champion(id))?;
    let mut life = current(s, id)?;
    if life.version == 0 || life.dissolved {
        return Err(held());
    }
    let stale = || Fail::field(codes::STALE_VERSION, 2);
    if version != life.version {
        return Err(stale());
    }
    let next = version.checked_add(1).ok_or_else(stale)?;
    let history = key(HISTORY, id, &next.to_be_bytes());
    if read(s, &history)?.is_some() {
        return Err(held());
    }
    let (mut head, original) = proof(s, id, &record, &life)?;
    if cx.block.time_ms < life.rules.dissolve_at {
        return Err(Fail::field(0x3105, 1));
    }

    // No body-supplied payee and no substitution of a current link or committee.
    // The destination stays pending even if there is no usable vault key.
    let mut notice = version.to_be_bytes().to_vec();
    notice.extend(original);
    notice.extend(life.rules.destination);
    notice.extend(life.rules.dissolve_at.to_be_bytes());
    notice.extend(cx.block.time_ms.to_be_bytes());
    notice.extend(cx.block.height.to_be_bytes());
    notice.extend(cx.tx_id);
    head[4..8].copy_from_slice(&next.to_be_bytes());
    record.paused = 1;
    life.version = next;
    life.dissolved = true;
    let bytes = life.bytes();
    // The caller owns the operation overlay. All rule refusals precede writes.
    typed::put(s, &keys::champion(id), &record)?;
    save(s, &history, &bytes)?;
    save(s, &key(LIFE, id, &[]), &bytes)?;
    save(s, &key(HEAD, id, &[]), &head)?;
    save(s, &receipt, &notice)
}

// A closure notice cannot be rescinded by release, a registration, a new
// term or a mandate edit. The actual receipt is independent of a temporary
// freeze and its presence gives no authority over outstanding obligations.
pub(in crate::handlers) fn require_open(
    s: &dyn StateWrite,
    rules: &chain_tx::rules::Rules,
    id: &B32,
) -> Result<(), Fail> {
    if ch::registration(rules)
        && rules.runs(ch::CHARTER, 1)
        && rules.runs(ch::DISSOLVE, 1)
        && read(s, &key(NOTICE, id, &[]))?.is_some()
    {
        return Err(held());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
