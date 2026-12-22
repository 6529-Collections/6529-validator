//! Address currency locks only. H3 personal rights and the private E182 format are unrelated.
use super::*;
const FAMILY: u16 = keys::family::HASH_LOCK;
const SENDER_ADDRESS: u8 = 2;
fn invalid() -> ExecError {
    ExecError::Invariant("invalid currency lock")
}
fn payload(l: &Lock) -> Vec<u8> {
    let mut out = Vec::with_capacity(153);
    out.push(SENDER_ADDRESS);
    out.extend_from_slice(&address_word(&l.sender));
    out.extend_from_slice(&address_word(&l.recipient));
    out.extend_from_slice(&l.asset);
    out.extend_from_slice(&l.amount.to_be_bytes());
    out.extend_from_slice(&l.hash);
    out.extend_from_slice(&l.timeout.to_be_bytes());
    out
}
fn decode(x: &[u8], p: &Params) -> Result<Lock, ExecError> {
    if x.len() != 153 || x[0] != SENDER_ADDRESS {
        return Err(invalid());
    }
    let account = |a: &[u8]| -> Result<[u8; 20], ExecError> {
        let w: B32 = a.try_into().map_err(|_| invalid())?;
        word_address(&w).filter(|v| *v != [0; 20]).ok_or_else(invalid)
    };
    let l = Lock {
        principal: ZERO32,
        sender: account(&x[1..33])?,
        recipient: account(&x[33..65])?,
        asset: x[65..97].try_into().map_err(|_| invalid())?,
        amount: u128::from_be_bytes(x[97..113].try_into().map_err(|_| invalid())?),
        hash: x[113..145].try_into().map_err(|_| invalid())?,
        timeout: u64::from_be_bytes(x[145..153].try_into().map_err(|_| invalid())?),
    };
    if l.amount == 0
        || l.amount > 21 * 10u128.pow(27)
        || l.timeout == 0
        || (l.asset != p.currency_asset && !retired(l.asset, p))
    {
        return Err(invalid());
    }
    l.due()?;
    Ok(l)
}
fn read<V: StateView + ?Sized>(s: &V, p: &Params, id: &B32) -> Result<Option<Lock>, ExecError> {
    let Some(x) = load(s, FAMILY, id)? else { return Ok(None) };
    let lock = decode(&x, p)?;
    if held_money::held(s, id, &lock.asset)? != lock.amount {
        return Err(invalid());
    }
    Ok(Some(lock))
}
pub(super) fn claim<V: StateView + ?Sized>(
    s: &V,
    p: &Params,
    signer: &Signer,
    principal: B32,
    id: &B32,
    secret: &B32,
    now: u64,
) -> Result<Lock, Fail> {
    let Signer::PreIdentity { address } = signer else {
        return Err(err(0x0205));
    };
    let l = read(s, p, id)?.filter(|l| l.recipient == *address).ok_or_else(|| Fail::field(0x2b08, 1))?;
    guard(principal == ZERO32, 0x2101)?;
    guard(!retired(l.asset, p), 0x2b0c)?;
    if now >= l.due()? || finalized(s, p, l.timeout)? {
        return Err(Fail::field(0x2b09, 1));
    }
    if tx::secret_hash(secret) != l.hash {
        return Err(Fail::field(0x2b0a, 2));
    }
    Ok(l)
}
fn payout(s: &mut dyn StateWrite, id: &B32, l: &Lock, to: &[u8; 20], height: u64) -> Result<(), ExecError> {
    held_money::pay_out(s, id, &l.asset, to, l.amount, height)?;
    remove(s, FAMILY, id)
}
pub(super) fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, op: tx::Transfer) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let p = cx.params;
    let principal = cx.header.principal;
    match op {
        tx::Transfer::Lock { asset, amount, recipient, hash, timeout } => {
            guard(principal == ZERO32 && asset == p.currency_asset, 0x2101)?;
            let sender = wallet_address(s, cx.signer, principal, false)?;
            if timeout <= now || timeout - now < tx::MIN_MS {
                return Err(Fail::field(0x100e, 5));
            }
            if money::balance(s, keys::HolderKind::Address, &address_word(&sender), &asset)? < amount {
                return Err(Fail::field(0x1007, 2));
            }
            let id = chain_tx::ids::object_id(cx.tx_id, 0, FAMILY);
            guard(
                !chain_state::records::exists(s, &keys::hash_lock(&id))? && held_money::held(s, &id, &asset)? == 0,
                0x1004,
            )?;
            let l = Lock { principal, sender, recipient: address(&recipient)?, asset, amount, hash, timeout };
            held_money::hold(s, p, &sender, &id, &asset, amount)?;
            write(s, FAMILY, &id, &payload(&l))?;
            queue::add(
                s,
                queue::EXPIRY,
                now,
                Item { kind: tx::HASHLOCK_END, due_time: l.due()?, object_ref: id, data: vec![] },
            )?;
        }
        tx::Transfer::Claim { lock: id, secret } => {
            let l = claim(s, p, cx.signer, principal, &id, &secret, now)?;
            payout(s, &id, &l, &l.recipient, cx.block.height)?;
            if let Some(f) = cx.fee {
                let reserve = f.claim_reservation();
                if reserve > l.amount {
                    return Err(ExecError::Invariant("claim reservation exceeds lock").into());
                }
                if reserve > 0 {
                    money::debit(s, keys::HolderKind::Address, &address_word(&l.recipient), &l.asset, reserve)?;
                    f.held_back(reserve);
                }
            }
        }
        tx::Transfer::Refund { lock: id } => {
            let Some(l) = read(s, p, &id)? else {
                if tx::person_locks(p) && personal::refund_if_personal(s, cx, &id)? {
                    return Ok(());
                }
                return Err(Fail::field(0x1002, 1));
            };
            wallet_address(s, cx.signer, principal, false)?;
            guard(!retired(l.asset, p), 0x2b0c)?;
            if !finalized(s, p, l.timeout)? {
                return Err(Fail::field(0x2b0b, 1));
            }
            payout(s, &id, &l, &l.sender, cx.block.height)?;
        }
    }
    Ok(())
}
pub(super) fn expire(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    let id = &it.object_ref;
    let Some(l) = read(s, env.params, id)? else { return Ok(()) };
    if l.due()? != it.due_time {
        return Err(invalid());
    }
    if retired(l.asset, env.params) {
        held_money::drop_retired(s, id, &l.asset, &env.params.currency_asset)?;
        return remove(s, FAMILY, id);
    }
    payout(s, id, &l, &l.sender, env.block.height)
}
