//! Personal escrows. A separate signed delivery spends a resolved entitlement exactly once.
use super::*;
use crate::{bindings, consensus::ffg::Finality, control};
use chain_state::{records, State};
use chain_tx::hash::{keccak256, unhex32};
const DOMAIN: &str = "27adc9e144ea72b00b186fd71e43da6dcf433ee0197b4987bf3cbcfa1193045c";
const OPEN: u8 = 0;
const CLAIMED: u8 = 1;
const RETURN: u8 = 2;
fn wire(p: &Rules) -> bool {
    tx::delivery_profile(p)
}
fn family(p: &Rules) -> u16 {
    if tx::person_locks(p) {
        keys::family::PERSONAL_LOCK
    } else {
        HASHLOCK
    }
}
pub(super) fn selected(p: &Rules) -> bool {
    if wire(p) {
        return true;
    }
    matches!(p.joint_version(), 19 | 20)
        && p.private_full_19()
        && Some(p.network_id) == unhex32(DOMAIN)
        && [tx::CREATE, tx::CLAIM, tx::REFUND].into_iter().all(|c| p.runs(c, 1))
}

pub(super) struct Right {
    family: u16,
    base: Lock,
    recipient_id: B32,
    phase: u8,
    resolved_at: u64,
}
impl Right {
    fn encode(&self) -> Vec<u8> {
        let mut out =
            if self.family == keys::family::PERSONAL_LOCK { vec![0x0b, 4, 0, 1] } else { vec![0xe1, 0x82, 0, 2] };
        out.extend(self.base.encode()); // 128 audit/terms bytes + frozen funding principal
        out.extend(self.recipient_id);
        out.push(self.phase);
        out.extend(self.resolved_at.to_be_bytes());
        out
    }
    fn save(&self, s: &mut dyn StateWrite, id: &B32) -> Result<(), ExecError> {
        s.set(&key(self.family, id), self.encode()).map_err(AccessError::State)?;
        Ok(())
    }
    fn decode(family: u16, raw: &[u8]) -> Result<Self, ExecError> {
        let bad = ExecError::Invariant("personal lock encoding");
        let tag = if family == keys::family::PERSONAL_LOCK { [0x0b, 4, 0, 1] } else { [0xe1, 0x82, 0, 2] };
        if raw.len() != 205 || raw[..4] != tag {
            return Err(bad);
        }
        let base = Lock::decode(&raw[4..164])?;
        let recipient_id = raw[164..196].try_into().map_err(|_| bad.clone())?;
        let phase = raw[196];
        let resolved_at = u64::from_be_bytes(raw[197..].try_into().map_err(|_| bad.clone())?);
        if base.amount == 0
            || base.asset == ZERO32
            || base.timeout == 0
            || base.principal == ZERO32
            || recipient_id == ZERO32
            || !matches!(phase, OPEN | CLAIMED | RETURN | 3 | 4)
            || (phase == OPEN) != (resolved_at == 0)
            || (matches!(phase, CLAIMED | 3) && resolved_at >= base.due()?)
            || (matches!(phase, RETURN | 4) && resolved_at < base.timeout)
        {
            return Err(bad);
        }
        Ok(Self { family, base, recipient_id, phase, resolved_at })
    }
    fn resolve(mut self, s: &mut dyn StateWrite, id: &B32, phase: u8, at: u64) -> Result<(), ExecError> {
        if self.phase != OPEN
            || at == 0
            || !matches!(phase, CLAIMED | RETURN)
            || (phase == RETURN && at < self.base.timeout)
            || (phase == CLAIMED && at >= self.base.due()?)
        {
            return Err(ExecError::Invariant("invalid entitlement transition"));
        }
        self.phase = phase;
        self.resolved_at = at;
        self.save(s, id)
    }
}
fn read<V: StateView + ?Sized>(v: &V, p: &Params, id: &B32) -> Result<Option<Right>, ExecError> {
    let Some(raw) = v.get(&key(family(p), id)).map_err(AccessError::State)? else {
        return Ok(None);
    };
    if !tx::person_locks(p) && raw.get(..4) == Some(&[0xe1, 0x82, 0, 1][..]) {
        let old = Lock::decode(&raw[4..])?;
        if old.asset != p.currency_asset && !retired(old.asset, p) {
            return Err(ExecError::Invariant("unmapped legacy noncurrency lock in personal trial"));
        }
        return Ok(None);
    }
    let r = Right::decode(family(p), &raw)?;
    if r.base.asset == p.currency_asset
        || retired(r.base.asset, p)
        || (r.phase > RETURN && !wire(p))
        || held_money::held(v, id, &r.base.asset)? != if r.phase > RETURN { 0 } else { r.base.amount }
    {
        return Err(ExecError::Invariant("personal lock asset or escrow mismatch"));
    }
    Ok(Some(r))
}

// Conservative subset. A pending policy is never treated as no policy.
// Membership alone, a new anchor assignment or a wallet binding alone is insufficient.
fn verify_person<V: StateView + ?Sized>(
    s: &V,
    p: &Params,
    who: &B32,
    wallet: &[u8; 20],
    now: u64,
    delivery: bool,
) -> Result<(), Fail> {
    guard(*who != ZERO32 && *wallet != [0; 20] && p.control_rule(), 0x0205)?;
    let binding = bindings::binding_of(s, wallet)?.ok_or_else(|| err(0x2101))?;
    guard(binding.principal_id == *who, 0x2101)?;
    let pk = keys::principal(who);
    guard(records::exists(s, &pk)?, 0x2101)?;
    let record = typed::get::<Principal, _>(s, &pk)?;
    guard(record.status == Principal::ACTIVE, 0x2109)?;
    guard(record.kind == Principal::PERSON && record.merged_into == ZERO32 && record.reconcile_day == 0, 0x0205)?;
    guard(
        (!delivery || record.wallets == 1)
            && record.anchor == *wallet
            && binding.index < record.wallets
            && (binding.via == typed::AddressBinding::ANCHOR
                || (tx::person_locks(p) && binding.via == control::VIA_MAJORITY)),
        0x0205,
    )?;
    let bound = typed::get::<typed::BoundAt, _>(s, &keys::bound_at(who, binding.index))?;
    guard(bound.address == *wallet, 0x2101)?;
    for policy in [keys::account_policy(who), keys::account_policy(&address_word(wallet))] {
        guard(!records::exists(s, &policy)?, 0x0205)?;
    }
    let pending = keys::control_pending(who);
    if records::exists(s, &pending)? {
        let list = typed::get::<typed::ControlPending, _>(s, &pending)?;
        guard(list.changes.is_empty() && list.proposers.is_empty(), 0x0205)?;
    }
    if delivery {
        let clock = control::Clock::read(s, p, now)?;
        guard(
            clock.standing(&binding) == control::Standing::Senior
                && u64::from(clock.tdh_day) >= u64::from(binding.bound_cycle) + u64::from(clock.senior_days),
            0x0205,
        )?;
    }
    Ok(())
}
pub(super) fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, base: Lock) -> Result<(), Fail> {
    // A joint profile never enters here for currency. Only transferable assets can open.
    guard(tx::personal_open(cx.params), 0x0107)?;
    let ordinary = tx::person_locks(cx.params);
    let now = cx.block.time_ms;
    guard(
        matches!(cx.signer, Signer::Wallet { .. }) && cx.header.key_type == 1 && cx.header.sponsor_ref == ZERO32,
        0x0205,
    )?;
    guard(base.timeout >= now && base.timeout - now >= tx::MIN_MS, 0x100e)?;
    verify_person(s, cx.params, &base.principal, &base.sender, now, false)?;
    let target = bindings::binding_of(s, &base.recipient)?.ok_or_else(|| err(0x2101))?.principal_id;
    verify_person(s, cx.params, &target, &base.recipient, now, false)?;
    guard(
        money::balance(s, keys::HolderKind::Address, &address_word(&base.sender), &base.asset)? >= base.amount,
        0x1007,
    )?;
    let id = chain_tx::ids::object_id(cx.tx_id, 0, 0x0b03);
    guard(
        s.get(&key(family(cx.params), &id)).map_err(AccessError::State)?.is_none()
            && held_money::held(s, &id, &base.asset)? == 0,
        0x1004,
    )?;
    let due_time = base.due()?;
    held_money::hold(s, cx.params, &base.sender, &id, &base.asset, base.amount)?;
    Right { family: family(cx.params), base, recipient_id: target, phase: OPEN, resolved_at: 0 }.save(s, &id)?;
    queue::add(
        s,
        queue::EXPIRY,
        now,
        Item { kind: tx::HASHLOCK_END, due_time, object_ref: id, data: if ordinary { vec![1] } else { vec![] } },
    )?;
    Ok(())
}
pub(super) fn proof<V: StateView + ?Sized>(
    v: &V,
    p: &Params,
    signer: &Signer,
    principal: B32,
    id: &B32,
    secret: &B32,
    now: u64,
) -> Result<Option<Lock>, Fail> {
    let Some(r) = read(v, p, id)? else { return Ok(None) };
    let Signer::Wallet { address } = signer else {
        return Err(err(0x0205));
    };
    if principal != r.recipient_id {
        return Err(Fail::field(0x2b08, 1));
    }
    verify_person(v, p, &principal, address, now, false)?;
    if r.phase != OPEN || now >= r.base.due()? || finalized(v, p, r.base.timeout)? {
        return Err(Fail::field(0x2b09, 1));
    }
    if tx::secret_hash(secret) != r.base.hash {
        return Err(Fail::field(0x2b0a, 2));
    }
    Ok(Some(r.base))
}
pub(super) fn claim(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<(), Fail> {
    guard(cx.header.key_type == 1 && cx.header.sponsor_ref == ZERO32, 0x0205)?;
    let r = read(s, cx.params, id)?.ok_or_else(|| err(0x1002))?;
    guard(r.phase == OPEN && r.recipient_id == cx.header.principal, 0x2b09)?;
    Ok(r.resolve(s, id, CLAIMED, cx.block.time_ms)?)
}
pub(super) fn refund_if_personal(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<bool, Fail> {
    let Some(r) = read(s, cx.params, id)? else {
        return Ok(false);
    };
    if tx::person_locks(cx.params) {
        cx.meter.add(chain_tx::work::identity_refund_extra())?;
    }
    wallet_address(s, cx.signer, cx.header.principal, false)?;
    guard(r.phase == OPEN, 0x2b09)?;
    if !finalized(s, cx.params, r.base.timeout)? {
        return Err(Fail::field(0x2b0b, 1));
    }
    guard(cx.block.time_ms >= r.base.timeout, 0x2b0b)?;
    r.resolve(s, id, RETURN, cx.block.time_ms)?;
    Ok(true)
}
pub(super) fn expire(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<bool, ExecError> {
    let Some(r) = read(s, env.params, &it.object_ref)? else {
        return Ok(false);
    };
    if r.base.due()? != it.due_time {
        return Err(ExecError::Invariant("personal lock deadline mismatch"));
    }
    if r.phase == OPEN {
        r.resolve(s, &it.object_ref, RETURN, env.block.time_ms)?;
    }
    Ok(true)
}

/// Synthetic challenge over the exact state and concrete destination, never an enrolled operation.
pub fn delivery_digest(
    s: &State,
    p: &Params,
    id: B32,
    destination: [u8; 20],
    height: u64,
    now: u64,
) -> Result<B32, Fail> {
    guard(selected(p) && !wire(p), 0x0107)?;
    let r = read(s, p, &id)?.ok_or_else(|| err(0x1002))?;
    let beneficiary = match r.phase {
        CLAIMED => r.recipient_id,
        RETURN => r.base.principal,
        _ => return Err(err(0x2b09)),
    };
    guard(now >= r.resolved_at && height > 0, 0x2b0b)?;
    let f = typed::get::<Finality, _>(s, &keys::finality())?.finalized;
    guard(f.root != ZERO32 && f.epoch > p.epochs.epoch_at(r.resolved_at) && f.epoch <= p.epochs.epoch_at(now), 0x2b0b)?;
    verify_person(s, p, &beneficiary, &destination, now, true)?;
    let (app, reg) = s.roots();
    let mut buf = b"6529.private.PersonalLock.DeliveryV1".to_vec();
    for w in [p.network_id, id, beneficiary, r.base.asset, app, reg, f.root] {
        buf.extend(w);
    }
    buf.extend(r.base.amount.to_be_bytes());
    buf.push(r.phase);
    buf.extend(destination);
    for n in [height, now, r.resolved_at, f.epoch] {
        buf.extend(n.to_be_bytes());
    }
    // Even if the state roots were identical, require fresh consent after
    // the switch without modifying the version 19 challenge.
    if p.joint_version() == 20 {
        buf.extend(b"/hold02/carry/20");
    }
    Ok(keccak256(&buf))
}
pub fn deliver(
    s: &mut State,
    p: &Params,
    id: B32,
    destination: [u8; 20],
    height: u64,
    now: u64,
    sig: [u8; 65],
) -> Result<(), Fail> {
    let digest = delivery_digest(s, p, id, destination, height, now)?;
    guard(chain_tx::sig::recover_secp256k1(&digest, &sig).ok() == Some(destination), 0x0205)?;
    let r = read(s, p, &id)?.ok_or_else(|| err(0x1002))?;
    let mut staged = Overlay::new(&*s);
    pay(&mut staged, &id, &r.base, &destination, height)?;
    if held_money::held(&staged, &id, &r.base.asset)? != 0 || read(&staged, p, &id)?.is_some() {
        return Err(ExecError::Invariant("personal lock was not cleared").into());
    }
    let diff = staged.into_diff();
    s.apply(&diff).map_err(AccessError::State)?;
    Ok(())
}

mod delivery {
    use super::*;
    use chain_tx::header::TxHeader;
    type Eligible = (Right, B32, [u8; 20], B32);
    fn eligible<V: StateView + ?Sized>(s: &V, p: &Params, id: &B32, to: &[u8; 20], now: u64) -> Result<Eligible, Fail> {
        guard(tx::delivery_profile(&p.rules), 0x0107)?;
        let r = read(s, p, id)?.ok_or_else(|| err(0x1002))?;
        let (who, prior) = match r.phase {
            CLAIMED => (r.recipient_id, r.base.recipient),
            RETURN => (r.base.principal, r.base.sender),
            _ => return Err(err(0x2b09)),
        };
        guard(prior != [0; 20] && now >= r.resolved_at, 0x2b09)?;
        let asset = typed::get::<Asset, _>(s, &keys::asset(&r.base.asset))?;
        guard(
            matches!(asset.kind, chain_tx::asset_ops::kind::TEMPLATE | b::ASSET_WRAPPED)
                && !crate::handlers::asset::is_test_asset(s, &r.base.asset, &asset)?,
            0x290d,
        )?;
        let f = typed::get::<Finality, _>(s, &keys::finality())?.finalized;
        guard(
            f.root != ZERO32 && f.epoch > p.epochs.epoch_at(r.resolved_at) && f.epoch <= p.epochs.epoch_at(now),
            0x2b0b,
        )?;
        verify_person(s, p, &who, to, now, true)?;
        if prior != *to {
            // A currently reassigned old wallet may not certify continuity.
            guard(bindings::binding_of(s, &prior)?.is_none(), 0x2101)?;
        }
        let dest = address_word(to);
        for k in [
            keys::hold(&who),
            keys::pending_terms(&who),
            keys::pending_terms(&dest),
            keys::pending_starters(&who),
            keys::pending_starters(&dest),
            keys::wallet_delegate(to),
        ] {
            guard(!records::exists(s, &k)?, 0x0205)?;
        }
        let mut buf = b"6529.private.LockDeliver.v2".to_vec();
        if tx::person_locks(p) {
            buf.extend(b"/identity-record/0B04");
        }
        for w in [p.network_id, *id, who, dest, f.root, keccak256(&r.encode())] {
            buf.extend(w)
        }
        buf.extend(p.version.to_be_bytes());
        buf.extend(f.epoch.to_be_bytes());
        for k in [keys::principal(&who), keys::address_binding(to), keys::bound_at(&who, 0)] {
            let raw = s.get(&k).map_err(AccessError::State)?.ok_or_else(|| err(0x2101))?;
            buf.extend(keccak256(&raw));
        }
        let pending = s.get(&keys::control_pending(&who)).map_err(AccessError::State)?;
        buf.extend(keccak256(pending.as_deref().unwrap_or_default()));
        let meta = typed::get::<typed::Meta, _>(s, &keys::meta())?;
        buf.extend(meta.tdh_cycle_current.to_be_bytes());
        Ok((r, who, prior, keccak256(&buf)))
    }
    pub fn wire_challenge<V: StateView + ?Sized>(
        s: &V,
        p: &Params,
        id: &B32,
        to: &[u8; 20],
        now: u64,
    ) -> Result<B32, Fail> {
        Ok(eligible(s, p, id, to, now)?.3)
    }

    /// Consent by the original anchor is bound to the destination, checkpoint,
    /// right, fee limits, nonce and validity window. The destination signs separately.
    pub fn prior_digest(h: &TxHeader, challenge: &B32) -> B32 {
        let mut buf = b"6529.private.LockDeliver.PriorConsent.v2".to_vec();
        buf.extend(challenge);
        h.encode(&mut buf);
        keccak256(&buf)
    }
    pub fn execute_delivery(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Value) -> Result<(), Fail> {
        let p = cx.params;
        guard(tx::delivery_header_in(cx.header, &p.rules), 0x0107)?;
        let d = tx::parse_delivery(body)?;
        let h = cx.header;
        guard(
            h.key_type == 1
                && h.principal == ZERO32
                && h.fee_mode == 3
                && h.nonce_lane == 0
                && h.sponsor_ref == ZERO32
                && h.auth_ref == ZERO32
                && h.key_id == address_word(&d.to)
                && matches!(cx.signer, Signer::PreIdentity{address} if *address==d.to),
            0x0205,
        )?;
        let (mut r, who, prior, challenge) = eligible(s, p, &d.lock, &d.to, cx.block.time_ms)?;
        guard((who, r.phase, r.base.asset, r.base.amount) == (d.who, d.phase, d.asset, d.amount), 0x2b08)?;
        guard(challenge == d.challenge, 0x0205)?;
        if prior == d.to {
            guard(d.consent == [0; 65], 0x0205)?;
        } else {
            guard(
                d.consent != [0; 65]
                    && chain_tx::sig::recover_secp256k1(&prior_digest(h, &challenge), &d.consent).ok() == Some(prior),
                0x0205,
            )?;
        }
        // Ordinary transaction overlay, address payout only. Preserve historical terms.
        held_money::pay_out(s, &d.lock, &d.asset, &d.to, d.amount, cx.block.height)?;
        r.phase += 2;
        r.save(s, &d.lock)?;
        if held_money::held(s, &d.lock, &d.asset)? != 0 {
            return Err(ExecError::Invariant("leftover after delivery").into());
        }
        Ok(())
    }
}
pub use delivery::{execute_delivery, prior_digest, wire_challenge};
