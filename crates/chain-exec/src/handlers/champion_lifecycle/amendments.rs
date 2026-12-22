//! Private founder amendments. No operation is admitted by this module.
//! The operational post limit is in the historical wire commitment, but
//! changing that limit alone does not replace the protected charter.
use super::*;
use crate::typed::AddressBinding;
use chain_state::state::StateView;

#[cfg(test)]
pub(crate) struct Reads<'a>(pub(crate) &'a dyn StateView, pub(crate) std::cell::Cell<usize>);
#[cfg(test)]
impl StateView for Reads<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, chain_state::state::StateError> {
        self.1.set(self.1.get() + 1);
        self.0.get(key)
    }
    fn range_counted(&self, _: &[u8], _: u64) -> Result<chain_state::state::Entries, chain_state::state::StateError> {
        unreachable!("no range reads in a founder edit")
    }
}

pub(crate) mod text;

const REVISION: u16 = 0xe158;
struct Revision {
    protected: u32,
    version: u32,
    current: B32,
    first: B32,
}
impl Revision {
    fn bytes(&self) -> Vec<u8> {
        let mut out = self.protected.to_be_bytes().to_vec();
        out.extend(self.version.to_be_bytes());
        out.extend(self.current);
        out.extend(self.first);
        out
    }
    fn decode(mut bytes: &[u8]) -> Result<Self, Fail> {
        let r = Self {
            protected: u32::from_be_bytes(take(&mut bytes)?),
            version: u32::from_be_bytes(take(&mut bytes)?),
            current: take(&mut bytes)?,
            first: take(&mut bytes)?,
        };
        if !bytes.is_empty() || r.protected == 0 || r.protected > r.version {
            return Err(corrupt());
        }
        Ok(r)
    }
}
fn history(s: &dyn StateView, id: &B32, version: u32) -> Result<Life, Fail> {
    let row = read(s, &key(HISTORY, id, &version.to_be_bytes()))?.ok_or_else(corrupt)?;
    let value = Life::decode(&row)?;
    if value.version != version {
        return Err(corrupt());
    }
    Ok(value)
}

fn except_limit(previous: &Charter, proposed: &Charter) -> bool {
    let mut other = previous.clone();
    other.post_limit = proposed.post_limit;
    &other == proposed
}

fn checked_snapshot(s: &dyn StateView, id: &B32) -> Result<(Revision, Life, Champion), Fail> {
    let row = read(s, &key(REVISION, id, &[]))?.ok_or_else(|| Fail::field(codes::TARGET_INACTIVE, 1))?;
    let r = Revision::decode(&row)?;
    let life = Life::decode(&read(s, &key(LIFE, id, &[]))?.ok_or_else(corrupt)?)?;
    let rec = typed::get::<Champion, _>(s, &keys::champion(id))?;
    if life.dissolved {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    if life.version != r.version
        || life.charter != r.current
        || r.current != rec.charter_hash
        || history(s, id, r.version)? != life
        || history(s, id, 1)?.charter != r.first
        || !except_limit(&history(s, id, r.protected)?.rules, &life.rules)
    {
        return Err(corrupt());
    }
    Ok((r, life, rec))
}

fn verified(s: &dyn StateView, id: &B32) -> Result<(Revision, Life), Fail> {
    let (revision, life, _) = checked_snapshot(s, id)?;
    Ok((revision, life))
}

/// Read the original founder and current charter under the disclosed birth
/// commitment. This supplies no payment authority or document interpretation.
pub(crate) fn payment_terms(s: &dyn StateView, id: &B32) -> Result<(u32, B32, Life), Fail> {
    let (r, life, rec) = checked_snapshot(s, id)?;
    let (first, cap) = initial(s, id, &rec.founder)?;
    // Only the original protected revision has a verified producer.
    if r.protected != 1 || r.first != first || life.rules.per_day > cap {
        return Err(corrupt());
    }
    Ok((r.protected, rec.founder, life))
}

/// Authenticate an explicit payment-only NONE commitment in both views.
/// The caller checks the session, zero mandate, active roles, network/asset,
/// recipient conflicts, available daily allowance and fee before any transfer.
pub(crate) fn direct_none(
    (parent, current): (&dyn StateView, &dyn StateView),
    id: &B32,
    network: &B32,
    version: u32,
    asset: &B32,
    recipient: &B32,
    amount: u128,
) -> Result<(), Fail> {
    use crate::handlers::champion_governance::decisions::actions::direct_document;
    let before = payment_terms(parent, id)?;
    let live = payment_terms(current, id)?;
    if before != live {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    let (protected, founder, life) = live;
    let terms = &life.rules;
    if protected != 1
        || version == 0
        || life.version != version
        || life.resigned
        || life.dissolved
        || !terms.valid()
        || life.charter != terms.commitment()
        || life.constitution != terms.constitution
        || founder == *id
        || *recipient == *id
        || *recipient != terms.recipient
        || amount == 0
        || amount > terms.per_act
        || amount > terms.per_day
        || terms.kind != 1
        || terms.document != direct_document(network, &founder, asset, recipient, terms.per_act, terms.per_day)?
    {
        return Err(Fail::field(codes::NOT_RELEASED, 0));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn mandate_version(s: &dyn StateView, id: &B32) -> Result<u32, Fail> {
    Ok(verified(s, id)?.0.protected)
}
#[cfg(test)]
pub(crate) fn post_limit(s: &dyn StateView, id: &B32) -> Result<u16, Fail> {
    Ok(verified(s, id)?.1.rules.post_limit)
}

// Step 9 has applied the founder's current account policy. As for
// registration, this route also checks the active anchor and resignation.
pub(crate) fn apply(s: &mut dyn StateWrite, cx: &Cx<'_>, id: B32, version: u32, change: Change) -> Result<(), Fail> {
    let Change::Charter(proposed) = &change else { return Err(Fail::field(codes::UNKNOWN_VERSION, 0)) };
    let r = &cx.params.rules;
    if !r.joint_19() || !ch::registration(r) || cx.header.rule_version != r.version {
        return Err(Fail::field(codes::UNKNOWN_VERSION, 0));
    }
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(codes::WALLET_ONLY_OP, 0)) };
    let founder = &cx.header.principal;
    let target = typed::get::<Principal, _>(&*s, &keys::principal(&id))?;
    if !target.is_champion() || target.status != Principal::ACTIVE || target.kind != Principal::PERSON {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    let rec = typed::get::<Champion, _>(&*s, &keys::champion(&id))?;
    if rec.founder != *founder || !typed::get::<Principal, _>(&*s, &keys::principal(founder))?.is_founder() {
        return Err(Fail::field(codes::NOT_FOUNDER, 1));
    }
    enrol::require_founder(s, &id, founder)?;
    for wallet in std::iter::once(address).chain(cx.cosigners.iter()) {
        if typed::get::<AddressBinding, _>(&*s, &keys::address_binding(wallet))?.principal_id != *founder
            || records::exists(&*s, &crate::wallet::key(wallet))?
            || crate::approvals::key_refused(&*s, r, wallet)?
        {
            return Err(Fail::field(codes::KEY_NOT_BOUND, 0));
        }
    }
    let (original, cap) = initial(s, &id, founder)?;
    if version == 0 {
        if original != rec.charter_hash || proposed.commitment() != original {
            return Err(Fail::field(0x3104, 3));
        }
        if proposed.per_day > cap {
            return Err(Fail::field(0x3105, 9));
        }
    }
    let pointer = key(REVISION, &id, &[]);
    let prior = current(s, &id)?;
    if version != prior.version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    let revision = if version == 0 {
        if read(s, &pointer)?.is_some() {
            return Err(corrupt());
        }
        Revision { protected: 1, version: 1, current: proposed.commitment(), first: rec.charter_hash }
    } else {
        let (rev, life) = verified(s, &id)?;
        if rev.first != original {
            return Err(corrupt());
        }
        if !except_limit(&life.rules, proposed) {
            return Err(Fail::field(0x3105, 3));
        }
        Revision {
            version: version.checked_add(1).ok_or_else(|| Fail::field(codes::STALE_VERSION, 2))?,
            current: proposed.commitment(),
            ..rev
        }
    };
    apply_wallet_change(s, cx, ch::CHARTER, id, version, change)?;
    save(s, &pointer, &revision.bytes())
}
const BIRTH: u16 = 0xe159;
pub(crate) fn capture(s: &mut dyn StateWrite, id: &B32, rec: &Champion) -> Result<(), Fail> {
    let k = key(BIRTH, id, &[]);
    if read(s, &k)?.is_some()
        || read(s, &key(REVISION, id, &[]))?.is_some()
        || read(s, &key(LIFE, id, &[]))?.is_some()
        || read(s, &key(HISTORY, id, &1u32.to_be_bytes()))?.is_some()
    {
        return Err(corrupt());
    }
    let mut bytes = rec.founder.to_vec();
    bytes.extend(rec.charter_hash);
    bytes.extend(rec.daily_out_cap.to_be_bytes());
    save(s, &k, &bytes)
}
fn initial(s: &dyn StateView, id: &B32, founder: &B32) -> Result<(B32, u128), Fail> {
    let bytes = read(s, &key(BIRTH, id, &[]))?.ok_or_else(|| Fail::field(codes::TARGET_INACTIVE, 1))?;
    let mut buf = bytes.as_slice();
    let owner: B32 = take(&mut buf)?;
    let hash: B32 = take(&mut buf)?;
    let cap = u128::from_be_bytes(take(&mut buf)?);
    if !buf.is_empty() || &owner != founder || owner == [0; 32] || hash == [0; 32] {
        return Err(corrupt());
    }
    Ok((hash, cap))
}
#[cfg(test)]
pub(crate) fn creation_commitment(s: &dyn StateView, id: &B32) -> Result<B32, Fail> {
    let (rev, _) = verified(s, id)?;
    let rec = typed::get::<Champion, _>(s, &keys::champion(id))?;
    let (first, _) = initial(s, id, &rec.founder)?;
    if rev.first != first {
        return Err(corrupt());
    }
    Ok(first)
}
pub(crate) fn refuse_replacement(s: &dyn StateView, id: &B32) -> Result<(), Fail> {
    if read(s, &key(BIRTH, id, &[]))?.is_some() {
        return Err(Fail::field(0x3105, 1));
    }
    Ok(())
}
