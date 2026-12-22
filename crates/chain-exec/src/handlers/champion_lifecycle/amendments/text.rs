//! Detached 1107/2 candidate. Creation binds both governance and the
//! entire non-editable part. No authority, budget or protected revision
//! is read from explanatory text.
use super::*;
#[cfg(test)]
use chain_tx::{envelope::Admitted, shared::class};

const TEXT: u16 = 0xe15a;
const DENIED: u16 = 0x3107;
fn deny() -> Fail {
    Fail::field(DENIED, 1)
}

struct Edit {
    id: B32,
    version: u32,
    revision: u32,
    allowed: bool,
    sale: B32,
    dissolution: B32,
    destination: B32,
    deadline: u64,
    opening: B32,
    fixed: B32,
    original: B32,
    prior: B32,
    next: B32,
    birth: B32,
}
impl Edit {
    fn parse(value: &Value) -> Result<Self, Fail> {
        if !ch::text_v2_shape(value) {
            return Err(deny());
        }
        let f = value.as_struct().ok_or_else(deny)?;
        let id = |i: usize| f[i].as_b32().filter(|v| *v != [0; 32]).ok_or_else(deny);
        Ok(Self {
            id: id(0)?,
            version: f[1].as_uint().ok_or_else(deny)? as u32,
            revision: f[2].as_uint().ok_or_else(deny)? as u32,
            allowed: f[3].as_bool().ok_or_else(deny)?,
            sale: id(4)?,
            dissolution: id(5)?,
            destination: id(6)?,
            deadline: f[7].as_uint().ok_or_else(deny)? as u64,
            opening: id(8)?,
            fixed: id(9)?,
            original: id(10)?,
            prior: id(11)?,
            next: id(12)?,
            birth: id(13)?,
        })
    }
    fn commitment(&self, text: &B32) -> B32 {
        chain_tx::champion_lifecycle::constitution_text_digest(&[
            &self.id,
            &[u8::from(self.allowed)],
            &self.sale,
            &self.dissolution,
            &self.destination,
            &self.deadline.to_be_bytes(),
            &self.opening,
            &self.fixed,
            text,
        ])
    }
    fn validate(&self, s: &dyn StateView, founder: &B32) -> Result<(), Fail> {
        let (revision, life) = verified(s, &self.id)?;
        let first = history(s, &self.id, 1)?;
        if !self.allowed
            || !life.rules.mutable
            || !first.rules.mutable
            || life.resigned
            || first.resigned
            || first.dissolved
            || self.version != life.version
            || revision.first != self.birth
            || self.birth != initial(s, &self.id, founder)?.0
            || self.destination != first.rules.destination
            || self.deadline != first.rules.dissolve_at
            || !except_limit(&first.rules, &life.rules)
            || self.commitment(&self.original) != first.constitution
            || self.prior == self.next
        {
            return Err(deny());
        }
        Ok(())
    }
    fn advance(&self, s: &mut dyn StateWrite) -> Result<(), Fail> {
        let k = key(TEXT, &self.id, &[]);
        match read(s, &k)? {
            None if self.revision == 0 && self.original == self.prior => (),
            Some(bytes) if self.revision != 0 => {
                let mut buf = bytes.as_slice();
                let revision = u32::from_be_bytes(take(&mut buf)?);
                let birth: B32 = take(&mut buf)?;
                let text: B32 = take(&mut buf)?;
                let commitment: B32 = take(&mut buf)?;
                if !buf.is_empty()
                    || revision == 0
                    || birth != self.birth
                    || self.commitment(&text) != commitment
                    || read(s, &key(TEXT, &self.id, &revision.to_be_bytes()))? != Some(bytes)
                {
                    return Err(corrupt());
                }
                if revision != self.revision || self.prior != text {
                    return Err(deny());
                }
            }
            _ => return Err(deny()),
        }
        let next = self.revision.checked_add(1).ok_or_else(deny)?;
        let history = key(TEXT, &self.id, &next.to_be_bytes());
        if read(s, &history)?.is_some() {
            return Err(corrupt());
        }
        let mut payload = next.to_be_bytes().to_vec();
        payload.extend(self.birth);
        payload.extend(self.next);
        payload.extend(self.commitment(&self.next));
        save(s, &history, &payload)?;
        save(s, &k, &payload)
    }
}

// Detached test adapter for comparing the underlying transition with the dispatcher.
#[cfg(test)]
pub(crate) fn apply(
    s: &mut dyn StateWrite,
    p: &crate::params::Params,
    a: &Admitted,
    others: &[[u8; 20]],
    now: u64,
) -> Result<(), Fail> {
    let h = &a.tx.header;
    let r = &p.rules;
    if !r.joint_19()
        || !ch::registration(r)
        || a.tx.network_id != r.network_id
        || h.rule_version != r.version
        || a.tx.op_type != ch::CONSTITUTION
        || a.op.code() != ch::CONSTITUTION
        || a.tx.op_version != ch::TEXT_AMEND_VERSION
        || a.op.version() != ch::TEXT_AMEND_VERSION
        || a.op.to_value() != a.tx.body
        || a.policy_class() != Some(class::POLICY)
        || h.key_type != 1
        || h.auth_ref != [0; 32]
        || h.fee_mode != 3
        || h.sponsor_ref != [0; 32]
    {
        return Err(Fail::field(codes::UNKNOWN_VERSION, 0));
    }
    let edit = Edit::parse(&a.tx.body)?;
    let signer = crate::signer::resolve_signed_in(&*s, r, a, now, others)?;
    checked(s, r, h, &signer, others, edit)
}

pub(crate) fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Value) -> Result<(), Fail> {
    let r = &cx.params.rules;
    if !ch::text_enabled(r) || cx.header.rule_version != r.version {
        return Err(Fail::field(codes::UNKNOWN_VERSION, 0));
    }
    checked(s, r, cx.header, cx.signer, cx.cosigners, Edit::parse(body)?)
}

fn checked(
    s: &mut dyn StateWrite,
    r: &chain_tx::rules::Rules,
    h: &chain_tx::header::TxHeader,
    signer: &Signer,
    others: &[[u8; 20]],
    edit: Edit,
) -> Result<(), Fail> {
    if others.len() > r.max_cosigners || others.len() > chain_tx::multisig::MAX_COSIGNERS {
        return Err(deny());
    }
    let Signer::Wallet { address } = signer else {
        return Err(deny());
    };
    let owner = typed::get::<Principal, _>(&*s, &keys::principal(&h.principal))?;
    let target = typed::get::<Principal, _>(&*s, &keys::principal(&edit.id))?;
    if !owner.is_founder()
        || owner.is_champion()
        || owner.kind != Principal::PERSON
        || owner.status != Principal::ACTIVE
        || owner.anchor != *address
        || h.key_id != address_word(address)
        || !target.is_champion()
        || target.status != Principal::ACTIVE
        || target.kind != Principal::PERSON
        || typed::get::<Champion, _>(&*s, &keys::champion(&edit.id))?.founder != h.principal
    {
        return Err(deny());
    }
    enrol::require_founder(s, &edit.id, &h.principal)?;
    for wallet in std::iter::once(address).chain(others.iter()) {
        if typed::get::<AddressBinding, _>(&*s, &keys::address_binding(wallet))?.principal_id != h.principal
            || records::exists(&*s, &crate::wallet::key(wallet))?
            || crate::approvals::key_refused(&*s, r, wallet)?
        {
            return Err(deny());
        }
    }
    edit.validate(s, &h.principal)?;
    edit.advance(s)
}

#[cfg(test)]
pub(crate) fn original(value: &Value) -> B32 {
    let edit = Edit::parse(value).unwrap();
    edit.commitment(&edit.original)
}
