//! Rebuild the storage history from accepted blocks. The follower
//! supplies no grants, execution outcomes, historical keys or roots.
//! The executor still decides block validity and selects the branch.
use super::super::super::{
    apply::CommitteeRecords,
    producer::{receipt_key, Authorizer, SignedCreate, CHILD},
    DAY, MINUTE,
};
use super::super::{confirmed, Inclusion};
use super::*;
use crate::{handlers::champion_governance as gov, Params};
use chain_state::StateProof;
use chain_tx::{
    actions, champion_anchor,
    champion_governance::RESHARE,
    champion_lifecycle::{self as life, ACT},
    envelope::{admit, Admitted},
    hash::{keccak256, Abi},
    standing,
};

mod wake;
pub use wake::Wake;

#[cfg(all(test, feature = "test-clock"))]
mod tests;

#[derive(Clone, Copy)]
pub struct Paid<'a> {
    pub block: Accepted<'a>,
    pub bytes: &'a [u8],
    pub inclusion: Inclusion<'a>,
}

impl Paid<'_> {
    fn check(&self, branch: &Branch<'_>, p: &Params, op: (u16, u16)) -> Check<Admitted> {
        let header = self.block.header;
        let invalid = Refusal::Registration;
        let rules = branch.archive.schedule.rules_at(header.slot).ok_or(Refusal::Block)?;
        if !actions::active(rules)
            || rules != &p.rules
            || self.bytes.len() > header.body_bytes as usize
            || self.bytes.len() > rules.max_tx_bytes
            || self.inclusion.fee_paid == 0
            || self.inclusion.ru_used == 0
            || header.try_encode().is_err()
            || branch.archive.at(header.height).is_none_or(|at| at.root != header.block_root())
            || self.block.fields.hash() != header.state_commitment
            || self.block.state.roots() != (self.block.fields.app_state_root, self.block.fields.registration_root)
        {
            return Err(Refusal::Block);
        }
        let a = admit(self.bytes, rules).map_err(|_| invalid)?;
        if (a.tx.op_type, a.tx.op_version) != op
            || a.tx.encode().map_err(|_| invalid)? != self.bytes
            || a.tx.network_id != header.network_id
            || a.tx.header.rule_version != header.rule_version
        {
            return Err(invalid);
        }
        self.inclusion.verify_leaf(header, a.tx.tx_leaf(&a.tx_id), &a.tx_id)?;
        Ok(a)
    }

    // Independently open the original terminal network-fee receipt. The
    // post-state must bind this transaction, index, principal and charge.
    fn terminal(&self, a: &Admitted, source: &B32, champion: &B32, amount: u128) -> Check<StateProof> {
        let key = [&[0xe1, 0x73, 4][..], source].concat();
        let row = [
            &[0xe1, 0x73, 0, 1, 1][..],
            &a.tx.op_type.to_be_bytes(),
            &a.tx_id,
            champion,
            &self.block.header.height.to_be_bytes(),
            &self.inclusion.index.to_be_bytes(),
            &0u32.to_be_bytes(),
            &amount.to_be_bytes(),
            &self.inclusion.fee_paid.to_be_bytes(),
        ]
        .concat();
        witness(self.block, &key, &row)
    }
}

fn witness(block: Accepted<'_>, key: &[u8], row: &[u8]) -> Check<StateProof> {
    let proof = Archive::witness(block.header, block.fields, block.state, key)?;
    if proof.proof.value.as_deref() != Some(row) || proof.proof.state_key != key {
        return Err(Refusal::Registration);
    }
    proof.verify(&block.header.block_root()).map_err(|_| Refusal::Block)?;
    Ok(proof)
}

fn key_at(s: &dyn StateView, p: &Params, champion: &B32, time: u64) -> Check<(Revision, [u8; 48])> {
    let (term, revision, transcript, key) = gov::storage_key(s, p, champion, time).map_err(|_| Refusal::Committee)?;
    Ok((Revision { term, revision, transcript }, key))
}

fn binding(rules: &chain_tx::Rules, champion: &B32, rev: Revision, key: &[u8; 48]) -> (Vec<u8>, Vec<u8>) {
    let record = gov::storage_binding_key(rules, champion);
    let row = [&record[..2], &[0, 1][..], &rev.term.to_be_bytes(), &rev.revision.to_be_bytes(), &rev.transcript, key]
        .concat();
    (record, row)
}

#[cfg(test)]
#[test]
fn only_the_first_chain_opening_reads_the_registered_committee_for_storage() {
    use chain_tx::{ids::NETWORK_ID_CHAIN_1, versions, Rules};
    let mut rules = Rules::v1(NETWORK_ID_CHAIN_1);
    for version in 1..=20 {
        rules.version = version;
        rules.define(versions::definition(version).unwrap());
        if let Some(changes) = versions::entry_params(version) {
            rules.apply_params(&changes).unwrap();
        }
        assert_eq!(actions::store_section(&rules), 13);
        assert_eq!(rules.section_cap(12), Default::default());
        assert_eq!(actions::store_profile(&rules), version == 20);
        let mut altered = rules.clone();
        altered.section_caps[usize::from(actions::store_section(&rules) - 1)] = actions::STORE_CAP;
        assert_eq!(actions::store_profile(&altered), version == 20);
    }
    let revision = Revision { term: 1, revision: 2, transcript: [3; 32] };
    let (key, value) = binding(&rules, &[5; 32], revision, &[4; 48]);
    assert_eq!(key, [&[0x1c, 0x2e][..], &[5; 32]].concat());
    assert_eq!(value, [&[0x1c, 0x2e, 0, 1][..], &1u32.to_be_bytes(), &2u32.to_be_bytes(), &[3; 32], &[4; 48]].concat());
    let i = usize::from(actions::store_section(&rules) - 1);
    rules.section_caps[i].max_items = 2;
    assert!(!actions::store_profile(&rules));
}

struct Installed {
    id: B32,
    public: [u8; 48],
    key: Authorizer,
    grant: B32,
    session: B32,
    valid_from: u64,
    expires: u64,
    terminal: StateProof,
    committee: StateProof,
}

impl Installed {
    fn open(source: Paid<'_>, branch: &Branch<'_>, p: &Params) -> Check<Self> {
        let a = source.check(branch, p, (RESHARE, 3))?;
        let bad = Refusal::Committee;
        let [_, _, _, _, _, _, id, _] = a.tx.body.as_struct().ok_or(bad)? else { return Err(bad) };
        let id = id.as_b32().ok_or(bad)?;
        let raw = gov::decisions::flex_appointment_wire(&a.tx.body, &id).map_err(|_| bad)?;
        let t = gov::p61_flex::prefix(&raw).map_err(|_| bad)?;
        let state = source.block;
        let time = state.fields.native_time;
        let (revision, public) = key_at(state.state, p, &t.champion, time)?;
        if t.network != p.network_id
            || t.rule != p.version
            || !(t.valid_from_ms..t.expires_ms).contains(&time)
            || revision != (Revision { term: t.term, revision: t.revision, transcript: t.transcript })
        {
            return Err(bad);
        }
        let (k, value) = binding(&p.rules, &t.champion, revision, &public);
        Ok(Self {
            id: t.champion,
            public,
            key: Authorizer { source: id, revision, height: state.header.height, transaction: source.inclusion.index },
            // The signed offer expires at installation. Later authorization
            // uses the installed grant, live term and current revision.
            grant: t.grant_id,
            session: t.key_id,
            valid_from: time,
            expires: chain_tx::champion_keys::term_start(t.release_ms, t.revision).ok_or(bad)?,
            terminal: source.terminal(&a, &id, &t.champion, 0)?,
            committee: witness(state, &k, &value)?,
        })
    }

    fn current(&self, view: &dyn StateView, p: &Params, now: u64) -> Check<[u8; 48]> {
        if !(self.valid_from..self.expires).contains(&now)
            || key_at(view, p, &self.id, now)? != (self.key.revision, self.public)
        {
            return Err(Refusal::Committee);
        }
        Ok(self.public)
    }
}

struct Join {
    action: confirmed::AcceptedAction,
    receipt: confirmed::Receipt,
    authority: confirmed::Appointment,
}

impl AcceptedHistory for Join {
    fn selected(&self, h: u64, t: u32, i: u32) -> Option<&Position> {
        (ordinal(&self.action.position) == (h, t, i)).then_some(&self.action.position)
    }
    fn action(&self, at: &Position) -> Option<&confirmed::AcceptedAction> {
        (self.action.position == *at).then_some(&self.action)
    }
    fn receipt(&self, at: &Position) -> Option<&confirmed::Receipt> {
        (self.receipt.position == *at).then_some(&self.receipt)
    }
    fn appointment(&self, at: &Position, id: &B32) -> Option<&confirmed::Appointment> {
        (self.authority.position == *at && self.authority.champion == *id).then_some(&self.authority)
    }
}

impl Branch<'_> {
    /// Recover the paid 1103 child. The exact pre-action roots include the
    /// payment. Neither the parent nor the block-end state can replace them.
    pub fn retain_paid_creation(
        &mut self,
        p: &Params,
        appointment: Paid<'_>,
        carrier: Paid<'_>,
        before: &State,
        signed: &SignedCreate,
        bls: &dyn Bls,
    ) -> Check<(B32, Position)> {
        let installed = Installed::open(appointment, self, p)?;
        let a = carrier.check(self, p, (ACT, 3))?;
        let block = carrier.block;
        let bad = Refusal::Registration;
        let at = self.archive.at(block.header.height).ok_or(Refusal::Block)?;
        let parent = self.archive.at(at.height.checked_sub(1).ok_or(bad)?).ok_or(Refusal::Block)?;
        let (application, registration) = before.roots();
        let position = Position {
            parent,
            block: at,
            transaction_index: carrier.inclusion.index,
            action_index: CHILD,
            application,
            registration,
        };
        let champion = installed.id;
        let committee = installed.current(before, p, at.time_ms)?;
        let revision = installed.key.revision;
        let tx =
            signed.verified(&a, &parent.root, at.height, installed.key, &committee, bls).ok_or(Refusal::Committee)?;
        let id = object_id(&tx, 0, keys::family::STORE);
        let [source, rows, _, _, _, _] = a.tx.body.as_struct().ok_or(bad)? else { return Err(bad) };
        let [row] = rows.as_list().ok_or(bad)? else { return Err(bad) };
        let parsed = life::parse(ACT, row).map_err(|_| bad)?;
        let life::Change::Act(proof) = parsed.change else { return Err(bad) };
        let h = &a.tx.header;
        if h.principal != champion
            || parsed.id != champion
            || h.auth_ref != installed.grant
            || h.key_id != installed.session
            || carrier.inclusion.index != 0
            || proof.act.wake != at.time_ms / DAY
            || proof.act.kind != 1
            || signed.committed_memory(before, &champion).map_err(|_| bad)? != proof.act.leaf
        {
            return Err(bad);
        }
        let paid = carrier.terminal(&a, &source.as_b32().ok_or(bad)?, &champion, proof.act.amount)?;
        let key = receipt_key(&id);
        if before.get(&key).map_err(|_| bad)?.is_some() {
            return Err(bad);
        }
        let proof = Archive::witness(block.header, block.fields, block.state, &key)?;
        proof.verify(&at.root).map_err(|_| bad)?;
        let (committed, body) = signed.receipt(proof.proof.value.as_deref().ok_or(bad)?, before.roots()).ok_or(bad)?;
        if proof.proof.state_key != key || committed != tx {
            return Err(bad);
        }
        let leaf = a.tx.tx_leaf(&a.tx_id);
        let carrier_id = a.tx_id;
        let operation = (standing::CREATE, 1);
        let join = Join {
            action: confirmed::AcceptedAction {
                position,
                carrier: ACT,
                carrier_id,
                leaf,
                champion,
                key_type: 16,
                committee,
                revision,
                operation,
                body: SignedCreate::decode(&signed.body).ok_or(bad)?,
            },
            receipt: confirmed::Receipt {
                position,
                carrier_id,
                leaf,
                champion,
                operation,
                body,
                outcome: confirmed::Outcome::Committed(committed),
            },
            authority: confirmed::Appointment { position, champion, committee, revision },
        };
        let input = Carried { header: block.header, before, action_index: CHILD, proof: carrier.inclusion };
        let confirmed = self.stage(block, input, &join, |pending, actions| {
            pending.retain(paid)?;
            pending.retain(proof)?;
            pending.capture(input, actions, bls, |prior, id| {
                if *id != champion {
                    return Err(Refusal::Committee);
                }
                installed.current(prior, p, at.time_ms)
            })
        })?;
        self.archive.retain(installed.terminal)?;
        self.archive.retain(installed.committee)?;
        Ok((confirmed, position))
    }
}
