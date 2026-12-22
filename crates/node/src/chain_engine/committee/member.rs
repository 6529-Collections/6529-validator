//! A signed courier envelope is only a request to inspect the proposal.
//! It never supplies a missing economic signature or changes the grant.
use super::{DiskChain, Records};
use chain_exec::{ordered::MemberCheck, ExecError};
use chain_node::{
    driver::{
        duties::Shared,
        ports::{Cx, Follow},
    },
    genesis,
};
use chain_tx::{
    champion_keys::{JOINT_QUORUM, JOINT_SEATS},
    envelope::admit_member_draft,
    hash::{B32, ZERO32},
};
use champion_keys::{
    msgkey,
    service::{Proposal, Record},
};
use keys::bls::{PublicKey, Signature};

/// This result belongs to just one driver pass, member, and proposed
/// bitmap. It cannot be submitted as a signature or as a transaction.
pub struct Review<'a> {
    check: MemberCheck,
    chain: &'a DiskChain,
    slot: u64,
    courier: B32,
    request: B32,
}

impl Review<'_> {
    pub fn evidence(&self) -> &MemberCheck {
        &self.check
    }
    pub fn execution_slot(&self) -> u64 {
        self.slot
    }
    pub fn selected_parent(&self) -> B32 {
        self.chain.tree().head()
    }
    pub fn carrier(&self) -> B32 {
        self.courier
    }
    pub fn proposal_digest(&self) -> B32 {
        self.request
    }
}

fn eligible(seats: &[B32], cohort: &[(B32, u16)], collector: u16, out: &[u16]) -> bool {
    if seats.len() != JOINT_SEATS
        || usize::from(collector) >= JOINT_SEATS
        || out.contains(&collector)
        || out.iter().any(|i| usize::from(*i) >= JOINT_SEATS)
        || out.windows(2).any(|w| w[0] >= w[1])
    {
        return false;
    }
    let selected = |k: &B32| cohort.iter().any(|(h, _)| h == k);
    if !selected(&seats[usize::from(collector)]) {
        return false;
    }
    let mut last = ZERO32;
    for &(id, n) in cohort {
        if id <= last || n == 0 || seats.iter().filter(|k| **k == id).count() != usize::from(n) {
            return false;
        }
        last = id;
    }
    seats.iter().enumerate().filter(|(i, k)| selected(k) && !out.contains(&(*i as u16))).count() >= JOINT_QUORUM
}

impl Records {
    /// The exact selected validator is looked up independently of the courier.
    /// Neither enrollment nor membership can grant spending authority.
    pub fn review<'a>(
        &mut self,
        cx: &'a Cx<'_, DiskChain>,
        shared: &Shared,
        own: &B32,
        role: u8,
        carrier: &[u8],
        wire: &[u8],
    ) -> Result<Option<Review<'a>>, ExecError> {
        let chain = cx.chain;
        let tree = chain.tree();
        let head = tree.head();
        let clock = chain.sched();
        if !cx.now.may_sign
            || !cx.signer_floor_loaded()
            || !matches!(cx.following(), Follow::Following)
            || !shared.signer.key_ids().any(|k| k == own)
            || cx.choice.head() != Some(head)
            || cx.choice.slot() != cx.now.slot
            || clock.slot_at_ms(cx.now.ms) != Some(cx.now.slot)
            || !matches!(role, 1..=3)
        {
            return Ok(None);
        }
        let Some(next) = tree.slot_of(&head).and_then(|s| s.checked_add(1)) else { return Ok(None) };
        let slot = next.max(cx.now.slot);
        let Some(rules) = clock.rules_at(slot) else { return Ok(None) };
        if !clock.rules_at(cx.now.slot).is_some_and(|r| r.joint_19())
            || !rules.joint_19()
            || genesis::chain_k(&rules.network_id) != Some(1)
            || chain.start().domain.domain() != &chain_tx::consensus::registry_domain()
        {
            return Ok(None);
        }
        let (Ok(p), Ok(record)) = (Proposal::decode(wire), Record::decode(carrier)) else { return Ok(None) };
        if record.network_id != rules.network_id
            || p.session.network_id != rules.network_id
            || record.message_key != p.proposer
            || !record.keys_usable()
            || !msgkey::verify(&p.proposer, &p.signed_digest(), &p.sig)
        {
            return Ok(None);
        }
        let Ok(draft) = admit_member_draft(&p.tx, rules) else { return Ok(None) };
        let Some(check) = chain.check_member_draft(&head, slot, &draft, role, own)? else { return Ok(None) };
        if check.champion() != p.session.champion_id
            || u64::from(check.signing_term()) != p.session.term
            || check.signing_attempt() != p.session.attempt
            || check.candidate() != draft.tx_id()
            || check.key_id() != *own
            || check.role() != role
            || check.parent_root() != head
            || check.cohort().len() != check.signing_keys().len()
            || !check.cohort().iter().any(|(k, _)| k == own)
            || !eligible(check.seat_keys(), check.cohort(), p.collector, &p.left_out)
        {
            return Ok(None);
        }
        let Some(position) = check.cohort().iter().position(|(id, _)| *id == record.key_id) else { return Ok(None) };
        let (Ok(v), Ok(sig)) =
            (PublicKey::from_bytes(&check.signing_keys()[position]), Signature::from_bytes(&record.sig))
        else {
            return Ok(None);
        };
        let courier = record.key_id;
        if v.key_id() != courier || !v.verify(&record.signed_digest(), &sig) || !self.keep(record) {
            return Ok(None);
        }
        Ok(Some(Review { check, chain, slot, courier, request: p.signed_digest() }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn collector_and_remaining_weight_must_be_selected() {
        let (a, b) = ([1; 32], [2; 32]);
        let mut seats = [a; 32];
        seats[22..].fill(b);
        let signers = [(a, 22)];
        assert!(eligible(&seats, &signers, 0, &[]));
        assert!(!eligible(&seats, &signers, 22, &[]));
        assert!(!eligible(&seats, &signers, 0, &[1]));
        assert!(!eligible(&seats, &signers, 0, &[32]));
        assert!(!eligible(&seats, &signers, 0, &[22, 22]));
        assert!(!eligible(&seats, &[(b, 10), (a, 22)], 0, &[]));
        assert!(!eligible(&seats, &[(a, 23)], 0, &[]));
    }
}
