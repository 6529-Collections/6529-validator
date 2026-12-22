//! Read-only committee attestations for the account that may sign an outer
//! transaction. These checks never authorize a fee, a write or a signature.
use super::*;
use chain_tx::{
    champion_governance::RESHARE,
    champion_lifecycle::{voted as wire, ACT},
};

/// The ordered seats reference the sorted unique key IDs by zero-based
/// index. The mask is compact, indexed least-significant bit first.
pub struct WalletRole {
    role: u8,
    digest: B32,
    authority: B32,
    table: B32,
    term: u32,
    attempt: u32,
    day: u32,
    key_ids: Vec<B32>,
    seats: [u8; JOINT_SEATS],
    mask: Vec<u8>,
    weight: u16,
    signers: u16,
}

impl WalletRole {
    pub fn role(&self) -> u8 {
        self.role
    }
    pub fn digest(&self) -> B32 {
        self.digest
    }
    pub fn authority(&self) -> B32 {
        self.authority
    }
    pub fn table(&self) -> B32 {
        self.table
    }
    pub fn term(&self) -> u32 {
        self.term
    }
    pub fn attempt(&self) -> u32 {
        self.attempt
    }
    pub fn day(&self) -> u32 {
        self.day
    }
    pub fn key_ids(&self) -> &[B32] {
        &self.key_ids
    }
    pub fn seats(&self) -> &[u8; JOINT_SEATS] {
        &self.seats
    }
    pub fn mask(&self) -> &[u8] {
        &self.mask
    }
    pub fn weight(&self) -> u16 {
        self.weight
    }
    pub fn signers(&self) -> u16 {
        self.signers
    }

    fn checked(e: &Endorsement, bls: &dyn Bls) -> Result<(Self, Signers), Fail> {
        // A complete proof is mandatory even when the outer signature
        // has not yet been requested.
        e.verify(bls)?;
        let bound = e.project()?;
        let draw = &e.cohort.first;
        let key_ids = draw.holders.iter().map(|h| h.key_id).collect::<Vec<_>>();
        let mut seats = [0u8; JOINT_SEATS];
        let mut seen = [0u16; JOINT_SEATS];
        for (position, id) in seats.iter_mut().zip(&bound.seats) {
            let index = key_ids.binary_search(id).map_err(|_| missing())?;
            *position = u8::try_from(index).map_err(|_| missing())?;
            seen[index] += 1;
        }
        require(draw.holders.iter().zip(seen).all(|(h, n)| h.count == n), codes::NOT_RELEASED)?;
        let role = Self {
            role: e.role,
            digest: e.digest,
            authority: bound.authority,
            table: draw.table,
            term: bound.term,
            attempt: bound.attempt,
            day: bound.day,
            key_ids,
            seats,
            mask: e.proof.bits.clone(),
            weight: bound.selected.iter().map(|(_, count)| *count).sum(),
            signers: u16::try_from(bound.selected.len()).map_err(|_| missing())?,
        };
        Ok((role, bound))
    }
}

/// A non-executable observation. A fresh wallet signature and normal
/// admission remain necessary even on the exact same selected branch.
pub struct WalletCheck {
    target: MemberCheck,
    slot: u64,
    roles: Vec<WalletRole>,
}

impl WalletCheck {
    pub fn parent_root(&self) -> B32 {
        self.target.parent_root()
    }
    pub fn candidate(&self) -> B32 {
        self.target.candidate()
    }
    pub fn champion(&self) -> B32 {
        self.target.champion()
    }
    pub fn source(&self) -> B32 {
        if self.target.role() == ACT_ROLE {
            self.target.digest()
        } else {
            self.target.committee_source()
        }
    }
    pub fn slot(&self) -> u64 {
        self.slot
    }
    pub fn roles(&self) -> &[WalletRole] {
        &self.roles
    }
    pub(crate) fn target(&self) -> &MemberCheck {
        &self.target
    }
}

pub(crate) fn wallet(s: &dyn StateWrite, cx: &Cx<'_>) -> Result<WalletCheck, Fail> {
    let p = cx.fee.and_then(|f| f.champion_position()).ok_or_else(missing)?;
    let t = p.timeline().ok_or_else(missing)?;
    let slot = t.schedule().slot_at_ms(p.time_ms).ok_or_else(missing)?;
    let h = cx.header;
    require(
        p.is_wallet_preview()
            && !p.is_member_draft()
            && p.matches(cx)
            && p.parent_root != ZERO32
            && p.parent_root == t.parent().root
            && t.parent().height.checked_add(1) == Some(p.height)
            && t.schedule().slot_start_ms(slot) == Some(p.time_ms)
            && p.tx_id != ZERO32
            && p.wire_size() > 0
            && p.ordinal == 0
            && h.key_type == 1
            && h.auth_ref == ZERO32
            && h.principal != ZERO32
            && h.not_before <= p.time_ms
            && p.time_ms < h.expires_at,
        codes::NOT_RELEASED,
    )?;
    let (committee, terms, first, prior) = match (p.op, p.op_version()) {
        (RESHARE, 3) => {
            let plan = prepare(s, cx, p)?;
            require(
                plan.action.is_none()
                    && plan.terms.matches(h, p.wire_size())
                    && plan.terms.asset == cx.params.rules.currency_asset
                    && plan.terms.tip_per_ru == 0
                    && plan.first.role == v3::DRAW
                    && plan.previous.is_some() == (plan.committee.term > 0),
                codes::NOT_RELEASED,
            )?;
            (plan.committee, Some(plan.terms), plan.first, plan.previous)
        }
        (ACT, wire::VERSION) => {
            let body = wire::parse(p.admitted_body()).map_err(Fail::Rule)?;
            require(body.phase == wire::OPEN, codes::NOT_RELEASED)?;
            let (d, endorsement) = voted::prepare_voted(s, cx, &body)?;
            require(endorsement.role == ACT_ROLE && endorsement.digest == body.source, codes::NOT_RELEASED)?;
            (d, None, endorsement, None)
        }
        _ => return Err(missing()),
    };
    require(committee.champion != ZERO32 && committee.source != ZERO32, codes::NOT_RELEASED)?;
    let (primary, signers) = WalletRole::checked(&first, p.bls)?;
    let mut roles = vec![primary];
    if let Some(old) = prior {
        require(old.role == v3::PREVIOUS, codes::NOT_RELEASED)?;
        roles.push(WalletRole::checked(&old, p.bls)?.0);
    }
    let target = MemberCheck {
        committee,
        action: None,
        terms,
        key: ZERO32,
        role: first.role,
        digest: first.digest,
        parent: p.parent_root,
        candidate: p.tx_id,
        signers,
    };
    Ok(WalletCheck { target, slot, roles })
}

#[cfg(test)]
mod tests {
    use super::super::tests::committee;
    use super::*;
    use crate::handlers::champion_governance::authority::interoperability::Verifier;
    use blst::min_pk::{AggregateSignature, SecretKey};
    use keys::bls::SIG_DST;

    fn signed() -> Endorsement {
        let mut e = committee();
        let keys: Vec<_> = (1..=5u8).map(|i| SecretKey::key_gen(&[i; 32], &[]).unwrap()).collect();
        let signatures: Vec<_> = e
            .cohort
            .first
            .holders
            .iter()
            .take(2)
            .map(|h| keys.iter().find(|k| k.sk_to_pk().compress() == h.pubkey).unwrap().sign(&e.digest, SIG_DST, &[]))
            .collect();
        let refs = signatures.iter().collect::<Vec<_>>();
        e.proof.aggregate = AggregateSignature::aggregate(&refs, true).unwrap().to_signature().compress();
        e
    }

    #[test]
    fn wallet_role_preserves_distinct_signers_and_seat_order() {
        let e = signed();
        let draw = &e.cohort.first;
        assert!(e.signers().is_err());
        let (role, bound) = WalletRole::checked(&e, &Verifier).unwrap();
        assert_eq!(role.role(), v3::PREVIOUS);
        assert_eq!(role.attempt(), 7);
        assert_eq!(role.digest(), e.digest);
        assert_eq!(role.authority(), draw.authority());
        assert_eq!(role.table(), draw.table);
        assert_eq!(role.mask(), &[3]);
        assert_eq!(role.signers(), 2);
        assert_eq!(role.weight(), 22);
        assert_eq!(role.key_ids().len(), 3);
        assert_eq!(bound.keys.len(), 2);
        for (index, id) in role.seats().iter().zip(&draw.seat_keys) {
            assert_eq!(&role.key_ids()[usize::from(*index)], id);
        }
    }

    #[test]
    fn wallet_role_requires_real_approval_for_exact_digest_and_eligible_draw() {
        assert!(WalletRole::checked(&committee(), &Verifier).is_err());
        let mut e = signed();
        e.digest[0] ^= 1;
        assert!(WalletRole::checked(&e, &Verifier).is_err());
        e.digest[0] ^= 1;
        e.proof.bits[0] = 1;
        assert!(WalletRole::checked(&e, &Verifier).is_err());
        e.proof.bits[0] = 3;
        e.cohort.excluded[0] = 1;
        assert!(WalletRole::checked(&e, &Verifier).is_err());
        e.cohort.excluded[0] = 0;
        e.cohort.first.seat_keys[0] = e.cohort.first.holders[1].key_id;
        assert!(WalletRole::checked(&e, &Verifier).is_err());
        e.cohort.first.seat_keys[0] = ZERO32;
        assert!(WalletRole::checked(&e, &Verifier).is_err());
    }
}
