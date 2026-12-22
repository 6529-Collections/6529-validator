//! Read-only member inspection. No accepted receipt, session or fee
//! privilege can be created by this module. The caller still validates
//! the economic request and the selected frame before asking for consent.
use super::*;

mod preview;
pub(crate) use preview::wallet;
pub use preview::{WalletCheck, WalletRole};

pub(super) const ACT_ROLE: u8 = 3;

pub(super) struct Plan {
    pub(super) committee: Committee,
    pub(super) action: Option<Action>,
    pub(super) terms: v3::Terms,
    pub(super) first: Endorsement,
    pub(super) previous: Option<Endorsement>,
}

pub(super) struct Endorsement {
    pub(super) role: u8,
    pub(super) attempt: u32,
    pub(super) digest: B32,
    pub(super) proof: v3::Proof,
    pub(super) cohort: Cohort,
}

struct Signers {
    selected: Vec<(B32, u16)>,
    keys: Vec<[u8; 48]>,
    seats: Vec<B32>,
    authority: B32,
    term: u32,
    day: u32,
    attempt: u32,
}

impl Endorsement {
    pub(super) fn verify(&self, bls: &dyn Bls) -> Result<(), Fail> {
        require(
            self.proof.aggregate != [0; 96] && self.cohort.verifies(bls, &self.digest, &self.proof),
            codes::NOT_RELEASED,
        )
    }

    // This only projects keys from the already checked complete draw.
    // Every proposed signer must be eligible on this precise branch.
    fn signers(&self) -> Result<Signers, Fail> {
        require(self.proof.aggregate == [0; 96], codes::NOT_RELEASED)?;
        self.project()
    }

    // Read only. The caller checks either a deliberately unsigned member
    // draft or the completed aggregate over the same selected view.
    fn project(&self) -> Result<Signers, Fail> {
        let bits = &self.proof.bits;
        let draw = &self.cohort.first;
        let n = draw.holders.len();
        require(
            self.digest != ZERO32
                && usize::from(draw.policy.seats) == JOINT_SEATS
                && usize::from(draw.policy.threshold) == JOINT_QUORUM
                && (1..=JOINT_SEATS).contains(&n)
                && bits.len() == n.div_ceil(8)
                && (n.is_multiple_of(8) || bits[n / 8] >> (n % 8) == 0)
                && self.cohort.excluded.len() == bits.len()
                && !self.cohort.excluded.iter().zip(bits).any(|(a, b)| a & b != 0),
            codes::NOT_RELEASED,
        )?;
        let mut previous = ZERO32;
        let mut total = 0;
        let mut quorum = 0;
        let mut selected = Vec::with_capacity(n);
        let mut keys = Vec::with_capacity(n);
        for (i, holder) in draw.holders.iter().enumerate() {
            require(
                holder.key_id > previous && holder.key_id == validator_key_id(&holder.pubkey) && holder.count != 0,
                codes::NOT_RELEASED,
            )?;
            previous = holder.key_id;
            total += usize::from(holder.count);
            if bits[i / 8] & (1 << (i % 8)) != 0 {
                quorum += usize::from(holder.count);
                selected.push((holder.key_id, holder.count));
                keys.push(holder.pubkey);
            }
        }
        require(total == JOINT_SEATS && quorum >= JOINT_QUORUM, codes::NOT_RELEASED)?;
        require(draw.seat_keys.len() == JOINT_SEATS, codes::NOT_RELEASED)?;
        Ok(Signers {
            selected,
            keys,
            seats: draw.seat_keys.clone(),
            authority: draw.authority(),
            term: draw.term,
            day: draw.draw_day,
            attempt: self.attempt,
        })
    }
}

/// Information about one proposal. No conversion into execution authority.
pub struct MemberCheck {
    committee: Committee,
    action: Option<Action>,
    terms: Option<v3::Terms>,
    key: B32,
    role: u8,
    digest: B32,
    parent: B32,
    candidate: B32,
    signers: Signers,
}

impl MemberCheck {
    pub fn digest(&self) -> B32 {
        self.digest
    }
    pub fn candidate(&self) -> B32 {
        self.candidate
    }
    pub fn parent_root(&self) -> B32 {
        self.parent
    }
    pub fn key_id(&self) -> B32 {
        self.key
    }
    pub fn role(&self) -> u8 {
        self.role
    }
    pub fn champion(&self) -> B32 {
        self.committee.champion
    }
    pub fn term(&self) -> u32 {
        self.committee.term
    }
    pub fn committee_source(&self) -> B32 {
        self.committee.source
    }
    pub fn authority(&self) -> B32 {
        self.committee.authority
    }
    /// Proposed signers only, sorted by key ID, with occupied seat counts.
    pub fn cohort(&self) -> &[(B32, u16)] {
        &self.signers.selected
    }
    /// One public key for each member in cohort order.
    pub fn signing_keys(&self) -> &[[u8; 48]] {
        &self.signers.keys
    }
    /// The full seat table, including non-signers and repeated holders.
    pub fn seat_keys(&self) -> &[B32] {
        &self.signers.seats
    }
    /// A renewal's previous role uses the outgoing draw here.
    pub fn signing_authority(&self) -> B32 {
        self.signers.authority
    }
    pub fn signing_term(&self) -> u32 {
        self.signers.term
    }
    /// Attempt that installed the signing committee, including a predecessor.
    pub fn signing_attempt(&self) -> u32 {
        self.signers.attempt
    }
    pub fn signing_draw_day(&self) -> u32 {
        self.signers.day
    }
    pub(crate) fn committee(&self) -> &Committee {
        &self.committee
    }
    pub(crate) fn action(&self) -> Option<&Action> {
        self.action.as_ref()
    }
    pub(crate) fn terms(&self) -> Option<&v3::Terms> {
        self.terms.as_ref()
    }
}

pub(crate) fn member(s: &dyn StateWrite, cx: &Cx<'_>, role: u8, key_id: &B32) -> Result<MemberCheck, Fail> {
    use chain_tx::{
        champion_governance::RESHARE,
        champion_lifecycle::{voted as wire, ACT},
    };
    let p = cx.fee.and_then(|fee| fee.champion_position()).ok_or_else(missing)?;
    require(
        p.is_member_draft()
            && !p.is_wallet_preview()
            && p.matches(cx)
            && p.parent_root != ZERO32
            && p.tx_id != ZERO32
            && p.wire_size() > 0
            && *key_id != ZERO32,
        codes::NOT_RELEASED,
    )?;
    let (committee, action, terms, selected) = match (p.op, p.op_version(), role) {
        (RESHARE, 3, v3::DRAW | v3::PREVIOUS) | (ACT, 3, ACT_ROLE) => {
            let plan = prepare(s, cx, p)?;
            require(
                plan.terms.matches(cx.header, p.wire_size())
                    && plan.terms.asset == cx.params.rules.currency_asset
                    && plan.terms.tip_per_ru == 0
                    && plan.action.as_ref().is_none_or(|a| a.payments.len() == 1),
                codes::NOT_RELEASED,
            )?;
            let incoming = plan.first.signers()?;
            let previous = plan.previous.as_ref().map(Endorsement::signers).transpose()?;
            let selected = if role == plan.first.role {
                (plan.first.digest, incoming)
            } else {
                let prior = plan.previous.filter(|v| v.role == role).ok_or_else(missing)?;
                (prior.digest, previous.ok_or_else(missing)?)
            };
            (plan.committee, plan.action, Some(plan.terms), selected)
        }
        (ACT, wire::VERSION, ACT_ROLE) => {
            let body = wire::parse_draft(p.admitted_body()).map_err(Fail::Rule)?;
            let (committee, request) = voted::prepare_voted(s, cx, &body)?;
            (committee, None, None, (request.digest, request.signers()?))
        }
        _ => return Err(missing()),
    };
    let (digest, signers) = selected;
    require(
        committee.champion != ZERO32
            && committee.source != ZERO32
            && signers.selected.binary_search_by_key(key_id, |r| r.0).is_ok(),
        codes::NOT_RELEASED,
    )?;
    Ok(MemberCheck {
        committee,
        action,
        terms,
        key: *key_id,
        role,
        digest,
        parent: p.parent_root,
        candidate: p.tx_id,
        signers,
    })
}

#[cfg(test)]
mod tests;
