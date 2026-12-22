//! Quote the exact prospective single-signer wire. The local fee cells
//! live only as long as this read. Neither a reserve nor a debit is made.
use super::*;
#[cfg(test)]
use chain_tx::envelope::MemberDraft;

impl<'r> FeeStep<'r> {
    pub(crate) fn at_member_draft(
        mut self,
        parent: (&'r chain_state::State, B32, u64),
        block: &crate::Block,
        draft: impl Into<Projection<'r>>,
        bls: &'r dyn crate::consensus::Bls,
    ) -> Option<Self> {
        if self.position.is_some() || self.terms().is_some() || self.account_terms().is_some() {
            return None;
        }
        self.position = Some(AcceptedPosition::draft(parent, block, draft.into(), self.rules, bls)?);
        Some(self)
    }

    pub(crate) fn quote_member(
        &self,
        view: &chain_state::State,
        draft: impl Into<Projection<'r>>,
        payer: &B32,
    ) -> Result<u128, Fail> {
        let draft = draft.into();
        let bad = || Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0);
        let p = self.champion_position().ok_or_else(bad)?;
        let tx = draft.signed_tx();
        let h = &tx.header;
        let r = self.rules;
        let relay = tx.op_type == chain_tx::champion_governance::RESHARE;
        let size = draft.projected_size();
        if !p.projects(draft)
            || p.tx_id != draft.tx_id()
            || p.timeline().is_none()
            || p.op != tx.op_type
            || p.op_version() != tx.op_version
            || p.wire_size() != size
            || *payer == ZERO32
            || (!relay && *payer != h.principal)
            || h.max_work == 0
            || h.max_work > r.max_tx_work
            || h.max_fee == 0
            || h.fee_mode != 3
            || h.sponsor_ref != ZERO32
            || h.tip_per_ru != 0
            || self.sponsor().is_some()
            || self.wallet().is_some()
            || self.terms().is_some()
            || self.account_terms().is_some()
            || size == 0
            || size > r.max_tx_bytes
            || self.block.ru_so_far != 0
        {
            return Err(bad());
        }
        let prices = self.block.fee_rules;
        let resources = prices.resources();
        if resources.len() != r.fee_resources.len()
            || resources.iter().zip(&r.fee_resources).any(|((i, x), (j, y))| {
                i != j
                    || x.kind != y.kind
                    || x.section_id != y.section_id
                    || x.target_per_slot != y.target_per_slot
                    || x.max_per_block != y.max_per_block
                    || x.min_base_fee != y.min_base_fee
                    || x.change_denominator != y.change_denominator
            })
            || base_fees_of(view, prices)? != self.block.base_fees
        {
            return Err(bad());
        }
        let held = money::balance(view, HolderKind::Principal, payer, &r.currency_asset)?;
        let terms = TxTerms::new(u64::try_from(size).map_err(|_| bad())?, h.max_work, h.max_fee, 0);
        let fee = prices.fee(&self.block.base_fees, terms, Payer::Principal, held, None).map_err(arithmetic)?;
        let left = if h.is_session_key() { Some(fee_budget_left(view, &h.auth_ref, &r.currency_asset)?) } else { None };
        fee.cover(left).map_err(refused)?;
        if !fee.due() || fee.reserve() == 0 || fee.reserve() > h.max_fee {
            return Err(bad());
        }
        block_budget(self, h.max_work)?;
        // A rotation's payer is the Champion named by the verified terms,
        // never the relayer. It has no personal-fee quote for the relay.
        if relay {
            return Ok(fee.reserve());
        }
        self.fee.set(Some(fee));
        self.account_terms.set(Some(fee));
        personal_reserve(self, h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{consensus::NoBls, Block};
    use chain_state::State;
    use chain_tx::{
        champion_governance::rotation,
        envelope::{admit, admit_member_draft, SignedTx},
        header::SigEntry,
        schema::Value,
        versions, work,
    };

    // A structurally inspectable pending installation only. No roster,
    // assignment or history is supplied, so it cannot obtain coverage.
    fn draft() -> (Rules, MemberDraft) {
        let mut rules = Rules::v1(ids::NETWORK_ID_CHAIN_1);
        for version in 1..=19 {
            rules.version = version;
            rules.define(versions::definition(version).unwrap());
            if let Some(params) = versions::entry_params(version) {
                rules.apply_params(&params).unwrap();
            }
        }
        let mut statement = vec![1; rotation::joint_approval_max(0) - 4 - 96];
        statement[0] = rotation::VERSION as u8;
        statement.extend([255; 4]);
        statement.extend([0; 96]);
        let tx = SignedTx {
            op_type: rotation::FORM.0,
            op_version: rotation::FORM.1,
            network_id: rules.network_id,
            header: TxHeader {
                rule_version: rules.version,
                key_type: 1,
                key_id: address_word(&[1; 20]),
                principal: [3; 32],
                fee_mode: 3,
                max_work: rules.max_tx_work,
                max_fee: 20_000_000_000_000_000_000,
                expires_at: 100,
                ..TxHeader::default()
            },
            body: Value::Struct(vec![
                Value::b32(&[1; 32]),
                Value::Uint(0),
                Value::Uint(1),
                Value::Uint(7),
                Value::b32(&[3; 32]),
                Value::b32(&[4; 32]),
                Value::b32(&[5; 32]),
                Value::Bytes(statement),
            ]),
            signatures: vec![],
        };
        let bytes = tx.encode().unwrap();
        assert!(admit(&bytes, &rules).is_err());
        let item = admit_member_draft(&bytes, &rules).unwrap();
        (rules, item)
    }

    #[test]
    fn a_member_position_is_neither_an_admission_nor_a_fee_authority() {
        let (rules, item) = draft();
        let state = State::new();
        let initial = state.roots();
        let prices = FeeRules::v1();
        let fees = BlockFees { fee_rules: &prices, base_fees: vec![], ru_so_far: 0, proposer: (ZERO32, ZERO32) };
        let block = Block { height: 18, time_ms: 50 };
        let parent = (&state, [1; 32], 17);
        let step = FeeStep::new(&fees, false, &rules).at_member_draft(parent, &block, &item, &NoBls).unwrap();
        let p = step.champion_position().unwrap();
        assert!(p.is_member_draft());
        assert!(!p.is_wallet_preview());
        assert!(p.timeline().is_none());
        assert_eq!(p.parent_root, parent.1);
        assert!(std::ptr::eq(p.parent_state, &state));
        assert_eq!((p.transaction, p.ordinal, p.height), (0, 0, 18));
        assert_eq!(p.tx_id, item.tx_id());
        assert_eq!(p.admitted_body(), &item.signed_tx().body);
        assert_eq!(p.wire_size(), item.signed_tx().encode().unwrap().len() + 75);
        assert!(step.quote_member(&state, &item, &[1; 32]).is_err());
        assert!(step.terms().is_none() && step.account_terms().is_none());
        assert!(step.at_member_draft(parent, &block, &item, &NoBls).is_none());
        for bad in [(&state, ZERO32, 17), (&state, [1; 32], 18), (&state, [1; 32], u64::MAX)] {
            assert!(FeeStep::new(&fees, false, &rules).at_member_draft(bad, &block, &item, &NoBls).is_none());
        }
        let mut other = rules.clone();
        other.network_id = [9; 32];
        assert!(FeeStep::new(&fees, false, &other).at_member_draft(parent, &block, &item, &NoBls).is_none());
        assert_eq!(state.roots(), initial);
    }

    #[test]
    fn wallet_projection_is_bound_to_one_candidate_and_grants_no_cover() {
        use chain_tx::envelope::inspect_wallet_draft;
        let (rules, member) = draft();
        let mut tx = member.signed_tx().clone();
        let Value::Struct(fields) = &mut tx.body else { unreachable!() };
        let Value::Bytes(statement) = &mut fields[7] else { unreachable!() };
        // Shape only. No historical assignment or verified committee.
        *statement.last_mut().unwrap() = 1;
        let raw = tx.unsigned_bytes().unwrap();
        let wallet = inspect_wallet_draft(&raw, &rules).unwrap();
        let duplicate = inspect_wallet_draft(&raw, &rules).unwrap();
        assert_eq!(duplicate.tx_id(), wallet.tx_id());
        assert_ne!(wallet.tx_id(), member.tx_id());
        assert!(admit(&tx.encode().unwrap(), &rules).is_err());

        let state = State::new();
        let roots = state.roots();
        let prices = FeeRules::v1();
        let fees = BlockFees { fee_rules: &prices, base_fees: vec![], ru_so_far: 0, proposer: (ZERO32, ZERO32) };
        let block = Block { height: 18, time_ms: 50 };
        let parent = (&state, [1; 32], 17);
        let step = FeeStep::new(&fees, false, &rules).at_member_draft(parent, &block, &wallet, &NoBls).unwrap();
        let at = step.champion_position().unwrap();
        assert!(at.is_wallet_preview());
        assert!(!at.is_member_draft());
        assert!(at.projects((&wallet).into()));
        assert!(!at.projects((&duplicate).into()));
        assert!(!at.projects((&member).into()));
        assert_eq!(at.wire_size(), wallet.projected_size());
        assert_eq!(at.tx_id, wallet.tx_id());
        assert_eq!(at.parent_root, parent.1);
        assert_eq!((at.transaction, at.ordinal, at.height), (0, 0, 18));
        assert!(at.timeline().is_none());
        assert!(step.quote_member(&state, &wallet, &[1; 32]).is_err());
        assert!(step.quote_member(&state, &duplicate, &[1; 32]).is_err());
        assert!(step.quote_member(&state, &member, &[1; 32]).is_err());
        assert!(step.terms().is_none() && step.account_terms().is_none());
        assert!(step.at_member_draft(parent, &block, &member, &NoBls).is_none());
        assert_eq!(state.roots(), roots);
    }

    #[test]
    fn single_entry_projection_prices_the_whole_envelope() {
        let (rules, item) = draft();
        let op = item.op();
        let stored = crate::tx::stored_for_admission(&State::new(), op, &[3; 32]).unwrap();
        for policy in [false, true] {
            let empty = work::admission_bound_for(op, false, &[], &rules, policy, &stored).unwrap();
            for key_type in [1, 2] {
                // Work metadata only. No signature is assembled or submitted.
                let row = SigEntry { role: 0, key_type, sig: vec![], proof: vec![] };
                let normal = work::admission_bound_for(op, false, &[row], &rules, policy, &stored).unwrap();
                assert_eq!(normal, empty + work::sig_work(key_type).unwrap());
                assert!(work::check_bound(normal - 1, normal).is_err());
                assert!(work::check_bound(normal, normal).is_ok());
            }
        }
    }
}
