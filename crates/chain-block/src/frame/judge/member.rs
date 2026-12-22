//! Local prospective cost and membership check. Empty VOTES, AUTH and
//! FAULTS place the draft first in TXS. Nothing advances the selected
//! head, nonce or balances. A different position requires new evidence.
use super::*;
use chain_exec::{
    count_service::Recovery,
    ordered::{MemberCheck, WalletCheck},
};
use chain_tx::envelope::{MemberDraft, WalletDraft};

impl NextSlot {
    /// Check a member's own place in a complete proposed signer set.
    /// A successful check is specific to this selected parent and draft.
    #[allow(clippy::too_many_arguments)]
    pub fn member<V: Verifier>(
        &self,
        parent: &Parent<'_>,
        inp: &Inputs<'_, V>,
        draft: &MemberDraft,
        timeline: &fees::Timeline<'_>,
        role: u8,
        key_id: &B32,
        archive: Option<&Recovery<'_>>,
    ) -> Result<MemberCheck, Fail> {
        self.project(parent, inp, timeline, archive, |prior, env, rosters, block| {
            // Recheck canonical bytes against the selected rule object.
            let bytes = draft.signed_tx().encode().map_err(|_| gap())?;
            let decoded = chain_tx::envelope::admit_member_draft(&bytes, self.rules())?;
            if decoded.tx_id() != draft.tx_id() || decoded.projected_size() != draft.projected_size() {
                return Err(gap().into());
            }
            let current = timeline.for_draft_checked(inp.rosters, &decoded)?;
            chain_exec::ordered::check_member(
                (parent.state, parent.root, parent.height),
                prior,
                self.slot,
                inp.sched,
                env,
                rosters,
                inp.bls,
                block,
                &current,
                &decoded,
                role,
                key_id,
                archive,
            )
        })
    }

    /// Confirm the complete committee endorsement against this selected
    /// parent. No unsigned proposal counts as a submitted transaction.
    pub fn wallet<V: Verifier>(
        &self,
        parent: &Parent<'_>,
        inp: &Inputs<'_, V>,
        draft: &WalletDraft,
        timeline: &fees::Timeline<'_>,
    ) -> Result<WalletCheck, Fail> {
        self.project(parent, inp, timeline, None, |prior, env, rosters, block| {
            let bytes = draft.signed_tx().unsigned_bytes().map_err(|_| gap())?;
            let decoded = chain_tx::envelope::inspect_wallet_draft(&bytes, self.rules())?;
            if decoded.tx_id() != draft.tx_id() || decoded.projected_size() != draft.projected_size() {
                return Err(gap().into());
            }
            let current = timeline.for_wallet_checked(inp.rosters, &decoded)?;
            chain_exec::ordered::check_wallet(
                (parent.state, parent.root, parent.height),
                prior,
                self.slot,
                inp.sched,
                env,
                rosters,
                inp.bls,
                block,
                &current,
                &decoded,
            )
        })
    }

    fn project<V: Verifier, T>(
        &self,
        parent: &Parent<'_>,
        inp: &Inputs<'_, V>,
        timeline: &fees::Timeline<'_>,
        archive: Option<&Recovery<'_>>,
        check: impl FnOnce(&State, &Env<'_>, &dyn chain_exec::consensus::RosterLists, &BlockFees<'_>) -> Result<T, Fail>,
    ) -> Result<T, Fail> {
        let changed = || ExecError::Invariant("changed member draft prefix");
        self.same(parent)?;
        let prefix = self.ordered.as_deref().ok_or_else(changed)?;
        let rules = self.rules();
        if !prefix.bound(self, parent, inp.sched, timeline, archive) {
            return Err(changed().into());
        }
        let prices = fee_rules_of(rules)?;
        let mut prior = parent.state.fork();
        prior.apply(&self.diff).map_err(|_| changed())?;
        let result = self.with(parent, inp, |_, env, rosters| {
            env.entry_ordinal.reset(prefix.ordinal);
            let account =
                Named { view: &prior, rosters, day: self.day, through_bindings: rules.reads_through_bindings() }
                    .namer(&self.proposer)?
                    .unwrap_or(ZERO32);
            let block = BlockFees {
                fee_rules: &prices,
                base_fees: self.base.clone(),
                ru_so_far: 0,
                proposer: (account, self.proposer),
            };
            check(&prior, env, rosters, &block)
        })?;
        if timeline.proof_failure() {
            return Err(ExecError::Invariant("member history read failed").into());
        }
        result
    }
}
