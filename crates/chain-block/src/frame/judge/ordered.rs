//! An isolated pool projection. No state, order journal, authority or
//! accepted receipt can escape. The proposer and receiver must execute
//! the real signed section again, with their own BlockContext and leases.
use super::*;
use chain_exec::ordered::{history::Lease, with_batch, Frame, Opening};
use chain_tx::hash::{keccak256, Abi};

#[derive(Clone, Debug)]
pub(super) struct Prefix {
    pub(super) parent_roots: (B32, B32),
    pub(super) schedule: B32,
    pub(super) slots: Diff,
    pub(super) system: chain_exec::system::SystemRun,
    pub(super) work: u64,
    pub(super) ordinal: u32,
}

impl Prefix {
    // Pool checks and both read-only previews must be bound to the
    // exact state and activated schedule that produced this slot step.
    pub(super) fn bound(
        &self,
        next: &NextSlot,
        parent: &Parent<'_>,
        schedule: &chain_tx::schedule::Schedule,
        history: &fees::Timeline<'_>,
        archive: Option<&chain_exec::count_service::Recovery<'_>>,
    ) -> bool {
        !parent.state.is_witness()
            && next.parent_root == parent.root
            && next.parent_slot == parent.slot
            && next.slot > parent.slot
            && parent.height.checked_add(1) == Some(next.height)
            && schedule.rules_at(next.slot) == Some(next.rules())
            && schedule.slot_start_ms(next.slot) == Some(next.time_ms)
            && history.bound(&parent.root, parent.height, next.time_ms, parent.state, schedule)
            && !history.proof_failure()
            && self.parent_roots == parent.state.roots()
            && self.schedule == chain_tx::schedule::schedule_root(schedule.activated(next.slot))
            && archive.is_none_or(|a| a.matches(&parent.root, parent.height, next.slot, schedule))
    }
}

// Preserve deletions, lengths, and section boundaries when describing the
// proposed AUTH and FAULTS overlays. Both are relative to NextSlot.state.
fn projection(diff: &Diff) -> B32 {
    let mut root = Abi::tagged("6529.PoolDelta.v1").hash();
    for (key, value) in diff {
        root = Abi::tagged("6529.PoolWrite.v1")
            .bytes32(&root)
            .bytes32(&keccak256(key))
            .uint(if value.is_some() { 1 } else { 0 })
            .bytes32(&value.as_ref().map_or(ZERO32, |v| keccak256(v)))
            .hash();
    }
    root
}

type Judged = Result<Result<(), Reject>, ExecError>;

impl NextSlot {
    /// Scratch at the actual parent, using the pool's empty VOTES prefix
    /// and its successfully applied AUTH and FAULTS. Earlier charged
    /// failures stay in order. Neither an invalid item nor a stopped check
    /// appends a receipt, consumes a nonce or takes a place in TXS.
    #[allow(clippy::too_many_arguments)]
    pub fn ordered_txs<V: Verifier>(
        &self,
        parent: &Parent<'_>,
        inp: &Inputs<'_, V>,
        auth: &Diff,
        faults: &Diff,
        raw: &[&[u8]],
        nonce_free: bool,
        history: &fees::Timeline<'_>,
        opening: Opening<'_>,
        archive: Option<&chain_exec::count_service::Recovery<'_>>,
    ) -> Result<Vec<Judged>, ExecError> {
        self.project_ordered(parent, inp, auth, faults, raw, nonce_free, history, opening, archive, None)
    }

    /// Check one signed storage envelope before reserving a local proposal.
    /// A charged failure is ineligible. Nothing from this run can be spent
    /// or treated as a receipt by the proposer or by a follower.
    pub fn store_tx<V: Verifier>(
        &self,
        parent: &Parent<'_>,
        inp: &Inputs<'_, V>,
        raw: &[u8],
        sidecar: &[u8],
        history: &fees::Timeline<'_>,
        opening: Opening<'_>,
    ) -> Result<bool, ExecError> {
        if !crate::store_sidecar::matches_transaction(raw, self.rules(), sidecar) {
            return Ok(false);
        }
        let empty = Diff::new();
        let checks =
            self.project_ordered(parent, inp, &empty, &empty, &[raw], false, history, opening, None, Some(sidecar))?;
        Ok(matches!(checks.as_slice(), [Ok(Ok(()))]))
    }

    #[allow(clippy::too_many_arguments)]
    fn project_ordered<V: Verifier>(
        &self,
        parent: &Parent<'_>,
        inp: &Inputs<'_, V>,
        auth: &Diff,
        faults: &Diff,
        raw: &[&[u8]],
        nonce_free: bool,
        history: &fees::Timeline<'_>,
        opening: Opening<'_>,
        archive: Option<&chain_exec::count_service::Recovery<'_>>,
        sidecar: Option<&[u8]>,
    ) -> Result<Vec<Judged>, ExecError> {
        let prefix = self.ordered.as_deref().ok_or(ExecError::Invariant("non-joint pool prefix"))?;
        let schedule = inp.sched;
        let rules = self.rules();
        if !prefix.bound(self, parent, schedule, history, archive)
            || auth.keys().any(|k| !faults.contains_key(k))
            || raw.len() > usize::from(u16::MAX)
        {
            return Err(ExecError::Invariant("pool prefix changed"));
        }
        let mut scratch = self.state(parent)?;
        let numbered = opening.numbered();
        let mut authorized = self.diff.clone();
        authorized.extend(auth.clone());
        scratch.absorb(faults.clone());
        let fixed = scratch.diff().clone();
        let attachment = match sidecar.and_then(crate::store_sidecar::decode) {
            Some(crate::store_sidecar::Notice::Create(signed)) => {
                Some(chain_exec::handlers::standing::follow::producer::Attachment::after_sections(signed, &fixed))
            }
            _ => None,
        };
        let context = Abi::tagged("6529.PoolContext.v1")
            .bytes32(&parent.root)
            .uint(parent.height.into())
            .uint(self.slot.into())
            .bytes32(&self.proposer)
            .bytes32(&projection(auth))
            .bytes32(&projection(faults))
            .hash();
        let leaves: Vec<_> = raw.iter().map(|bytes| keccak256(bytes)).collect();
        let txs = chain_tx::hash::list_root("6529.PoolTransactions.v1", &leaves);
        let body = Abi::tagged("6529.PoolTrial.v1").bytes32(&context).bytes32(&txs).hash();
        let prices = fee_rules_of(rules)?;
        let at = chain_exec::Block { height: self.height, time_ms: self.time_ms };
        let slots = RefSlots::at(schedule, self.slot).ok_or_else(gap)?;
        self.with(parent, inp, |_, env, rosters| {
            let account =
                Named { view: &scratch, rosters, day: self.day, through_bindings: rules.reads_through_bindings() }
                    .namer(&self.proposer)?
                    .unwrap_or(ZERO32);
            let mut block = BlockFees {
                fee_rules: &prices,
                base_fees: self.base.clone(),
                ru_so_far: 0,
                proposer: (account, self.proposer),
            };
            env.entry_ordinal.reset(prefix.ordinal);
            let mut prior = Vec::with_capacity(raw.len());
            let mut out = Vec::with_capacity(raw.len());
            for bytes in raw {
                let mark = env.entry_ordinal.mark();
                let result = (|| -> Result<(), Fail> {
                    // Pending gaps may be queued independently, but an
                    // ordered projection must never forge a nonce write.
                    let (a, signers, listed) = tx::admit_listed(&scratch, bytes, rules, &at, inp.secp)?;
                    let item = u16::try_from(prior.len()).map_err(|_| gap())?;
                    let candidate = if fees::Timeline::needs_candidate(&a) {
                        Some(history.for_candidate_checked(inp.rosters, &a)?)
                    } else {
                        None
                    };
                    let current = candidate.as_ref().unwrap_or(history);
                    let fee = FeeStep::new(&block, signers.fee_allowance, rules)
                        .at_slot(slots)
                        .at_champion_item((parent.state, parent.root, parent.height), &at, item, &a, inp.bls)
                        .with_champion_history(current, schedule)
                        .ok_or(ExecError::Invariant("pool history belongs to another item"))?;
                    let fee = match &attachment {
                        Some(a) => fee.with_store_creation(a).ok_or(ExecError::Input("invalid storage candidate"))?,
                        None => fee,
                    };
                    let outcome = if chain_exec::ordered::needs_in(&a, rules) {
                        // Issue at this exact scratch position. An attempted
                        // item can be omitted from a later projection, and
                        // its consumed lease must not follow that omission.
                        let mut lease = Lease::bind(
                            history,
                            &parent.root,
                            parent.height,
                            self.time_ms,
                            parent.state,
                            schedule,
                            numbered.as_ref(),
                        )?;
                        let mut selected = with_batch(&mut lease)?;
                        let frame = Frame {
                            base: parent.state,
                            parent: parent.root,
                            parent_height: parent.height,
                            from: parent.slot,
                            to: self.slot,
                            body,
                            txs,
                            context,
                            item,
                            schedule,
                            slots: &prefix.slots,
                            system: &self.diff,
                            votes: &self.diff,
                            auth: &authorized,
                            faults: &fixed,
                            ran: &prefix.system,
                            items_work: prefix.work,
                            archive,
                            entry: scratch.diff(),
                            prior: &prior,
                            prior_ru: block.ru_so_far,
                        };
                        tx::execute_ordered_in(
                            &scratch,
                            env,
                            rosters,
                            &a,
                            &signers.cosigners,
                            &listed,
                            &fee,
                            &mut selected,
                            frame,
                            Some(current),
                        )?
                    } else {
                        tx::execute_charged_in(&scratch, env, rosters, &a, &signers.cosigners, &listed, &fee)?
                    };
                    if (candidate.is_some() || chain_exec::ordered::needs_in(&a, rules))
                        && (current.proof_failure() || history.proof_failure())
                    {
                        return Err(Fail::Stop(ExecError::Invariant("pool history unavailable")));
                    }
                    let done = match outcome {
                        TxOutcome::Inadmissible(reject) => return Err(Fail::Rule(reject)),
                        TxOutcome::Executed(done) => done,
                    };
                    if sidecar.is_some() && done.code != chain_tx::codes::OK {
                        return Err(Fail::Rule(Reject::new(done.code)));
                    }
                    if nonce_free {
                        if let Some(r) = chain_exec::private_groups::joiner_refused(&a, &done) {
                            return Err(Fail::Rule(r));
                        }
                    }
                    let price = done.fee.as_ref().ok_or(ExecError::Invariant("pool item without a fee"))?;
                    let total = block
                        .ru_so_far
                        .checked_add(price.ru_used)
                        .ok_or(ExecError::Invariant("pool charge overflow"))?;
                    block.ru_so_far = total;
                    scratch.absorb(done.diff.clone());
                    prior.push((a.tx_id, done));
                    Ok(())
                })();
                if result.is_err() {
                    env.entry_ordinal.reset(mark);
                }
                out.push(match result {
                    Ok(()) => Ok(Ok(())),
                    Err(Fail::Rule(r)) => Ok(Err(r)),
                    Err(Fail::Stop(e)) => Err(e),
                });
            }
            Ok(out)
        })?
    }
}
