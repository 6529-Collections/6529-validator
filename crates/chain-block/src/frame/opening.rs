//! Ordered positions in a checked block or its local proposal. A
//! proposal's tentative prefix is never exposed as an accepted cut.
use super::*;
use chain_exec::ordered::{Frame, Opening};

/// Execute the same received-block path, preserving header, fee and end
/// checks. A successful result still requires the normal base commit.
pub fn execute_ordered<V: Verifier>(
    parent: &Parent<'_>,
    step: Box<SlotStep>,
    checked: Checked<'_>,
    history: Option<&chain_exec::fees::Timeline<'_>>,
    inputs: &Inputs<'_, V>,
    opening: Opening<'_>,
) -> Result<Verdict, ExecError> {
    execute_ordered_with_recovery(parent, step, checked, history, inputs, opening, None)
}

/// The archive is a projection from authenticated history on this parent.
pub fn execute_ordered_with_recovery<V: Verifier>(
    parent: &Parent<'_>,
    step: Box<SlotStep>,
    checked: Checked<'_>,
    history: Option<&chain_exec::fees::Timeline<'_>>,
    inputs: &Inputs<'_, V>,
    opening: Opening<'_>,
    archive: Option<&Recovery<'_>>,
) -> Result<Verdict, ExecError> {
    if checked.step != (step.parent_root, step.parent_slot, step.slot, step.proposer.key_id)
        || checked.m.block().header.parent_root != parent.root
        || parent.state.is_witness()
        || step.ran.weights.last().map(|(slot, _)| *slot) != Some(step.slot)
    {
        return Err(ExecError::Invariant("ordered execution needs the checked full parent and slot"));
    }
    let m = checked.m;
    let roots = m.body_roots();
    let trace = Trace::new(roots.body_root, opening);
    run_selected(parent, m.block(), roots.txs_root(), *step, true, inputs, history, Some(Box::new(trace)), archive)
}

// Only propose::assemble_ordered_as supplies the body and roots here.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_ordered_from<V: Verifier>(
    parent: &Parent<'_>,
    step: StepAhead,
    block: &Block,
    roots: &BodyRoots,
    inputs: &Inputs<'_, V>,
    history: &chain_exec::fees::Timeline<'_>,
    opening: Opening<'_>,
    archive: Option<&Recovery<'_>>,
) -> Result<Verdict, ExecError> {
    let h = &block.header;
    if h.parent_root != parent.root || h.body_root != roots.body_root || parent.state.is_witness() {
        return Err(ExecError::Invariant("proposal outside its ordered parent or body"));
    }
    match gate(parent, h, h.slot) {
        Some(Gate::Invalid(why)) => return invalid(why),
        Some(_) => return Err(ExecError::Invariant("proposal past its own slot")),
        None => {}
    }
    let trace = Trace::new(roots.body_root, opening);
    run_selected(parent, block, roots.txs_root(), step.0, false, inputs, Some(history), Some(Box::new(trace)), archive)
}

// These are independent cumulative snapshots relative to Parent.state,
// never the difference of two roots. Repeated writes to one key at
// different stages have distinct observations.
#[derive(Default)]
struct Cuts {
    rows: Vec<Diff>,
}

impl Cuts {
    fn capture(&mut self, stage: usize, delta: &Diff) -> Result<(), ExecError> {
        if stage >= 5 || stage != self.rows.len() {
            return Err(ExecError::Invariant("ordered prefix out of phase"));
        }
        self.rows.push(delta.clone());
        Ok(())
    }

    fn rows(&self) -> Result<&[Diff; 5], ExecError> {
        self.rows.as_slice().try_into().map_err(|_| ExecError::Invariant("incomplete ordered prefix"))
    }
}

pub(super) struct Trace<'a> {
    pub(super) opening: Opening<'a>,
    pub(super) prefix: Prefix,
}

pub(super) struct Prefix {
    body: B32,
    cuts: Cuts,
    prior: Vec<(B32, tx::Executed)>,
}

impl<'a> Trace<'a> {
    fn new(body: B32, opening: Opening<'a>) -> Self {
        Self { opening, prefix: Prefix { body, cuts: Cuts::default(), prior: Vec::new() } }
    }

    pub(super) fn phase(&mut self, stage: usize, diff: &Diff) -> Result<(), ExecError> {
        self.prefix.cuts.capture(stage, diff)
    }

    pub(super) fn len(&self) -> usize {
        self.prefix.prior.len()
    }

    pub(super) fn earlier(&mut self, item: u16, id: B32, done: &tx::Executed) -> Result<(), ExecError> {
        if usize::from(item) != self.len() || done.fee.is_none() {
            return Err(ExecError::Invariant("missing ordered charged item"));
        }
        self.prefix.prior.push((id, done.clone()));
        Ok(())
    }
}

impl Prefix {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn frame<'b>(
        &'b self,
        parent: &'b Parent<'_>,
        schedule: &'b Schedule,
        to: u64,
        txs: B32,
        context: B32,
        item: u16,
        ran: &'b SystemRun,
        items_work: u64,
        archive: Option<&'b Recovery<'b>>,
        entry: &'b Diff,
        prior_ru: u64,
    ) -> Result<Frame<'b>, ExecError> {
        let [slots, system, votes, auth, faults] = self.cuts.rows()?;
        Ok(Frame {
            base: parent.state,
            parent: parent.root,
            parent_height: parent.height,
            from: parent.slot,
            to,
            body: self.body,
            txs,
            context,
            item,
            schedule,
            slots,
            system,
            votes,
            auth,
            faults,
            ran,
            items_work,
            archive,
            entry,
            prior: &self.prior,
            prior_ru,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_prefix_freezes_before_transactions_even_if_the_block_restores_the_key() {
        let parent = State::new();
        let mut writes = Diff::new();
        let key = vec![0x51, 1, 1];
        let value = vec![0x51, 1, 0, 1];
        writes.insert(key.clone(), Some(value.clone()));
        let cut = BeforeTxs::capture(&parent, &writes).unwrap();
        assert_eq!(cut.state.get(&key).unwrap(), Some(value));
        assert_eq!(cut.diff, writes);
        let mut final_state = cut.state.fork();
        writes.insert(key.clone(), None);
        final_state.apply(&writes).unwrap();
        assert_eq!(final_state.roots(), parent.roots());
        assert_ne!(cut.state.roots(), final_state.roots());
        assert_eq!(parent.get(&key).unwrap(), None);
        assert_ne!(cut.diff, writes);
        let witness = parent.witness(&Default::default());
        assert!(BeforeTxs::capture(&witness, &Diff::new()).is_err());
        writes.insert(vec![1], None);
        assert!(BeforeTxs::capture(&parent, &writes).is_err());
        assert_eq!(parent.roots(), final_state.roots());
    }

    #[test]
    fn ordered_prefix_is_exact_even_when_a_later_phase_restores_a_key() {
        let mut cuts = Cuts::default();
        let mut diff = Diff::new();
        let key = vec![0x51, 1];
        diff.insert(key.clone(), Some(vec![1]));
        assert!(cuts.capture(1, &diff).is_err());
        for n in 0..5 {
            assert!(cuts.rows().is_err());
            if n == 1 {
                diff.insert(key.clone(), Some(vec![2]));
            }
            if n == 2 {
                diff.insert(key.clone(), Some(vec![1]));
            }
            if n == 3 {
                diff.insert(key.clone(), None);
            }
            cuts.capture(n, &diff).unwrap();
            assert!(cuts.capture(n, &diff).is_err());
        }
        assert!(cuts.capture(5, &diff).is_err());
        diff.clear();
        let r = cuts.rows().unwrap();
        assert_eq!(r[0], r[2]);
        assert_eq!(r[1][&key], Some(vec![2]));
        assert_eq!(r[0][&key], Some(vec![1]));
        assert_eq!(r[3][&key], None);
        assert_eq!(r[3], r[4]);
    }
}
