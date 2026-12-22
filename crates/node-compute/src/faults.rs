//! A devnet's faults in the computation (docs/node/ARCHITECTURE.md §3.4,
//! §9.5): honoured only on a devnet whose NETWORK_ID is not mainnet's,
//! whatever the configuration says.

use crate::dual::NoResult;
use eth::history::History;
use eth::{CanonicalInput, IngestedLog};
use node_api::network::NetworkKind;
use node_api::ports::ComputeContext;

/// What a fault does to one cycle's computation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Perturb {
    /// Nothing.
    None,
    /// Program B's result is changed after it ran: DUAL_RUN_MISMATCH (S8).
    ProgramB,
    /// Both implementations compute without the input's last transfer log,
    /// so the node gets a valid root no other node has (S5, S9).
    DropLastTransfer,
}

/// The fault of cycle `day`, or [`Perturb::None`] off a devnet.
pub fn perturbation(ctx: &ComputeContext, day: u32) -> Perturb {
    if ctx.network.kind != NetworkKind::Devnet || ctx.network.is_mainnet_id() {
        return Perturb::None;
    }
    if ctx.faults.wrong_root_days.contains(&day) {
        Perturb::DropLastTransfer
    } else if ctx.faults.dual_mismatch_days.contains(&day) {
        Perturb::ProgramB
    } else {
        Perturb::None
    }
}

/// The input's raw logs without the last log that gave a transfer. No later
/// transfer exists, so nothing can underflow: the sender keeps the token and
/// the receiver never had it.
///
/// # Errors
///
/// [`NoResult`] when the input has no transfer at all.
pub fn drop_last_transfer<H: History>(input: &CanonicalInput<H>) -> Result<Vec<IngestedLog>, NoResult> {
    let last = input
        .input()
        .transfers
        .iter()
        .map(|t| (t.block, t.log_index))
        .max()
        .ok_or_else(|| NoResult("a wrong-root fault on a cycle without transfers".into()))?;
    Ok(input.raw_logs().iter().filter(|l| l.position() != last).cloned().collect())
}
