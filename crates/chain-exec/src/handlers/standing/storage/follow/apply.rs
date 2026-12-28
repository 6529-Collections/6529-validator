//! The accepted branch proves the original store, appointment and
//! posting. The submitting wallet supplies none of those records.
use super::super::{active, fail, field, missing, money, Cx, ResultOf, Signer, Store, CORRUPT};
use super::{
    authority::{Canonical, Posted, Records},
    history::Origin,
    observe, wire, Check, Checkpoint, Execution, History, Ledger, Need, Refusal, B32,
};
use crate::{consensus::Bls, error::ExecError, handlers::champion_governance as gov};
use chain_state::state::StateWrite;
use chain_tx::{actions, hash::address_word, schema::Value};

/// Retained history selected by the executor for the block being charged.
/// Both state and witness replay must use this same authenticated parent.
pub struct Input<'a> {
    pub parent: Checkpoint,
    pub history: &'a dyn History,
    pub verifier: &'a dyn Bls,
}

pub(super) struct CommitteeRecords<'a>(pub(super) &'a chain_tx::Rules);
impl Records for CommitteeRecords<'_> {
    fn committee_key(&self, ledger: &Ledger<'_>, leaf: &wire::Leaf<'_>, origin: &Origin) -> Check<[u8; 48]> {
        // The 48-byte committee key is separate from the 32-byte session
        // key. Both historical openings must agree with the appointment.
        if !actions::active(self.0)
            || self.0.network_id != ledger.execution.network
            || self.0.version != ledger.execution.rule_version
        {
            return Err(Refusal::Committee);
        }
        let key = gov::storage_binding_key(self.0, &leaf.champion);
        let one = |at: &Checkpoint| -> Check<[u8; 48]> {
            let value = ledger.required(at, &key, Need::CommitteeKey)?;
            let revision = origin.original.revision;
            let prefix = [
                &key[..2],
                &[0, 1][..],
                &revision.term.to_be_bytes(),
                &revision.revision.to_be_bytes(),
                &revision.transcript,
            ]
            .concat();
            value.strip_prefix(prefix.as_slice()).and_then(|b| b.try_into().ok()).ok_or(Refusal::Committee)
        };
        let k = one(&origin.signed)?;
        if k != one(&origin.posted)? {
            return Err(Refusal::Committee);
        }
        Ok(k)
    }
    fn anchor(&self, ledger: &Ledger<'_>, leaf: &wire::Leaf<'_>, origin: &Origin) -> Check<Posted> {
        Canonical.anchor(ledger, leaf, origin)
    }
    fn freeze(&self, ledger: &Ledger<'_>, champion: &B32, end: u64) -> Check<()> {
        let key = [&[0xe1, 0x60][..], champion].concat();
        let at = ledger.covering(end, Need::Freeze)?;
        let bytes = ledger.proven(&at, &key, Need::Freeze)?;
        if gov::freeze_on_branch(bytes.as_deref(), end).map_err(|_| Refusal::Unavailable(Need::Freeze))? {
            return Err(Refusal::Frozen);
        }
        Ok(())
    }
}

pub(crate) fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Value, input: &Input<'_>) -> ResultOf<()> {
    if !actions::active(cx.params) {
        return Err(field(0x0106, 0));
    }
    let fields = body.as_struct().ok_or(CORRUPT)?;
    let [id, signed, path] = fields else { return Err(CORRUPT.into()) };
    let id = id.as_b32().ok_or(CORRUPT)?;
    let signed = signed.as_bytes().ok_or(CORRUPT)?;
    let path = path.as_bytes().ok_or(CORRUPT)?;
    let who = cx.header.principal;
    let Signer::Wallet { address } = cx.signer else { return Err(field(0x0205, 2)) };
    if address_word(address) != cx.header.key_id || money::bound_to(s, address)? != Some(who) || !active(s, &who)? {
        return Err(field(0x0205, 2));
    }
    let mut store = Store::load(s, &id)?.ok_or_else(missing)?;
    if store.following.is_none() {
        return Err(fail(0x2b23));
    }
    let bytes =
        [&id[..], &(signed.len() as u32).to_be_bytes(), signed, &(path.len() as u32).to_be_bytes(), path].concat();
    let now = cx.block.time_ms;
    let context = Execution {
        network: cx.params.network_id,
        rule_version: cx.params.version,
        height: cx.block.height,
        time_ms: now,
        parent: Some(input.parent),
        current: s,
        history: input.history,
        bls: input.verifier,
    };
    let checked = observe(&context, &id, &bytes, &CommitteeRecords(&cx.params.rules)).map_err(|why| match why {
        Refusal::Committee => fail(0x2b26),
        Refusal::Anchor => fail(0x2b25),
        Refusal::Frozen => fail(0x2b2e),
        Refusal::TooSoon => fail(0x2b1d),
        Refusal::Store => fail(0x2b13),
        Refusal::NotFollowing => fail(0x2b23),
        Refusal::Link | Refusal::Stale | Refusal::Registration => fail(0x2b24),
        Refusal::Encoding => field(0x010d, 2),
        Refusal::Version => field(0x2b12, 2),
        Refusal::Block | Refusal::Unavailable(_) => {
            ExecError::Invariant("missing or mismatched retained store evidence").into()
        }
    })?;
    let end = (u64::from(checked.minute) + 1) * super::MINUTE;
    if gov::frozen_at_anchor_metered(s, &store.controller, end, now, cx.meter)? {
        return Err(fail(0x2b2e));
    }
    if store.seq != checked.version_sequence {
        return Err(CORRUPT.into());
    }
    store.advance(checked.version, cx.block.cycle_day().ok_or(CORRUPT)?)?;
    store.following = Some((checked.leaf, checked.wake));
    store.save(s, &id)?;
    Ok(())
}
