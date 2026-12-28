//! Private Champion decisions for the joint rules. The producer supplies
//! authenticated records, never a wallet's assertion that a committee
//! existed. Neither a fee quote nor a historical receipt grants authority.
#[cfg(test)]
use super::voting;
use super::{authority, budget, frozen, invariant, read, require, roster, write, Ballot, Cx, Fail};
use crate::params::Env;
use chain_state::{keys::KeyBuilder, records::AccessError, state::StateWrite, Overlay};
use chain_tx::{
    champion_governance as wire, champion_lifecycle as lifecycle, codes,
    hash::{B32, ZERO32},
    schema::Value,
};

pub(super) const HISTORY: u16 = 0xe170;
const LATEST: u16 = 0xe171;
const ACTS: u16 = 0xe173;
const PENDING: u16 = 0xe174;
const BINDING: u16 = 0xe175;
const DONE: u16 = 0xe176;
const APPLY: u16 = 0x0f20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Point {
    pub height: u64,
    pub transaction: u32,
    pub ordinal: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Committee {
    pub network: B32,
    pub champion: B32,
    pub term: u32,
    pub revision: u32,
    pub day: u32,
    // The historical key ceremony is independent of the current
    // eligible identity list retained alongside the receipt.
    pub draw_seats: u16,
    pub floor: u16,
    pub threshold: u16,
    pub roster_root: B32,
    pub group_key: B32,
    pub key_id: B32,
    pub grant_id: B32,
    pub authority: B32,
    pub transcript: B32,
    pub commitments: B32,
    pub source: B32,
    pub at: Point,
    pub bill: budget::Charge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub network: B32,
    pub champion: B32,
    pub digest: B32,
    pub version: u32,
    pub source: B32,
    pub at: Point,
    pub authority_at: Point,
    pub committee_source: B32,
    pub term: u32,
    pub revision: u32,
    pub roster_root: B32,
    pub wake: u64,
    pub index: u16,
    pub leaf: B32,
    pub runner: B32,
    pub auditor: B32,
    pub expires: u64,
}

// Only the retired V2 approval carried a ballot. V3 returns None.
#[cfg(test)]
pub(crate) struct Proposal {
    pub ballot: Ballot,
    pub version: u32,
    pub source: B32,
    pub op: u16,
}
#[cfg(not(test))]
pub(crate) enum Proposal {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding {
    champion: B32,
    version: u32,
    source: B32,
    op: u16,
    opens: u64,
    closes: u64,
    expires: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Record {
    result: Committee,
    members: Vec<roster::Seat>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Payment {
    pub recipient: B32,
    pub amount: u128,
    pub mandate: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Action {
    pub request: Request,
    pub asset: B32,
    pub charge: budget::Charge,
    pub hold: budget::Charge,
    pub payments: Vec<Payment>,
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
struct Scheduled {
    action: Action,
    due: u64,
    work: u64,
}

pub(crate) mod closing;
pub use ballot::with_batch;
pub use ballot::{count_service, voted_funding_quote};
pub(crate) use ballot::{vote_at, voted};
mod ballot;
pub(crate) use ballot::validate_session;
mod codec;
mod committee;
mod held;
mod lift;
pub(super) use lift::released;
pub(crate) mod actions;
// The live guard is shared by direct and funded execution.
// The older V2 appointment and quoted ACT remain compatibility tests.
mod execution;
#[cfg(test)]
pub(crate) use execution::{accept_action, accept_key};
#[cfg(test)]
mod ingress;
#[cfg(test)]
pub(crate) use ingress::{act_proof, act_rows, act_verdicts, appointment_wire, decision_bytes, key_wire};
mod flex_wire;
pub use flex_wire::RotationQuote;
pub(crate) use flex_wire::{
    flex_act_proof, flex_appointment_wire, flex_decision_bytes, flex_key_wire, flex_position, flex_rows, flex_terms,
};
mod flex_paths;
pub(crate) use flex_paths::{preflight_act, preflight_key};
mod rotation_economic;
pub(crate) use rotation_economic::rotation_economic;
mod flex;
/// Only a directly signed, bound wallet of an active person may fund an
/// opening. That identity is never the committee authorizing the vote.
pub(crate) fn approved_payer<V: chain_state::state::StateView + ?Sized>(
    s: &V,
    h: &chain_tx::TxHeader,
    signer: &crate::Signer,
) -> Result<(), Fail> {
    use crate::typed::{self, Principal};
    use chain_state::{keys, records};
    let crate::Signer::Wallet { address } = signer else {
        return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0));
    };
    let key = keys::principal(&h.principal);
    require(
        h.key_type == 1
            && h.auth_ref == ZERO32
            && h.principal != ZERO32
            && h.fee_mode == 3
            && h.sponsor_ref == ZERO32
            && chain_tx::hash::address_word(address) == h.key_id
            && crate::policy::bound_to(s, address)? == Some(h.principal)
            && records::exists(s, &key)?,
        codes::NOT_AUTHORIZED_FOR_OBJECT,
    )?;
    let payer = typed::get::<Principal, _>(s, &key)?;
    require(payer.kind == Principal::PERSON && payer.status == Principal::ACTIVE, codes::TARGET_INACTIVE)
}

pub(crate) use authority::voted as approved_voted;
pub(crate) use committee::installed_term;

#[cfg(test)]
pub(crate) fn install_review_term(s: &mut dyn StateWrite, d: &Committee) -> Result<(), Fail> {
    committee::put_term(s, d)
}
pub(crate) mod personal;
pub(crate) use flex::{execute_approved, record_network_fee, verify_network_fee, CheckedFee};
#[cfg(test)]
pub(crate) use flex::{execute_fixture, verify_network_fee_fixture};
mod immutable;
pub(super) fn storage_appointment(
    s: &dyn chain_state::state::StateView,
    network: B32,
    id: &B32,
    now: u64,
) -> Result<Committee, Fail> {
    let missing = || Fail::field(codes::NOT_RELEASED, 0);
    let latest = read(s, &KeyBuilder::new(LATEST).b32(id).build())?.ok_or_else(missing)?;
    let revision = u32::from_be_bytes(latest.try_into().map_err(|_| invariant())?);
    let (d, seats) = previous(s, id, revision)?.ok_or_else(missing)?;
    require(
        seats.is_empty()
            && d.at.ordinal == 0
            && d.term.checked_add(1) == Some(revision)
            && d.bill.amount > 0
            && d.bill.budget == ZERO32
            && d.bill.quote == ZERO32,
        codes::NOT_RELEASED,
    )?;
    immutable::check_key(s, network, d.at.height, now, &d)?;
    Ok(d)
}
pub(crate) use immutable::{current_key, immutable_flex, immutable_key};
#[cfg(test)]
pub(crate) use immutable::{immutable, live_key};
mod fees;
pub(crate) use fees::aggregate::GrantDay;
mod payment;
mod queue;
mod schedule;
#[cfg(test)]
mod tests;
mod verdicts;

#[cfg(test)]
pub(crate) use ballot::{open, vote, winner};
#[cfg(test)]
pub(crate) use committee::install;
pub(crate) use committee::previous;
#[cfg(test)]
pub(crate) use schedule::act;
#[cfg(test)]
pub(crate) use schedule::{run_due, submit};

fn joint(cx: &Cx<'_>) -> Result<(), Fail> {
    let r = &cx.params.rules;
    require(
        matches!(r.joint_version(), 19 | 20)
            && r.version == cx.header.rule_version
            && r.joint_19()
            && r.network()
            && r.champion_keys(),
        codes::UNKNOWN_VERSION,
    )
}

// Commit no partial receipt, budget deduction or changes to the queue on
// a rule refusal. A storage error still stops the enclosing block overlay.
fn atomic<T>(
    s: &mut dyn StateWrite,
    operation: impl FnOnce(&mut dyn StateWrite) -> Result<T, Fail>,
) -> Result<T, Fail> {
    let mut staged = Overlay::new(&*s);
    let result = operation(&mut staged)?;
    for (key, value) in staged.into_diff() {
        match value {
            Some(v) => s.set(&key, v),
            None => s.delete(&key),
        }
        .map_err(AccessError::State)?;
    }
    Ok(result)
}

#[cfg(test)]
fn remove(s: &mut dyn StateWrite, key: &[u8]) -> Result<(), Fail> {
    s.delete(key).map_err(AccessError::State)?;
    Ok(())
}

fn read_word<const N: usize>(s: &dyn StateWrite, key: &[u8]) -> Result<Option<[u8; N]>, Fail> {
    read(s, key)?.map(|v| v.as_slice().try_into().map_err(|_| invariant())).transpose()
}

#[cfg(test)]
pub(crate) use tests::paid_hold;

/// The public day bucket may arrive after an earlier lift. Verify that
/// any remaining held head can still be reached by the high-resolution
/// scheduler. Never move value or erase a freeze from this backstop.
pub(super) fn verify_lapse(s: &dyn StateWrite, id: &B32, now: u64, due: u64) -> Result<(), Fail> {
    let f = super::Freeze::load(s, id)?;
    if f.until != due || f.active(now) || !held::present(s, id)? {
        return Ok(());
    }
    let timer = queue::addressed(s, id)?;
    if timer.due > now && !lift::marked(s, id, &f.proposal, f.until)? {
        return Err(invariant());
    }
    Ok(())
}

/// A proposal only records that its existing timer may now run sooner.
/// Charge at most 70,000 extra, including the single head check.
pub(super) fn note_lift(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, f: &super::Freeze) -> Result<(), Fail> {
    let read = cx.params.rules.prices().read();
    cx.meter.add(read)?;
    if held::present(s, id)? {
        cx.meter.add(chain_tx::work::NetworkQuotes::W1.pause_lift - read)?;
        released(s, id, f, cx.block.time_ms)?;
    }
    Ok(())
}
