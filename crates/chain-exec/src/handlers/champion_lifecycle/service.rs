//! Check the recorded serving identities against the exact existing payment.
//!
//! An effective registration only allows selection. This module does not
//! choose a runner, certify an auditor's model or authorize a committee.
//! The caller must bind the accepted draw and decision independently.
mod registration;
pub(crate) use registration::enrolled;

use super::{ch, evidence, Cx};
use crate::{
    error::Fail,
    handlers::{ai_payments, champion_governance, network},
    money,
    params::Env,
    typed::{self, Principal, Provider, ServingKey, ServingKeyOwner},
};
use chain_state::{keys, state::StateWrite};
use chain_tx::{
    ai_ops,
    champions::DAY_MS,
    codes,
    hash::{address_word, B32, ZERO32},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Serving {
    account: B32,
    index: u16,
    public_key: B32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Pair {
    runner: Serving,
    auditor: Serving,
}

const ABSENT: Serving = Serving { account: ZERO32, index: 0, public_key: ZERO32 };

fn serving(s: &dyn StateWrite, env: &Env<'_>, id: &B32, who: &B32, index: u16) -> Result<Serving, Fail> {
    let now = env.block.time_ms;
    let principal = typed::get::<Principal, _>(s, &keys::principal(who))?;
    let account = address_word(&principal.anchor);
    if account == ZERO32
        || principal.status != Principal::ACTIVE
        || principal.kind != Principal::PERSON
        || principal.is_champion()
        || money::bound_to(s, &principal.anchor)? != Some(*who)
        || network::owner(s, &account)? != *who
        || champion_governance::barred(s, who)?
        || champion_governance::barred_for(s, id, who)?
    {
        return Err(Fail::field(0x311c, 1));
    }
    // The service pool supplies both positions. A source watcher
    // registration alone never entitles its owner to audit a payment.
    if !enrolled(s, id, who, ch::RUNNER, now / DAY_MS)? {
        return Err(Fail::field(0x3111, 9));
    }
    let provider = typed::get::<Provider, _>(s, &keys::provider(&account))?;
    let b = ai_payments::bond(s, &account, &env.params.currency_asset)?;
    if provider.status != ai_ops::status::ACTIVE
        || provider.offers & ai_ops::offer::VM == 0
        || !provider.keys.contains(&index)
        || b.status >= 2
        || b.bond < b.bond_required
        || b.suspended_until > now
    {
        return Err(Fail::field(0x311c, 1));
    }
    let key = typed::get::<ServingKey, _>(s, &keys::serving_key(&account, index))?;
    if key.public_key == ZERO32 || key.active_from > now || key.retired_at != 0 {
        return Err(Fail::field(0x3112, 0));
    }
    let owner = typed::get::<ServingKeyOwner, _>(s, &keys::serving_key_owner(&key.public_key))?;
    if owner.provider != account || owner.key_index != index {
        return Err(Fail::field(0x3112, 0));
    }
    Ok(Serving { account, index, public_key: key.public_key })
}

fn inspect(
    s: &dyn StateWrite,
    env: &Env<'_>,
    id: &B32,
    act: &ch::Act,
    runner_key: u16,
    auditor_key: u16,
) -> Result<Pair, Fail> {
    if !ch::registration(&env.params.rules) {
        return Err(Fail::field(codes::UNKNOWN_VERSION, 0));
    }
    let now = env.block.time_ms;
    if act.wake != now / DAY_MS || act.expires <= now {
        return Err(Fail::field(0x3120, 3));
    }
    if act.kind != 1 || act.amount == 0 || [*id, act.runner, act.recipient, act.leaf].contains(&ZERO32) {
        return Err(Fail::field(0x3114, 5));
    }
    if act.runner == act.auditor || [act.runner, act.auditor].contains(id) {
        return Err(Fail::field(0x310a, 10));
    }
    if [act.runner, act.auditor].contains(&act.recipient) {
        return Err(Fail::field(0x3122, 6));
    }
    let runner = serving(s, env, id, &act.runner, runner_key)?;
    if act.auditor == ZERO32 {
        if auditor_key != 0 {
            return Err(Fail::field(0x3112, 0));
        }
        return Ok(Pair { runner, auditor: ABSENT });
    }
    let auditor = serving(s, env, id, &act.auditor, auditor_key)?;
    if runner.account == auditor.account || runner.public_key == auditor.public_key {
        return Err(Fail::field(0x310a, 10));
    }
    Ok(Pair { runner, auditor })
}

/// Verify each verdict with the existing payment verifier. Neither this
/// result nor a provider's signature is a substitute for the committee.
pub(crate) fn review(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    version: u32,
    expected: &ch::Act,
    proof: &ch::Proof,
) -> Result<Pair, Fail> {
    verify(s, cx, id, version, expected, proof, None)
}

/// A vote's signed execution deadline can extend beyond its opening
/// envelope. Opening still needs a live envelope and a live runner.
pub(crate) fn review_opening(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    version: u32,
    expected: &ch::Act,
    proof: &ch::Proof,
    body_expires: u64,
) -> Result<Pair, Fail> {
    let now = cx.block.time_ms;
    if cx.header.not_before > now
        || cx.header.expires_at <= now
        || body_expires <= now
        || body_expires > expected.expires
    {
        return Err(Fail::field(0x3120, 3));
    }
    if expected.auditor != ZERO32 || proof.auditor_key != 0 || proof.auditor_sig != [0; 64] {
        return Err(Fail::field(0x3112, 0));
    }
    verify(s, cx, id, version, expected, proof, Some(body_expires))
}

fn verify(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    version: u32,
    expected: &ch::Act,
    proof: &ch::Proof,
    opening: Option<u64>,
) -> Result<Pair, Fail> {
    if cx.header.rule_version != cx.params.rules.version {
        return Err(Fail::field(codes::UNKNOWN_VERSION, 0));
    }
    if expected != &proof.act || version == 0 {
        return Err(Fail::field(0x3112, 0));
    }
    if opening.is_none() && expected.expires > cx.header.expires_at {
        return Err(Fail::field(0x3120, 3));
    }
    let env = Env { block: *cx.block, params: cx.params, tdh: cx.tdh, entry_ordinal: cx.entry_ordinal };
    let pair = inspect(s, &env, id, expected, proof.runner_key, proof.auditor_key)?;
    let digest = expected.digest(&cx.params.network_id, &cx.params.currency_asset, id, version);
    let runner = evidence(s, &expected.runner, proof.runner_key, cx, &digest, &proof.runner_sig)?;
    if pair.auditor == ABSENT {
        if runner != pair.runner.public_key || proof.auditor_sig != [0; 64] {
            return Err(Fail::field(0x3112, 0));
        }
        return Ok(pair);
    }
    let auditor = evidence(s, &expected.auditor, proof.auditor_key, cx, &digest, &proof.auditor_sig)?;
    if runner != pair.runner.public_key || auditor != pair.auditor.public_key {
        return Err(Fail::field(0x3112, 0));
    }
    Ok(pair)
}

/// Check the same principals, accounts and keys again at settlement. A
/// replacement service key cannot take over a pending verdict.
pub(crate) fn recheck(s: &dyn StateWrite, env: &Env<'_>, id: &B32, act: &ch::Act, expected: &Pair) -> Result<(), Fail> {
    let current = inspect(s, env, id, act, expected.runner.index, expected.auditor.index)?;
    if &current != expected {
        return Err(Fail::field(0x3112, 0));
    }
    Ok(())
}

#[cfg(test)]
impl Pair {
    pub(crate) const WIDTH: usize = 132;

    pub(crate) fn append(&self, bytes: &mut Vec<u8>) {
        for position in [self.runner, self.auditor] {
            bytes.extend(position.account);
            bytes.extend(position.index.to_be_bytes());
            bytes.extend(position.public_key);
        }
    }

    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, Fail> {
        let bad = || crate::error::ExecError::Invariant("invalid Champion service reference");
        if bytes.len() != Self::WIDTH {
            return Err(bad().into());
        }
        let mut input = chain_tx::schema::Reader::new(bytes);
        let mut read = || -> Result<Serving, Fail> {
            let account = input.b32().map_err(|_| bad())?;
            let index = input.u16().map_err(|_| bad())?;
            let public_key = input.b32().map_err(|_| bad())?;
            let point = Serving { account, index, public_key };
            if point != ABSENT && (account == ZERO32 || public_key == ZERO32) {
                return Err(bad().into());
            }
            Ok(point)
        };
        let runner = read()?;
        let auditor = read()?;
        if runner == ABSENT || runner.account == auditor.account || runner.public_key == auditor.public_key {
            return Err(bad().into());
        }
        Ok(Self { runner, auditor })
    }
}

// Isolated payment fixtures enter only after the separate test-only
// committee stub has checked the complete candidate and ballot.
#[cfg(test)]
pub(crate) fn fixture(s: &dyn StateWrite, env: &Env<'_>, id: &B32, act: &ch::Act) -> Result<Pair, Fail> {
    inspect(s, env, id, act, 0, 0)
}

/// Register one already-bound runner using the same effective-day rules as
/// production. The caller signs each actual ACT digest with the matching key.
#[cfg(test)]
pub(crate) fn signed_runner(
    s: &mut chain_state::State,
    p: &crate::params::Params,
    id: B32,
    who: B32,
    key: B32,
    day: u32,
) {
    use crate::{handlers::testkit, params::Block, signer::Signer};
    use chain_tx::{schema::Value, TxHeader};
    let person = typed::get::<Principal, _>(s, &keys::principal(&who)).unwrap();
    assert_eq!(money::bound_to(s, &person.anchor).unwrap(), Some(who));
    let account = address_word(&person.anchor);
    let at = u64::from(day) * DAY_MS;
    let before = at.checked_sub(u64::from(p.rules.slot_ms)).unwrap();
    let provider = Provider {
        status: ai_ops::status::ACTIVE,
        version: 1,
        offers: ai_ops::offer::VM,
        keys: vec![0],
        ..Default::default()
    };
    let point = ServingKey { public_key: key, active_from: before, retired_at: 0 };
    let binding = ServingKeyOwner { provider: account, key_index: 0 };
    typed::put(s, &keys::provider(&account), &provider).unwrap();
    typed::put(s, &keys::serving_key(&account, 0), &point).unwrap();
    typed::put(s, &keys::serving_key_owner(&key), &binding).unwrap();
    let h = TxHeader {
        rule_version: p.rules.version,
        principal: who,
        key_type: 1,
        key_id: account,
        fee_mode: 3,
        expires_at: at,
        ..Default::default()
    };
    let signer = Signer::Wallet { address: person.anchor };
    let block = Block { height: 500, time_ms: before };
    let cx = Cx { block: &block, ..testkit::cx(&h, &signer, p) };
    let body = Value::Struct(vec![Value::b32(&id), Value::Uint(0), Value::Bool(true)]);
    super::run(s, &cx, ch::RUNNER, &body).unwrap();
    assert!(!enrolled(s, &id, &who, ch::RUNNER, before / DAY_MS).unwrap());
    assert!(enrolled(s, &id, &who, ch::RUNNER, at / DAY_MS).unwrap());
    let env = Env { params: p, block: Block { height: 501, time_ms: at }, ..testkit::env() };
    assert_eq!(serving(s, &env, &id, &who, 0).unwrap().public_key, key);
}

#[cfg(test)]
mod tests;
