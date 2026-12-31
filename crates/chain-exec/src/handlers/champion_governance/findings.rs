//! An independent finding never reverses a completed act.
mod pool;
mod review;
pub(crate) use review::run;
#[cfg(test)]
pub(crate) use review::tests::settled::verify_paid;

use super::{invariant, read, require, write, Cx, Fail, KeyBuilder, StateWrite, B32, DAY, ZERO32};
use crate::signer::Signer;
use chain_tx::{champion_lifecycle::Act, codes, hash::address_word};

const WAKE: u16 = 0xe166;
const BAR: u16 = 0xe167;
const PAUSE: u16 = 0xe168;
const WATCH: u16 = 0xe169;
const FINDING: u16 = 0xe16a;

fn subject(family: u16, id: &B32, digest: &B32) -> Vec<u8> {
    KeyBuilder::new(family).b32(id).b32(digest).build()
}
fn until(s: &dyn StateWrite, key: &[u8]) -> Result<u64, Fail> {
    match read(s, key)? {
        None => Ok(0),
        Some(v) => Ok(u64::from_be_bytes(v.try_into().map_err(|_| invariant())?)),
    }
}
pub fn barred(s: &dyn StateWrite, who: &B32) -> Result<bool, Fail> {
    match read(s, &KeyBuilder::new(BAR).b32(who).build())? {
        None => Ok(false),
        Some(v) if v.len() == 32 && v != ZERO32 => Ok(true),
        _ => Err(invariant()),
    }
}
pub(crate) fn barred_for(s: &dyn StateWrite, id: &B32, who: &B32) -> Result<bool, Fail> {
    let p = crate::typed::get::<crate::typed::Principal, _>(s, &chain_state::keys::principal(who))?;
    let marked = |party: &B32| -> Result<bool, Fail> {
        match read(s, &subject(BAR, id, party))? {
            None => Ok(false),
            Some(v) if v.len() == 32 && v != ZERO32 => Ok(true),
            _ => Err(invariant()),
        }
    };
    if marked(who)? || marked(&address_word(&p.anchor))? {
        return Ok(true);
    }
    for prior in p.merged_from {
        if marked(&prior)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn kind_key(id: &B32, kind: u16) -> Vec<u8> {
    KeyBuilder::new(PAUSE).b32(id).u16(kind).build()
}
pub fn paused(s: &dyn StateWrite, id: &B32, kind: u16, now: u64) -> Result<bool, Fail> {
    Ok(now < until(s, &kind_key(id, kind))?)
}
pub fn audit_first(s: &dyn StateWrite, id: &B32, kind: u16, now: u64) -> Result<bool, Fail> {
    let end = until(s, &kind_key(id, kind))?;
    Ok(end != 0 && end <= now && now - end < 30 * DAY)
}
/// Repeat findings extend the interval. Do not compound the multiplier.
pub fn audit_limits(s: &dyn StateWrite, id: &B32, now: u64, sample_bps: u16, floor: u128) -> Result<(u16, u128), Fail> {
    require(sample_bps <= 10_000, codes::LIMIT)?;
    let end = until(s, &KeyBuilder::new(WATCH).b32(id).build())?;
    Ok(if now < end { ((sample_bps * 2).min(10_000), floor / 2) } else { (sample_bps, floor) })
}

/// The lifecycle handler has verified the runner and the submitted
/// action. Copy only the immutable review facts into the action overlay.
pub fn track_wake(s: &mut dyn StateWrite, id: &B32, digest: &B32, act: &Act, now: u64) -> Result<(), Fail> {
    track(s, id, digest, act.runner, act.auditor, act.kind, now)
}
fn track(
    s: &mut dyn StateWrite,
    id: &B32,
    digest: &B32,
    runner: B32,
    reviewer: B32,
    kind: u16,
    now: u64,
) -> Result<(), Fail> {
    require(*id != ZERO32 && *digest != ZERO32 && runner != ZERO32 && runner != reviewer, 0x310a)?;
    let key = subject(WAKE, id, digest);
    require(read(s, &key)?.is_none(), 0x3118)?;
    let bytes = [&runner[..], &reviewer, &kind.to_be_bytes(), &now.to_be_bytes()].concat();
    write(s, &key, &bytes)
}

/// Synthetic adjudication only. The provisional reviewer is the watcher
/// recorded at execution. A production wake draw needs a later mix.
pub fn rehearse_finding(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    digest: &B32,
    reasons: &B32,
    breach: bool,
) -> Result<(), Fail> {
    require(matches!(cx.params.rules.joint_version(), 19 | 20) && cx.params.network(), codes::UNKNOWN_VERSION)?;
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0)) };
    require(cx.header.key_type == 1 && cx.header.key_id == address_word(address), codes::KEY_NOT_BOUND)?;
    require(*reasons != ZERO32, codes::FIELD_RULE)?;
    let wake = read(s, &subject(WAKE, id, digest))?.ok_or(Fail::field(codes::NOT_FOUND, 0))?;
    if wake.len() != 74 {
        return Err(invariant());
    }
    let runner: B32 = wake[..32].try_into().map_err(|_| invariant())?;
    let kind = u16::from_be_bytes(wake[64..66].try_into().map_err(|_| invariant())?);
    let time = u64::from_be_bytes(wake[66..].try_into().map_err(|_| invariant())?);
    require(cx.header.principal == wake[32..64], 0x3111)?;
    let key = subject(FINDING, id, digest);
    require(read(s, &key)?.is_none(), codes::ALREADY_EXISTS)?;
    let now = cx.block.time_ms;
    require(now >= time && now - time < 7 * DAY, codes::LIMIT)?;
    let until = now.checked_add(30 * DAY).ok_or(Fail::field(codes::LIMIT, 0))?;
    let end = now.checked_add(37 * DAY).ok_or(Fail::field(codes::LIMIT, 0))?;
    let bytes = [&cx.header.principal[..], reasons, &[u8::from(breach)], &now.to_be_bytes()].concat();
    write(s, &key, &bytes)?;
    if !barred(s, &runner)? {
        write(s, &KeyBuilder::new(BAR).b32(&runner).build(), digest)?;
    }
    write(s, &KeyBuilder::new(WATCH).b32(id).build(), &until.to_be_bytes())?;
    if breach {
        write(s, &kind_key(id, kind), &(end - 30 * DAY).to_be_bytes())?;
    }
    Ok(())
}

pub mod independent;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        handlers::testkit::{code_of, cx, wallet, wallet_header, BLOCK, P},
        params::Params,
    };
    use chain_state::State;
    use chain_tx::rules::Rules;
    #[test]
    fn one_review_and_no_early_restoration() {
        let mut s = State::new();
        let params = Params::new(Rules::rule19_preview([8; 32]));
        let (id, d, r) = ([1; 32], [2; 32], [3; 32]);
        let t = BLOCK.time_ms;
        track(&mut s, &id, &d, r, P, 3, t - 1).unwrap();
        let mut h = wallet_header();
        h.principal = r;
        assert_eq!(code_of(rehearse_finding(&mut s, &cx(&h, &wallet(), &params), &id, &d, &[4; 32], true)), 0x3111);
        assert!(!barred(&s, &r).unwrap());
        let h = wallet_header();
        let w = wallet();
        let ctx = cx(&h, &w, &params);
        rehearse_finding(&mut s, &ctx, &id, &d, &[4; 32], true).unwrap();
        assert_eq!(code_of(rehearse_finding(&mut s, &ctx, &id, &d, &[5; 32], false)), codes::ALREADY_EXISTS);
        assert!(barred(&s, &r).unwrap());
        assert_eq!(audit_limits(&s, &id, t, 7000, 51).unwrap(), (10000, 25));
        assert_eq!(audit_limits(&s, &id, t + 30 * DAY, 7000, 51).unwrap(), (7000, 51));
        assert!(paused(&s, &id, 3, t + 7 * DAY - 1).unwrap());
        assert!(!paused(&s, &id, 4, t).unwrap());
        assert!(!paused(&s, &id, 3, t + 7 * DAY).unwrap());
        assert!(audit_first(&s, &id, 3, t + 7 * DAY).unwrap());
        assert!(!audit_first(&s, &id, 3, t + 37 * DAY).unwrap());
    }
}
