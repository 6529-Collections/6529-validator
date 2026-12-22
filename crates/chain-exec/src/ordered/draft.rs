//! A member inspects an unsigned proposal at a prospective first TXS
//! position. No caller receives a signer, a fee permit or an execution
//! position. The final signed transaction must pass its own admission.
use super::{MemberCheck, WalletCheck};
use crate::{
    champions,
    consensus::{Bls, RosterLists},
    count_service::Recovery,
    fees::{BlockFees, FeeStep, Projection, Timeline},
    handlers::{
        champion_governance::{authority, decisions},
        champion_lifecycle, Cx,
    },
    meter::Meter,
    nonce, signer, tx,
    typed::{self, Capability, Principal},
    Env, ExecError, Fail, Signer,
};
use chain_state::{keys, State};
use chain_tx::{
    champion_governance::RESHARE,
    champion_lifecycle::{voted, ACT},
    codes,
    envelope::{check_window, Account, MemberDraft, WalletDraft},
    hash::{word_address, B32, ZERO32},
    ops::Op,
    private_groups::RefSlots,
    schedule::Schedule,
    work,
};

fn denied() -> Fail {
    Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0)
}

fn wallet(s: &State, env: &Env<'_>, item: Projection<'_>, principal: &Principal) -> Result<Signer, Fail> {
    let h = &item.signed_tx().header;
    let rules = &env.params.rules;
    let address = word_address(&h.key_id).ok_or_else(denied)?;
    let proposed = Signer::Wallet { address };
    decisions::approved_payer(s, h, &proposed)?;
    // A draft with a single prospective role-zero signature cannot
    // establish any additional wallet, passkey or delegated authority.
    if crate::wallet::record_bytes(s, &address)?.is_some() {
        return Err(denied());
    }
    let Op::Devnet(body) = item.op() else { return Err(denied()) };
    let class = body.row().policy_class();
    signer::with_account_in(s, rules, &h.principal, principal, env.block.time_ms, |account, _| {
        use chain_tx::codes::Reject;
        let bad = || Reject::header(codes::KEY_NOT_BOUND, 4);
        let (bound, policy) = match account {
            Account::Identity { bound, policy } => (bound, policy),
            Account::NoPolicy { bound, .. } => (bound, None),
            _ => return Err(bad()),
        };
        if !bound(&address) {
            return Err(bad());
        }
        if let (Some(policy), Some(class)) = (policy, class) {
            if policy.member_index(&address).is_none() {
                return Err(bad());
            }
            policy.check_direct_signers_from(class, &[address], 1)?;
        }
        Ok(())
    })?;
    Ok(proposed)
}

fn inspect(s: &State, env: &Env<'_>, item: Projection<'_>, role: Option<u8>) -> Result<(Signer, u64), Fail> {
    let tx = item.signed_tx();
    let h = &tx.header;
    let op = item.op();
    let now = env.block.time_ms;
    let rules = &env.params.rules;
    let session = match (item, tx.op_type, tx.op_version, role) {
        (Projection::Wallet(_), RESHARE, 3, None) => false,
        (Projection::Wallet(_), ACT, voted::VERSION, None) if voted::parse(&tx.body)?.phase == voted::OPEN => false,
        (Projection::Member(_), RESHARE, 3, Some(1 | 2)) => false,
        (Projection::Member(_), ACT, 3, Some(3)) => true,
        (Projection::Member(_), ACT, voted::VERSION, Some(3)) => match voted::parse_draft(&tx.body)?.phase {
            voted::OPEN => false,
            voted::PAY => true,
            _ => return Err(denied()),
        },
        _ => return Err(denied()),
    };
    if !rules.accepts_op(tx.op_type, tx.op_version) {
        return Err(denied());
    }
    if h.key_type != (if session { 2 } else { 1 })
        || (h.auth_ref != ZERO32) != session
        || h.principal == ZERO32
        || h.key_id == ZERO32
        || h.fee_mode != 3
        || h.sponsor_ref != ZERO32
        || h.tip_per_ru != 0
        || h.nonce == u64::MAX
        || !tx.signatures.is_empty()
    {
        return Err(denied());
    }
    check_window(h, now)?;
    crate::import::gate(s, rules, &h.principal, op.code())?;
    crate::waves::gate(s, rules, op)?;
    crate::ptdh::gate(s, rules, op)?;
    let principal = typed::get::<Principal, _>(s, &keys::principal(&h.principal))?;
    signer::identity_checks(s, h, op, &principal, now)?;
    let projected = if session {
        champions::one_key(s, rules, h, &principal, now)?;
        champion_lifecycle::admission(s, h, rules, now)?;
        let grant = typed::get::<Capability, _>(s, &keys::capability(&h.auth_ref))?;
        Signer::SessionKey { key_id: h.key_id, grant_id: h.auth_ref, grant: Box::new(grant) }
    } else {
        wallet(s, env, item, &principal)?
    };
    let address = match &projected {
        Signer::Wallet { address } => Some(*address),
        _ => None,
    };
    let whose = champions::of_signer(s, rules, &h.principal, address)?;
    match (&whose, session) {
        (None, false) => {}
        (Some(w), true) if !w.via_wallet && w.champion == h.principal => {
            let record = champions::check(s, env.tdh, w, now)?;
            champions::check_cap(&record, h.max_fee, now)?;
        }
        _ => return Err(denied()),
    }
    nonce::check_in(s, &h.principal, &h.key_id, h.nonce_lane, h.nonce)?;
    // For one ordinary wallet/session entry, the envelope state size
    // is constant. Add the single signature cost without inventing a
    // signature entry. Both opcodes use the nonzero principal bound.
    let sig = work::sig_work(h.key_type).ok_or_else(denied)?;
    let policy = tx::policy_read_bytes(s, &h.principal)?.is_some();
    let stored = tx::stored_for_admission(s, op, &h.principal)?;
    let extra = champions::terms(rules, &h.principal, h.key_type, op, whose.as_ref()).bound();
    let minimum = work::admission_bound_for(op, false, &[], rules, policy, &stored)
        .and_then(|v| v.checked_add(sig))
        .and_then(|v| v.checked_add(extra))
        .ok_or_else(denied)?;
    work::check_bound(h.max_work, minimum)?;
    Ok((projected, sig))
}

/// Advisory check on the prospective block prefix supplied by the local
/// judge. This has no execution result and cannot reserve funds. Verify
/// the selected head again before using the answer.
#[allow(clippy::too_many_arguments)]
pub fn check_member(
    parent: (&State, B32, u64),
    s: &State,
    slot: u64,
    schedule: &Schedule,
    env: &Env<'_>,
    rosters: &dyn RosterLists,
    bls: &dyn Bls,
    fees: &BlockFees<'_>,
    timeline: &Timeline<'_>,
    item: &MemberDraft,
    role: u8,
    key_id: &B32,
    archive: Option<&Recovery<'_>>,
) -> Result<MemberCheck, Fail> {
    if *key_id == ZERO32 {
        return Err(denied());
    }
    match evaluate(
        parent,
        s,
        slot,
        schedule,
        env,
        rosters,
        bls,
        fees,
        timeline,
        Projection::Member(item),
        Some((role, key_id)),
        archive,
    )? {
        Review::Member(check) => Ok(check),
        Review::Wallet(_) => Err(denied()),
    }
}

/// Inspect fully endorsed committee statements before a wallet chooses
/// whether to sign. No outer signature, receipt or execution is produced.
#[allow(clippy::too_many_arguments)]
pub fn check_wallet(
    parent: (&State, B32, u64),
    s: &State,
    slot: u64,
    schedule: &Schedule,
    env: &Env<'_>,
    rosters: &dyn RosterLists,
    bls: &dyn Bls,
    fees: &BlockFees<'_>,
    timeline: &Timeline<'_>,
    item: &WalletDraft,
) -> Result<WalletCheck, Fail> {
    match evaluate(parent, s, slot, schedule, env, rosters, bls, fees, timeline, Projection::Wallet(item), None, None)?
    {
        Review::Wallet(check) => Ok(check),
        Review::Member(_) => Err(denied()),
    }
}

enum Review {
    Member(MemberCheck),
    Wallet(WalletCheck),
}

#[allow(clippy::too_many_arguments)]
fn evaluate(
    parent: (&State, B32, u64),
    s: &State,
    slot: u64,
    schedule: &Schedule,
    env: &Env<'_>,
    rosters: &dyn RosterLists,
    bls: &dyn Bls,
    fees: &BlockFees<'_>,
    timeline: &Timeline<'_>,
    item: Projection<'_>,
    member: Option<(u8, &B32)>,
    archive: Option<&Recovery<'_>>,
) -> Result<Review, Fail> {
    let rules = &env.params.rules;
    if parent.0.is_witness()
        || s.is_witness()
        || schedule.rules_at(slot) != Some(rules)
        || schedule.slot_start_ms(slot) != Some(env.block.time_ms)
        || archive.is_some_and(|a| !a.matches(&parent.1, parent.2, slot, schedule))
    {
        return Err(denied());
    }
    let fee = FeeStep::new(fees, false, rules)
        .at_slot(RefSlots::at(schedule, slot).ok_or_else(denied)?)
        .at_member_draft(parent, &env.block, item, bls)
        .and_then(|f| f.with_champion_history(timeline, schedule))
        .ok_or_else(denied)?;
    let (projected, sig) = inspect(s, env, item, member.map(|v| v.0))?;
    let h = &item.signed_tx().header;
    let id = item.tx_id();
    let meter = Meter::new(h.max_work, sig, u64::from(rules.state_ru_per_byte));
    let cx = Cx {
        header: h,
        tx_id: &id,
        signer: &projected,
        block: &env.block,
        params: env.params,
        tdh: env.tdh,
        rosters,
        meter: &meter,
        fee: Some(&fee),
        entry_ordinal: env.entry_ordinal,
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let review = match (item, member) {
        (Projection::Member(_), Some((role, key_id))) => {
            let check = authority::member(s, &cx, role, key_id)?;
            if check.role() != role || check.key_id() != *key_id {
                return Err(denied());
            }
            Review::Member(check)
        }
        (Projection::Wallet(_), None) if archive.is_none() => {
            let wallet = authority::wallet(s, &cx)?;
            if wallet.slot() != slot || wallet.parent_root() != parent.1 || wallet.candidate() != id {
                return Err(denied());
            }
            Review::Wallet(wallet)
        }
        _ => return Err(denied()),
    };
    let check = match &review {
        Review::Member(check) => check,
        Review::Wallet(wallet) => wallet.target(),
    };
    if check.parent_root() != parent.1
        || check.candidate() != id
        || check.digest() == ZERO32
        || check.champion() == ZERO32
        || (h.is_session_key() && check.champion() != h.principal)
    {
        return Err(denied());
    }
    let relay = item.op().code() == RESHARE;
    let payer = if relay { check.champion() } else { h.principal };
    let reserve = fee.quote_member(s, item, &payer)?;
    match (item.op().code(), item.op().version(), item, &review) {
        (RESHARE, 3, _, _) => decisions::rotation_economic(s, &cx, check, reserve)?,
        (ACT, 3, Projection::Member(_), Review::Member(_)) => decisions::personal::economic(s, &cx, check, reserve)?,
        (ACT, voted::VERSION, Projection::Member(d), Review::Member(_)) => {
            decisions::voted::economic(s, &cx, d, check, reserve, archive)?
        }
        (ACT, voted::VERSION, Projection::Wallet(d), Review::Wallet(wallet)) => {
            decisions::voted::wallet_economic(s, &cx, d, wallet, reserve)?
        }
        _ => return Err(denied()),
    }
    if timeline.proof_failure() {
        return Err(ExecError::Invariant("member draft history unavailable").into());
    }
    if meter.out_of_work() {
        return Err(denied());
    }
    Ok(review)
}
