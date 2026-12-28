//! One transaction at its position in a block (CHAIN-SPEC §5.1 step 4,
//! §1.5 steps 8-10).
//!
//! 1. Steps 1-7 are chain-tx's `admit` and `check_window`; step 8 checks
//!    the signature against the session key state holds, and recovers
//!    each co-signer's address (`admit_signed_at` runs the three, and
//!    hands the co-signers on; `admit_at` is the same for a transaction
//!    with none).
//! 2. Step 9, in 5.7's one order: the identity import's gate under a rule
//!    set that registers importFileHash (1.14, `import::gate`), then the
//!    waves import's (1.15, `waves::gate`, 0x2507) and the pTDH row's (P65
//!    section 1, `ptdh::gate`, 0x2811), which `admit_signed_at` runs first;
//!    the identity checks
//!    (`signer::identity_checks`, and IDENTITY_CREATE's lag gate);
//!    signer resolution (`signer::resolve_signed`: for an operation an
//!    account's policy governs, the policy's signers, 1.9; a claim's
//!    principal zero on a bound address, 0x2101; from rule version 18 a
//!    key-type-2 key at a champion only as its term's key,
//!    `champions::one_key`, 0x3157 and 0x3158, header field 4); the tip
//!    rule (chain-tx's, which `admit_signed_at` runs after the identity
//!    checks); the nonce, in the namespace (account, 0, lane) for a shared
//!    account; under held transfers, a BALANCE_TRANSFER signed below
//!    heldFromRuleVersion whose credit would be held
//!    (`money::signed_before_check`, 0x290E, header field 1); from rule
//!    version 18 a key-type-2 CAPABILITY_GRANT at a champion signed below
//!    18 (`champions::signed_before_keys`, 0x315B, header field 1); the
//!    claim's items (`handlers::pending::check_items`) or a delivery
//!    claim's earned job (`jobs::check_claim`);
//!    section 6's fee coverage and the fee allowance (`fees::cover`,
//!    `fees::check`); the work bound; and section 6's block budget
//!    (`fees::block_budget`, 0x030B). The work bound: the largest opWork
//!    (its counts at their body maxima), plus sigWork, plus
//!    `stateRuPerByte x 236`, at most `maxWork`, else 0x1009. 236 bytes are
//!    the envelope's most new state, a first Nonce record (146) and a
//!    Receivable (90); PENDING_CLAIM's, IDENTITY_KEEP's and IDENTITY_LEAVE's
//!    bounds add their handlers' worst state (CHAIN-SPEC 1.10, 5.4), and a
//!    BALANCE_TRANSFER's under held transfers a held credit's, 858 bytes,
//!    unless the header shows it is never held (`work::admission_bound_by`).
//!    From rule version 18 a key-type-2 key's transaction at a champion
//!    adds the one-key rule's reads, 9,800, which no meter counts.
//!    A failure here makes the transaction inadmissible: nothing is
//!    written.
//! 3. The envelope's writes: the nonce is used, and a wallet's signature
//!    proves its address (Receivable, §1.10): role 0's when it is a wallet
//!    (keyType 1, no `authRef`) and each co-signer's. A session key proves
//!    nothing, and neither does binding. They stand whatever the
//!    handler does. A co-signer is a member a SHARED_CREATE or POLICY_SET
//!    found proven, so its Receivable is already there and adds no state.
//!    Then `reserve` leaves the payer (`fees::take_reserve`); a claim's
//!    handler takes it from the claimed total instead. A self-paid
//!    delivery job settlement reserves after returning the escrow.
//! 4. Step 10: the handler, in an overlay of its own, under 5.4's meter
//!    (`meter`): its base opWork when it starts, each extra at the point
//!    its text names, a list's work item by item, and each write's state
//!    bytes as it writes. If it fails, its writes are dropped and its code
//!    and detail are the result.
//! 5. Work: `ruUsed = opWork + sigWork + stateRuPerByte x newStateBytes`,
//!    the bytes counted over the envelope's writes and, on success, the
//!    handler's. The first addition that passes `maxWork` fails the
//!    handler with 0x1009, keeps only the envelope's writes and charges
//!    `maxWork`; any other failure is charged the opWork added so far,
//!    sigWork and the envelope's bytes.
//! 6. Section 6's charge from the outcome, a failed handler's too
//!    (`fees::pay`): `base` to FEE_POOL and `FeeShares.unassigned`, `tip`
//!    to the proposer key's bucket, the refund to 6.3's holder, and the
//!    charge to FeeSpend and a session key's FEE budget. These are the
//!    fee's own writes, outside the meter, so they add nothing to
//!    `ruUsed`. `execute_charged` runs steps 9 and 10 with the fee;
//!    `execute` and `execute_signed` run them without it, for the replays
//!    whose models have no fees.
//!
//! The work bound holds the envelope's
//! worst case, so a failed handler's `ruUsed` (opWork, sigWork and the
//! envelope's bytes) never passes `maxWork`.
//!

use chain_state::keys;
use chain_state::records;
use chain_state::state::{Diff, StateView, StateWrite};
use chain_state::Overlay;
use chain_tx::approvals::ListEntry;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{
    admit, check_window, verify_signature_under, verify_signature_with, Account, Admitted, Signers, WalletPolicy,
};
use chain_tx::hash::{word_address, B32, ZERO32};
use chain_tx::header::{ROLE_COSIGNER, ROLE_MERGE_SOURCE};
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::sig::Verifier;
use chain_tx::wallet_delegates::KEY_TYPE_DELEGATE;

use crate::bindings;
use crate::consensus::{NoRosters, RosterLists};
use crate::error::{ExecError, Fail};
use crate::fees::{self, FeeStep};
use crate::handlers::champion_governance::{authority, decisions};
use crate::handlers::{self, pending, Cx};
use crate::meter::{Meter, Metered};
use crate::nonce;
use crate::params::{Block, Env};
use crate::signer;
use crate::typed::{self, Principal};
use crate::work;

/// The envelope's most new state bytes, chain-tx's: a first Nonce record
/// (70-byte key, 12-byte value, 64 overhead) and a first Receivable (22,
/// 4, 64).
pub use crate::work::ENVELOPE_STATE_BYTES;

/// What became of a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxOutcome {
    /// Step 9 refused it: it can't be in a valid block, and nothing was
    /// written.
    Inadmissible(Reject),
    /// It ran: its nonce is used.
    Executed(Executed),
}

/// An executed transaction's result and writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Executed {
    /// 0, or the handler's failure code.
    pub code: u16,
    pub detail: u32,
    /// The work metered, `ruUsed`.
    pub ru_used: u64,
    /// The meter's opWork (5.4): the policy read, the base opWork and the
    /// handler's extras, up to where it stopped.
    pub op_work: u64,
    /// The `newStateBytes` `ruUsed` counts (5.4): the envelope's, and the
    /// handler's when it succeeded (0 when it failed, its writes undone).
    pub envelope_bytes: u64,
    pub handler_bytes: u64,
    /// The writes to apply: the envelope's, the fee's, and the handler's
    /// when it succeeded.
    pub diff: Diff,
    /// Section 6's charge, its `charge` the result's `feePaid`, when the
    /// transaction ran through the fee step (`execute_charged`).
    pub fee: Option<fees::Charge>,
}

/// Steps 1-8 for a transaction at its position: chain-tx's stateless
/// checks, the window at the block's time, and the signature, against the
/// session key state holds for a keyType-2 signer. Returns the
/// signers step 8 proved: the co-signers' addresses, in list order, for
/// `execute_signed`, and whether the transaction counts against its
/// account's daily fee allowance (`Signers::fee_allowance`), for the fee
/// step (`execute_charged`).
///
/// Step 8 ends in chain-tx's `Recovered::check_signers`, which hands over
/// the co-signers once state has said what the principal is
/// (`Account`): an identity's policy in force and its bindings, or a
/// shared account's policy. Its checks are step 9's signer resolution and
/// tip rule, which 5.7's one order puts after the identity checks
/// (draft B), so those run first (`signer::identity_checks`), and before
/// them the identity import's gate (1.14, 0x210D) under a rule set that
/// registers importFileHash, step 9's first check: a tipped
/// KEEP for an identity that is not HELD fails 0x2109, and a co-signed
/// transaction of an absent principal 0x0209. Signer resolution comes
/// before the tip rule too: chain-tx's `check_signers` resolves the
/// signers, one wallet's binding included, policy or not, before its tip
/// rule, and a session key's own checks, its key, grant and
/// operation (`signer::session_key`), run before it. Step 9 checks the signers again with the rulings
/// chain-tx leaves to execution: an identity with no policy has no
/// RECOVERY rule.
pub fn admit_signed_at<V: StateView + ?Sized>(
    view: &V,
    bytes: &[u8],
    rules: &Rules,
    block: &Block,
    verifier: &impl Verifier,
) -> Result<(Admitted, Signers), Fail> {
    admit_listed(view, bytes, rules, block, verifier).map(|(a, signers, _)| (a, signers))
}

/// `admit_signed_at`, with step 8's first pass over a list that holds a
/// keyType-3 entry (rule version 18, `approvals::step8`): each entry's
/// address in list order, empty for any other list. A block hands them to
/// its execution (`execute_charged_in`), where the envelope uses the
/// approvals' records (`approvals::use_records`) without recovering a
/// signature again.
pub fn admit_listed<V: StateView + ?Sized>(
    view: &V,
    bytes: &[u8],
    rules: &Rules,
    block: &Block,
    verifier: &impl Verifier,
) -> Result<(Admitted, Signers, Vec<ListEntry>), Fail> {
    let a = admit(bytes, rules)?;
    check_window(&a.tx.header, block.time_ms)?;
    // P61 "Private groups": the key-epoch envelope's step 8, under a rule
    // set with private groups (step 5 refuses key type 4 under any other):
    // the group present (0x2510), then the keyId and the signature under
    // its `commitKey`. It has no signer resolution and no co-signer, and
    // counts against no fee allowance; its step 9 is `run_epoch`'s, in its
    // own order, the waves gate among it. Its one entry is of keyType 4,
    // so step 8's first pass lists no address.
    if a.tx.header.is_epoch_key() {
        let key = crate::private_groups::epoch_key(view, &a.tx.header)?;
        verify_signature_with(&a, Some(&key), WalletPolicy::Absent, verifier)?;
        return Ok((a, Signers { cosigners: Vec::new(), fee_allowance: false }, Vec::new()));
    }
    let key = signer::signing_key(view, &a.tx.header)?;
    // Rule version 9 (proposed, B5): step 8 reads AccountPolicy[ADDRESS W]
    // for a wallet signer, and compares entry 0 with keyId only without one.
    // Under the strict reading (chain-tx's `wallet_record`) a record that
    // can't be W's refuses the transaction here, free, before the signature
    // is checked: step 8 can't tell whether W has rules.
    let wallet = crate::wallet::of_tx(view, rules, &a, block.time_ms)?;
    let on_w = if wallet.is_some() { WalletPolicy::Present } else { WalletPolicy::Absent };
    // Rule version 18 (`approvals`): a list that holds a keyType-3 entry
    // takes step 8 in three passes, each over the whole list: every
    // entry's address, then each keyType-3 entry's approval on record, else
    // 0x020F (`approvals::step8`), then the order rules below. The reads
    // above that come before any signature is verified, the wallet's
    // record that can't be read among them (0x1009, 0x0219), come before
    // pass 1. Which code a transaction with several faults reports is not
    // consensus (1.5). The third pass asks what the first asked, and is
    // answered from the first's answers (`approvals::AnsweredOnce`), so each
    // signature is recovered once; a list with no keyType-3 entry is
    // verified once, by the third pass alone.
    let once = crate::approvals::AnsweredOnce::new(verifier);
    let listed = crate::approvals::step8(view, rules, &a, on_w, block.time_ms, &once)?;
    // Rule version 11's merge key once and rule version 17's (`cosign`)
    // WALLET_COSIGNER entries over their messages and one key once by key
    // address, each as the rule set has it.
    let recovered = if listed.is_empty() {
        verify_signature_under(&a, key.as_ref(), on_w, rules, verifier)?
    } else {
        verify_signature_under(&a, key.as_ref(), on_w, rules, &once)?
    };
    // Rule version 18 (`approvals`, the one way to sign): step 8's one-way
    // pass over every address the list proves, from what the third pass
    // recovered: a key signature for an approval signer fails 0x021A, a
    // keyType-3 entry for a key signer 0x021B, each naming its entry.
    crate::approvals::one_way(view, rules, &a, &recovered)?;
    let p = a.tx.header.principal;
    // P61 1.14: step 9 opens with the identity import's gate, under a rule
    // set that registers importFileHash (0x210D), so it comes before the
    // identity checks and the signer resolution run here; P61 1.15's waves
    // gate (0x2507) and the pTDH row's (P65 section 1, 0x2811) follow it at
    // once, before them too. Step 9 (`run`) reads all three again, for a
    // caller that admits another way.
    crate::import::gate(view, rules, &p, a.op.code())?;
    crate::waves::gate(view, rules, &a.op)?;
    crate::ptdh::gate(view, rules, &a.op)?;
    if p == ZERO32 {
        // Rule version 10 (E29): a wallet bound to an identity with a policy
        // sets a delegation of a MONEY use case for the identity only.
        crate::delegations::bound_set_gate(view, rules, &a)?;
        // Founder-run champions (rule version 17): the signer rule, first of
        // the wallet signers' checks, after a claim's 0x2101, over the
        // addresses step 8 proved; execution runs the same (`run_bounded`).
        //
        // Every input this refuses, here or at p below, execution refuses
        // too, with the same code or an earlier check's. Two checks run
        // ahead of this only in execution. Admission has no activation day, so
        // it does not run IDENTITY_CREATE's lag gate (0x020A), which
        // execution runs in part 1: an IDENTITY_CREATE that a later check
        // refuses as well, the signer rule among them, is refused here with
        // that check's code and in execution with 0x020A, as before the
        // signer rule. And execution reads a shared account's record and
        // its members' wallet records strictly before part 1
        // (`signer::member_wallets_read`), where admission reads them later,
        // in `signer::check_shared`: with a record the strict reading can't
        // read, which no writer leaves, a shared account's operation not
        // its own, or one a champion's wallet co-signs, is refused here
        // 0x0205 (header field 2) or 0x3152, and in execution 0x0219 or
        // 0x1009. Refused either way.
        // From rule version 17 the role-8 entries' key addresses are among
        // the signers the rule reads.
        let (cosigners, news, role8) = (recovered.cosigners(), recovered.new_signers(), recovered.wallet_cosigners());
        let delegates = recovered.delegate_keys();
        crate::champions::signer_rule_in_order_keyed(
            view,
            rules,
            &a,
            None,
            cosigners,
            news,
            role8,
            delegates,
            block.time_ms,
        )?;
        // A wallet with a policy, or a first policy, under wallet rules.
        if let Some(s) = crate::wallet::admit(view, rules, &a, &recovered, wallet.as_ref(), block.time_ms)? {
            return Ok((a, s, listed));
        }
        // Rule version 17 (`member_groups`): a member approval's groups by a
        // wallet with no record, after W's own check; their key addresses
        // go on after the co-signers', as `wallet::admit` hands them on.
        let role8 = recovered.wallet_cosigners().to_vec();
        let mut signers = recovered.check_signers(&a, Account::None)?;
        if !role8.is_empty() {
            handlers::proposal_actions::step9_plain(view, rules, &a, &role8, block.time_ms)?;
            signers.cosigners.extend(role8.iter().map(|(_, k)| *k));
        }
        return Ok((a, signers, listed));
    }
    let pr = typed::get::<Principal, _>(view, &keys::principal(&p))?;
    signer::identity_checks(view, &a.tx.header, &a.op, &pr, block.time_ms)?;
    // From rule version 17 (`cosign`): P's record, the keyId's or the
    // keyId's EverydaySpend that the section can't read, and from rule
    // version 18 the Escrow it reads (`escrow_record`), refuses the
    // transaction here, after the identity checks and before the rest of
    // part 2, a shared account's own operations and the champions' signer rule
    // among it, as 5.7 orders them. `context` is `None` off the section, an
    // IDENTITY_MERGE and a session key's transaction among them.
    let (role0, role2, role8) = (recovered.signer(), recovered.cosigners(), recovered.wallet_cosigners());
    let ctx = crate::cosign::context(view, rules, &a, &pr, role2, role8, block.time_ms)?;
    // Rule version 18 (`approvals`): a keyType-3 entry for an identity,
    // neither zero nor a shared account, fails 0x0205 at its item, in part
    // 2 after the principal's own checks and before every check of the
    // wallet signers, the signer rule below first (5.7). The principal's
    // own checks that come before it in 5.7, a shared account's operation
    // not its own and a claim's 0x2101, never meet an identity's
    // transaction, nor does a session key's (it carries no other entry).
    // Rule version 19 (`wallet_delegates`) ends the rule: a contract
    // wallet signs for the identity it is bound to, as any wallet does.
    if !rules.wallet_delegates() {
        crate::approvals::step9(&a, Some(pr.kind))?;
    }
    // Founder-run champions (rule version 17): a session key's checks or a
    // shared account's own operations, then the signer rule, first of the
    // wallet signers' checks, role 8's keys among them from rule version 17,
    // before co-signing's check and its gate; execution runs the same
    // (`run_bounded`). From rule version 19 it reads a later keyType-24
    // entry by its key address.
    let (news, delegates) = (recovered.new_signers(), recovered.delegate_keys());
    crate::champions::signer_rule_in_order_keyed(
        view,
        rules,
        &a,
        Some(&pr),
        role2,
        news,
        role8,
        delegates,
        block.time_ms,
    )?;
    // P61, rule version 10: IDENTITY_MERGE's two sides and its tip rule.
    if let Op::IdentityMerge(o) = &a.op {
        let signers = signer::merge_signers(view, &a, &o.from, &pr, block.time_ms, recovered.cosigners(), Some(rules))?;
        return Ok((a, signers, listed));
    }
    // A session key's own checks are signer resolution (5.7's part 2, P40
    // §2.3), so they come before chain-tx's tip rule. A session key signs
    // alone, for an identity or a shared account: 1.4's three checks are
    // its, and a policy's signer checks never apply to it, as
    // `signer::resolve_signed` has it.
    if a.tx.header.is_session_key() {
        signer::session_key(view, &a, block.time_ms)?;
    }
    // From rule version 17 a shared account's every transaction, and an
    // identity's with a policy on a governed or co-signed operation, takes
    // the section's check (`cosign`): each key counts for the wallet its
    // signer chose, each wallet with rules by its own rule, over the
    // context read above. The role-8 entries' key addresses go on after the
    // co-signers', in list order, so execution receives them
    // (`cosign::split_cosigners`).
    let cosigned = crate::cosign::resolve(view, rules, &a, &pr, ctx.as_ref(), role0, role2, role8)?;
    if let Some((_, mut step)) = cosigned {
        // A member approval's one key, one member and safety approval for
        // the keyId's wallet, over the keys its handler keeps.
        let keys: Vec<[u8; 20]> = role0.into_iter().chain(role2.iter().copied()).collect();
        let t = block.time_ms;
        handlers::proposal_actions::step9_cosigned(view, rules, &a, wallet.as_ref(), &keys, &mut step, t)?;
        let cosigners = recovered.cosigners().iter().copied().chain(role8.iter().map(|(_, k)| *k)).collect();
        return Ok((a, Signers { cosigners, fee_allowance: step.verdict.fee_allowance }, listed));
    }
    // From rule version 10 a shared account's every transaction takes its
    // own check (`signer::check_shared`), a wallet with a policy named by
    // `keyId` included, over the keys step 8 proved: its members that hold
    // a wallet policy count by their own rule.
    if signer::shared_by_wallets(rules, &pr) {
        let (role0, cosigners) = (recovered.signer(), recovered.cosigners());
        let (signers, _) = signer::check_shared(view, rules, &a, role0, block.time_ms, cosigners)?;
        return Ok((a, signers, listed));
    }
    // A wallet with a policy acting for p: its policy's signers, then p's
    // checks with the wallet as one bound wallet (B5).
    if let Some(s) = crate::wallet::admit(view, rules, &a, &recovered, wallet.as_ref(), block.time_ms)? {
        return Ok((a, s, listed));
    }
    // chain-tx's signer check and tip rule, over what state says of the
    // account: its policy in force, and an identity's bindings.
    // Under identity policies a wallet that the policy in force or its
    // pending change names removes itself only as a POLICY operation.
    let signers = signer::with_account_in(view, rules, &p, &pr, block.time_ms, |account, pending| {
        let leaving = rules.identity_policies() && chain_tx::envelope::self_removal_governed(&a, account, pending);
        recovered.check_signers_governed_in(&a, account, leaving, rules.ptdh_classes())
    })?;
    Ok((a, signers, listed))
}

/// `admit_signed_at` for a transaction that carries no co-signer: one
/// that does is refused by `execute`, which has no addresses for them.
pub fn admit_at<V: StateView + ?Sized>(
    view: &V,
    bytes: &[u8],
    rules: &Rules,
    block: &Block,
    verifier: &impl Verifier,
) -> Result<Admitted, Fail> {
    admit_signed_at(view, bytes, rules, block, verifier).map(|(a, _)| a)
}

/// Executes an admitted transaction with no co-signer, from step 9,
/// against `view`, the state at its position. Returns its writes; the
/// caller applies them. `a` comes from chain-tx's `admit` (steps 1 to 6):
/// step 9 trusts what step 6 checked, such as a session key's NONCE_SKIP
/// naming its own namespace (0x020E), which a debug build asserts.
pub fn execute<V: StateView + ?Sized>(view: &V, env: &Env<'_>, a: &Admitted) -> Result<TxOutcome, ExecError> {
    execute_signed(view, env, a, &[])
}

/// `execute` with the co-signers' addresses `admit_signed_at` recovered.
pub fn execute_signed<V: StateView + ?Sized>(
    view: &V,
    env: &Env<'_>,
    a: &Admitted,
    cosigners: &[[u8; 20]],
) -> Result<TxOutcome, ExecError> {
    if !handlers::supports_in(&a.op, &env.params.rules) {
        return Err(ExecError::unsupported_op(a.op.code()));
    }
    let op_work = start_op_work(a, &env.params.rules)?;
    let op_work = handlers::standing::price_used(view, &a.op, op_work)?;
    run(view, env, a, cosigners, op_work, None, |s, cx| handlers::run(s, cx, &a.op))
}

/// The opWork a handler starts with (5.4): its operation's base, and what
/// the identity merges add when the handler starts (P61, rule version 10):
/// IDENTITY_MERGE's 6,100 for each entry after entry 0, 9,800 under wallet
/// rules (`merges::per_entry_in`), and
/// IDENTITY_MERGE_STEP's envelope of a wallet of p over principal zero's.
/// IDENTITY_MERGE_STEP starts without the reserve's and
/// `Balance[ADDRESS reservePayer]`'s reads, which its handler charges at
/// what it finds (`merges::step_reserve_reads`); admission counts both
/// present.
fn start_op_work(a: &Admitted, rules: &Rules) -> Result<u64, ExecError> {
    // 6529 AI's paid channels (rule version 15): from the body, the key's
    // type or the signatures it carries (`chain_tx::work::ai_channels`).
    if let Some(w) = chain_tx::work::ai_channels::op_start(&a.op) {
        return Ok(w);
    }
    match &a.op {
        Op::NetworkCreate(o) => return Ok(chain_tx::network::create_work(o.creator_indices.len())),
        Op::ProposalApprove2(_) => return Ok(chain_tx::work::NetworkQuotes::W1.approve),
        Op::ProposalExecute2(_) => return Ok(chain_tx::work::NetworkQuotes::W1.execute),
        _ => {}
    }
    let base = chain_tx::work::operation_base(&a.op, rules).ok_or(ExecError::unsupported_op(a.op.code()))?;
    let p = rules.prices();
    let base = match &a.op {
        Op::IdentityMergeStep(_) => base.saturating_sub(chain_tx::merges::step_reserve_reads(p)),
        _ => base,
    };
    let extra = match &a.op {
        Op::Devnet(body) => chain_tx::standing::evidence_work(body.row().code, body.value()),
        Op::IdentityMerge(_) => {
            chain_tx::merges::per_entry_in(rules).saturating_mul(a.tx.signatures.len().saturating_sub(1) as u64)
        }
        Op::IdentityMergeStep(_) if a.tx.header.principal != ZERO32 => chain_tx::merges::step_principal_extra(p),
        // Rule version 17's PAYMENT_HOLD: its own reads, compute, HOLD_END's
        // prepayment and holdIdWork from its body, and a wallet of p's
        // envelope over principal zero's; its stamp is step 9's
        // (`holds::step_work`).
        Op::PaymentHold(o) => {
            let p_extra = if a.tx.header.principal != ZERO32 {
                chain_tx::holds::ENVELOPE_P_RU - chain_tx::holds::ENVELOPE_ZERO_RU
            } else {
                0
            };
            chain_tx::holds::hold_op_work(o, 0) + p_extra
        }
        _ => 0,
    };
    Ok(base.saturating_add(extra))
}

/// `execute_signed` with section 6's fee step as 1.9's daily fee allowance
/// sees it: the seam section 6 fills. The allowance is checked last in
/// step 9, and the charge written after step 5 for every executed
/// outcome, outside the meter. It runs with no roster lists
/// (`NoRosters`): a block runs `execute_charged_in` with its own.
pub fn execute_charged<V: StateView + ?Sized>(
    view: &V,
    env: &Env<'_>,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    fee: &FeeStep<'_>,
) -> Result<TxOutcome, ExecError> {
    execute_charged_in(view, env, &NoRosters, a, cosigners, &[], fee)
}

/// `execute_charged` with the block's roster lists (8.1), the ones its
/// sections read: the handler reads them through `Cx::rosters`; and with
/// `listed`, step 8's first pass over a list that holds a keyType-3 entry
/// as admission proved it (`admit_listed`), which the envelope's use of
/// the approvals reads (`approvals::use_records`). Empty, that use finds
/// the addresses again.
pub fn execute_charged_in<V: StateView + ?Sized>(
    view: &V,
    env: &Env<'_>,
    rosters: &dyn RosterLists,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    listed: &[ListEntry],
    fee: &FeeStep<'_>,
) -> Result<TxOutcome, ExecError> {
    execute_charged_at(view, env, rosters, a, cosigners, listed, fee, None)
}

/// Reuse the ordinary charged envelope. The only extension point consumes
/// a single issuer-owned permit and the exact pre-transaction prefix.
#[allow(clippy::too_many_arguments)]
pub fn execute_ordered_in<V: StateView + ?Sized>(
    view: &Overlay<'_, V>,
    env: &Env<'_>,
    rosters: &dyn RosterLists,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    listed: &[ListEntry],
    fee: &FeeStep<'_>,
    opening: &mut crate::ordered::Opening<'_>,
    frame: crate::ordered::Frame<'_>,
    history: Option<&crate::fees::Timeline<'_>>,
) -> Result<TxOutcome, ExecError> {
    if !std::ptr::eq(view.diff(), frame.entry) {
        return Err(ExecError::Invariant("different opening transaction prefix"));
    }
    let history = history.ok_or(ExecError::Invariant("ordered transaction needs candidate history"))?;
    match opening.enter(frame, a, fee.block.ru_so_far, history, |dispatch| {
        execute_charged_at(view, env, rosters, a, cosigners, listed, fee, Some(dispatch))
    }) {
        Ok(outcome) => Ok(outcome),
        Err(Fail::Rule(reject)) => Ok(TxOutcome::Inadmissible(reject)),
        Err(Fail::Stop(e)) => Err(e),
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_charged_at<V: StateView + ?Sized>(
    view: &V,
    env: &Env<'_>,
    rosters: &dyn RosterLists,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    listed: &[ListEntry],
    fee: &FeeStep<'_>,
    ordered: Option<crate::ordered::Dispatch<'_>>,
) -> Result<TxOutcome, ExecError> {
    if a.op.code() == chain_tx::actions::FOLLOW {
        // A reader without the accepted branch cannot charge a valid caller.
        // The branch belongs to the parent and position bound by the frame.
        let unavailable = TxOutcome::Inadmissible(Reject::new(codes::NOT_RELEASED));
        let Some(position) = fee.champion_position() else { return Ok(unavailable) };
        let Some(history) = position.timeline() else { return Ok(unavailable) };
        let Some(body) = follow_body(env, a) else { return Ok(unavailable) };
        let branch = handlers::standing::follow::Input {
            parent: history.parent(),
            history: history.view(),
            verifier: position.bls,
        };
        return execute_via(view, env, rosters, a, cosigners, listed, fee, ordered, |s, cx| {
            if !position.matches(cx)
                || position.op != chain_tx::actions::FOLLOW
                || position.op_version() != 1
                || position.admitted_body() != body.value()
                || position.ordinal != 0
                || position.is_member_draft()
                || position.is_wallet_preview()
            {
                return Err(ExecError::Invariant("store evidence for another transaction").into());
            }
            body.check(cx.header, cx.params)?;
            handlers::standing::follow::run(s, cx, body.value(), &branch)
        });
    }
    execute_via(view, env, rosters, a, cosigners, listed, fee, ordered, |s, cx| handlers::run(s, cx, &a.op))
}

fn follow_body<'a>(env: &Env<'_>, a: &'a Admitted) -> Option<&'a chain_tx::devnet::Body> {
    let Op::Devnet(body) = &a.op else { return None };
    (a.op.code() == chain_tx::actions::FOLLOW
        && chain_tx::actions::active(env.params)
        && a.tx.op_version == 1
        && body.value() == &a.tx.body
        && body.row().code == a.tx.op_type)
        .then_some(body)
}

/// Explicit fixture input to compare against the frame's bound history.
/// The extra input belongs to the executor, never to the signed body.
/// All ordinary admission, fee, nonce, conflict and write checks are shared.
#[cfg(feature = "test-clock")]
pub fn execute_follow<V: StateView + ?Sized>(
    view: &V,
    env: &Env<'_>,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    fee: &FeeStep<'_>,
    branch: &handlers::standing::follow::Input<'_>,
) -> Result<TxOutcome, ExecError> {
    let Some(body) = follow_body(env, a) else {
        return Ok(TxOutcome::Inadmissible(Reject::new(codes::NOT_RELEASED)));
    };
    execute_via(view, env, &NoRosters, a, cosigners, &[], fee, None, |s, cx| {
        body.check(cx.header, cx.params)?;
        handlers::standing::follow::run(s, cx, body.value(), branch)
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_via<V: StateView + ?Sized>(
    view: &V,
    env: &Env<'_>,
    rosters: &dyn RosterLists,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    listed: &[ListEntry],
    fee: &FeeStep<'_>,
    ordered: Option<crate::ordered::Dispatch<'_>>,
    handler: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
) -> Result<TxOutcome, ExecError> {
    // The fee step's Rules and the block's Params come from one rule set:
    // the values both hold must agree (`Params::agrees_with`).
    if !env.params.agrees_with(fee.rules) {
        return Err(ExecError::Invariant("Params and Rules of different rule sets"));
    }
    if ordered.is_none() && crate::ordered::needs_in(a, &env.params.rules) {
        return Ok(TxOutcome::Inadmissible(Reject::new(codes::NOT_RELEASED)));
    }
    if !handlers::supports_in(&a.op, &env.params.rules) {
        return Err(ExecError::unsupported_op(a.op.code()));
    }
    let op_work = start_op_work(a, &env.params.rules)?;
    let op_work = handlers::standing::price_used(view, &a.op, op_work)?;
    run_in(view, env, rosters, a, cosigners, listed, op_work, Some(fee), ordered, handler)
}

/// `execute_charged` with the handler and the base opWork given: the seam
/// where the fee sponsors' replay puts its model's abstract operation,
/// whose admission opWork and worst new state are `model_op`'s, every
/// other part of steps 9 and 10 the block's own. Test-only.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_charged_with<V, F>(
    view: &V,
    env: &Env<'_>,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    fee: &FeeStep<'_>,
    op_work: u64,
    model_op: (u64, u64),
    handler: F,
) -> Result<TxOutcome, ExecError>
where
    V: StateView + ?Sized,
    F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
{
    if !env.params.agrees_with(fee.rules) {
        return Err(ExecError::Invariant("Params and Rules of different rule sets"));
    }
    // The model's admission opWork and worst new state; the signatures,
    // the envelope and the policy read the chain's.
    let (admission, bytes) = model_op;
    let sig_work = work::signatures_work(&a.tx.signatures)
        .ok_or(ExecError::Unsupported { what: "a signature key type without a sigWork", code: 0 })?;
    let envelope = chain_tx::work::envelope_state_bytes(&a.tx.signatures);
    let state = (envelope + bytes) * u64::from(env.params.state_ru_per_byte);
    let policy = if policy_read_bytes(view, &a.tx.header.principal)?.is_some() { work::POLICY_READ_MAX } else { 0 };
    let least = admission + sig_work + state + policy;
    run_bounded(view, env, &NoRosters, a, cosigners, &[], op_work, Some(fee), least, None, None, handler)
}

/// `execute` with the handler and the operation's base opWork given: the
/// seam where tests put a stand-in handler, which adds its extras through
/// `cx.meter`.
pub fn execute_with<V, F>(
    view: &V,
    env: &Env<'_>,
    a: &Admitted,
    op_work: u64,
    handler: F,
) -> Result<TxOutcome, ExecError>
where
    V: StateView + ?Sized,
    F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
{
    run(view, env, a, &[], op_work, None, handler)
}

/// What the envelope writes as an admitted transaction executes, success or
/// failure, before its handler runs (1.7, 1.10, 5.4): next = nonce + 1 in
/// its namespace, (p, `nonce_key`, lane) with `nonce_key` 0 for a shared
/// account and entry 0's keyId otherwise, and a Receivable for each wallet
/// signer, entry 0's address for a keyType-1 key and every co-signer's
/// (a secp256k1 session key's address too;
/// draft E's `envelopeWrites`). A keyType-3 signer's, entry 0's or a
/// co-signer's that `sigs` carries, is written at schemaVersion 2 with
/// APPROVAL_SIGNER (rule version 18, proposed, `approvals::prove_signer`).
/// A list with a keyType-24 entry takes `envelope_writes_in`.
pub fn envelope_writes(
    s: &mut dyn StateWrite,
    h: &chain_tx::header::TxHeader,
    sigs: &[chain_tx::header::SigEntry],
    nonce_key: &chain_tx::hash::B32,
    cosigners: &[[u8; 20]],
) -> Result<(), ExecError> {
    envelope_writes_in(s, h, sigs, nonce_key, cosigners, &[])
}

/// `envelope_writes` with the key addresses of the list's keyType-24
/// entries, `delegates`, each its list index, counted from 0, and d (rule
/// version 19, proposed, `wallet_delegates::keys`). A delegate's entry,
/// entry 0 or a co-signer's, writes d's Receivable as a key signer's, and
/// nothing for the wallet w it signs for (`prove_delegate`). A keyType-24
/// entry whose d `delegates` does not hold stops the block.
pub fn envelope_writes_in(
    s: &mut dyn StateWrite,
    h: &chain_tx::header::TxHeader,
    sigs: &[chain_tx::header::SigEntry],
    nonce_key: &chain_tx::hash::B32,
    cosigners: &[[u8; 20]],
    delegates: &[(usize, [u8; 20])],
) -> Result<(), ExecError> {
    nonce::consume_in(s, &h.principal, nonce_key, h.nonce_lane, h.nonce)?;
    // Only a wallet's signature proves its address (1.10, draft A): entry
    // 0 when it is a wallet, keyType 1 with no `authRef`, or keyType 5 or
    // 6 (rule version 9, proposed, which hold `authRef` absent), or a
    // contract wallet's keyType 3, proven by the approval its transaction
    // uses (rule version 18, proposed); and each co-signer. A session key
    // of either key type proves nothing.
    // The one way to sign (rule version 18): a key signer whose Receivable
    // marks it as an approval signer stops the block, as a keyType-3
    // signer's that marks it as a key signer does (`prove_signer`). Step 8's
    // one-way pass refuses both on the same state, so neither fires. From
    // rule version 19 a delegate's entry, entry 0's or a co-signer's,
    // proves its key address d, its wallet w by approval (`prove_delegate`).
    let delegate = |i: usize| {
        let d = delegates.iter().find(|(j, _)| *j == i).map(|(_, d)| d);
        d.ok_or(ExecError::Invariant("a delegate's entry whose key address step 8 did not hand on"))
    };
    if matches!(h.key_type, 1 | 3 | 5 | 6 | KEY_TYPE_DELEGATE) && h.auth_ref == ZERO32 {
        let address = word_address(&h.key_id).ok_or(ExecError::Invariant("a wallet's keyId that is no address"))?;
        match h.key_type {
            chain_tx::approvals::KEY_TYPE_CONTRACT => crate::approvals::prove_signer(s, &address)?,
            KEY_TYPE_DELEGATE => prove_delegate(s, &address, delegate(0)?)?,
            _ => prove_key(s, &address)?,
        }
    }
    for c in cosigners {
        if let Some(i) = chain_tx::wallet_delegates::later_entry(sigs, c) {
            prove_delegate(s, c, delegate(i)?)?;
        } else if chain_tx::approvals::contract_cosigner(sigs, c) {
            crate::approvals::prove_signer(s, c)?;
        } else {
            prove_key(s, c)?;
        }
    }
    Ok(())
}

/// A delegate's entry in the envelope (rule version 19). Its wallet `w`
/// signs by approval, and its Receivable has stood with APPROVAL_SIGNER
/// since its first appointment. So nothing is written for it, and any
/// other value stops the block. Then its key address `d` is proven as a
/// key signer's (`prove_key`), the v1 value where it has none. No approval
/// record is read or used.
fn prove_delegate(s: &mut dyn StateWrite, w: &[u8; 20], d: &[u8; 20]) -> Result<(), ExecError> {
    if crate::approvals::side_of(&*s, w)? != Some(crate::approvals::Side::Approval) {
        return Err(ExecError::Invariant("a delegate's wallet that is no approval signer"));
    }
    prove_key(s, d)
}

/// IDENTITY_JOIN's joiner in the envelope (1.14), `joiner` its entry, the
/// list's entry 1: by its key type from rule version 19, a contract
/// wallet's by approval (`approvals::prove_signer`) and a delegate's by its
/// key address (`prove_delegate`); a wallet's address otherwise, as before.
fn prove_joiner(
    s: &mut dyn StateWrite,
    joiner: Option<&chain_tx::header::SigEntry>,
    wallet: &[u8; 20],
    delegates: &[(usize, [u8; 20])],
) -> Result<(), ExecError> {
    match joiner.map(|e| e.key_type) {
        Some(chain_tx::approvals::KEY_TYPE_CONTRACT) => crate::approvals::prove_signer(s, wallet),
        Some(KEY_TYPE_DELEGATE) => match delegates.iter().find(|(i, _)| *i == 1) {
            Some((_, d)) => prove_delegate(s, wallet, d),
            None => Err(ExecError::Invariant("a delegate's joiner whose key address step 8 did not hand on")),
        },
        _ => prove(s, wallet),
    }
}

/// `prove` of a key signer's address in the envelope: an approval
/// signer's address here stops the block (the one way to sign's guard).
/// Below rule version 18 no approval signer exists, so it is `prove`.
fn prove_key(s: &mut dyn StateWrite, address: &[u8; 20]) -> Result<(), ExecError> {
    if crate::approvals::side_of(&*s, address)? == Some(crate::approvals::Side::Approval) {
        return Err(ExecError::Invariant("an approval signer's address proven by a key signature"));
    }
    prove(s, address)
}

/// 1.10: a wallet's signature proves its address. The Receivable record
/// is written only when absent, so a proven signer writes nothing
/// (draft F's `envelopeWrites`).
fn prove(s: &mut dyn StateWrite, address: &[u8; 20]) -> Result<(), ExecError> {
    let k = keys::receivable(address);
    if !records::exists(&*s, &k)? {
        records::write(s, &k, vec![])?;
    }
    Ok(())
}

/// The length of the AccountPolicy value step 9 reads for principal `p`
/// (5.4): `None` for principal zero or an account with no policy. Its
/// read costs 12 RU a byte (`work::policy_read`), and step 9's work bound
/// counts it at its CE maximum when there is one (`work::admission_bound`).
pub fn policy_read_bytes<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<Option<usize>, ExecError> {
    if *p == ZERO32 {
        return Ok(None);
    }
    Ok(view.get(&keys::account_policy(p)).map_err(records::AccessError::State)?.map(|v| v.len()))
}

/// Check the same eligibility as execution on the reviewer's state snapshot.
/// This verifies neither a signature nor the outcome of any child operation.
pub fn check_mixed_for_draft<V: StateView + ?Sized>(
    view: &V,
    tx: &chain_tx::SignedTx,
    rules: &Rules,
    request: &chain_tx::mixed::MixedRequest,
) -> Result<(), Fail> {
    if tx.network_id != rules.network_id
        || !request.ordinary(rules)
        || !matches!(request.fields(), Some(fields) if tx.body.as_struct() == Some(fields.as_slice()))
    {
        return Err(Fail::Rule(Reject::new(codes::MALFORMED)));
    }
    handlers::batch_trial::check(view, tx, rules, request)
}

/// What step 9 reads of state for a rule-version-7 operation's work bound
/// (P61 5.4, "Step 9's bounds that read state"): VOTE_SET's VoterBudget of
/// p and VOTE_RELEASE's of the body's voter, their stored `activeVotes`
/// (0 when absent); the named Decision's stored `livePauses` for
/// WAVE_PAUSE_SET, WAVE_PAUSE_REMOVE and SETTLEMENT_REQUEST. Nothing for
/// any other operation.
pub fn stored_for_admission<V: StateView + ?Sized>(view: &V, op: &Op, p: &B32) -> Result<work::Stored, ExecError> {
    use crate::typed::{self, Decision, VoterBudget};
    let votes = |voter: &B32, d: &B32| -> Result<u32, ExecError> {
        Ok(typed::get::<VoterBudget, _>(view, &keys::voter_budget(voter, d))?.active_votes)
    };
    let pauses =
        |d: &B32| -> Result<u8, ExecError> { Ok(typed::get::<Decision, _>(view, &keys::decision(d))?.live_pauses) };
    Ok(match op {
        Op::VoteSet(o) => work::Stored { active_votes: votes(p, &o.decision_id)?, live_pauses: 0 },
        Op::VoteRelease(o) => work::Stored { active_votes: votes(&o.voter, &o.decision_id)?, live_pauses: 0 },
        Op::WavePauseSet(o) => work::Stored { active_votes: 0, live_pauses: pauses(&o.decision_id)? },
        Op::WavePauseRemove(o) => work::Stored { active_votes: 0, live_pauses: pauses(&o.decision_id)? },
        Op::SettlementRequest(o) => work::Stored { active_votes: 0, live_pauses: pauses(&o.decision_id)? },
        _ => work::Stored::default(),
    })
}

/// Steps 9 and 10. The handler starts with `op_work` added, and adds the
/// rest of its work through `cx.meter` as it goes (5.4). It runs with no
/// roster lists (`NoRosters`).
fn run<V, F>(
    view: &V,
    env: &Env<'_>,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    op_work: u64,
    fee: Option<&FeeStep<'_>>,
    handler: F,
) -> Result<TxOutcome, ExecError>
where
    V: StateView + ?Sized,
    F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
{
    run_in(view, env, &NoRosters, a, cosigners, &[], op_work, fee, None, handler)
}

/// `run` with the block's roster lists, which the handler reads through
/// `Cx::rosters`, and step 8's first pass over a list that holds a
/// keyType-3 entry, `listed`, as `execute_charged_in` has it.
#[allow(clippy::too_many_arguments)]
fn run_in<V, F>(
    view: &V,
    env: &Env<'_>,
    rosters: &dyn RosterLists,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    listed: &[ListEntry],
    op_work: u64,
    fee: Option<&FeeStep<'_>>,
    ordered: Option<crate::ordered::Dispatch<'_>>,
    handler: F,
) -> Result<TxOutcome, ExecError>
where
    V: StateView + ?Sized,
    F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
{
    if let Op::MixedRequest(batch) = &a.op {
        if !cosigners.is_empty() || !listed.is_empty() {
            return Ok(TxOutcome::Inadmissible(Reject::new(codes::KEY_TYPE_NOT_ALLOWED)));
        }
        match handlers::batch_trial::check(view, &a.tx, &env.params.rules, batch) {
            Ok(()) => {}
            Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
            Err(Fail::Stop(e)) => return Err(e),
        }
    }
    if (crate::ordered::needs_in(a, &env.params.rules) && ordered.is_none())
        || ordered.as_ref().is_some_and(|d| d.is_vote() != crate::ordered::is_ballot_in(a, &env.params.rules))
        || (fees::is_rotation(a) && ordered.is_some())
        || ordered.as_ref().is_some_and(|d| d.is_terminal() && !fees::is_voted_act(a))
    {
        return Ok(TxOutcome::Inadmissible(Reject::new(codes::NOT_AUTHORIZED_FOR_OBJECT)));
    }
    if fees::is_rotation(a) {
        let h = &a.tx.header;
        let r = &env.params.rules;
        if !matches!(&a.op, Op::Devnet(body) if body.is_rotation_v3() && body.value() == &a.tx.body)
            || a.tx.network_id != r.network_id
            || h.rule_version != r.version
            || !r.accepts_op(a.tx.op_type, a.tx.op_version)
            || !matches!(a.tx.signatures.first(), Some(sig) if sig.key_type == 1 && sig.role == 0)
            || fee.and_then(|f| f.champion_position()).is_none()
        {
            return Ok(TxOutcome::Inadmissible(Reject::new(codes::NOT_AUTHORIZED_FOR_OBJECT)));
        }
        if let Err(rejection) = chain_tx::champion_governance::rotation::check(&a.tx.body, h, r) {
            return Ok(TxOutcome::Inadmissible(rejection));
        }
    }
    if fees::is_voted_act(a) {
        use chain_tx::champion_lifecycle::voted;
        if let Err(r) = voted::check(&a.tx.body, &a.tx.header, &env.params.rules) {
            return Ok(TxOutcome::Inadmissible(r));
        }
        if ordered.as_ref().is_none_or(|d| d.is_terminal() == fees::is_voted_open(a)) {
            return Ok(TxOutcome::Inadmissible(Reject::new(codes::NOT_AUTHORIZED_FOR_OBJECT)));
        }
    }
    let direct = fees::is_personal_act(a) || fees::is_voted_act(a);
    if direct {
        let h = &a.tx.header;
        let r = &env.params.rules;
        if !r.joint_19()
            || !r.accepts_op(a.tx.op_type, a.tx.op_version)
            || a.op.version() != a.tx.op_version
            || !matches!(&a.op, Op::Devnet(body) if body.value() == &a.tx.body)
            || a.op.code() != a.tx.op_type
            || a.tx.network_id != r.network_id
            || h.rule_version != r.version
            || if fees::is_voted_open(a) {
                h.key_type != 1 || h.auth_ref != ZERO32
            } else {
                h.key_type != 2 || h.auth_ref == ZERO32
            }
            || h.principal == ZERO32
            || h.fee_mode != 3
            || h.sponsor_ref != ZERO32
            || h.tip_per_ru != 0
            || h.max_fee == 0
            || h.max_work == 0
            || h.max_work > r.max_tx_work
            || !matches!(a.tx.signatures.as_slice(), [sig] if sig.key_type == h.key_type && sig.role == 0)
            || !listed.is_empty()
            || !cosigners.is_empty()
            || fee.and_then(|f| f.champion_position()).is_none()
        {
            return Ok(TxOutcome::Inadmissible(Reject::new(codes::NOT_AUTHORIZED_FOR_OBJECT)));
        }
    }
    let policy = policy_read_bytes(view, &a.tx.header.principal)?;
    let least = least_of(view, a, env.params, policy)?;
    let mark = (direct || fees::is_rotation(a)).then(|| env.entry_ordinal.mark());
    let result = run_bounded(
        view,
        env,
        rosters,
        a,
        cosigners,
        listed,
        op_work,
        fee,
        least,
        direct.then_some(policy),
        ordered,
        handler,
    );
    if let Some(mark) = mark {
        if !matches!(&result, Ok(TxOutcome::Executed(e)) if e.code == codes::OK) {
            env.entry_ordinal.reset(mark);
        }
    }
    result
}

/// 5.4's work bound for `a`, the least `maxWork` step 9 admits, before a
/// sponsored transaction's part (`run_bounded` adds it): chain-tx's, with
/// the policy read at its CE maximum when p holds an AccountPolicy, and a
/// CHAMPION_LIST's new state. Step 9 checks it after the fee, and it also
/// decides whether a KEEP or LEAVE is due a fee (6.3).
fn least_of<V: StateView + ?Sized>(
    view: &V,
    a: &Admitted,
    params: &crate::params::Params,
    policy_bytes: Option<usize>,
) -> Result<u64, ExecError> {
    if matches!(a.op, Op::MixedRequest(_)) {
        let mut unavailable = None;
        let minimum = chain_tx::work::mixed_admission_bound_for(
            &a.op,
            a.tx.header.principal == ZERO32,
            &a.tx.signatures,
            &params.rules,
            policy_bytes.is_some(),
            |child| match stored_for_admission(view, child, &a.tx.header.principal) {
                Ok(stored) => Some(stored),
                Err(error) => {
                    unavailable = Some(error);
                    None
                }
            },
        );
        if let Some(error) = unavailable {
            return Err(error);
        }
        return minimum.ok_or(ExecError::Invariant("mixed work is unavailable after eligibility checks"));
    }
    if chain_tx::delivery::OPS.contains(&a.op.code()) && chain_tx::actions::active(&params.rules) {
        let (head, first) = match &a.op {
            Op::DecisionExport(o) => (crate::jobs::stored_export_head(view, &o.decision_id)?, false),
            Op::DeliveryJobFund(o) => (0, crate::jobs::stored_first_job(view, o.index)?),
            _ => (0, false),
        };
        return chain_tx::work::delivery::admission_bound(
            &a.op,
            &a.tx.signatures,
            &params.rules,
            policy_bytes.is_some(),
            head,
            first,
        )
        .ok_or(ExecError::unsupported_op(a.op.code()));
    }
    let stored = stored_for_admission(view, &a.op, &a.tx.header.principal)?;
    // A BALANCE_TRANSFER under held transfers that is never held (an
    // identity's, or one signed below heldFromRuleVersion, which the gate
    // lets through only when its credit lands) keeps its bound from before
    // them: the header shows it.
    // The principal's part is the one a draft counts too
    // (`work::admission_bound_for_header`): IDENTITY_MERGE_STEP with
    // principal zero counts the address's envelope, and PAYMENT_HOLD of a
    // wallet of p its envelope, 22,000, over principal zero's 12,200 (P61,
    // delayed large payments, the draft rules lines 28387-28389 and
    // 28414-28415; step 9, 5.4, lines 42702-42704 at
    // draft G).
    let has_policy = policy_bytes.is_some();
    // Champion key creation (rule version 18): a CHAMPION_LIST's new state
    // at the maxRosterKeys in force, which chain-tx's bound leaves out.
    // Chain-api's draft adds it the same way.
    let list_state = chain_tx::work::champions::admission_state(&a.op, &params.rules);
    let bound =
        chain_tx::work::admission_bound_for_header(&a.op, &a.tx.signatures, params, has_policy, &stored, &a.tx.header)
            .map(|bound| bound.saturating_add(list_state))
            .ok_or(ExecError::unsupported_op(a.op.code()))?;
    let bound = handlers::standing::price_bound(view, &a.op, bound)?;
    let bound = lock_bound(view, a, params, bound)?;
    Ok(bound)
}

// The bound wallet relays a specific installation, paying no service
// charge or tip. Only the committee-approved Champion budget pays the
// ordinary Network fee. Authorize first, then reserve, then commit once.
fn rotation_approval(s: &dyn StateWrite, a: &Admitted, cx: &Cx<'_>) -> Result<decisions::CheckedFee, Fail> {
    let denied = || Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0);
    let step = cx.fee.ok_or_else(denied)?;
    let p = step.champion_position().ok_or_else(denied)?;
    if !fees::is_rotation(a)
        || !p.matches(cx)
        || p.op != a.tx.op_type
        || p.op_version() != a.tx.op_version
        || p.admitted_body() != &a.tx.body
        || p.wire_size() != a.size
        || p.ordinal != 0
        || a.tx.network_id != cx.params.rules.network_id
        || a.tx_id != *cx.tx_id
        || cx.block.time_ms < cx.header.not_before
        || cx.block.time_ms >= cx.header.expires_at
    {
        return Err(denied());
    }
    let proof = authority::verified_approval(s, cx)?;
    let claim = proof.claims();
    if !proof.matches(cx)
        || claim.op != a.tx.op_type
        || proof.action().is_some()
        || claim.payment.is_some()
        || proof.committee().champion != claim.champion
        || proof.committee().source != claim.source
    {
        return Err(denied());
    }
    let reserve = fees::champion_payg::cover(s, cx.header, cx.tx_id, a.size, step, &proof)?;
    decisions::verify_network_fee(s, proof, cx, reserve)
}

// Direct, personally authorised ACT only. Nothing here registers a version.
// The rule selector, structural admission, ordinary signer, nonce, accounting
// policy and session budget checks must all succeed before this point.
fn personal_approval(s: &dyn StateWrite, a: &Admitted, cx: &Cx<'_>) -> Result<decisions::CheckedFee, Fail> {
    let denied = || Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0);
    let h = cx.header;
    let step = cx.fee.ok_or_else(denied)?;
    let pos = step.champion_position().ok_or_else(denied)?;
    if !pos.matches(cx)
        || pos.op != a.tx.op_type
        || pos.op_version() != a.tx.op_version
        || pos.admitted_body() != &a.tx.body
        || pos.wire_size() != a.size
        || a.size == 0
        || a.size > cx.params.rules.max_tx_bytes
        || a.tx.network_id != cx.params.rules.network_id
        || cx.block.time_ms < h.not_before
        || cx.block.time_ms >= h.expires_at
    {
        return Err(denied());
    }
    let reserve = fees::personal_reserve(step, h)?;
    let proof = authority::verified_approval(s, cx)?;
    let c = proof.claims();
    let p = c.payment.ok_or_else(denied)?;
    let action = proof.action().ok_or_else(denied)?;
    if !proof.matches(cx)
        || c.op != chain_tx::champion_lifecycle::ACT
        || c.champion != h.principal
        || c.asset != cx.params.rules.currency_asset
        || c.network != a.tx.network_id
        || c.tx_id != a.tx_id
        || c.max_fee != h.max_fee
        || c.max_work != h.max_work
        || c.expires_at != h.expires_at
        || c.tip_per_ru != 0
        || a.size > c.max_bytes as usize
        || c.max_bytes as usize > cx.params.rules.max_tx_bytes
        || p.mandate != 0
        || action.payments.as_slice() != [p]
        || action.request.champion != c.champion
        || action.asset != c.asset
    {
        return Err(denied());
    }
    decisions::personal::verify_network_fee(s, proof, cx, reserve)
}

/// `run_in` with step 9's work bound `least` given, before a sponsored
/// transaction's part.
#[allow(clippy::too_many_arguments)]
fn run_bounded<V, F>(
    view: &V,
    env: &Env<'_>,
    rosters: &dyn RosterLists,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    listed: &[ListEntry],
    op_work: u64,
    fee: Option<&FeeStep<'_>>,
    least: u64,
    direct_policy: Option<Option<usize>>,
    ordered: Option<crate::ordered::Dispatch<'_>>,
    handler: F,
) -> Result<TxOutcome, ExecError>
where
    V: StateView + ?Sized,
    F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
{
    let (block, params) = (&env.block, env.params);
    let h = &a.tx.header;
    // P61 "Private groups": a group's epoch key (key type 4) runs the
    // key-epoch envelope's step 9 and its effects, with no Nonce, no
    // Receivable, no FeeSpend and its own payer; never a handler here.
    if h.is_epoch_key() {
        return crate::private_groups::run_epoch(view, env, rosters, a, fee);
    }
    debug_assert!(
        !matches!(a.op, Op::NonceSkip(_)) || a.op.check(h, &params.rules).is_ok(),
        "a NONCE_SKIP that step 6 refuses reached step 9"
    );
    // P61, rule version 10: IDENTITY_MERGE's role-5 entries come with their
    // addresses beside the co-signers'; rule version 17's WALLET_COSIGNER
    // entries' key addresses after them (`cosign::split_cosigners`).
    let handed = |s: &chain_tx::header::SigEntry| {
        s.role == ROLE_COSIGNER || s.role == ROLE_MERGE_SOURCE || s.role == chain_tx::cosign::ROLE
    };
    if a.tx.signatures.iter().filter(|s| handed(s)).count() != cosigners.len() {
        return Err(ExecError::Invariant("a co-signer whose address step 8 did not hand on"));
    }
    let (cosigners, role8) = chain_tx::cosign::split_cosigners(a, cosigners)
        .ok_or(ExecError::Invariant("a WALLET_COSIGNER entry whose wallet step 5 did not hold"))?;
    // Rule version 19 (`wallet_delegates`): each keyType-24 entry's key
    // address, as step 8's first pass found it, for the signer rule and the
    // envelope's writes.
    let delegates = crate::wallet_delegates::keys(a, listed)?;
    // A sponsored transaction runs only through the fee step, which
    // resolves its sponsor (P61 "Fee sponsors").
    if fee.is_none() && matches!(h.fee_mode, 1 | 2) {
        return Err(ExecError::Invariant("a sponsored transaction with no fee step"));
    }
    let sig_work = work::signatures_work(&a.tx.signatures)
        .ok_or(ExecError::Unsupported { what: "a signature key type without a sigWork", code: 0 })?;

    // Step 9, in 5.7's one order: the identity checks (IDENTITY_CREATE's
    // lag gate at principal zero, PAYOUT_SET's late settle among them),
    // signer resolution (a claim's 0x2101 and from rule version 18 the
    // one-key rule among them), the nonce, in the namespace (account, 0,
    // lane) for a shared account, under held transfers the gate for a
    // transfer signed below heldFromRuleVersion (`money::signed_before_check`,
    // 0x290E), from rule version 18 the gate for a key grant at a champion
    // signed below it (0x315B), the claim's items, then the fee allowance.
    // The tip rule is chain-tx's, at the end of `admit_signed_at`.
    // For one personal ACT only, reuse the observation just made for
    // least_of on this same view. Some(None) records observed absence.
    // Strict decoding, policy resolution and metering still run below.
    let policy_bytes = match direct_policy {
        Some(observed) => observed,
        None => policy_read_bytes(view, &h.principal)?,
    };
    // P61, identity merges, in a rule version with identity policies: step
    // 9 reads q's AccountPolicy too, when q holds one, charged as p's is,
    // and the bound counts it at its CE maximum beside p's.
    let merged_policy_bytes = match &a.op {
        Op::IdentityMerge(o) if params.rules.identity_policies() => policy_read_bytes(view, &o.from)?,
        _ => None,
    };
    // Rule version 9 (proposed, B5): a wallet's AccountPolicy, read at step
    // 8 and charged at step 9's policy-read price once, and for a payment
    // (`WalletOp::Payment`, BALANCE_TRANSFER of the currency or, from rule
    // version 11, an escrow's create or fund) its EverydaySpend at the read
    // price, with the Escrow an escrow operation's class reads (P61 1.33,
    // `wallet::class_reads`); the bound counts the policy at its most.
    // Under the strict reading a record that can't be W's (one too long
    // among them, so `wallet_read` stays within the bound) refuses the
    // transaction here, free, before anything is metered or written: step
    // 8's refusal, for a caller that admits another way.
    let wallet = match crate::wallet::of_tx(view, &params.rules, a, block.time_ms) {
        Ok(w) => w,
        Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
        Err(Fail::Stop(e)) => return Err(e),
    };
    let wallet_bytes = match &wallet {
        Some((w, _)) => crate::wallet::record_bytes(view, w)?,
        None => None,
    };
    // From rule version 10, a shared account's members' wallet records,
    // which its signer check reads (`signer::check_shared`): counted as
    // read, in the bound and the meter alike. No wallet's class reads are
    // counted for the account's operation then: no wallet's bucket is read.
    // Under the strict reading a record it reads that can't be read refuses
    // the transaction, free, before anything is metered (0x0219, 0x1009).
    let members_read = match signer::member_wallets_read(view, &params.rules, &h.principal, block.time_ms) {
        Ok(w) => w,
        Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
        Err(Fail::Stop(e)) => return Err(e),
    };
    let shared = signer::shared_by_wallets_at(view, &params.rules, &h.principal)?;
    let class_read = match &wallet {
        Some((w, _)) if !shared => {
            crate::wallet::class_reads(view, &params.rules, &a.op, w, block.time_ms)? * params.prices().read()
        }
        _ => 0,
    };
    let wallet_read = wallet_bytes.map_or(0, work::policy_read) + class_read;
    // Rule version 19 (proposed): W's own change that an approval or a
    // delegate signed counts its PendingTerms and POLICY_DUE item where W
    // holds a record (`chain_tx::work::wallet_flagged_change_bound`).
    let flagged = chain_tx::work::wallet_flagged_change_bound(&a.op, &a.tx.signatures, &params.rules);
    let wallet_bound =
        wallet_bytes.map_or(0, |_| chain_tx::wallet_rules::WALLET_POLICY_READ_MAX + flagged) + class_read;
    let wallet_read = wallet_read + members_read;
    // Founder-run champions (rule version 17): whether this is a champion's
    // transaction, by the marks on the Principal step 9 reads and on entry
    // 0's Receivable, which the envelope reads (`champions::of_tx`); and
    // its checks' reads, a champion's transaction's and every
    // STORE_ROOT_SET's, at a champion or not, counted in the bound and the
    // meter alike. The wallet's AddressBinding, which the envelope doesn't
    // read at principal zero or at a shared account's principal, is among
    // them at principal zero, and from rule version 17 at a shared
    // account's principal too; a rule set that runs the champions without
    // co-signing, which only a test composes, reads it there without
    // charging it (`champions::binding_charged`). Those reads and champion
    // key creation's terms (rule version 18) are `champions::terms`, which
    // chain-api's draft adds to its bound too.
    let whose = crate::champions::of_tx(view, &params.rules, a)?;
    let terms = crate::champions::terms(&params.rules, &h.principal, h.key_type, &a.op, whose.as_ref());
    // Rule version 17 (`cosign`): the section's reads, made once for step
    // 9's bound and its check; none for IDENTITY_MERGE (`cosign::context`).
    // A record it can't read refuses the transaction, free, before any work
    // is metered or charged, where admission refuses it: P's record, the
    // keyId's or the keyId's EverydaySpend, and from rule version 18 the
    // Escrow, is held here and given at signer resolution, after the gates
    // and the identity checks; a named wallet's at the check's item 4.
    let cosign = if params.rules.wallet_cosign_open() && h.principal != ZERO32 {
        // Not strict: admission makes this same read for every transaction
        // with a principal, and only the chain writes a Principal record.
        let pr = typed::get::<Principal, _>(view, &keys::principal(&h.principal))?;
        match crate::cosign::context(view, &params.rules, a, &pr, cosigners, &role8, block.time_ms) {
            Ok(ctx) => Some((pr, Ok(ctx))),
            Err(Fail::Rule(r)) => Some((pr, Err(r))),
            Err(Fail::Stop(e)) => return Err(e),
        }
    } else {
        None
    };
    let cosign_bound = match &cosign {
        Some((_, Ok(Some(ctx)))) => ctx.bound(a, &params.rules, cosigners, &role8),
        _ => 0,
    };
    // P61, identity merges: q's AccountPolicy at its CE maximum beside p's;
    // P61 "Fee sponsors": a sponsored transaction's sponsorWork and
    // sponsorState (its sigWork counts the sponsor's signature already);
    // rule version 17 (`cosign`): each named wallet's record, the role-8
    // entries' Receivable checks, the plain co-signers' existence checks,
    // the test and CoSpend, each at its most.
    // Rule version 15 (proposed): a member approval by W with a wallet
    // record counts step 9's held-key reads at their worst
    // (`proposal_actions::HELD_KEYS_WORST`); the meter charges those made.
    // From rule version 17 a member approval with groups at principal zero
    // (`member_groups`) counts them with its groups (`held_keys_worst`),
    // and the groups' own reads, each role-8 entry's Receivable check, a
    // phone alone's CoSpend and condition 3's test at its most (`bound`).
    let groups = crate::wallet::groups_of(a, &role8);
    let held_keys = match &a.op {
        Op::ProposalApprove3(o) if wallet.is_some() || !groups.is_empty() => {
            use chain_tx::member_groups as mg;
            let n = mg::group_wallets(groups).len();
            let held = mg::held_keys_worst(n, params.rules.prices());
            held.saturating_add(mg::bound(o, groups, &params.rules, wallet.is_some()))
        }
        _ => 0,
    };
    let least = least
        .saturating_add(held_keys)
        .saturating_add(merged_policy_bytes.map_or(0, |_| work::POLICY_READ_MAX))
        .saturating_add(fees::sponsor::bound(h.fee_mode, &params.rules))
        .saturating_add(wallet_bound)
        .saturating_add(members_read)
        .saturating_add(terms.bound_for(&params.rules, h.fee_mode))
        .saturating_add(cosign_bound);
    // P61 1.14: the identity import's gate first, under a rule set that
    // registers importFileHash (0x210D IMPORT_RUNNING); then P61 1.15's
    // waves gate, under a rule set with waves (0x2507 WAVES_IMPORT_RUNNING);
    // then the pTDH row's, for a grant or rating that needs waves (P65
    // section 1: 0x2811 PTDH_VOTES_NOT_OPEN).
    let identity = crate::import::gate(view, &params.rules, &h.principal, a.op.code())
        .and_then(|()| crate::waves::gate(view, &params.rules, &a.op))
        .and_then(|()| crate::ptdh::gate(view, &params.rules, &a.op))
        .and_then(|()| match &a.op {
            // 1.14: no lag check under native membership.
            Op::IdentityCreate(_) if !params.native_membership() => {
                bindings::held::create_gate(view, params.activation_day)
            }
            _ => Ok(()),
        });
    // Whether the account's own payer may be charged the fee (P61 1.34):
    // a wallet's EVERYDAY payment takes maxFee off its spendable only then.
    let may_pay_fee = identity.and_then(|()| match fee {
        Some(f) => fees::sponsor::account_may_pay(view, a, f, block.time_ms),
        None => Ok(true),
    });
    let resolved = may_pay_fee.and_then(|may_pay_fee| {
        // Rule version 10 (E29), as admission has it.
        crate::delegations::bound_set_gate(view, &params.rules, a)?;
        // Founder-run champions (rule version 17), as admission has it: the
        // identity checks; from rule version 17 P's record, the keyId's or
        // the keyId's EverydaySpend that co-signing's `context` couldn't
        // read; a session key's checks
        // or a shared account's own operations, a claim's 0x2101, then the
        // signer rule, first of the wallet signers' checks, over the
        // co-signers' addresses step 8 handed on, the NEW_SIGNER key
        // addresses step 8 verified and, from rule version 17, the role-8
        // entries' key addresses, before co-signing's check and its gate.
        // The checks before the rule run again below, with the same outcome.
        if params.rules.champions() {
            let pr = match h.principal == ZERO32 {
                true => None,
                false => {
                    let pr = typed::get::<Principal, _>(view, &keys::principal(&h.principal))?;
                    signer::identity_checks(view, h, &a.op, &pr, block.time_ms)?;
                    Some(pr)
                }
            };
            if let Some((_, Err(r))) = &cosign {
                return Err(Fail::Rule(*r));
            }
            // Rule version 18 (`approvals`): step 9's rule for keyType 3, no
            // such entry for an identity (0x0205), is admission's alone
            // (`admit_signed_at`), which runs it under every rule set before
            // the signer rule; every block admits a transaction before it
            // executes it, so a second run here could refuse nothing. Rule
            // version 19 ends it, and the signer rule reads a later
            // keyType-24 entry by its key address.
            let (pr, news) = (pr.as_ref(), chain_tx::wallet_rules::derived_new_signers(a));
            crate::champions::signer_rule_in_order_keyed(
                view,
                &params.rules,
                a,
                pr,
                cosigners,
                &news,
                &role8,
                &delegates,
                block.time_ms,
            )?;
        }
        // Rule version 17 (`cosign`), as admission has it: after the
        // identity checks, P's record, the keyId's or the keyId's
        // EverydaySpend that `context` couldn't read, then the section's
        // check for a transaction on its path,
        // from the key addresses step 8 verified.
        if let Some((pr, ctx)) = cosign.as_ref().filter(|_| !matches!(a.op, Op::IdentityMerge(_))) {
            signer::identity_checks(view, h, &a.op, pr, block.time_ms)?;
            let ctx = ctx.as_ref().map_err(|r| Fail::Rule(*r))?;
            let role0 = chain_tx::wallet_rules::derived_role0(a);
            let rules = &params.rules;
            let found = crate::cosign::resolve(view, rules, a, pr, ctx.as_ref(), role0, cosigners, &role8)?;
            if let Some((s, mut step)) = found {
                // A member approval's one key, one member and safety
                // approval for the keyId's wallet, as admission has them.
                let keys: Vec<[u8; 20]> = role0.into_iter().chain(cosigners.iter().copied()).collect();
                let t = block.time_ms;
                handlers::proposal_actions::step9_cosigned(view, rules, a, wallet.as_ref(), &keys, &mut step, t)?;
                return Ok((s, None, Some(step), None));
            }
        }
        // P61, identity merges: a merge's later entries are wallets of both
        // sides, never W's policy's signers, so no wallet judgement runs for
        // it; `signer::merge_signers` holds each entry to its own wallet's
        // rule (B5), entry 0's W among them.
        let judged = match &a.op {
            Op::IdentityMerge(_) => None,
            _ => {
                let (rules, t) = (&params.rules, block.time_ms);
                crate::wallet::resolve(view, rules, a, cosigners, &role8, wallet.as_ref(), t, may_pay_fee)?
            }
        };
        match judged {
            Some((s, step)) => Ok((s, Some(step), None, None)),
            None => {
                let s = signer::resolve_signed_in(view, &params.rules, a, block.time_ms, cosigners)?;
                // Rule version 17 (`member_groups`): a member approval's
                // groups by a wallet with no record, after W's own check.
                let plain = handlers::proposal_actions::step9_plain(view, &params.rules, a, groups, block.time_ms)?;
                Ok((s, None, None, plain))
            }
        }
    });
    // Rule version 17: entry 0's Receivable check where no step for W is
    // built, when its key is not W's own (`holds::entry0_without_step`): an
    // IDENTITY_MERGE, a shared account's operation, and from rule version
    // 17 an identity's on co-signing's path (`cosign`), whose step is the
    // section's, not W's. A shared account's counts once either way.
    let cosigned = matches!(&resolved, Ok((_, _, Some(_), _)));
    let entry0 =
        crate::holds::entry0_without_step(&params.rules, a, wallet.as_ref().map(|(w, _)| w), shared || cosigned);
    let step_9 = resolved.and_then(|mut s| {
        // Under the strict reading (chain-tx's `wallet_record`) an
        // AccountPolicy at p's key that can't be p's record is refused here,
        // before its read is metered, with admission's codes
        // (`policy::refusal`: 0x1009 for one too long, 0x0219 otherwise).
        // On the block's path admission has refused it already, since its
        // `with_account_in` reads p's record for every transaction, a
        // session key's included. This is for a caller that admits another
        // way: step 9's signer resolution reads no policy for a session
        // key (`signer::resolve_signed_in`).
        if params.rules.wallet_record_strict && policy_bytes.is_some() {
            crate::policy::record_in(view, &params.rules, &h.principal)?;
        }
        // Rule version 17 (delayed large payments): the section's reads and
        // hashes for W's transaction, and entry 0's Receivable check when
        // its key is not W's own, in the bound as the meter counts them.
        let least = least.saturating_add(crate::holds::step_bound(
            &params.rules,
            s.1.as_ref(),
            u64::from(params.state_ru_per_byte),
        ));
        let least = least.saturating_add(entry0);
        let mut foreign: Option<crate::holds::HoldStep> = None;
        // Principal zero only while the signing address is unbound, for an
        // address account's operations (1.10, 1.13: 0x2101). The binding is
        // read only at principal zero, as step9.py reads it.
        // Under native membership a bound wallet's address account keeps
        // its awards and claims them with principal zero (1.14).
        if h.principal == ZERO32
            && params.reads_through_bindings()
            && !params.held_transfers
            && chain_tx::ops::ADDRESS_ACCOUNT_OPS.contains(&a.op.code())
        {
            pending::check_signer(view, h)?;
        }
        // P61 "Fee sponsors": sponsor resolution and a mode-1 tip, 5.7's
        // parts 2 and 3, before the nonce.
        if let Some(f) = fee {
            fees::sponsor::resolve(view, a, f, block.time_ms)?;
        }
        // Founder-run champions (rule version 17), after the tip rule and
        // the sponsor part, before the nonce: for a champion's transaction,
        // its freeze by the record and by the live score (CHAMPION_FROZEN)
        // and its pause (CHAMPION_PAUSED). Each inadmissible. The signer
        // rule ran in signer resolution, above.
        if fees::is_voted_open(a) {
            handlers::champion_governance::decisions::approved_payer(view, h, &s.0)?;
        } else if a.tx.op_type == chain_tx::champion_lifecycle::ACT {
            crate::handlers::champion_lifecycle::admission(view, h, &params.rules, block.time_ms)?;
        }
        let champion = match &whose {
            Some(w) => Some((*w, crate::champions::check(view, env.tdh, w, block.time_ms)?)),
            None => None,
        };
        let (_, key_id, _) = nonce::namespace(view, a)?;
        nonce::check(view, a)?;
        // Held transfers (1.5's exception): a transfer signed before the
        // row whose credit would now be held, 0x290E.
        if let Op::BalanceTransfer(o) = &a.op {
            crate::money::signed_before_check(view, h, o, params)?;
        }
        // Proposal actions (1.5's exception, rule version 15, proposed): an
        // opVersion 1 PROPOSAL_APPROVE or PROPOSAL_EXECUTE signed below
        // proposalFormsFromRuleVersion, 0x2215 naming header field 1.
        handlers::proposal_actions::gate(&params.rules, a)?;
        // Champion key creation (1.5's exception, rule version 18): a
        // key-type-2 CAPABILITY_GRANT at the champion's own principal signed
        // below 18, 0x315B naming header field 1 (the draft rules lines 815-818
        // and 44236-44240).
        crate::champions::signed_before_keys(&params.rules, a, terms.own_champion)?;
        if let Op::PendingClaim(o) = &a.op {
            pending::check_items(view, h, o, block.time_ms, &params.currency_asset)?;
        }
        if let Op::DeliveryFeeClaim(o) = &a.op {
            if crate::jobs::enabled(&params.rules) {
                crate::jobs::check_claim(view, h, o, block.time_ms, &params.currency_asset)?;
            }
        }
        if let Op::AwardClaim(o) = &a.op {
            // AWARD_CLAIM's check reads section 7's values and prices, never
            // the vesting rule (D181).
            let rules = params.settle_tables().ok_or(Fail::Stop(ExecError::Invariant("section 7's rule values")))?;
            let day = u32::try_from(block.time_ms / crate::params::DAY_MS)
                .map_err(|_| Fail::Stop(ExecError::Invariant("a day past 2^32")))?;
            handlers::award::check(view, h, o, day, &rules, &params.currency_asset)?;
        }
        // The election fee is covered only after the independent proof
        // binds the payer. The relay wallet can never become the fallback.
        if let Some(f) = fee.filter(|_| !fees::is_rotation(a)) {
            // A wallet with a policy that pays an identity's fee: its own
            // allowance, by its judgement (rule version 9, proposed).
            if let Some(v) = s.1.as_ref().and_then(|w| w.verdict) {
                f.set_wallet_counts(v.counts);
            }
            let claim_total = match handlers::standing::claimed_total(view, env, a, &s.0)? {
                Some(total) => Some(total),
                None => handlers::r19_bridge::claimed_total(view, env, a, &s.0)?,
            };
            fees::cover_with_total(view, a, f, least, block.time_ms, claim_total)?;
            // From rule version 10, a shared account's fee that falls back to
            // a member wallet with a policy counts against that wallet's own
            // allowance by its rule over the keys that count for it; from
            // rule version 17, a shared account's or an identity's on the
            // section's path, the member keyId names, by its keys
            // (`cosign::payer_counts`).
            if let Some(w) = f.wallet() {
                let counts = match &s.2 {
                    Some(step) => step.payer_counts,
                    None => signer::shared_fee_counts(view, &params.rules, a, cosigners, block.time_ms, &w)?,
                };
                if let Some(counts) = counts {
                    f.set_wallet_counts(counts);
                }
                // From rule version 17 a tip whose charge falls on W counts
                // once, here, in W's window, never in its safety bucket,
                // when W has an EVERYDAY rule: with the count of a payment
                // W's own step made, whose MoneySpend it takes over. After
                // fee coverage, before the daily fee allowance (5.7 part 6,
                // the draft rules).
                let own = s.1.as_mut().and_then(|st| st.holds.as_mut());
                foreign = crate::holds::foreign_tip(view, &params.rules, h, &w, own, block.time_ms)?;
            }
            // Private groups (1.29's "Safety transactions are never
            // starved"): a group's stop at cap 0, its group ACTIVE, its wave
            // OPEN, p the payer and the cap now non-zero, counts against
            // neither allowance and so is held to no reserve. The signer
            // rule and the tip rule (0x0213) have run, in signer resolution
            // and chain-tx's admission, so they still bind it.
            if crate::private_groups::safety_stop(view, &h.principal, &a.op)? {
                f.set_safety_stop();
            }
            // The money checks on the account, for what its own payer may
            // be charged: none while a sponsor pays whatever the outcome
            // (P61 1.34). The wallet with a policy whose balance pays, if
            // any; the account's allowance, then the paying wallet's own;
            // and every counted charge leaves everydayReserve in it, the
            // day's first included (draft 3).
            fees::account_checks(view, a, f, block.time_ms)?;
        }
        let least = least.saturating_add(foreign.as_ref().map_or(0, |f| f.bound(u64::from(params.state_ru_per_byte))));
        // Founder-run champions (rule version 17), after the fee's checks:
        // the day's outToday and maxFee within the champion's cap
        // (DAILY_OUT, header field 13), inadmissible.
        if let Some((_, rec)) = &champion {
            crate::champions::check_cap(rec, h.max_fee, block.time_ms)?;
        }
        Ok((s, key_id, least, foreign, champion))
    });
    let ((signer, wallet_step, cosign_step, plain_step), nonce_key, least, foreign, champion) = match step_9 {
        Ok(s) => s,
        Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
        Err(Fail::Stop(e)) => return Err(e),
    };
    // CHAIN-SPEC 5.4: the least maxWork step 9 admits, else 0x1009,
    // inadmissible and free.
    if let Err(r) = work::check_bound(h.max_work, least) {
        return Ok(TxOutcome::Inadmissible(r));
    }
    // 6.3: the block budget, last.
    if let Some(f) = fee {
        match fees::block_budget(f, h.max_work) {
            Ok(()) => {}
            Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
            Err(Fail::Stop(e)) => return Err(e),
        }
    }

    // Rule version 19 (`wallet_delegates::signed`): how each entry signed,
    // with its term, for the handler, read before the envelope uses the
    // approvals' records.
    let signed = crate::wallet_delegates::signed(view, &params.rules, a, listed)?;
    let ru_per_byte = u64::from(params.state_ru_per_byte);
    let meter = Meter::new(h.max_work, sig_work, ru_per_byte);
    // A control change keeps entry 0's proved key (`control`): the key a
    // wallet with a wallet policy signed by, which need not be the wallet.
    // A member approval keeps it too (rule version 15, proposed): the keys
    // it signed with are the ones its member holds (`proposal_actions`).
    let keeps_key = matches!(a.op, Op::ProposalApprove3(_));
    let signer_key = match (params.rules.control_rule() && a.control_change().is_some()) || keeps_key {
        true => chain_tx::wallet_rules::derived_signers(a).0,
        false => None,
    };
    let cx = Cx {
        header: h,
        tx_id: &a.tx_id,
        signer: &signer,
        block,
        params,
        tdh: env.tdh,
        rosters,
        meter: &meter,
        fee,
        entry_ordinal: env.entry_ordinal,
        cosigners,
        signer_key,
        signed: &signed,
    };
    // The reads below use the unchanged pre-envelope view. Neither the
    // session nonce nor money moves until the exact action is authorised.
    let (terminal, ordered) = match ordered {
        Some(dispatch) if dispatch.is_terminal() => (Some(dispatch), None),
        other => (None, other),
    };
    // Votes and paid progress require the exact principal's ordinary
    // fee coverage. Refuse a wrong payer before any nonce or fee write.
    if let Some(dispatch) = ordered.as_ref().filter(|d| d.is_vote()) {
        match dispatch.check(a, &cx) {
            Ok(()) => {}
            Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
            Err(Fail::Stop(e)) => return Err(e),
        }
    }
    if (fees::is_voted_open(a) && champion.is_some())
        || (terminal.is_some() && !champion.as_ref().is_some_and(|(w, _)| w.champion == h.principal && !w.via_wallet))
    {
        return Ok(TxOutcome::Inadmissible(Reject::new(codes::NOT_AUTHORIZED_FOR_OBJECT)));
    }
    let inputs = if let Some(dispatch) = terminal.as_ref() {
        match dispatch.check(a, &cx).and_then(|()| dispatch.terminal_inputs()) {
            Ok(inputs) => Some(inputs),
            Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
            Err(Fail::Stop(e)) => return Err(e),
        }
    } else {
        None
    };
    let payment = if let Some(ref input) = inputs {
        match decisions::voted::payment(input, a, &cx) {
            Ok(approval) => Some(approval),
            Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
            Err(Fail::Stop(e)) => return Err(e),
        }
    } else {
        None
    };
    let rotation = fees::is_rotation(a);
    let direct_fee = if rotation {
        if champion.is_some() {
            return Ok(TxOutcome::Inadmissible(Reject::new(codes::NOT_AUTHORIZED_FOR_OBJECT)));
        }
        match rotation_approval(&Overlay::new(view), a, &cx) {
            Ok(checked) => Some(checked),
            Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
            Err(Fail::Stop(e)) => return Err(e),
        }
    } else if fees::is_personal_act(a) {
        if !champion.as_ref().is_some_and(|(w, _)| w.champion == h.principal && !w.via_wallet) {
            return Ok(TxOutcome::Inadmissible(Reject::new(codes::NOT_AUTHORIZED_FOR_OBJECT)));
        }
        match personal_approval(&Overlay::new(view), a, &cx) {
            Ok(checked) => Some(checked),
            Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
            Err(Fail::Stop(e)) => return Err(e),
        }
    } else {
        None
    };
    // The mandatory terminal and daily records survive charged failure.
    // They are measured once beside the nonce. Section 6's own writes
    // (including pool and shares) stay outside the state meter.
    let grant_day = if terms.grant_day(&params.rules, h.fee_mode)
        && fee.and_then(|f| f.terms()).is_some_and(|f| f.due() && f.payer() == fees::Payer::Principal)
    {
        match decisions::GrantDay::load(&Overlay::new(view), h.principal, block.time_ms, params.currency_asset) {
            Ok(day) => Some(day),
            Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
            Err(Fail::Stop(e)) => return Err(e),
        }
    } else {
        None
    };
    let ledger_bytes = grant_day
        .as_ref()
        .map_or_else(|| direct_fee.as_ref().map_or(0, decisions::personal::ledger_bytes), decisions::GrantDay::growth);
    // The envelope's writes.
    let mut tx = Overlay::new(view);
    envelope_writes_in(&mut tx, h, &a.tx.signatures, &nonce_key, cosigners, &delegates)?;
    // Rule version 18 (`approvals`): each keyType-3 entry's record is used,
    // whatever the handler does, by the addresses admission proved.
    crate::approvals::use_records(&mut tx, a, listed)?;
    // Rule version 9 (proposed, B5): a wallet with a policy proves the key
    // that signed as its entry 0, and every NEW_SIGNER entry its key.
    if let Some(step) = &wallet_step {
        for k in step.signers.iter().take(1).chain(&step.new_signers) {
            prove(&mut tx, k)?;
        }
    }
    // Rule version 17 (`cosign`): on the section's path, the key that signed
    // as entry 0 for the keyId's wallet with rules (the first of the keys
    // that counted for it, `Verdict::payer_keys`), as rule version 9 proves
    // it, and each WALLET_COSIGNER entry's key address, as a co-signer's
    // is: the Receivable checks the meter charges (`cosign::reads`).
    if let Some(step) = &cosign_step {
        for k in step.verdict.payer_keys.iter().take(1).chain(role8.iter().map(|(_, k)| k)) {
            prove(&mut tx, k)?;
        }
    }
    // Rule version 17 (`member_groups`): a member approval's groups at
    // principal zero, each key address proven as a co-signer's is.
    let members = match (&wallet_step, &plain_step) {
        (Some(w), _) => Some(&w.members),
        (None, Some((_, m))) => Some(m),
        (None, None) => None,
    };
    for k in members.into_iter().flat_map(|m| m.keys()) {
        prove(&mut tx, k)?;
    }
    // 1.14: IDENTITY_JOIN's joiner signed txId (step 8 recovered it to the
    // body's wallet), so its address is proven as a co-signer's is; from
    // rule version 19 by its key type (`prove_joiner`).
    if let Op::IdentityJoin(j) = &a.op {
        prove_joiner(&mut tx, a.tx.signatures.get(1), &j.wallet, &delegates)?;
    }
    // P61 "Fee sponsors": a mode-2 sponsor signed as a wallet, so its
    // address is proven; mode 1 writes the beneficiary's SponsorUse when
    // absent. Both whatever the handler does.
    if let Some(sponsor) = chain_tx::sponsor::mode2_sponsor(h) {
        prove(&mut tx, &sponsor)?;
    }
    if let Some(f) = fee {
        fees::sponsor::envelope(&mut tx, f)?;
    }
    // Founder-run champions (rule version 17): the champion's outDay and
    // outToday, maxFee added, written as the Nonce is, whatever the handler
    // does.
    let champion = match champion {
        // Keep the ordinary cap check. The checked ledger writes the actual
        // fee and principal once, including a fee-only late failure.
        _ if direct_fee.is_some() || payment.is_some() => None,
        Some((w, rec)) => Some((w, crate::champions::envelope(&mut tx, &w, rec, h.max_fee, block.time_ms)?)),
        None => None,
    };
    let envelope = tx.diff().clone();
    // A self-paid job settle can return its own reservation. Step 9
    // counted that escrow only if this entry can end now (1.31).
    let after_return =
        matches!(a.op, Op::DeliveryJobSettle(_)) && h.fee_mode == 3 && crate::jobs::enabled(&env.params.rules);
    // Other reservations leave the payer before the handler (6.3).
    if let Some(f) = fee {
        if rotation {
            let checked = direct_fee.as_ref().ok_or(ExecError::Invariant("missing installation approval"))?;
            fees::champion_payg::reserve(&mut tx, f, checked)?;
        } else if !after_return {
            fees::take_reserve(&mut tx, a, f, &env.params.currency_asset)?;
        }
        f.held_back(0);
    }
    // What the champion holds in the currency as its handler starts, the
    // reserve taken (`champions::holdings`).
    let held_before = match &champion {
        Some((w, _)) => Some(crate::champions::holdings(&tx, w, &env.params.currency_asset)?),
        None => None,
    };

    // Step 10, in the handler's own overlay, metered as it goes (5.4): the
    // envelope's bytes first, then step 9's policy read, so a handler that
    // fails pays it too, then the base opWork and the co-signers' reads
    // (`work::cosigner_reads`, none but under `W1`). Admission has covered
    // them all.
    // Terminal settlement consumes the exact nonce and reserve diff. It
    // owns the ordinary fee once, including a charged attempt that failed.
    let baseline = payment.as_ref().map(|_| tx.diff().clone());
    let attempt_bytes = if let (Some(permit), Some(reserved)) = (&payment, &baseline) {
        match permit.envelope_bytes(reserved) {
            Ok(bytes) => bytes,
            Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
            Err(Fail::Stop(e)) => return Err(e),
        }
    } else {
        work::new_state_bytes(view, &envelope)?
            .checked_add(ledger_bytes)
            .ok_or(ExecError::Invariant("committee attempt bytes"))?
    };
    let started = meter
        .envelope(attempt_bytes)
        .and_then(|()| meter.add(policy_bytes.map_or(0, work::policy_read)))
        .and_then(|()| meter.add(merged_policy_bytes.map_or(0, work::policy_read)))
        .and_then(|()| meter.add(fees::sponsor::work(h.fee_mode, &params.rules)))
        .and_then(|()| meter.add(wallet_read))
        .and_then(|()| meter.add(wallet_step.as_ref().map_or(0, |w| w.held_reads)))
        .and_then(|()| meter.add(crate::holds::step_work(&params.rules, wallet_step.as_ref(), a)))
        .and_then(|()| meter.add(entry0))
        .and_then(|()| meter.add(foreign.as_ref().map_or(0, |f| f.work)))
        .and_then(|()| meter.add(terms.read))
        .and_then(|()| meter.add(terms.term_key))
        .and_then(|()| {
            meter.add(
                grant_day.as_ref().map_or(0, |day| crate::champions::grant_day_work(&params.rules, day.growth() != 0)),
            )
        })
        .and_then(|()| meter.add(plain_step.as_ref().map_or(0, |(p, _)| p.reads)))
        // Rule version 17 (`cosign`): the section's reads, after P's and
        // the keyId's wallet's.
        .and_then(|()| meter.add(cosign_step.as_ref().map_or(0, |c| c.reads)))
        .and_then(|()| meter.add(op_work))
        .and_then(|()| meter.add(chain_tx::work::cosigner_reads_for(a.op.code(), &a.tx.signatures, params.prices())));
    // P61 1.16: a transaction that is undone leaves no entry change, so the
    // block's entry-change ordinal goes back to where it stood.
    let ordinal_mark = env.entry_ordinal.mark();
    // What the handler's writes are measured against: the state before
    // the transaction, each key the envelope wrote as it left it, and not
    // the reservation (6.3, draft H).
    let mut before = Overlay::new(view);
    before.absorb(envelope.clone());
    let mut inner = Overlay::new(&tx);
    let result = match (started, &wallet_step) {
        (Ok(()), _) if payment.is_some() => {
            let permit = payment.as_ref().ok_or(ExecError::Invariant("missing voted payment approval"))?;
            permit.apply(&mut Metered::new(&mut inner, &before, &meter), &cx)
        }
        (Ok(()), _) if direct_fee.is_some() => {
            let checked = direct_fee.as_ref().ok_or(ExecError::Invariant("missing committee approval"))?;
            let mut metered = Metered::new(&mut inner, &before, &meter);
            if rotation {
                decisions::execute_approved(&mut metered, &cx, checked)
            } else {
                decisions::personal::execute_approved(&mut metered, &cx, checked)
            }
        }
        // Rule version 9's wallet operations (proposed), with step 9's
        // judgement.
        (Ok(()), Some(step)) if crate::wallet::handles(a) => {
            crate::wallet::run(&mut Metered::new(&mut inner, &before, &meter), &cx, &a.op, step)
        }
        // Rule version 17 (`cosign`): a transfer that step 9 admitted with
        // a wallet counted through EVERYDAY writes that wallet's CoSpend
        // with its effects, metered as its state; a failed handler none.
        (Ok(()), _) => {
            let ran = if let Some(dispatch) = ordered {
                if dispatch.is_vote() {
                    let mut m = Metered::new(&mut inner, &before, &meter);
                    dispatch.vote_at(&mut m, a, &cx)
                } else {
                    // Only opening writes were metered inside the admission child.
                    dispatch.attempt(a, &cx, &envelope, tx.diff()).map(|writes| inner.absorb(writes))
                }
            } else {
                let mut m = Metered::new(&mut inner, &before, &meter);
                // Preserve ordinary wallet and composite dispatch.
                match (&a.op, members) {
                    (Op::ProposalApprove3(o), Some(ms)) if !ms.is_empty() => {
                        handlers::proposal_actions::approve3_with(&mut m, &cx, o, ms)
                    }
                    (Op::MixedRequest(request), _) => handlers::batch_trial::execute(&mut m, &cx, request),
                    _ => handler(&mut m, &cx),
                }
            };
            let mut m = Metered::new(&mut inner, &before, &meter);
            ran.and_then(|()| match &cosign_step {
                Some(c) => crate::cosign::write_co_spend(&mut m, &c.verdict.co_spend).map_err(Fail::Stop),
                None => Ok(()),
            })
        }
        (Err(f), _) => Err(f),
    };
    // A carried creation shares the approved payment's discardable overlay.
    // The prefix includes the actual reservation, nonce and first action.
    let result = result.and_then(|()| {
        let child = fee.and_then(|f| f.store_creation);
        let expected = direct_fee.is_some() && crate::handlers::standing::follow::producer::required(view, &cx, a)?;
        if expected != child.is_some() {
            use crate::handlers::standing::follow::producer::SIDECAR_MISMATCH;
            return Err(ExecError::Input(SIDECAR_MISMATCH).into());
        }
        let Some(child) = child else { return Ok(()) };
        let approval = direct_fee.as_ref().ok_or(ExecError::Invariant("missing direct approval for store"))?;
        let mut prefix = tx.diff().clone();
        prefix.extend(inner.diff().clone());
        child.execute(&mut Metered::new(&mut inner, &before, &meter), &cx, a, approval, prefix)
    });
    // Rule version 17 (delayed large payments): the section's writes once
    // the handler has succeeded, metered as the handler's own.
    let result = result.and_then(|()| {
        let mut m = Metered::new(&mut inner, &before, &meter);
        for hs in wallet_step.as_ref().and_then(|w| w.holds.as_ref()).into_iter().chain(foreign.as_ref()) {
            crate::holds::apply(&mut m, &cx, hs)?;
        }
        Ok(())
    });
    // Founder-run champions (rule version 17): a handler that succeeded
    // counts its net fall of the champion's holdings against the day's cap,
    // on the Champion as the handler left it, as the spec's reference reads
    // it; past it the handler fails DAILY_OUT, its writes undone, and is
    // charged (`champions::after_handler`).
    let mut champion_after = None;
    let result = match (result, &champion, held_before) {
        (Ok(()), Some((w, _)), Some(held)) if !meter.out_of_work() => {
            let now = crate::champions::holdings(&inner, w, &env.params.currency_asset)?;
            let rec = typed::get_present::<typed::Champion, _>(
                &inner,
                &keys::champion(&w.champion),
                "a champion's transaction's Champion",
            )?;
            crate::champions::after_handler(&rec, held, now).map(|r| champion_after = Some((*w, r)))
        }
        (r, _, _) => r,
    };
    if result.is_err() || meter.out_of_work() {
        env.entry_ordinal.reset(ordinal_mark);
    }
    let envelope_ru =
        |op: u64| -> Result<u64, ExecError> { Ok(work::ru_used(op, sig_work, attempt_bytes, ru_per_byte)) };
    if direct_fee.is_some() || payment.is_some() {
        if let Err(Fail::Stop(e)) = result {
            return Err(e);
        }
        if let Err(Fail::Rule(r)) = &result {
            if r.code == 0 {
                return Err(ExecError::Invariant("committee returned an empty rejection"));
            }
            if codes::is_inadmissible_signed(a.tx.op_type, h.key_type, r.code) {
                return Ok(TxOutcome::Inadmissible(*r));
            }
        }
    }
    // The first addition past maxWork: 0x1009, the handler's writes
    // undone, and maxWork charged in full.
    let done = if meter.out_of_work() {
        let op_work = meter.op_work();
        Executed {
            code: codes::WORK_EXHAUSTED,
            detail: 0,
            ru_used: h.max_work,
            op_work,
            envelope_bytes: meter.envelope_bytes(),
            handler_bytes: 0,
            diff: tx.into_diff(),
            fee: None,
        }
    } else {
        match result {
            Ok(()) => {
                let writes = inner.into_diff();
                tx.absorb(writes);
                // An EVERYDAY payment's bucket (rule version 9, proposed):
                // written once its transfer has succeeded, outside the
                // meter, as FeeSpend is.
                let spend = wallet_step.as_ref().and_then(|s| s.verdict).and_then(|v| v.everyday_spend);
                if let (Some(amount), Some((w, rec))) = (spend, &wallet) {
                    let b = crate::wallet::bucket(&tx, w)?.after(rec.policy.daily_limit, block.time_ms, amount);
                    crate::wallet::record_spend(&mut tx, w, b)?;
                }
                // The champion's outToday with the handler's net fall, outside
                // the meter, as the bucket's.
                if let Some((w, r)) = &champion_after {
                    typed::put(&mut tx, &keys::champion(&w.champion), r)?;
                }
                let ru_used = meter.ru_used();
                if ru_used > h.max_work {
                    return Err(ExecError::Invariant("a metered handler past maxWork"));
                }
                let op_work = meter.op_work();
                Executed {
                    code: codes::OK,
                    detail: 0,
                    ru_used,
                    op_work,
                    envelope_bytes: meter.envelope_bytes(),
                    handler_bytes: meter.handler_bytes(),
                    diff: tx.into_diff(),
                    fee: None,
                }
            }
            // Any other failure: the opWork added up to it, sigWork and the
            // envelope's state bytes.
            Err(Fail::Rule(r)) => {
                let op_work = meter.op_work();
                let ru_used = envelope_ru(op_work)?;
                let envelope_bytes = attempt_bytes;
                Executed {
                    code: r.code,
                    detail: r.detail,
                    ru_used,
                    op_work,
                    envelope_bytes,
                    handler_bytes: 0,
                    diff: tx.into_diff(),
                    fee: None,
                }
            }
            Err(Fail::Stop(e)) => return Err(e),
        }
    };
    // Section 6's charge from the outcome, a failed handler's too, and
    // where it goes (6.3, 6.4): the fee's own writes, outside the meter
    // (5.4), so they add nothing to ruUsed.
    if let Some(permit) = payment {
        let reserved = baseline.as_ref().ok_or(ExecError::Invariant("missing voted payment baseline"))?;
        return match permit.settle(reserved, done) {
            Ok(executed) => Ok(TxOutcome::Executed(executed)),
            Err(Fail::Rule(r)) => Ok(TxOutcome::Inadmissible(r)),
            Err(Fail::Stop(e)) => Err(e),
        };
    }
    let Some(f) = fee else { return Ok(TxOutcome::Executed(done)) };
    let mut charged = Overlay::new(view);
    charged.absorb(done.diff);
    if after_return {
        // Also charge a pending entry's failed attempt, which step 9
        // required the wallet to cover without a return.
        fees::take_reserve(&mut charged, a, f, &env.params.currency_asset)?;
    }
    let c = if rotation {
        let checked = direct_fee.as_ref().ok_or(ExecError::Invariant("missing installation reserve"))?;
        fees::champion_payg::settle(&mut charged, f, checked, done.ru_used, done.code)?
    } else {
        fees::pay(&mut charged, a, f, done.ru_used, done.code, block.time_ms)?
    };
    if let Some(day) = grant_day {
        let mut ledger = Overlay::new(&charged);
        day.record(&mut ledger, charged.diff(), c.charge).map_err(|e| match e {
            Fail::Stop(err) => err,
            Fail::Rule(_) => ExecError::Invariant("ordinary grant day changed after coverage"),
        })?;
        if work::new_state_bytes(&charged, ledger.diff())? != ledger_bytes {
            return Err(ExecError::Invariant("ordinary grant day growth"));
        }
        let entries = ledger.into_diff();
        charged.absorb(entries);
    }
    if let Some(checked) = direct_fee.as_ref() {
        fees::personal_paid(&c, checked.reserve())?;
        let mut ledger = Overlay::new(&charged);
        let result = if rotation {
            decisions::record_network_fee(&mut ledger, checked, env, c.charge, done.code == codes::OK)
        } else {
            decisions::personal::record_network_fee(&mut ledger, checked, env, c.charge, done.code == codes::OK)
        };
        result.map_err(|e| match e {
            Fail::Stop(err) => err,
            Fail::Rule(_) => ExecError::Invariant("committee ledger changed after approval"),
        })?;
        if work::new_state_bytes(&charged, ledger.diff())? != ledger_bytes {
            return Err(ExecError::Invariant("committee ledger growth"));
        }
        let effects = ledger.into_diff();
        charged.absorb(effects);
    }
    Ok(TxOutcome::Executed(Executed { diff: charged.into_diff(), fee: Some(c), ..done }))
}

// A fixed number of key-presence checks. No scan or stored/principal typed values.
pub fn personal_record<V: StateView + ?Sized>(view: &V, id: &B32) -> Result<bool, ExecError> {
    if !records::exists(view, &keys::personal_lock(id))? {
        return Ok(false);
    }
    if records::exists(view, &keys::hash_lock(id))? {
        return Err(ExecError::Invariant("ambiguous hashlock family"));
    }
    Ok(true)
}
/// Step 9 and quotes call with the same state as the transaction. Only a V1
/// trigger lacks a discriminator. Restore the original bound for currency and misses.
pub fn lock_bound<V: StateView + ?Sized>(
    view: &V,
    a: &Admitted,
    p: &crate::params::Params,
    bound: u64,
) -> Result<u64, ExecError> {
    use chain_tx::r19_bridge as lock;
    if a.tx.op_type == lock::CREATE && lock::person_locks(p) {
        let id = chain_tx::ids::object_id(
            &a.tx.tx_id().map_err(|_| ExecError::Invariant("invalid signed create"))?,
            0,
            0x0b03,
        );
        // A collision on an unrelated family cannot issue an alias.
        let other = if a.tx.header.principal == [0; 32] { keys::personal_lock(&id) } else { keys::hash_lock(&id) };
        if records::exists(view, &other)? {
            return Err(ExecError::Invariant("hashlock id collides"));
        }
        return Ok(bound);
    }
    lock_trigger_bound(view, (a.tx.op_type, a.tx.op_version), &a.tx.body, p, bound)
}

/// A claim or refund names the stored lock. The wallet can price these
/// triggers before it has a signature or a transaction ID.
pub fn lock_trigger_bound<V: StateView + ?Sized>(
    view: &V,
    form: (u16, u16),
    body: &chain_tx::schema::Value,
    p: &Rules,
    bound: u64,
) -> Result<u64, ExecError> {
    use chain_tx::r19_bridge as lock;
    if !lock::person_locks(p) || !matches!(form.0, lock::CLAIM | lock::REFUND) {
        return Ok(bound);
    }
    let id = lock::bound_id(body).ok_or(ExecError::Invariant("missing hashlock id"))?;
    if personal_record(view, &id)? || form != (lock::REFUND, 1) {
        return Ok(bound);
    }
    let bytes = chain_tx::work::TRANSFER_HANDLER_STATE_BYTES - lock::state_bytes(lock::REFUND).expect("refund row");
    // A wallet refund can make the sender's first ADDRESS number as
    // well as its balance. Keep the whole transfer allowance on the
    // active rules. Earlier rules reserved only the balance.
    let bytes = if chain_tx::actions::active(p) { 0 } else { bytes };
    let delta = chain_tx::work::identity_refund_extra() + bytes * u64::from(p.state_ru_per_byte);
    bound.checked_sub(delta).ok_or(ExecError::Invariant("refund bound underflow"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::typed::{self, Profile};
    use chain_state::State;
    use chain_tx::envelope::SignedTx;
    use chain_tx::header::{SigEntry, TxHeader};
    use chain_tx::ops::{CapabilityAccept, ProfileReplace};

    /// sigWork of one secp256k1 signature, and stateRuPerByte, in rule
    /// version 1.
    const SIG: u64 = work::SECP256K1_SIG_WORK;
    const RPB: u64 = 50;

    fn cid(b: u8) -> Vec<u8> {
        let mut c = vec![0x01, 0x55, 0x12, 0x20];
        c.extend_from_slice(&[b; 32]);
        c
    }

    fn admitted(h: TxHeader, op: Op) -> Admitted {
        let sig = SigEntry { role: 0, key_type: h.key_type, sig: vec![], proof: vec![] };
        let tx = SignedTx {
            network_id: [0; 32],
            header: h,
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![sig],
        };
        Admitted { tx, op, tx_id: TX_ID, size: 0 }
    }

    fn profile(expected_version: u32) -> Op {
        Op::ProfileReplace(ProfileReplace { expected_version, doc_cid: cid(1) })
    }

    fn header(max_work: u64) -> TxHeader {
        TxHeader { max_work, ..wallet_header() }
    }

    /// L4: step 9 takes an Admitted from chain-tx's `admit`, so a session
    /// key's NONCE_SKIP of another key's namespace, which step 6 refuses
    /// (0x020E), never reaches it; a debug build asserts so.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "a NONCE_SKIP that step 6 refuses reached step 9")]
    fn a_nonce_skip_step_6_refuses_never_reaches_step_9() {
        let h = TxHeader { auth_ref: [0x6a; 32], ..header(1_000_000) };
        let skip = chain_tx::ops::NonceSkip { key_id: [0x11; 32], lane: 1, new_next: 2 };
        let _ = execute(&State::new(), &env(), &admitted(h, Op::NonceSkip(skip)));
    }

    fn run(s: &State, a: &Admitted) -> TxOutcome {
        execute(s, &env(), a).unwrap()
    }

    fn executed(o: TxOutcome) -> Executed {
        match o {
            TxOutcome::Executed(e) => e,
            other => panic!("not executed: {other:?}"),
        }
    }

    /// Sizes of the records this test writes, with the 64-byte overhead.
    const NONCE_BYTES: u64 = 70 + 12 + 64;
    const RECEIVABLE_BYTES: u64 = 22 + 4 + 64;
    const PROFILE_BYTES: u64 = 34 + (4 + 4 + 4 + 36 + 8) + 64;

    #[test]
    fn a_success_writes_the_envelope_and_the_handler() {
        let s = state();
        let e = executed(run(&s, &admitted(header(1_000_000), profile(0))));
        assert_eq!((e.code, e.detail), (codes::OK, 0));
        assert_eq!(e.ru_used, 10_300 + SIG + RPB * (NONCE_BYTES + RECEIVABLE_BYTES + PROFILE_BYTES));
        let mut after = s.copy_full();
        after.apply(&e.diff).unwrap();
        assert_eq!(nonce::expected(&after, &P, &wallet_header().key_id, 0), Ok(1));
        assert!(records::exists(&after, &keys::receivable(&ADDR)).unwrap());
        assert_eq!(typed::get::<Profile, _>(&after, &keys::profile(&P)).unwrap().version, 1);
        // Again on the new state: the Receivable record is already there
        // and costs nothing more; the Nonce record keeps its size.
        let h = TxHeader { nonce: 1, ..header(1_000_000) };
        let e = executed(run(
            &after,
            &admitted(h, Op::ProfileReplace(ProfileReplace { expected_version: 1, doc_cid: cid(2) })),
        ));
        assert_eq!((e.code, e.ru_used), (codes::OK, 10_300 + SIG));
    }

    #[test]
    fn a_join_proves_the_joiner_and_binds_it_behind_the_import_gate() {
        // 1.14: under rule version 6's rule set (`Rules::row6_preview`) an
        // IDENTITY_JOIN waits for the import (0x210D, inadmissible, nothing
        // written); once it has completed, the envelope writes the
        // joiner's Receivable beside the signer's, its signature having
        // proven the address, and the handler binds it to P.
        use crate::typed::{AddressBinding, IdentityImport};
        let joiner = [0x0e; 20];
        let params = crate::params::Params {
            activation_day: 1,
            ..crate::params::Params::new(chain_tx::rules::Rules::row6_preview([0; 32]))
        };
        let env = Env { block: BLOCK, params: &params, tdh: &NO_TDH, entry_ordinal: &crate::EntryOrdinal::new() };
        let mut a = admitted(header(1_000_000), Op::IdentityJoin(chain_tx::ops::IdentityJoin { wallet: joiner }));
        a.tx.signatures.push(SigEntry { role: chain_tx::header::ROLE_JOINER, key_type: 1, sig: vec![], proof: vec![] });
        let mut s = state();
        match execute(&s, &env, &a).unwrap() {
            TxOutcome::Inadmissible(r) => assert_eq!(r, Reject::new(codes::IMPORT_RUNNING)),
            other => panic!("not refused: {other:?}"),
        }
        let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        let e = executed(execute(&s, &env, &a).unwrap());
        assert_eq!((e.code, e.detail), (codes::OK, 0));
        let mut after = s.copy_full();
        after.apply(&e.diff).unwrap();
        assert!(records::exists(&after, &keys::receivable(&joiner)).unwrap(), "the joiner proven");
        assert!(records::exists(&after, &keys::receivable(&ADDR)).unwrap());
        let b = typed::get::<AddressBinding, _>(&after, &keys::address_binding(&joiner)).unwrap();
        assert_eq!((b.principal_id, b.via, b.index), (P, crate::membership::VIA_JOINED, 1));
        assert_eq!(crate::membership::log(&after).unwrap().changes, 1);
    }

    #[test]
    fn a_key_the_envelope_wrote_counts_from_the_envelopes_write() {
        // 6.3: the handler's writes are measured against the
        // state before the transaction with each key the envelope wrote as
        // the envelope left it. A handler that deletes the envelope's new
        // Nonce record takes nothing back from the envelope's growth.
        let s = state();
        let a = admitted(header(1_000_000), profile(0));
        let nonce_key = keys::nonce(&P, &wallet_header().key_id, 0);
        let out = super::run(&s, &env(), &a, &[], 10_300, None, |st, _| {
            records::remove(st, &nonce_key).map_err(|e| Fail::Stop(e.into()))
        });
        let e = executed(out.unwrap());
        assert_eq!(e.code, codes::OK);
        assert_eq!(e.ru_used, 10_300 + SIG + RPB * (NONCE_BYTES + RECEIVABLE_BYTES), "the envelope's growth stands");
        // One that writes it again at its size adds nothing: the record
        // grew once, in the envelope.
        let out = super::run(&s, &env(), &a, &[], 10_300, None, |st, _| {
            typed::put(st, &nonce_key, &typed::Nonce { next: 9 }).map_err(Fail::Stop)
        });
        let e = executed(out.unwrap());
        assert_eq!(e.ru_used, 10_300 + SIG + RPB * (NONCE_BYTES + RECEIVABLE_BYTES), "counted once");
    }

    /// Section 6's block at the floor fees, its tips to bucket [0xb0; 32].
    fn floor_block(fee_rules: &fees::FeeRules) -> fees::BlockFees<'_> {
        fees::BlockFees {
            fee_rules,
            base_fees: fee_rules.first_base_fees(),
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        }
    }

    const ONE: u128 = 1_000_000_000_000_000_000;

    /// The test state with P holding 100 $fake6529.
    fn funded() -> State {
        let mut s = state();
        crate::money::credit(&mut s, keys::HolderKind::Principal, &P, &chain_tx::ids::asset_fake6529(), 100 * ONE)
            .unwrap();
        s
    }

    fn total(s: &State) -> u128 {
        s.entries()
            .unwrap()
            .iter()
            .filter(|(k, _)| keys::family_of(k) == Some(keys::family::BALANCE))
            .map(|(k, _)| typed::get::<typed::Balance, _>(s, k).unwrap().amount)
            .sum()
    }

    // Unsigned ledger controls only. An existing ordinary principal fixture
    // supplies the payer to take_reserve/pay. No ACT, approval or position.
    #[test]
    fn principal_ledger_charges_only_the_attempt_and_refunds_the_rest() {
        use chain_state::keys::HolderKind::Principal;
        let s = funded();
        let r = fees::FeeRules::v1();
        let rules = Rules::with_later_ops([0; 32]);
        let block = floor_block(&r);
        let asset = chain_tx::ids::asset_fake6529();
        for code in [codes::OK, codes::STALE_VERSION, codes::WORK_EXHAUSTED] {
            let mut a = admitted(header(1_000_000), profile(0));
            a.size = 1049;
            let h = &mut a.tx.header;
            h.fee_mode = 3;
            h.sponsor_ref = ZERO32;
            h.tip_per_ru = 0;
            h.max_fee = 1_767_840_000_000_000_000;
            let t = fees::TxTerms::new(1049, h.max_work, h.max_fee, 0);
            let step = FeeStep::projected_champion(&block, &rules, t, 100 * ONE).unwrap();
            let held = fees::personal_reserve(&step, h).unwrap();
            assert_eq!(held, h.max_fee);
            let short = fees::TxTerms::new(1049, h.max_work, held - 1, 0);
            assert!(FeeStep::projected_champion(&block, &rules, short, 100 * ONE).is_none());
            let mut drift = h.clone();
            drift.max_fee = held - 1;
            assert!(fees::personal_reserve(&step, &drift).is_err());
            drift.max_fee = held;
            assert_eq!(fees::personal_reserve(&step, &drift).unwrap(), held);
            drift.tip_per_ru = 1;
            assert!(fees::personal_reserve(&step, &drift).is_err());
            assert!(FeeStep::projected_champion(&block, &rules, t, held - 1).is_none());
            let mut tx = Overlay::new(&s);
            fees::take_reserve(&mut tx, &a, &step, &asset).unwrap();
            assert_eq!(crate::money::balance(&tx, Principal, &P, &asset).unwrap(), 100 * ONE - held);
            let mut action = Overlay::new(&tx);
            crate::money::debit(&mut action, Principal, &P, &asset, 7).unwrap();
            let recipient = [0x71; 32];
            crate::money::credit(&mut action, Principal, &recipient, &asset, 7).unwrap();
            let effects = action.into_diff();
            if code == codes::OK {
                tx.absorb(effects);
            }
            let work = if code == codes::WORK_EXHAUSTED { 1_000_000 } else { 300_000 };
            let fee = fees::pay(&mut tx, &a, &step, work, code, BLOCK.time_ms).unwrap();
            fees::personal_paid(&fee, held).unwrap();
            assert!(fees::personal_paid(&fee, held + 1).is_err());
            assert_eq!(fee.refund == 0, code == codes::WORK_EXHAUSTED);
            let sent = if code == codes::OK { 7 } else { 0 };
            assert_eq!(crate::money::balance(&tx, Principal, &P, &asset).unwrap(), 100 * ONE - fee.charge - sent);
            assert_eq!(crate::money::balance(&tx, Principal, &recipient, &asset).unwrap(), sent);
            assert_eq!(
                crate::money::balance(&tx, keys::HolderKind::System, &fees::fee_pool(), &asset).unwrap(),
                fee.charge
            );
            let shares = typed::get::<typed::FeeShares, _>(&tx, &keys::fee_shares()).unwrap();
            assert_eq!(shares.unassigned, fee.charge);
            // Abandoning the entire transaction also discards reserve, credit and refund.
            drop(tx);
            assert_eq!(crate::money::balance(&s, Principal, &P, &asset).unwrap(), 100 * ONE);
            assert_eq!(crate::money::balance(&s, Principal, &recipient, &asset).unwrap(), 0);
        }
    }

    #[test]
    fn ordered_prefix_prior_outcomes_charge_once_and_preserve_rejection() {
        let initial = funded();
        let fee_rules = fees::FeeRules::v1();
        let block = floor_block(&fee_rules);
        let rules = Rules::with_later_ops([0; 32]);
        for (version, code) in [(0, codes::OK), (5, codes::STALE_VERSION)] {
            let mut a = admitted(header(1_000_000), profile(version));
            a.size = 300;
            a.tx.header.max_fee = 20 * ONE;
            let fee = FeeStep::new(&block, true, &rules);
            let first = execute_charged_in(&initial, &env(), &NoRosters, &a, &[], &[], &fee).unwrap();
            let second = FeeStep::new(&block, true, &rules);
            let replay = execute_charged_at(&initial, &env(), &NoRosters, &a, &[], &[], &second, None).unwrap();
            assert_eq!(first, replay);
            let done = executed(first);
            assert_eq!(done.code, code);
            let price = done.fee.unwrap();
            assert_eq!(price, fee.terms().unwrap().charge(done.ru_used, code).unwrap());
            let mut after = initial.fork();
            after.apply(&done.diff).unwrap();
            let asset = chain_tx::ids::asset_fake6529();
            let held = crate::money::balance(&after, keys::HolderKind::Principal, &P, &asset).unwrap();
            assert_eq!(held, 100 * ONE - price.charge);
            assert_eq!(total(&after), total(&initial));
            assert_eq!(nonce::expected(&after, &P, &wallet_header().key_id, 0), Ok(1));
            assert_eq!(nonce::expected(&initial, &P, &wallet_header().key_id, 0), Ok(0));
            let next = FeeStep::new(&block, true, &rules);
            let repeated = execute_charged_in(&after, &env(), &NoRosters, &a, &[], &[], &next).unwrap();
            assert!(matches!(repeated, TxOutcome::Inadmissible(r) if r.code == codes::NONCE));
        }
    }

    #[test]
    fn ordered_prior_failure_charges_once_before_retry_and_rolls_back_with_the_branch() {
        let initial = funded();
        let original = initial.roots();
        let rules = Rules::with_later_ops([0; 32]);
        let prices = fees::FeeRules::v1();
        let mut block = floor_block(&prices);
        let mut branch = Overlay::new(&initial);
        let mut cost = 0u128;
        for (n, version, code) in [(0, 5, codes::STALE_VERSION), (1, 0, codes::OK)] {
            let h = TxHeader { nonce: n, max_fee: 20 * ONE, ..header(1_000_000) };
            let mut a = admitted(h, profile(version));
            a.size = 300;
            let fee = FeeStep::new(&block, true, &rules);
            let done = executed(execute_charged_in(&branch, &env(), &NoRosters, &a, &[], &[], &fee).unwrap());
            assert_eq!(done.code, code);
            assert_eq!(done.diff.contains_key(&keys::profile(&P)), code == codes::OK);
            let paid = done.fee.unwrap();
            block.ru_so_far += paid.ru_used;
            cost += paid.charge;
            branch.absorb(done.diff);
            assert_eq!(nonce::expected(&branch, &P, &wallet_header().key_id, 0), Ok(n + 1));
            let asset = chain_tx::ids::asset_fake6529();
            let left = crate::money::balance(&branch, keys::HolderKind::Principal, &P, &asset).unwrap();
            assert_eq!(left, 100 * ONE - cost);
        }
        assert!(block.ru_so_far > 0 && cost > 0);
        let mut selected = initial.fork();
        selected.commit(branch.prepare().unwrap()).unwrap();
        assert_eq!(total(&selected), total(&initial));
        assert_eq!(nonce::expected(&selected, &P, &wallet_header().key_id, 0), Ok(2));
        assert_eq!(nonce::expected(&initial, &P, &wallet_header().key_id, 0), Ok(0));
        assert_eq!(initial.roots(), original);
        assert_ne!(selected.roots(), original);
    }

    // The ledger seam does not give an unsigned vote permission to run.
    // It verifies the actual 1113 body, fee coverage, reservation and pay.
    #[test]
    fn ordered_vote_tips_are_charged_as_ordinary_fees_without_wallet_fallback() {
        use chain_state::keys::HolderKind::{Address, Principal, System};
        use chain_tx::schema::Value;
        let body = Value::Struct(vec![Value::b32(&[61; 32]), Value::Uint(1)]);
        let h = TxHeader {
            fee_mode: 3,
            max_fee: 20 * ONE,
            tip_per_ru: 3,
            auth_ref: ZERO32,
            sponsor_ref: ZERO32,
            ..header(1_000_000)
        };
        let mut a = admitted(h, Op::from_value(0x1113, &body).unwrap());
        a.tx.network_id = chain_tx::ids::NETWORK_ID_CHAIN_1;
        a.size = 300;
        let r = fees::FeeRules::v1();
        let block = floor_block(&r);
        let rules = chain_tx::private_groups::preview([0; 32]);
        assert!(rules.waves());
        let asset = rules.currency_asset;
        assert_eq!(asset, chain_tx::ids::asset_fake6529());
        let initial = funded();
        assert!(crate::ordered::needs(&a));
        let legacy = Rules::with_later_ops([0; 32]);
        let unbound = FeeStep::new(&block, true, &legacy);
        let refused = super::run(&initial, &env(), &a, &[], 1, Some(&unbound), |_, _| {
            panic!("unbound ballot entered the handler")
        })
        .unwrap();
        assert!(matches!(refused, TxOutcome::Inadmissible(e) if e.code == codes::NOT_AUTHORIZED_FOR_OBJECT));
        assert!(unbound.terms().is_none());
        let mut unfunded = state();
        crate::money::credit(&mut unfunded, Address, &a.tx.header.key_id, &asset, 100 * ONE).unwrap();
        let step = FeeStep::new(&block, true, &rules);
        assert!(matches!(fees::cover(&unfunded, &a, &step, 1, BLOCK.time_ms),
            Err(Fail::Rule(e)) if e.code == codes::FEE_UNCOVERED));
        assert!(step.wallet().is_none());
        assert_eq!(crate::money::balance(&unfunded, Address, &a.tx.header.key_id, &asset).unwrap(), 100 * ONE);
        for code in [codes::OK, codes::STALE_VERSION, codes::WORK_EXHAUSTED] {
            let step = FeeStep::new(&block, true, &rules);
            let expected = fees::cover(&initial, &a, &step, 1, BLOCK.time_ms).unwrap();
            let held = fees::ballot_reserve(&step, &a).unwrap();
            assert_eq!(held, expected.reserve());
            assert!(fees::personal_reserve(&step, &a.tx.header).is_err());
            let mut tx = Overlay::new(&initial);
            fees::take_reserve(&mut tx, &a, &step, &asset).unwrap();
            let work = if code == codes::WORK_EXHAUSTED { 1_000_000 } else { 300_000 };
            let paid = fees::pay(&mut tx, &a, &step, work, code, BLOCK.time_ms).unwrap();
            assert_eq!(paid, expected.charge(work, code).unwrap());
            assert!(paid.tip > 0);
            assert_eq!(paid.base + paid.tip, paid.charge);
            assert_eq!(paid.charge + paid.refund, held);
            assert_eq!(crate::money::balance(&tx, Principal, &P, &asset).unwrap(), 100 * ONE - paid.charge);
            assert_eq!(crate::money::balance(&tx, System, &fees::fee_pool(), &asset).unwrap(), paid.base);
            assert!(fees::personal_paid(&paid, held).is_err());
        }
        a.tx.op_version = 2;
        let step = FeeStep::new(&block, true, &rules);
        fees::cover(&initial, &a, &step, 1, BLOCK.time_ms).unwrap();
        assert!(fees::ballot_reserve(&step, &a).is_err(), "form 1 cannot become form 2 by relabeling");
    }

    #[test]
    fn the_fee_step_charges_from_the_outcome_and_stays_out_of_ru_used() {
        // 6.3: the charge comes from the outcome, a failed or 0x1009
        // handler's included; its writes are the fee's own, outside the
        // meter (5.4), so ruUsed is the same as with no fee step. base goes
        // to FEE_POOL and FeeShares.unassigned, the refund back to P, and a
        // counted transaction's charge to FeeSpend. Nothing is made or
        // lost.
        let s = funded();
        let fee_rules = fees::FeeRules::v1();
        let block = floor_block(&fee_rules);
        let rules = Rules::with_later_ops([0; 32]);
        for (mut a, extra, code) in [
            (admitted(header(1_000_000), profile(0)), 0, codes::OK),
            (admitted(header(1_000_000), profile(5)), 0, codes::STALE_VERSION),
            // The handler's work passes maxWork: 0x1009, maxWork charged.
            (admitted(header(115_000), profile(0)), 115_000, codes::WORK_EXHAUSTED),
        ] {
            a.size = 300;
            a.tx.header.max_fee = ONE * 20;
            let fee = FeeStep::new(&block, true, &rules);
            let out = super::run(&s, &env(), &a, &[], 10_300, Some(&fee), |st, cx| {
                cx.meter.add(extra)?;
                handlers::run(st, cx, &a.op)
            });
            let e = executed(out.unwrap());
            assert_eq!(e.code, code);
            let terms = fee.terms().unwrap();
            let c = e.fee.unwrap();
            assert_eq!(c, terms.charge(e.ru_used, code).unwrap(), "the charge from the outcome");
            assert_eq!(c.ru_used, e.ru_used);
            let plain = super::run(&s, &env(), &a, &[], 10_300, None, |st, cx| {
                cx.meter.add(extra)?;
                handlers::run(st, cx, &a.op)
            });
            assert_eq!(executed(plain.unwrap()).ru_used, e.ru_used, "the fee's writes add nothing to ruUsed");
            let mut after = s.copy_full();
            after.apply(&e.diff).unwrap();
            let bal = |k, h: &chain_tx::hash::B32| {
                crate::money::balance(&after, k, h, &chain_tx::ids::asset_fake6529()).unwrap()
            };
            assert_eq!(bal(keys::HolderKind::System, &fees::fee_pool()), c.base);
            let shares = typed::get::<typed::FeeShares, _>(&after, &keys::fee_shares()).unwrap();
            assert_eq!(shares.unassigned, c.base);
            assert_eq!(bal(keys::HolderKind::Principal, &P), 100 * ONE - c.charge, "reserve out, refund back");
            assert_eq!(crate::fees::spent_today(&after, &P, BLOCK.time_ms), Ok(c.charge), "counted, failed or not");
            assert_eq!(total(&after), total(&s), "conservation");
        }
    }

    #[test]
    fn a_fee_step_of_another_rule_set_stops_the_block() {
        // Params and Rules of one block come from one rule set (L3): a fee
        // step whose Rules disagree with the block's Params is a broken
        // invariant.
        let s = funded();
        let mut a = admitted(header(1_000_000), profile(0));
        a.tx.header.max_fee = ONE * 20;
        let fee_rules = fees::FeeRules::v1();
        let block = floor_block(&fee_rules);
        let other = Rules { keep_wait_ms: 1, ..Rules::with_later_ops([0; 32]) };
        let fee = FeeStep::new(&block, false, &other);
        assert!(matches!(execute_charged(&s, &env(), &a, &[], &fee), Err(ExecError::Invariant(_))));
        let same = Rules::with_later_ops([0; 32]);
        assert!(env().params.agrees_with(&same));
        let fee = FeeStep::new(&block, false, &same);
        assert!(execute_charged(&s, &env(), &a, &[], &fee).is_ok());
    }

    /// Private groups (1.29's "Safety transactions are never
    /// starved") through `execute_charged`: step 9 finds a cap-0
    /// PRIVATE_GROUP_PAYER_SET for P, its group ACTIVE, its wave OPEN, P its
    /// payer and its cap non-zero, a stop (`private_groups::safety_stop`),
    /// so P's spent allowance doesn't refuse it: it runs, is charged, and
    /// adds nothing to FeeSpend[P]. With the cap already 0 it is no stop:
    /// counted, and refused 0x0214, free.
    #[test]
    fn a_groups_stop_runs_past_a_spent_allowance() {
        use chain_tx::private_groups as pg;
        use chain_tx::wave_ops::wave;
        let (g, wave_id): (B32, B32) = ([0x47; 32], [0x77; 32]);
        let mut rules = pg::preview([0; 32]);
        rules.policy_fee_per_day = 10;
        let cur = chain_tx::ids::asset_fake6529();
        assert_eq!(rules.currency_asset, cur, "funded()'s asset");
        let params = crate::params::Params::new(rules.clone());
        let env = Env { block: BLOCK, params: &params, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
        let fee_rules = fees::FeeRules::v1();
        let block = floor_block(&fee_rules);
        let day = u32::try_from(BLOCK.time_ms / crate::params::DAY_MS).unwrap();
        let world = |day_cap: u128| {
            let mut s = funded();
            // Both imports done, so neither gate (0x210D, 0x2507) holds it.
            let done = typed::IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
            typed::put(&mut s, &keys::identity_import(), &done).unwrap();
            let waves = typed::WavesImport { file_hash: [2; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
            typed::put(&mut s, &keys::waves_import(), &waves).unwrap();
            typed::put(&mut s, &keys::fee_spend(&P), &typed::FeeSpend { day, spent: 10 }).unwrap();
            let wv = typed::Wave { controller: P, status: wave::OPEN, ..typed::Wave::default() };
            typed::put(&mut s, &keys::wave(&wave_id), &wv).unwrap();
            let group = typed::PrivateGroup {
                wave_id,
                payer: P,
                payer_wallet: ADDR,
                day_cap,
                status: pg::ACTIVE,
                ..typed::PrivateGroup::default()
            };
            typed::put(&mut s, &keys::private_group(&g), &group).unwrap();
            s
        };
        let stop = Op::PrivateGroupPayerSet(pg::PrivateGroupPayerSet { g, day_cap: 0, pay_until_ms: 0 });
        let mut a = admitted(TxHeader { max_fee: ONE * 20, ..header(1_000_000) }, stop);
        a.size = 300;
        let s = world(5);
        assert_eq!(fees::spent_today(&s, &P, BLOCK.time_ms), Ok(10), "P's allowance spent");
        let fee = FeeStep::new(&block, true, &rules);
        let e = executed(execute_charged(&s, &env, &a, &[], &fee).unwrap());
        assert_eq!(e.code, codes::OK);
        let mut after = s.copy_full();
        after.apply(&e.diff).unwrap();
        let group = typed::get::<typed::PrivateGroup, _>(&after, &keys::private_group(&g)).unwrap();
        assert_eq!(group.day_cap, 0, "the stop ran");
        let charge = e.fee.unwrap().charge;
        assert!(charge > 0);
        let held = crate::money::balance(&after, keys::HolderKind::Principal, &P, &cur);
        assert_eq!(held, Ok(100 * ONE - charge), "charged");
        assert_eq!(fees::spent_today(&after, &P, BLOCK.time_ms), Ok(10), "counted against no allowance");
        // The cap already 0: no stop, so counted and refused, free.
        let fee = FeeStep::new(&block, true, &rules);
        let out = execute_charged(&world(0), &env, &a, &[], &fee).unwrap();
        assert_eq!(out, TxOutcome::Inadmissible(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
    }

    #[test]
    fn hashlock_claim_pays_from_proceeds_only() {
        use chain_tx::{hash::address_word, r19_bridge as op, schema::Value};
        let mut s = State::new();
        assert!(!Rules::rule19_devnet([0; 32]).accepts_op(op::CLAIM, 1));
        let mut r = Rules::rule19_devnet([7; 32]);
        r.held_money = true;
        assert!(r.accepts_op(op::CLAIM, 1));
        let params = crate::params::Params::lone(r);
        let env = Env { params: &params, ..env() };
        let a = [11; 20];
        let b = [12; 20];
        let secret = [8; 32];
        let h = TxHeader {
            rule_version: 19,
            principal: ZERO32,
            key_id: address_word(&a),
            fee_mode: 3,
            max_work: 500_000,
            max_fee: 2 * ONE,
            not_before: env.block.time_ms,
            ..wallet_header()
        };
        let signer = crate::Signer::PreIdentity { address: a };
        crate::money::credit(&mut s, keys::HolderKind::Address, &address_word(&a), &params.currency_asset, 2 * ONE)
            .unwrap();
        let body = Value::Struct(vec![
            Value::b32(&params.currency_asset),
            Value::Uint(2 * ONE),
            Value::b32(&address_word(&b)),
            Value::b32(&op::secret_hash(&secret)),
            Value::Uint((env.block.time_ms + op::MIN_MS).into()),
        ]);
        handlers::r19_bridge::run(&mut s, &cx(&h, &signer, &params), op::CREATE, &body).unwrap();
        let id = chain_tx::ids::object_id(&TX_ID, 0, 0x0b03);
        let claim = |key| {
            let v = Value::Struct(vec![Value::b32(&id), Value::b32(&key)]);
            let mut a =
                admitted(TxHeader { key_id: address_word(&b), ..h.clone() }, Op::from_value(op::CLAIM, &v).unwrap());
            a.tx.network_id = params.network_id;
            a.size = 296;
            a
        };
        let rules = fees::FeeRules::v1();
        let block = floor_block(&rules);
        let invoke = |a: &Admitted, fee: &FeeStep<'_>| {
            super::run(&s, &env, a, &[], 175_000, Some(fee), |st, cx| handlers::run(st, cx, &a.op)).unwrap()
        };
        let fee = FeeStep::new(&block, false, &params.rules);
        assert_eq!(invoke(&claim([9; 32]), &fee), TxOutcome::Inadmissible(Reject::field(0x2b0a, 2, 0)));
        assert!(fee.terms().is_none());
        let fee = FeeStep::new(&block, false, &params.rules);
        let result = executed(invoke(&claim(secret), &fee));
        assert_eq!(result.code, codes::OK);
        assert_eq!(fee.terms().unwrap().payer(), fees::Payer::ClaimedTotal);
        let charge = result.fee.unwrap().charge;
        assert!(charge > 0);
        let mut after = s.copy_full();
        after.apply(&result.diff).unwrap();
        assert_eq!(
            crate::money::balance(&after, keys::HolderKind::Address, &address_word(&b), &params.currency_asset),
            Ok(2 * ONE - charge)
        );
        assert_eq!(crate::held_money::held(&after, &id, &params.currency_asset), Ok(0));
    }
    #[test]
    fn a_claim_reserves_its_fee_from_the_claimed_total() {
        // 6.3 and 1.10: PENDING_CLAIM's fee is reserved out of the claimed
        // total, the claim's payer; the handler credits the rest to the
        // address's holder, and the unused reservation returns to the same
        // holder after step 5. A claimed total short of reserve is 0x0305.
        let mut s = state();
        let to = [0xd3; 20];
        let params = crate::params::Params {
            rules: chain_tx::rules::Rules {
                min_pending_amount: 1,
                ..(crate::params::Params::with_later_ops()).rules.clone()
            },
            ..crate::params::Params::with_later_ops()
        };
        let crate::money::Credited::Pending(id) =
            crate::money::credit_address(&mut s, &to, 2 * ONE, &P, &BLOCK, &params).unwrap()
        else {
            panic!("a pending credit")
        };
        let h = TxHeader { principal: ZERO32, key_id: chain_tx::hash::address_word(&to), ..wallet_header() };
        let mut a = admitted(
            TxHeader { max_work: 150_000, max_fee: 2 * ONE, ..h },
            Op::PendingClaim(chain_tx::ops::PendingClaim { pending_ids: vec![id] }),
        );
        a.size = 296;
        let fee_rules = fees::FeeRules::v1();
        let block = floor_block(&fee_rules);
        let rules = Rules::with_later_ops([0; 32]);
        let fee = FeeStep::new(&block, false, &rules);
        let e = executed(
            super::run(&s, &env(), &a, &[], 10_300, Some(&fee), |st, cx| handlers::run(st, cx, &a.op)).unwrap(),
        );
        assert_eq!(e.code, codes::OK);
        let (terms, c) = (fee.terms().unwrap(), e.fee.unwrap());
        assert_eq!(terms.payer(), fees::Payer::ClaimedTotal);
        assert_eq!(fee.claim_reservation(), terms.reserve());
        let mut after = s.copy_full();
        after.apply(&e.diff).unwrap();
        let w = chain_tx::hash::address_word(&to);
        assert_eq!(
            crate::money::balance(&after, keys::HolderKind::Address, &w, &chain_tx::ids::asset_fake6529()),
            Ok(2 * ONE - c.charge),
            "rest and refund"
        );
        assert_eq!(total(&after), total(&s), "conservation");
        // A larger base fee: the claimed total does not cover reserve.
        let dear = fees::BlockFees { base_fees: vec![(1, 160_000_000_000_000), (2, 40_000_000_000_000)], ..block };
        a.tx.header.max_fee = 100 * ONE;
        let fee = FeeStep::new(&dear, false, &rules);
        let out = super::run(&s, &env(), &a, &[], 10_300, Some(&fee), |st, cx| handlers::run(st, cx, &a.op)).unwrap();
        assert_eq!(out, TxOutcome::Inadmissible(Reject::new(codes::FEE_UNCOVERED)));
    }

    #[test]
    fn the_payer_is_6_3s() {
        // A claim's claimed total, the signing wallet's address balance at
        // principal zero, else the principal's balance.
        let mut s = funded();
        let w = chain_tx::hash::address_word(&ADDR);
        crate::money::credit(&mut s, keys::HolderKind::Address, &w, &chain_tx::ids::asset_fake6529(), 3 * ONE).unwrap();
        let create = admitted(
            TxHeader { principal: ZERO32, ..wallet_header() },
            Op::IdentityCreate(chain_tx::ops::IdentityCreate {
                legacy_id: [0; 16],
                handle: String::new(),
                profile_doc_cid: vec![],
            }),
        );
        assert_eq!(fees::payer_of(&s, &create, &chain_tx::ids::asset_fake6529()), Ok((fees::Payer::Address, 3 * ONE)));
        // Rule version 1's transfer: an address account's own operation,
        // whose refund returns to its address (1.3), not to a principal it
        // creates, as IDENTITY_CREATE's does.
        let transfer = admitted(
            TxHeader { principal: ZERO32, ..wallet_header() },
            Op::BalanceTransfer(chain_tx::ops::BalanceTransfer {
                asset_id: chain_tx::ids::asset_fake6529(),
                amount: 1,
                recipient_kind: chain_tx::ops::RECIPIENT_ADDRESS,
                recipient: chain_tx::hash::address_word(&[0xd0; 20]),
                memo: ZERO32,
            }),
        );
        assert_eq!(
            fees::payer_of(&s, &transfer, &chain_tx::ids::asset_fake6529()),
            Ok((fees::Payer::AddressAccount, 3 * ONE))
        );
        assert_eq!(fees::Payer::AddressAccount.refund_to(true), chain_econ::fees::RefundTo::Address);
        let own = admitted(header(1_000_000), profile(0));
        assert_eq!(fees::payer_of(&s, &own, &chain_tx::ids::asset_fake6529()), Ok((fees::Payer::Principal, 100 * ONE)));
    }

    #[test]
    fn a_failed_handler_keeps_the_envelope_only() {
        let s = state();
        let e = executed(run(&s, &admitted(header(1_000_000), profile(5))));
        assert_eq!((e.code, e.detail), (codes::STALE_VERSION, chain_tx::codes::detail(1, 0)));
        assert_eq!(e.ru_used, 10_300 + SIG + RPB * (NONCE_BYTES + RECEIVABLE_BYTES));
        let written: Vec<_> = e.diff.keys().cloned().collect();
        let mut expect = vec![keys::nonce(&P, &wallet_header().key_id, 0), keys::receivable(&ADDR)];
        expect.sort();
        assert_eq!(written, expect);
    }

    #[test]
    fn step_9_refusals_write_nothing() {
        let s = state();
        // The wrong nonce.
        let h = TxHeader { nonce: 1, ..header(1_000_000) };
        assert_eq!(run(&s, &admitted(h, profile(0))), TxOutcome::Inadmissible(Reject::header(codes::NONCE, 7)));
        // A wallet that isn't bound: 0x0205 naming the signature list's
        // item 1.
        let unbound = TxOutcome::Inadmissible(Reject::signatures(codes::KEY_NOT_BOUND, 1));
        let h = TxHeader { key_id: chain_tx::hash::address_word(&[0xb1; 20]), ..header(1_000_000) };
        assert_eq!(run(&s, &admitted(h, profile(0))), unbound);
        // Signer before nonce: both wrong gives the signer's code.
        let h = TxHeader { nonce: 9, key_id: chain_tx::hash::address_word(&[0xb1; 20]), ..header(1_000_000) };
        assert_eq!(run(&s, &admitted(h, profile(0))), unbound);
        // maxWork below the work bound.
        let h = header(10_300 + SIG - 1);
        let over = TxOutcome::Inadmissible(Reject::header(codes::WORK_EXHAUSTED, 14));
        assert_eq!(run(&s, &admitted(h, profile(0))), over);
    }

    #[test]
    fn state_bytes_past_max_work_fail_with_0x1009() {
        let s = state();
        // Room for opWork, sigWork and the envelope, not the profile.
        let room = 10_300 + SIG + RPB * (NONCE_BYTES + RECEIVABLE_BYTES);
        let e = executed(run(&s, &admitted(header(room), profile(0))));
        assert_eq!((e.code, e.ru_used), (codes::WORK_EXHAUSTED, room));
        assert!(!e.diff.contains_key(&keys::profile(&P)));
        assert!(e.diff.contains_key(&keys::nonce(&P, &wallet_header().key_id, 0)));
        // One profile's worth more, and it passes.
        let e = executed(run(&s, &admitted(header(room + RPB * PROFILE_BYTES), profile(0))));
        assert_eq!(e.code, codes::OK);
    }

    // Unsigned ordinary PROFILE_REPLACE fixture. No ACT, approval or position.
    // Exercise only the native session budget, reservation and settlement.
    #[test]
    fn session_fee_headroom_covers_reserve_but_consumes_only_the_charge() {
        let prices = fees::FeeRules::v1();
        let block = floor_block(&prices);
        let rules = Rules::with_later_ops([0; 32]);
        let asset = chain_tx::ids::asset_fake6529();
        let terms = fees::TxTerms::new(1049, 1_000_000, 1_767_840_000_000_000_000, 0);
        let oracle = prices.fee(&block.base_fees, terms, fees::Payer::Principal, 100 * ONE, None).unwrap();
        let reserve = oracle.reserve();
        let prior = 23;
        let key = keys::capability(&GRANT);
        let state_with = |remaining: u128| {
            let mut s = funded();
            let budget = typed::GrantBudget {
                kind: chain_tx::ops::budget::FEE,
                asset_id: asset,
                limit: prior + remaining,
                spent: prior,
            };
            typed::put(&mut s, &key, &typed::Capability { budgets: vec![budget], ..live_grant() }).unwrap();
            s
        };
        let attempt = |version| {
            let h = TxHeader {
                max_work: 1_000_000,
                max_fee: 1_767_840_000_000_000_000,
                fee_mode: 3,
                tip_per_ru: 0,
                sponsor_ref: ZERO32,
                ..session_header()
            };
            let mut a = admitted(h, profile(version));
            a.size = 1049;
            a
        };
        let short = state_with(reserve - 1);
        let first = attempt(0);
        let denied = oracle.cover(Some(reserve - 1)).unwrap_err();
        assert_eq!(reserve, 1_767_840_000_000_000_000);
        assert!(oracle.cover(Some(reserve)).is_ok());
        assert_eq!(denied.code, codes::FEE_UNCOVERED);
        assert_eq!(denied.detail, Reject::header(codes::FEE_UNCOVERED, 5).detail);
        let step = FeeStep::new(&block, true, &rules);
        let before = short.entries().unwrap();
        let refusal = super::run(&short, &env(), &first, &[], 10_300, Some(&step), |_, _| {
            panic!("a short grant must not enter the handler")
        })
        .unwrap();
        assert_eq!(refusal, TxOutcome::Inadmissible(Reject { code: denied.code, detail: denied.detail }));
        assert_eq!(short.entries().unwrap(), before);

        for (version, code) in [(0, codes::OK), (5, codes::STALE_VERSION), (0, codes::WORK_EXHAUSTED)] {
            let s = state_with(reserve);
            let a = attempt(version);
            let fee = FeeStep::new(&block, true, &rules);
            let result = super::run(&s, &env(), &a, &[], 10_300, Some(&fee), |st, cx| {
                let available = crate::money::balance(&*st, keys::HolderKind::Principal, &P, &asset)?;
                assert_eq!(available, 100 * ONE - reserve);
                handlers::run(st, cx, &a.op)?;
                if code == codes::WORK_EXHAUSTED {
                    // The profile has already been written to the child.
                    cx.meter.add(1_000_000)?;
                }
                Ok(())
            })
            .unwrap();
            let done = executed(result);
            assert_eq!(done.code, code);
            assert_eq!(done.diff.contains_key(&keys::profile(&P)), code == codes::OK);
            assert!(done.diff.contains_key(&keys::session_key(&P, &KEY)));
            assert_eq!(fees::personal_reserve(&fee, &a.tx.header).unwrap(), reserve);
            let paid = done.fee.unwrap();
            fees::personal_paid(&paid, reserve).unwrap();
            let price = |id| block.base_fees.iter().find(|e| e.0 == id).unwrap().1;
            assert_eq!(paid.charge, 1049 * price(1) + u128::from(done.ru_used) * price(2));
            assert_eq!(paid.refund == 0, code == codes::WORK_EXHAUSTED);
            let mut after = s.copy_full();
            after.apply(&done.diff).unwrap();
            let g = typed::get::<typed::Capability, _>(&after, &key).unwrap();
            assert_eq!(g.budgets[0].spent, prior + paid.charge);
            assert_eq!(fees::fee_budget_left(&after, &GRANT, &asset).unwrap(), paid.refund);
            let balance = |kind, holder: &B32| crate::money::balance(&after, kind, holder, &asset).unwrap();
            assert_eq!(balance(keys::HolderKind::Principal, &P), 100 * ONE - paid.charge);
            assert_eq!(balance(keys::HolderKind::System, &fees::fee_pool()), paid.charge);
            assert_eq!(typed::get::<typed::FeeShares, _>(&after, &keys::fee_shares()).unwrap().unassigned, paid.charge);
            assert_eq!(fees::spent_today(&after, &P, BLOCK.time_ms).unwrap(), paid.charge);
            assert_eq!(total(&after), total(&s));
            let next = FeeStep::new(&block, true, &rules);
            let snapshot = after.entries().unwrap();
            let replay = super::run(&after, &env(), &a, &[], 10_300, Some(&next), |_, _| {
                panic!("a consumed nonce must not enter the handler")
            })
            .unwrap();
            assert!(matches!(replay, TxOutcome::Inadmissible(_)));
            assert!(next.terms().is_none(), "nonce checked before coverage");
            assert_eq!(after.entries().unwrap(), snapshot);
        }
    }

    #[test]
    fn a_session_key_proves_no_address() {
        let s = state();
        let h = TxHeader { max_work: 1_000_000, ..session_header() };
        let e = executed(run(&s, &admitted(h, profile(0))));
        assert_eq!(e.code, codes::OK);
        assert_eq!(e.ru_used, 10_300 + work::ED25519_SIG_WORK + RPB * (NONCE_BYTES + PROFILE_BYTES));
        assert!(!e.diff.keys().any(|k| keys::family_of(k) == Some(keys::family::RECEIVABLE)));
        // Its lane is marked on its record, a write of the same size.
        assert!(e.diff.contains_key(&keys::session_key(&P, &KEY)));
    }

    #[test]
    fn a_secp256k1_session_key_proves_no_address_either() {
        // CHAIN-SPEC 1.10: only a wallet's signature proves its
        // address. A keyType-1 session key signs with its own key, not the
        // wallet's, so its address gets no Receivable record.
        let mut s = state();
        let at = [0x5c; 20];
        let k1 = chain_tx::hash::address_word(&at);
        let g1 = [0x6c; 32];
        let sk = crate::typed::SessionKey { key_type: 1, grant_id: g1, status: 1, ..Default::default() };
        typed::put(&mut s, &keys::session_key(&P, &k1), &sk).unwrap();
        let g = crate::typed::Capability { grantee: k1, ..live_grant() };
        typed::put(&mut s, &keys::capability(&g1), &g).unwrap();
        let h = TxHeader { key_type: 1, key_id: k1, auth_ref: g1, max_work: 1_000_000, ..session_header() };
        let e = executed(run(&s, &admitted(h, profile(0))));
        assert_eq!(e.code, codes::OK);
        assert!(!e.diff.contains_key(&keys::receivable(&at)));
        assert!(!e.diff.keys().any(|k| keys::family_of(k) == Some(keys::family::RECEIVABLE)));
    }

    #[test]
    fn what_this_crate_does_not_run_stops_instead() {
        let s = state();
        // An operation rule version 1 doesn't run.
        let accept = Op::CapabilityAccept(CapabilityAccept { grant_id: [2; 32], expected_version: 1, accept: true });
        let code = accept.code();
        assert_eq!(execute(&s, &env(), &admitted(header(1_000_000), accept)), Err(ExecError::unsupported_op(code)));
        // A co-signer whose address step 8 did not hand on.
        let mut a = admitted(header(1_000_000), profile(0));
        a.tx.signatures.push(SigEntry { role: ROLE_COSIGNER, key_type: 1, sig: vec![], proof: vec![] });
        assert!(matches!(execute(&s, &env(), &a), Err(ExecError::Invariant(_))));
        assert!(matches!(execute_signed(&s, &env(), &a, &[[1; 20], [2; 20]]), Err(ExecError::Invariant(_))));
    }

    #[test]
    fn a_witness_gap_stops_the_block() {
        let s = state();
        let a = admitted(header(1_000_000), profile(0));
        // A witness for the principal alone: the binding is outside it.
        let only: std::collections::BTreeSet<Vec<u8>> = [keys::principal(&P)].into();
        let w = s.witness(&only);
        assert!(matches!(execute(&w, &env(), &a), Err(ExecError::State(e)) if is_gap(&e)));
    }

    fn is_gap(e: &records::AccessError) -> bool {
        matches!(e, records::AccessError::State(se) if se.stops_block())
    }

    #[test]
    fn a_stand_in_handler_through_the_seam() {
        let s = state();
        let a = admitted(header(1_000_000), profile(0));
        let envelope = SIG + RPB * (NONCE_BYTES + RECEIVABLE_BYTES);
        let failing = |_: &mut dyn StateWrite, _: &Cx<'_>| Err(Fail::field(codes::LIMIT, 0));
        let e = executed(execute_with(&s, &env(), &a, 7, failing).unwrap());
        assert_eq!((e.code, e.ru_used), (codes::LIMIT, 7 + envelope));
        let stop = |_: &mut dyn StateWrite, _: &Cx<'_>| Err(Fail::Stop(ExecError::Invariant("x")));
        assert_eq!(execute_with(&s, &env(), &a, 7, stop), Err(ExecError::Invariant("x")));
        // A handler adds its work through the meter as it goes.
        let counts = |_: &mut dyn StateWrite, c: &Cx<'_>| c.meter.add(10_293);
        let e = executed(execute_with(&s, &env(), &a, 7, counts).unwrap());
        assert_eq!((e.code, e.ru_used), (codes::OK, 10_300 + envelope));
    }

    #[test]
    fn the_first_addition_past_max_work_ends_it_0x1009_at_max_work() {
        // CHAIN-SPEC 5.4: whether opWork or a write passes maxWork, and
        // whatever the handler does after it, the transaction fails 0x1009
        // with no detail, its writes undone, and is charged maxWork.
        let s = state();
        let max = 200_000;
        let a = admitted(header(max), profile(0));
        let envelope = SIG + RPB * (NONCE_BYTES + RECEIVABLE_BYTES);
        let room = max - 7 - envelope;
        // A value of n bytes under the key [9; 4].
        let rec = |n: u64| {
            let mut v = vec![0; n as usize];
            v[..2].copy_from_slice(&[9, 9]);
            v
        };
        let add_past = |w: &mut dyn StateWrite, c: &Cx<'_>| {
            w.set(&[9; 4], rec(4)).map_err(|e| Fail::Stop(ExecError::State(e.into())))?;
            c.meter.add(room + 1 - RPB * (4 + 4 + 64))
        };
        let e = executed(execute_with(&s, &env(), &a, 7, add_past).unwrap());
        assert_eq!((e.code, e.detail, e.ru_used), (codes::WORK_EXHAUSTED, 0, max));
        assert!(!e.diff.contains_key(&vec![9; 4]), "its writes undone");
        // At maxWork exactly, it runs.
        let at_max = |_: &mut dyn StateWrite, c: &Cx<'_>| c.meter.add(room);
        let e = executed(execute_with(&s, &env(), &a, 7, at_max).unwrap());
        assert_eq!((e.code, e.ru_used), (codes::OK, max));
        // A write's bytes past maxWork, the handler then failing otherwise
        // or succeeding: 0x1009 either way.
        let big = |w: &mut dyn StateWrite, _: &Cx<'_>| {
            w.set(&[9; 4], rec(room / RPB - 67)).map_err(|e| Fail::Stop(ExecError::State(e.into())))?;
            Err(Fail::field(codes::LIMIT, 0))
        };
        let e = executed(execute_with(&s, &env(), &a, 7, big).unwrap());
        assert_eq!((e.code, e.ru_used), (codes::WORK_EXHAUSTED, max));
        let fits = |w: &mut dyn StateWrite, _: &Cx<'_>| {
            // 4 + 64 bytes of key and overhead: room / 50 - 68 bytes of value
            // fit exactly.
            w.set(&[9; 4], rec(room / RPB - 68)).map_err(|e| Fail::Stop(ExecError::State(e.into())))
        };
        let e = executed(execute_with(&s, &env(), &a, 7, fits).unwrap());
        assert_eq!(e.code, codes::OK);
        assert!(e.ru_used <= max);
    }

    #[test]
    fn the_work_bound_holds_the_envelopes_worst_case() {
        // opWork + sigWork + 8 x 236 <= maxWork.
        // PROFILE_REPLACE by a wallet on fresh state: 10,300 + 3,000 +
        // 1,888 = 15,188.
        let s = state();
        let bound = 10_300 + SIG + RPB * ENVELOPE_STATE_BYTES;
        assert_eq!(bound, 112_100);
        assert_eq!(NONCE_BYTES + RECEIVABLE_BYTES, ENVELOPE_STATE_BYTES);
        // One RU under the bound: inadmissible, 0x1009, nothing written.
        let over = TxOutcome::Inadmissible(Reject::header(codes::WORK_EXHAUSTED, 14));
        assert_eq!(run(&s, &admitted(header(bound - 1), profile(0))), over);
        // At the bound: admitted. A failed handler is charged exactly
        // maxWork, never more.
        let e = executed(run(&s, &admitted(header(bound), profile(9))));
        assert_eq!((e.code, e.ru_used), (codes::STALE_VERSION, bound));
        // A success adds the profile's bytes and fails 0x1009, charged the
        // envelope's work alone.
        let e = executed(run(&s, &admitted(header(bound), profile(0))));
        assert_eq!((e.code, e.ru_used), (codes::WORK_EXHAUSTED, bound));
    }

    #[test]
    fn a_failed_handler_is_charged_what_it_counted() {
        // CHAIN-SPEC 5.4: any failure but running out is charged the opWork
        // added up to it, sigWork and the envelope's state bytes.
        let s = state();
        let a = admitted(header(1_000_000), profile(0));
        let envelope = SIG + RPB * (NONCE_BYTES + RECEIVABLE_BYTES);
        let fails = |_: &mut dyn StateWrite, c: &Cx<'_>| {
            c.meter.add(1_000)?;
            Err(Fail::field(codes::INSUFFICIENT_BALANCE, 0))
        };
        let e = executed(execute_with(&s, &env(), &a, 7, fails).unwrap());
        assert_eq!((e.code, e.ru_used), (codes::INSUFFICIENT_BALANCE, 7 + 1_000 + envelope));
        // A failure that added nothing is charged the base alone.
        let fails = |_: &mut dyn StateWrite, _: &Cx<'_>| Err(Fail::field(codes::INSUFFICIENT_BALANCE, 0));
        let e = executed(execute_with(&s, &env(), &a, 7, fails).unwrap());
        assert_eq!(e.ru_used, 7 + envelope);
    }

    #[test]
    fn a_transfer_that_pends_counts_5000_more() {
        use crate::money;
        use chain_state::keys::HolderKind;
        use chain_tx::hash::address_word;
        use chain_tx::ops::{BalanceTransfer, RECIPIENT_ADDRESS};
        let mut s = state();
        let one = crate::params::Params::with_later_ops().min_pending_amount;
        money::credit(&mut s, HolderKind::Principal, &P, &chain_tx::ids::asset_fake6529(), 5 * one).unwrap();
        let to = |amount| {
            Op::BalanceTransfer(BalanceTransfer {
                asset_id: chain_tx::ids::asset_fake6529(),
                amount,
                recipient_kind: RECIPIENT_ADDRESS,
                recipient: address_word(&[0xd0; 20]),
                memo: [0; 32],
            })
        };
        // It pends: 13,200 + 5,000 of opWork.
        let e = executed(run(&s, &admitted(header(1_000_000), to(one))));
        assert_eq!(e.code, codes::OK);
        assert_eq!(e.ru_used, 13_200 + 5_000 + SIG + RPB * work::new_state_bytes(&s, &e.diff).unwrap());
        // Below the minimum it fails, charged the body's 13,200 and the
        // envelope's bytes.
        let e = executed(run(&s, &admitted(header(1_000_000), to(one - 1))));
        assert_eq!(
            (e.code, e.ru_used),
            (codes::PENDING_TOO_SMALL, 13_200 + SIG + RPB * (NONCE_BYTES + RECEIVABLE_BYTES))
        );
        // The work bound assumes the credit pends.
        let bound = 13_200 + 5_000 + SIG + RPB * ENVELOPE_STATE_BYTES;
        let over = TxOutcome::Inadmissible(Reject::header(codes::WORK_EXHAUSTED, 14));
        assert_eq!(run(&s, &admitted(header(bound - 1), to(one))), over);
    }

    #[test]
    fn identity_create_waits_while_the_binding_step_lags() {
        // CHAIN-SPEC 5.5 and 5.7: 0x020A at step 9, free, while a day is
        // applied whose pass has not run.
        use chain_tx::hash::address_word;
        use chain_tx::ops::IdentityCreate;
        let mut s = State::new();
        typed::put(&mut s, &keys::meta(), &typed::Meta { tdh_cycle_current: 6 }).unwrap();
        let h = TxHeader { principal: [0; 32], key_id: address_word(&[0xd0; 20]), ..header(1_000_000) };
        let create =
            Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: vec![] });
        let a = admitted(h, create);
        let lagging = crate::params::Params { activation_day: 5, ..crate::params::Params::with_later_ops() };
        let out = execute(&s, &Env { params: &lagging, ..env() }, &a).unwrap();
        assert_eq!(out, TxOutcome::Inadmissible(Reject::new(codes::PRINCIPAL_RECONCILING)));
        // Day 6 is the activation day: no lag, and the handler runs (no
        // TdhDay record here, so it stops on that).
        let caught_up = crate::params::Params { activation_day: 6, ..crate::params::Params::with_later_ops() };
        assert!(!matches!(execute(&s, &Env { params: &caught_up, ..env() }, &a), Ok(TxOutcome::Inadmissible(_))));
    }

    #[test]
    fn a_claim_step_9_refuses_writes_nothing() {
        use chain_tx::hash::address_word;
        use chain_tx::ops::PendingClaim;
        let s = state();
        // No such item: inadmissible, before any write.
        let h = TxHeader { principal: [0; 32], key_id: address_word(&[0xd0; 20]), ..header(1_000_000) };
        let claim = Op::PendingClaim(PendingClaim { pending_ids: vec![[9; 32]] });
        let r = run(&s, &admitted(h, claim.clone()));
        assert_eq!(r, TxOutcome::Inadmissible(Reject::field(codes::NOT_PENDING_RECIPIENT, 1, 1)));
        // By principal zero for a bound address: 0x2101 first.
        let h = TxHeader { principal: [0; 32], ..header(1_000_000) };
        assert_eq!(run(&s, &admitted(h, claim)), TxOutcome::Inadmissible(Reject::header(codes::ADDRESS_BOUND, 2)));
    }

    /// P65 1: a wallet grantee signs PTDH_REVOKE and PTDH_END_SET as
    /// itself, principal zero, bound or not. Step 9's 0x2101, a claim's,
    /// is not theirs, so a bound wallet's reaches its handler, as an
    /// unbound one's does.
    #[test]
    fn a_wallet_grantee_acts_as_itself_bound_or_not() {
        use chain_tx::hash::address_word;
        use chain_tx::ptdh_ops::{PtdhEndSet, PtdhRevoke};
        let s = state();
        let h = TxHeader { principal: [0; 32], ..header(1_000_000) };
        let revoke = Op::PtdhRevoke(PtdhRevoke { grant_ids: vec![[9; 32]] });
        let e = executed(run(&s, &admitted(h.clone(), revoke)));
        assert_eq!((e.code, e.detail), (codes::PTDH_GRANT_ABSENT, codes::detail(1, 1)));
        let end = Op::PtdhEndSet(PtdhEndSet { grant_id: [9; 32], end_day: 0 });
        let e = executed(run(&s, &admitted(h, end.clone())));
        assert_eq!((e.code, e.detail), (codes::PTDH_GRANT_ABSENT, codes::detail(1, 0)));
        // An unbound wallet the same way.
        let loose = TxHeader { principal: [0; 32], key_id: address_word(&[0xd0; 20]), ..header(1_000_000) };
        let e = executed(run(&s, &admitted(loose, end)));
        assert_eq!((e.code, e.detail), (codes::PTDH_GRANT_ABSENT, codes::detail(1, 0)));
    }

    /// D192: a profile statement through steps 9 and 10. A wallet's
    /// writes the slot's Statement record, its ruUsed the opWork, the
    /// signature and the new records' bytes (the record: key 66, value 43);
    /// a session key signs one only when its grant lists it (0x0208,
    /// header field 5).
    #[test]
    fn a_statement_by_a_wallet_or_by_a_key_whose_grant_lists_it() {
        use chain_tx::ops::code::{PROFILE_STATEMENT_REMOVE, PROFILE_STATEMENT_SET};
        use chain_tx::statements::{statement_id, ProfileStatementRemove, ProfileStatementSet};
        const STATEMENT_BYTES: u64 = 66 + 43 + 64;
        let set = Op::ProfileStatementSet(ProfileStatementSet {
            slot: 1,
            expected_version: 0,
            statement_type: 1,
            content_hash: [3; 32],
        });
        let k = keys::statement(&P, &statement_id(&P, 1));
        let s = state();
        let e = executed(run(&s, &admitted(header(1_000_000), set.clone())));
        assert_eq!((e.code, e.detail), (codes::OK, 0));
        assert!(e.diff.contains_key(&k));
        // Its opWork at rule set L's read price, 500: 9 reads (the session
        // key's envelope, the paying wallet's Balance, the Statement) and 10,300.
        let op_work = work::base_op_work_in(PROFILE_STATEMENT_SET, &env().params.rules).unwrap();
        assert_eq!(op_work, 9 * 500 + 10_300);
        assert_eq!(e.ru_used, op_work + SIG + RPB * (NONCE_BYTES + RECEIVABLE_BYTES + STATEMENT_BYTES));
        // A session key whose grant lists PROFILE_REPLACE and RATING_SET.
        let h = TxHeader { max_work: 1_000_000, ..session_header() };
        let not_granted = TxOutcome::Inadmissible(Reject::header(codes::OP_NOT_GRANTED, 5));
        assert_eq!(run(&s, &admitted(h.clone(), set.clone())), not_granted);
        // One whose grant lists SET alone: SET runs, REMOVE is refused.
        let mut s = s;
        let g = typed::Capability { ops: vec![PROFILE_STATEMENT_SET], ..live_grant() };
        typed::put(&mut s, &keys::capability(&GRANT), &g).unwrap();
        let e = executed(run(&s, &admitted(h.clone(), set)));
        assert_eq!((e.code, e.detail), (codes::OK, 0));
        assert!(e.diff.contains_key(&k));
        let remove = Op::ProfileStatementRemove(ProfileStatementRemove { slot: 1, expected_version: 1 });
        assert_eq!(run(&s, &admitted(h.clone(), remove.clone())), not_granted);
        let g = typed::Capability { ops: vec![PROFILE_STATEMENT_SET, PROFILE_STATEMENT_REMOVE], ..live_grant() };
        typed::put(&mut s, &keys::capability(&GRANT), &g).unwrap();
        let e = executed(run(&s, &admitted(h, remove)));
        assert_eq!((e.code, e.detail), (codes::NOT_FOUND, codes::detail(1, 0)), "the handler's: an empty slot");
    }
}

// Economic integration fixtures only. No operation selection or ordinary
// transaction dispatch. The supplied work is a comparison vector, never a
// price supplied by a user. The fixture does not sign or advance a nonce.
#[cfg(test)]
mod payg_trial {
    use super::*;
    use crate::fees::champion_payg as payment;
    use crate::handlers::champion_governance::{
        authority::{self, VerifiedApproval},
        decisions,
    };
    use chain_state::State;

    fn denied() -> Fail {
        Fail::field(chain_tx::codes::NOT_AUTHORIZED_FOR_OBJECT, 0)
    }

    pub(crate) fn champion_trial(
        s: &mut State,
        cx: &Cx<'_>,
        env: &Env<'_>,
        approval: VerifiedApproval,
        size: usize,
        work: u64,
    ) -> Result<(u16, fees::Charge), Fail> {
        if cx.fee.is_some() {
            return Err(denied());
        }
        let rules = &cx.params.rules;
        let rates = fees::FeeRules::new(
            rules
                .fee_resources
                .iter()
                .map(|(id, r)| {
                    (
                        *id,
                        chain_econ::fees::FeeResource {
                            kind: r.kind,
                            section_id: r.section_id,
                            target_per_slot: r.target_per_slot,
                            max_per_block: r.max_per_block,
                            min_base_fee: r.min_base_fee,
                            change_denominator: r.change_denominator,
                        },
                    )
                })
                .collect(),
        )
        .map_err(|_| denied())?;
        let block = fees::BlockFees {
            fee_rules: &rates,
            base_fees: fees::base_fees_of(s, &rates)?,
            ru_so_far: 0,
            proposer: ([0; 32], [0; 32]),
        };
        let step = FeeStep::new(&block, false, rules);
        let local = Cx { fee: Some(&step), ..*cx };
        apply(s, &local, env, approval, size, work, true)
    }

    // An authenticated position must already be present on the original
    // step. An unavailable witness never delegates to the synthetic fixture.
    pub(crate) fn champion_position_trial(
        s: &mut State,
        cx: &Cx<'_>,
        env: &Env<'_>,
        work: u64,
    ) -> Result<(u16, fees::Charge), Fail> {
        let step = cx.fee.ok_or_else(denied)?;
        let at = step.champion_position().ok_or_else(denied)?;
        let approval = authority::verified_approval(s, cx)?;
        if !approval.matches(cx) {
            return Err(denied());
        }
        apply(s, cx, env, approval, at.wire_size(), work, false)
    }

    fn apply(
        s: &mut State,
        cx: &Cx<'_>,
        env: &Env<'_>,
        approval: VerifiedApproval,
        size: usize,
        work: u64,
        synthetic: bool,
    ) -> Result<(u16, fees::Charge), Fail> {
        let fee = cx.fee.ok_or_else(denied)?;
        let h = cx.header;
        if work == 0
            || !cx.params.agrees_with(fee.rules)
            || cx.params != env.params
            || cx.block.time_ms != env.block.time_ms
            || cx.block.height != env.block.height
            || cx.block.time_ms < h.not_before
            || cx.block.time_ms >= h.expires_at
        {
            return Err(denied());
        }
        let reserve = payment::cover(s, h, cx.tx_id, size, fee, &approval)?;
        let op = approval.claims().op;
        let checked = if synthetic {
            decisions::verify_network_fee_fixture(s, approval, cx, reserve)?
        } else {
            decisions::verify_network_fee(s, approval, cx, reserve)?
        };
        // Reserve exactly once from the approved Champion principal.
        // The actor and linked address never substitute for this payer.
        let mark = cx.entry_ordinal.mark();
        let outcome = (|| {
            let mut reserved = Overlay::new(&*s);
            payment::reserve(&mut reserved, fee, &checked)?;
            let mut action = Overlay::new(&reserved);
            let result = if synthetic {
                decisions::execute_fixture(&mut action, cx, &checked)
            } else {
                decisions::execute_approved(&mut action, cx, &checked)
            };
            let code = match result {
                Err(Fail::Stop(e)) => return Err(Fail::Stop(e)),
                Err(Fail::Rule(r))
                    if r.code == 0 || chain_tx::codes::is_inadmissible_signed(op, h.key_type, r.code) =>
                {
                    return Err(Fail::Rule(r))
                }
                _ if work > h.max_work || cx.meter.out_of_work() => chain_tx::codes::WORK_EXHAUSTED,
                Err(Fail::Rule(r)) => r.code,
                Ok(()) => chain_tx::codes::OK,
            };
            let ok = code == chain_tx::codes::OK;
            let entries = action.into_diff();
            if ok {
                reserved.absorb(entries);
            }
            let charge = payment::settle(&mut reserved, fee, &checked, work, code)?;
            decisions::record_network_fee(&mut reserved, &checked, env, charge.charge, ok)?;
            let commit = reserved.into_diff();
            s.apply(&commit).map_err(|_| Fail::Stop(ExecError::Invariant("trial state commit")))?;
            Ok((code, charge))
        })();
        if !matches!(outcome, Ok((chain_tx::codes::OK, _))) {
            cx.entry_ordinal.reset(mark);
        }
        outcome
    }
}

#[cfg(test)]
pub(crate) use payg_trial::{champion_position_trial, champion_trial};
