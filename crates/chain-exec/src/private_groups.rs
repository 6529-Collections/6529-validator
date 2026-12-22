//! The key-epoch envelope in execution (P61, "Private groups: rule version
//! 17"): KEY_EPOCH_COMMIT and KEY_EPOCH_PROPOSAL signed by a group's epoch
//! key, key type 4. The header's principal is the group handle g, its nonce
//! the epoch, and the group's payer pays. Steps 1 to 7 are chain-tx's
//! (`envelope::admit`, whose step 5 is `private_groups::check_epoch_header`,
//! and `check_window`); this module runs steps 8 to 10.
//!
//! - **Step 8** (`epoch_key`, then chain-tx's `verify_signature`):
//!   `PrivateGroup[principal]` present, else 0x2510 naming header field 2;
//!   the keyId the group's key's, else 0x0206; the signature under
//!   `commitKey` by key type 2's checks.
//! - **Step 9** (`run_epoch`), in this order, every check before anything
//!   is charged: the group ACTIVE (0x2511, header field 2); its wave OPEN
//!   (0x2501, header field 2); the waves import completed (0x2507); `nonce
//!   == epoch` (0x0301, header field 7); the operation's own checks
//!   (`own_checks`); the payer an ACTIVE principal and `payerWallet` still
//!   bound to it (0x251C), and no champion (0x3153, "No champion");
//!   `capAsset` the currency in force (0x251D); then
//!   `fees::cover_epoch`'s items 8 to 11: `maxFee` covering `worst`
//!   (0x0305, header field 13), the day cap and the end date (0x251B,
//!   0x2521), the source covering `reserve` (0x0305), and when
//!   `payerWallet` pays, its AccountPolicy read whole and its reserve kept
//!   (0x0217, header field 13; a record past `WALLET_POLICY_READ_MAX`
//!   0x1009, header field 14); and item 12, the block budget (0x030B). A
//!   refusal is inadmissible and free.
//! - **Not read or written:** a Nonce, Receivable, FeeSpend, SessionKey or
//!   Capability record, or any AccountPolicy but the paying wallet's,
//!   which item 11 reads (its read's RU joins the opWork). The envelope
//!   writes nothing; the epoch is the nonce and the effects move it.
//! - **Step 10**: `reserve` leaves the payer's source, the effects run
//!   (`handlers::private_groups::epoch_effects`) under 5.4's meter from the
//!   row's fixed part (`private_groups::base`), and the charge, the refund
//!   and the group's `daySpent` follow (`fees::pay_epoch`). An admitted
//!   entry cannot fail: every check ran at admission, and `maxWork` is at
//!   least the bound B, which counts the effects at their worst. A failure
//!   there is a broken invariant, which stops the block.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_state::Overlay;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::Admitted;
use chain_tx::hash::B32;
use chain_tx::header::TxHeader;
use chain_tx::ops::{code, Op};
use chain_tx::private_groups as pg;
use chain_tx::wave_ops::wave;

use crate::consensus::RosterLists;
use crate::error::{ExecError, Fail};
use crate::fees::{self, EpochCover, FeeStep};
use crate::handlers::{self, Cx};
use crate::meter::{Meter, Metered};
use crate::params::Env;
use crate::signer::Signer;
use crate::tx::{Executed, TxOutcome};
use crate::typed::{self, AddressBinding, KeyEpoch, Principal, PrivateGroup, Wave};

/// Step 8's public key for a key-type-4 signer: its group's `commitKey`,
/// which chain-tx's `verify_signature` checks the keyId and the signature
/// against. A group handle with no PrivateGroup record is 0x2510, naming
/// header field 2.
pub fn epoch_key<V: StateView + ?Sized>(view: &V, h: &TxHeader) -> Result<[u8; 32], Fail> {
    let k = keys::private_group(&h.principal);
    if !records::exists(view, &k)? {
        return Err(Fail::Rule(Reject::header(codes::PRIVATE_GROUP_ABSENT, 2)));
    }
    Ok(typed::get::<PrivateGroup, _>(view, &k)?.commit_key)
}

/// The payer is an ACTIVE identity, and `payerWallet` still a wallet of it
/// (its AddressBinding names it): else 0x251C.
fn payer_holds<V: StateView + ?Sized>(view: &V, group: &PrivateGroup) -> Result<Option<Principal>, ExecError> {
    let p = typed::get::<Principal, _>(view, &keys::principal(&group.payer))?;
    if p.kind != Principal::PERSON || p.status != Principal::ACTIVE {
        return Ok(None);
    }
    let b = typed::get::<AddressBinding, _>(view, &keys::address_binding(&group.payer_wallet))?;
    Ok((b.principal_id == group.payer).then_some(p))
}

/// Whether the group's payer pays its entries now, by step 9's own payer
/// checks: the payer an ACTIVE identity with `payerWallet` still its
/// wallet (else 0x251C), and no champion (else 0x3153). API mode's group
/// read says it (`payerActive`).
pub fn payer_can_pay<V: StateView + ?Sized>(view: &V, group: &PrivateGroup) -> Result<bool, ExecError> {
    Ok(payer_holds(view, group)?.is_some_and(|p| !p.is_champion()))
}

/// Step 9's item 5, the operation's own checks, in order:
/// - KEY_EPOCH_COMMIT: `g` the principal, else 0x2513 field 1, and `n` the
///   nonce, else 0x2513 field 2; `refSlot` below the block's slot and
///   within REF_MAX_AGE of it, and not below epoch n's, else 0x2514 field
///   3; after the window's roll, the window not full, else 0x2515;
/// - KEY_EPOCH_PROPOSAL: `g` and `n` as above; `index` epoch n's proposal
///   count, which also refuses a replay, and below 8, else 0x2516 field 3.
///   Its half of the day cap is item 9's.
fn own_checks<V: StateView + ?Sized>(
    view: &V,
    a: &Admitted,
    step: &FeeStep<'_>,
    group: &PrivateGroup,
    now_ms: u64,
) -> Result<(), Fail> {
    let h = &a.tx.header;
    let (g, n) = match &a.op {
        Op::KeyEpochCommit(o) => (o.g, o.n),
        Op::KeyEpochProposal(o) => (o.g, o.n),
        _ => return Err(Fail::Stop(ExecError::Invariant("a key-epoch envelope for another operation"))),
    };
    if g != h.principal {
        return Err(Fail::field(codes::EPOCH_MISMATCH, 1));
    }
    if u64::from(n) != h.nonce {
        return Err(Fail::field(codes::EPOCH_MISMATCH, 2));
    }
    match &a.op {
        Op::KeyEpochCommit(o) => {
            let window =
                step.ref_slots().ok_or(Fail::Stop(ExecError::Invariant("a key-epoch commit with no block slot")))?;
            handlers::private_groups::ref_checks(view, &window, &g, n, o.ref_slot)?;
            if pg::window_full(group.window_start_ms, group.commits_in_window, now_ms) {
                return Err(Fail::Rule(Reject::new(codes::COMMIT_WINDOW_FULL)));
            }
        }
        Op::KeyEpochProposal(o) => {
            let k = keys::key_epoch(&g, n);
            let ke = typed::get_present::<KeyEpoch, _>(view, &k, "a group's current KeyEpoch record")?;
            if o.index != ke.proposals || o.index >= pg::MAX_PROPOSALS_PER_EPOCH {
                return Err(Fail::field(codes::PROPOSAL_INDEX, 3));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Step 9 of the key-epoch envelope, in its order (the module's doc): the
/// fee's terms and source.
fn step9<V: StateView + ?Sized>(view: &V, env: &Env<'_>, a: &Admitted, step: &FeeStep<'_>) -> Result<EpochCover, Fail> {
    let h = &a.tx.header;
    let now = env.block.time_ms;
    let k = keys::private_group(&h.principal);
    if !records::exists(view, &k)? {
        return Err(Fail::Rule(Reject::header(codes::PRIVATE_GROUP_ABSENT, 2)));
    }
    let group: PrivateGroup = typed::get(view, &k)?;
    // 1, 2, 3.
    if group.status != pg::ACTIVE {
        return Err(Fail::Rule(Reject::header(codes::PRIVATE_GROUP_RESTARTED, 2)));
    }
    let w = typed::get_present::<Wave, _>(view, &keys::wave(&group.wave_id), "a group's wave")?;
    if w.status != wave::OPEN {
        return Err(Fail::Rule(Reject::header(codes::WAVE_CLOSED, 2)));
    }
    if !crate::waves::import_completed(view)? {
        return Err(Fail::Rule(Reject::new(codes::WAVES_IMPORT_RUNNING)));
    }
    // 4.
    if h.nonce != u64::from(group.epoch) {
        return Err(Fail::Rule(Reject::header(codes::NONCE, 7)));
    }
    // 5.
    own_checks(view, a, step, &group, now)?;
    // 6, 7.
    let Some(payer) = payer_holds(view, &group)? else {
        return Err(Fail::Rule(Reject::new(codes::GROUP_PAYER_INACTIVE)));
    };
    // 6 too, "No champion": a payer made a champion since it began to
    // pay pays for no entry, until a manager takes over or restarts the
    // group. The CHAMPION flag of the Principal read just above.
    if payer.is_champion() {
        return Err(Fail::Rule(Reject::new(codes::CHAMPION_WALLET)));
    }
    if group.cap_asset != env.params.currency_asset {
        return Err(Fail::Rule(Reject::new(codes::GROUP_CAP_ASSET)));
    }
    // 8, 9, 10, 11: coverage, the day cap and end date, the source, and
    // the paying wallet's reserve.
    let cover = fees::cover_epoch(view, a, step, &group, now)?;
    // 12.
    fees::block_budget(step, h.max_work)?;
    Ok(cover)
}

/// Steps 9 and 10 of a key-epoch transaction at its position, `view` the
/// state there (`tx::execute_charged`'s path for key type 4). It needs
/// section 6's fee step, with the block's slot (`FeeStep::at_slot`): the
/// group's payer pays, under its day cap, and the reference slot is read
/// against the block's. `rosters` is the block's roster lists, as every
/// handler's `Cx` carries them; the key-epoch effects read none.
pub fn run_epoch<V: StateView + ?Sized>(
    view: &V,
    env: &Env<'_>,
    rosters: &dyn RosterLists,
    a: &Admitted,
    fee: Option<&FeeStep<'_>>,
) -> Result<TxOutcome, ExecError> {
    let Some(step) = fee else {
        return Err(ExecError::Unsupported { what: "a key-epoch transaction with no fee step", code: a.op.code() });
    };
    let h = &a.tx.header;
    let g: B32 = h.principal;
    let row = pg::epoch_row(a.op.code()).ok_or(ExecError::unsupported_op(a.op.code()))?;
    let cover = match step9(view, env, a, step) {
        Ok(cover) => cover,
        Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
        Err(Fail::Stop(e)) => return Err(e),
    };
    let params = env.params;
    // 6.3: `reserve` leaves the source, outside the meter.
    let mut tx = Overlay::new(view);
    fees::take_reserve_epoch(&mut tx, &cover, &params.currency_asset)?;
    // Step 10 under 5.4's meter: the envelope writes nothing; the row's
    // fixed part, then each clean-up read as the effects make it, and their
    // new state measured against the state before the transaction.
    // sigWork: the epoch key's one Ed25519 signature.
    let meter = Meter::new(h.max_work, chain_tx::work::ED25519_SIG_WORK, u64::from(params.state_ru_per_byte));
    let signer = Signer::EpochKey { group: g };
    let cx = Cx {
        header: h,
        tx_id: &a.tx_id,
        signer: &signer,
        block: &env.block,
        params,
        tdh: env.tdh,
        rosters,
        meter: &meter,
        fee: Some(step),
        entry_ordinal: env.entry_ordinal,
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let mut inner = Overlay::new(&tx);
    // The row's fixed part, then step 9's read of the paying wallet's policy
    // (`EpochCover::policy_read`), which the opWork carries.
    let ran = meter
        .envelope(0)
        .and_then(|()| meter.add(pg::base(row, params.prices())))
        .and_then(|()| meter.add(cover.policy_read))
        .and_then(|()| {
            handlers::private_groups::epoch_effects(&mut Metered::new(&mut inner, view, &meter), &cx, &a.op)
        });
    match ran {
        Ok(()) if !meter.out_of_work() => {}
        Ok(()) | Err(Fail::Rule(_)) => {
            return Err(ExecError::Invariant("a key-epoch transaction failed after its admission"))
        }
        Err(Fail::Stop(e)) => return Err(e),
    }
    let ru_used = meter.ru_used();
    if ru_used > h.max_work {
        return Err(ExecError::Invariant("a metered key-epoch transaction past maxWork"));
    }
    let writes = inner.into_diff();
    tx.absorb(writes);
    let charge = fees::pay_epoch(&mut tx, &g, step, &cover, ru_used)?;
    Ok(TxOutcome::Executed(Executed {
        code: codes::OK,
        detail: 0,
        ru_used,
        op_work: meter.op_work(),
        envelope_bytes: 0,
        handler_bytes: meter.handler_bytes(),
        diff: tx.into_diff(),
        fee: Some(charge),
    }))
}

/// 1.29's "Safety transactions are never starved" for private groups'
/// stop (`private_groups::group_stop_free`): whether `op`, signed for p, is
/// a PRIVATE_GROUP_PAYER_SET at cap 0 whose group is present and ACTIVE,
/// its wave present and OPEN, p its payer and its cap now non-zero. Step 9
/// reads the group and its wave for it, the two reads PAYER_SET's opWork
/// prices; any other operation reads nothing.
pub fn safety_stop<V: StateView + ?Sized>(view: &V, p: &B32, op: &Op) -> Result<bool, ExecError> {
    let Op::PrivateGroupPayerSet(o) = op else { return Ok(false) };
    if o.day_cap != 0 {
        return Ok(false);
    }
    let Some(group) = group_of(view, &o.g)? else { return Ok(false) };
    let wk = keys::wave(&group.wave_id);
    let wave_open = records::exists(view, &wk)? && typed::get::<Wave, _>(view, &wk)?.status == wave::OPEN;
    Ok(pg::group_stop_free(
        code::PRIVATE_GROUP_PAYER_SET,
        o.day_cap,
        group.status == pg::ACTIVE,
        wave_open,
        group.payer == *p,
        group.day_cap,
    ))
}

/// 6.5's joiner form: a node keeps a joiner's commit only while its
/// checks 1 to 8 pass against its view. So where the mempool judges an
/// entry (6.5's entry rule, not a block), a wallet's KEY_EPOCH_COMMIT whose
/// handler refuses it is refused with the handler's code and detail, and a
/// stale one leaves when the held entries are judged again. `None` for any
/// other transaction or outcome: a block includes a joiner's commit that
/// fails, at p's cost.
pub fn joiner_refused(a: &Admitted, e: &Executed) -> Option<Reject> {
    (matches!(a.op, Op::KeyEpochCommit(_)) && !a.tx.header.is_epoch_key() && e.code != codes::OK)
        .then_some(Reject { code: e.code, detail: e.detail })
}

/// Group g's record, `None` for a handle with no record: what the
/// mempool's key-epoch slots read (P61 "Private groups" and 6.5).
pub fn group_of<V: StateView + ?Sized>(view: &V, g: &B32) -> Result<Option<PrivateGroup>, ExecError> {
    let k = keys::private_group(g);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get(view, &k)?))
}

/// The mempool's "admissible but for the nonce" for a key-epoch proposal
/// (6.5): a proposal waits for its lower indices as a nonce does, so the
/// mempool judges proposal i of the group's current epoch on a scratch
/// state whose KeyEpoch record counts i proposals. Nothing for a commit,
/// for another epoch, or for an index at or below the count or at 8 or
/// above, which admission then judges as they are. Never in a block.
pub fn index_free(s: &mut dyn StateWrite, a: &Admitted) -> Result<(), ExecError> {
    let Op::KeyEpochProposal(o) = &a.op else { return Ok(()) };
    let g = &a.tx.header.principal;
    let Some(group) = group_of(&*s, g)? else { return Ok(()) };
    let k = keys::key_epoch(g, o.n);
    if o.n != group.epoch || !records::exists(&*s, &k)? {
        return Ok(());
    }
    let ke = typed::get::<KeyEpoch, _>(&*s, &k)?;
    if o.index > ke.proposals && o.index < pg::MAX_PROPOSALS_PER_EPOCH {
        typed::put(s, &k, &KeyEpoch { proposals: o.index, ..ke })?;
    }
    Ok(())
}

/// Group g's epoch and its proposal count, `None` for a handle with no
/// group: the mempool's key-epoch slots' nexts (6.5).
pub fn epoch_and_proposals<V: StateView + ?Sized>(view: &V, g: &B32) -> Result<Option<(u32, u16)>, ExecError> {
    let Some(group) = group_of(view, g)? else { return Ok(None) };
    let ke = typed::get::<KeyEpoch, _>(view, &keys::key_epoch(g, group.epoch))?;
    Ok(Some((group.epoch, ke.proposals)))
}

#[cfg(test)]
mod tests {
    //! Admission for every transaction runs through key type 4's branch:
    //! key types 1 and 2 behave under a rule set with private groups as
    //! under the one before it, and key type 4 is refused by a rule set
    //! without them. The key-epoch envelope's own cases are the vectors'
    //! (`handlers::private_groups_vectors`).

    use super::*;
    use crate::handlers::testkit::{live_grant, principal, GRANT, NO_ORDINAL, NO_TDH, P};
    use crate::params::{Block, Params};
    use crate::tx;
    use crate::typed::{put, AddressBinding, BoundAt, Capability, IdentityImport, SessionKey, WavesImport};
    use chain_state::State;
    use chain_tx::envelope::SignedTx;
    use chain_tx::header::SigEntry;
    use chain_tx::ids::{self, kind};
    use chain_tx::ops::ProfileReplace;
    use chain_tx::rules::Rules;
    use chain_tx::sig::Native;
    use chain_tx::testing::{Passkey, SessionKey as Ed25519Key, Wallet};

    const NET: B32 = [0x65; 32];
    const NOW: u64 = 1_800_000_000_000;

    fn with() -> Rules {
        pg::preview(NET)
    }

    /// Rule version 15's rule set: the one before private groups.
    fn without() -> Rules {
        chain_tx::mls_devices::opened(chain_tx::rules::Rules::ptdh_preview(NET))
    }

    fn wallet() -> Wallet {
        Wallet::from_seed(b"rv17 regression wallet")
    }

    fn key() -> Ed25519Key {
        Ed25519Key::from_seed(b"rv17 regression key")
    }

    /// P with the test wallet bound, and an Ed25519 session key under a
    /// grant that lists PROFILE_REPLACE.
    fn state() -> State {
        let mut s = State::new();
        let (w, k) = (wallet(), key());
        put(&mut s, &keys::principal(&P), &principal()).unwrap();
        let binding = AddressBinding { principal_id: P, via: 1, ..AddressBinding::default() };
        put(&mut s, &keys::address_binding(&w.address()), &binding).unwrap();
        put(&mut s, &keys::bound_at(&P, 0), &BoundAt { address: w.address() }).unwrap();
        let sk = SessionKey {
            key_type: 2,
            public_key: k.public_key().to_vec(),
            grant_id: GRANT,
            status: SessionKey::ACTIVE,
            ..SessionKey::default()
        };
        put(&mut s, &keys::session_key(&P, &k.key_id()), &sk).unwrap();
        let grant = Capability { grantee: k.key_id(), expires_at: NOW + 1_000_000, ..live_grant() };
        put(&mut s, &keys::capability(&GRANT), &grant).unwrap();
        // The identity import has completed (1.14's gate).
        let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
        put(&mut s, &keys::identity_import(), &done).unwrap();
        s
    }

    fn header(rules: &Rules, key_type: u8, key_id: B32, auth_ref: B32) -> TxHeader {
        TxHeader {
            rule_version: rules.version,
            principal: P,
            key_type,
            key_id,
            auth_ref,
            not_before: NOW - 1_000,
            expires_at: NOW + 1_000,
            fee_mode: 3,
            max_work: 1_000_000,
            ..TxHeader::default()
        }
    }

    fn signed(h: TxHeader, op: &Op, sign: impl Fn(&B32) -> SigEntry) -> Vec<u8> {
        let mut tx = SignedTx {
            network_id: NET,
            header: h,
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures = vec![sign(&id)];
        tx.encode().unwrap()
    }

    const BLOCK: Block = Block { height: 9, time_ms: NOW };

    /// Steps 1 to 10 with no fee step: the admitted transaction's outcome,
    /// or step 8's refusal.
    fn outcome(s: &State, raw: &[u8], rules: &Rules) -> Result<TxOutcome, Fail> {
        let (a, signers) = tx::admit_signed_at(s, raw, rules, &BLOCK, &Native)?;
        let params = Params::new(rules.clone());
        let env = Env { block: BLOCK, params: &params, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
        Ok(tx::execute_signed(s, &env, &a, &signers.cosigners)?)
    }

    #[test]
    fn key_types_1_and_2_behave_as_before() {
        let s = state();
        let (w, k) = (wallet(), key());
        let cid = [&[0x01, 0x55, 0x12, 0x20][..], &[7; 32]].concat();
        let profile = |v| Op::ProfileReplace(ProfileReplace { expected_version: v, doc_cid: cid.clone() });
        for rules_of in [with, without] {
            assert_eq!(rules_of().version, with().version, "the same rule version: only the definition moved");
        }
        for op in [profile(0), profile(3)] {
            let by_wallet = |r: &Rules| signed(header(r, 1, w.key_id(), [0; 32]), &op, |id| w.entry(id));
            let by_key = |r: &Rules| signed(header(r, 2, k.key_id(), GRANT), &op, |id| k.entry(id));
            for make in [&by_wallet as &dyn Fn(&Rules) -> Vec<u8>, &by_key] {
                let (before, after) =
                    (outcome(&s, &make(&without()), &without()), outcome(&s, &make(&with()), &with()));
                assert_eq!(after, before);
                assert!(matches!(after, Ok(TxOutcome::Executed(_))), "{after:?}");
            }
        }
        // A session key signs no operation of the section (0x020D), and a
        // secp256k1 session key's KEY_EPOCH_COMMIT is refused the same.
        let create = Op::PrivateGroupCreate(pg::PrivateGroupCreate {
            wave_id: [1; 32],
            class: pg::RULE,
            disclosure: pg::SEALED,
            commit_key: k.public_key(),
            inbox_key: [2; 32],
            relay: [3; 32],
            day_cap: 1,
            pay_until_ms: NOW + 1,
        });
        let r = with();
        let raw = signed(header(&r, 2, k.key_id(), GRANT), &create, |id| k.entry(id));
        assert_eq!(outcome(&s, &raw, &r), Err(Fail::Rule(Reject::header(codes::WALLET_ONLY_OP, 3))));
    }

    #[test]
    fn key_type_4_needs_private_groups_and_its_group() {
        let s = state();
        let k = key();
        let commit = Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
            g: P,
            n: 0,
            ref_slot: 1,
            entry_hash: [2; 32],
            epoch_commitment: [3; 32],
            next_key: k.public_key(),
            next_inbox: [4; 32],
            next_relay: [5; 32],
        }));
        let epoch_header = |r: &Rules| TxHeader {
            key_type: pg::KEY_TYPE_EPOCH,
            key_id: pg::epoch_key_id(&k.public_key()),
            auth_ref: [0; 32],
            max_work: pg::max_work_range(code_of(&commit), &with()).unwrap().0,
            ..header(r, 4, [0; 32], [0; 32])
        };
        let entry =
            |id: &B32| SigEntry { role: 0, key_type: pg::KEY_TYPE_EPOCH, sig: k.sign(id).to_vec(), proof: vec![] };
        // The rule set before private groups runs no KEY_EPOCH_COMMIT: step
        // 1 refuses it, 0x0107. Key type 4 on an operation it runs is
        // refused at step 5 as any key type it does not hold, 0x0204, and
        // so it is with private groups, which hold key type 4 to the
        // section's two operations.
        let raw = signed(epoch_header(&without()), &commit, entry);
        assert_eq!(outcome(&s, &raw, &without()), Err(Fail::Rule(Reject::new(codes::UNKNOWN_VERSION))));
        let cid = [&[0x01, 0x55, 0x12, 0x20][..], &[7; 32]].concat();
        let profile = Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: cid });
        for r in [without(), with()] {
            let raw = signed(epoch_header(&r), &profile, entry);
            assert_eq!(outcome(&s, &raw, &r), Err(Fail::Rule(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3))));
        }
        // Under private groups it passes step 5 and needs its group at step
        // 8: P names no PrivateGroup record (0x2510, header field 2).
        let raw = signed(epoch_header(&with()), &commit, entry);
        assert_eq!(outcome(&s, &raw, &with()), Err(Fail::Rule(Reject::header(codes::PRIVATE_GROUP_ABSENT, 2))));
        // Its step 9 and charge need section 6's fee step.
        let a = crate::handlers::testkit::admitted(&epoch_header(&with()), &commit);
        let params = Params::new(with());
        let env = Env { block: BLOCK, params: &params, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
        assert!(matches!(tx::execute(&s, &env, &a), Err(ExecError::Unsupported { .. })));
    }

    /// With its group present, key type 4 passes step 8, and admission
    /// hands on no co-signer, no fee allowance and an empty list
    /// (`tx::admit_listed`): the one entry is of keyType 4, so step 8's
    /// first pass (rule version 18, `approvals::step8`) lists no address,
    /// as for any list without a keyType-3 entry. That entry is priced as
    /// the Ed25519 key it is (`work::sig_work`).
    #[test]
    fn a_key_epoch_entry_lists_no_address_and_is_priced_as_ed25519() {
        let r = with();
        let k = key();
        let mut s = State::new();
        let group = PrivateGroup { commit_key: k.public_key(), ..PrivateGroup::default() };
        put(&mut s, &keys::private_group(&P), &group).unwrap();
        let commit = Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
            g: P,
            n: 0,
            ref_slot: 1,
            entry_hash: [2; 32],
            epoch_commitment: [3; 32],
            next_key: k.public_key(),
            next_inbox: [4; 32],
            next_relay: [5; 32],
        }));
        let h = TxHeader {
            key_type: pg::KEY_TYPE_EPOCH,
            key_id: pg::epoch_key_id(&k.public_key()),
            max_work: pg::max_work_range(code_of(&commit), &r).unwrap().0,
            ..header(&r, 4, [0; 32], [0; 32])
        };
        let entry =
            |id: &B32| SigEntry { role: 0, key_type: pg::KEY_TYPE_EPOCH, sig: k.sign(id).to_vec(), proof: vec![] };
        let raw = signed(h, &commit, entry);
        let (a, signers, listed) = tx::admit_listed(&s, &raw, &r, &BLOCK, &Native).unwrap();
        assert!(a.tx.header.is_epoch_key());
        assert_eq!((signers.cosigners.len(), signers.fee_allowance), (0, false));
        assert_eq!(listed, Vec::new(), "no address listed");
        let first = crate::approvals::step8(&s, &r, &a, chain_tx::envelope::WalletPolicy::Absent, NOW, &Native);
        assert_eq!(first.unwrap(), listed, "step 8's first pass over the same list");
        assert_eq!(chain_tx::work::signatures_work(&a.tx.signatures), Some(chain_tx::work::ED25519_SIG_WORK));
    }

    /// 6.5's entry rule for a proposal (`index_free`, the mempool's judging
    /// with `nonce_free`): proposal i of the group's current epoch is judged
    /// as if the lower indices had landed, the KeyEpoch record's count
    /// raised to i on the scratch state. A commit, another epoch, an index
    /// at or below the count, one at 8 or above and a handle with no group
    /// change nothing; admission judges them as they are.
    #[test]
    fn a_proposal_waits_for_the_lower_indices_as_a_nonce_does() {
        let g: B32 = [0x47; 32];
        let n = 3;
        let mut s = State::new();
        put(&mut s, &keys::private_group(&g), &PrivateGroup { epoch: n, ..PrivateGroup::default() }).unwrap();
        put(&mut s, &keys::key_epoch(&g, n), &KeyEpoch { proposals: 1, ..KeyEpoch::default() }).unwrap();
        let h = TxHeader { principal: g, key_type: pg::KEY_TYPE_EPOCH, nonce: u64::from(n), ..TxHeader::default() };
        let proposal = |n, index| Op::KeyEpochProposal(pg::KeyEpochProposal { g, n, index, entry_hash: [2; 32] });
        let after = |op: &Op, s: &State| {
            let mut o = Overlay::new(s);
            index_free(&mut o, &crate::handlers::testkit::admitted(&h, op)).unwrap();
            typed::get::<KeyEpoch, _>(&o, &keys::key_epoch(&g, n)).unwrap().proposals
        };
        assert_eq!(after(&proposal(n, 3), &s), 3, "above a gap: the lower indices counted as landed");
        assert_eq!(after(&proposal(n, 7), &s), 7);
        for (op, why) in [
            (proposal(n, 1), "the next index"),
            (proposal(n, 0), "an index already taken"),
            (proposal(n, 8), "past MAX_PROPOSALS_PER_EPOCH"),
            (proposal(n + 1, 5), "another epoch"),
        ] {
            assert_eq!(after(&op, &s), 1, "{why}");
        }
        let commit = Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
            g,
            n,
            ref_slot: 1,
            entry_hash: [2; 32],
            epoch_commitment: [3; 32],
            next_key: [4; 32],
            next_inbox: [5; 32],
            next_relay: [6; 32],
        }));
        assert_eq!(after(&commit, &s), 1, "a commit");
        let mut o = Overlay::new(&s);
        let other = TxHeader { principal: [0x48; 32], ..h };
        let stray = Op::KeyEpochProposal(pg::KeyEpochProposal { g: [0x48; 32], n, index: 3, entry_hash: [2; 32] });
        index_free(&mut o, &crate::handlers::testkit::admitted(&other, &stray)).unwrap();
        assert!(o.into_diff().is_empty(), "a handle with no group");
    }

    /// 6.5's joiner form (`joiner_refused`): where the mempool judges an
    /// entry, a wallet's KEY_EPOCH_COMMIT its handler refuses is refused
    /// with that code and detail; one that runs, an epoch key's commit and
    /// any other operation are kept as admission and the handler leave
    /// them.
    #[test]
    fn the_mempool_keeps_a_joiners_commit_only_while_its_handler_passes() {
        let commit = Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
            g: [0x47; 32],
            n: 3,
            ref_slot: 1,
            entry_hash: [2; 32],
            epoch_commitment: [3; 32],
            next_key: [4; 32],
            next_inbox: [5; 32],
            next_relay: [6; 32],
        }));
        let ran = |code, detail| Executed {
            code,
            detail,
            ru_used: 0,
            op_work: 0,
            envelope_bytes: 0,
            handler_bytes: 0,
            diff: chain_state::state::Diff::new(),
            fee: None,
        };
        let wallet = TxHeader { principal: P, key_type: 1, ..TxHeader::default() };
        let epoch_key = TxHeader { principal: [0x47; 32], key_type: pg::KEY_TYPE_EPOCH, ..TxHeader::default() };
        let joiner = crate::handlers::testkit::admitted(&wallet, &commit);
        let failed = ran(codes::EPOCH_MISMATCH, 0x0001_0000);
        assert_eq!(joiner_refused(&joiner, &failed), Some(Reject { code: codes::EPOCH_MISMATCH, detail: 0x0001_0000 }));
        assert_eq!(joiner_refused(&joiner, &ran(codes::OK, 0)), None);
        let by_key = crate::handlers::testkit::admitted(&epoch_key, &commit);
        assert_eq!(joiner_refused(&by_key, &failed), None);
        let cid = [&[0x01, 0x55, 0x12, 0x20][..], &[7; 32]].concat();
        let profile = Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: cid });
        let other = crate::handlers::testkit::admitted(&wallet, &profile);
        assert_eq!(joiner_refused(&other, &ran(codes::STALE_VERSION, 0)), None);
    }

    fn code_of(op: &Op) -> u16 {
        op.code()
    }

    /// Private groups' rule set without rule version 9's passkey
    /// wallets: key types 1, 2 and 4 alone.
    fn no_passkeys() -> Rules {
        let mut r = chain_tx::mls_devices::opened(chain_tx::rules::Rules::ptdh_preview(NET));
        let mut d = chain_tx::versions::Definition::of(&r);
        pg::open(&mut d);
        r.define(&d);
        r
    }

    const WAVE: B32 = [0x77; 32];

    /// P with passkey `pk`'s wallet bound, the identity and waves imports
    /// done, and an open wave P controls.
    fn passkey_state(pk: &Passkey) -> State {
        let mut s = State::new();
        put(&mut s, &keys::principal(&P), &principal()).unwrap();
        let binding = AddressBinding { principal_id: P, via: 1, ..AddressBinding::default() };
        put(&mut s, &keys::address_binding(&pk.address()), &binding).unwrap();
        put(&mut s, &keys::bound_at(&P, 0), &BoundAt { address: pk.address() }).unwrap();
        let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
        put(&mut s, &keys::identity_import(), &done).unwrap();
        let waves = WavesImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
        put(&mut s, &keys::waves_import(), &waves).unwrap();
        put(&mut s, &keys::wave(&WAVE), &Wave { controller: P, status: wave::OPEN, ..Wave::default() }).unwrap();
        s
    }

    /// Steps 1 to 8 for `op` signed by passkey `pk` at block time `t`, at
    /// the next nonce of its namespace, and the signer step 9 resolves.
    fn admit_by_passkey(s: &State, r: &Rules, pk: &Passkey, op: &Op, t: u64) -> (Admitted, Signer) {
        let nonce = crate::nonce::expected(s, &P, &pk.key_id(), 0).unwrap();
        let h = TxHeader {
            nonce,
            not_before: t - 1_000,
            expires_at: t + 1_000,
            max_work: r.max_tx_work,
            ..header(r, 6, pk.key_id(), [0; 32])
        };
        let raw = signed(h, op, |id| pk.entry(id));
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = tx::admit_signed_at(s, &raw, r, &block, &Native).unwrap();
        assert!(signers.cosigners.is_empty());
        let signer = crate::signer::resolve_signed_in(s, r, &a, t, &[]).unwrap();
        (a, signer)
    }

    /// `admit_by_passkey`, then steps 9 and 10, the writes applied to `s`
    /// as a block applies them: the txId, and the outcome's code and detail.
    fn send_by_passkey(s: &mut State, r: &Rules, pk: &Passkey, op: &Op, t: u64) -> (B32, u16, u32) {
        let (a, _) = admit_by_passkey(s, r, pk, op, t);
        let params = Params::new(r.clone());
        let env =
            Env { block: Block { height: 9, time_ms: t }, params: &params, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
        match tx::execute_signed(&*s, &env, &a, &[]).unwrap() {
            TxOutcome::Executed(e) => {
                s.apply(&e.diff).unwrap();
                (a.tx_id, e.code, e.detail)
            }
            other => panic!("0x{:04X}: {other:?}", a.op.code()),
        }
    }

    /// `send_by_passkey`, which must pass: the txId.
    fn run_by_passkey(s: &mut State, r: &Rules, pk: &Passkey, op: &Op, t: u64) -> B32 {
        let (id, code, detail) = send_by_passkey(s, r, pk, op, t);
        assert_eq!((code, detail), (codes::OK, 0), "0x{:04X}", op.code());
        id
    }

    fn group_at(s: &State, g: &B32) -> PrivateGroup {
        typed::get_present::<PrivateGroup, _>(s, &keys::private_group(g), "the group").unwrap()
    }

    /// A passkey wallet (key type 6, rule version 9) signs the section's
    /// wallet operations under a rule set that lists it: CREATE, PAYER_SET
    /// and RESTART run, and REPAIR and KEY_EPOCH_COMMIT's joiner form pass
    /// steps 5 and 8. Its signer is the wallet at the key address step 8
    /// proves (`sig::wallet_signer`), and the group's `payerWallet` is that
    /// address, the one its AddressBinding names. Without passkey wallets
    /// key type 6 is refused at step 5 (0x0204).
    #[test]
    fn a_passkey_wallet_signs_the_wallet_operations_and_pays() {
        let r = with();
        let pk = Passkey::new(b"rv17 passkey wallet", "6529.io");
        let k = key();
        let mut s = passkey_state(&pk);
        let me = Signer::Wallet { address: pk.address() };
        let create = Op::PrivateGroupCreate(pg::PrivateGroupCreate {
            wave_id: WAVE,
            class: pg::RULE,
            disclosure: pg::SEALED,
            commit_key: k.public_key(),
            inbox_key: [2; 32],
            relay: [3; 32],
            day_cap: 1_000,
            pay_until_ms: NOW + 86_400_000,
        });
        // Without passkey wallets: step 5, 0x0204.
        let plain = no_passkeys();
        let h = header(&plain, 6, pk.key_id(), [0; 32]);
        let raw = signed(h, &create, |id| pk.entry(id));
        assert_eq!(outcome(&s, &raw, &plain), Err(Fail::Rule(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3))));
        // CREATE: the passkey's wallet pays.
        let (_, signer) = admit_by_passkey(&s, &r, &pk, &create, NOW);
        assert_eq!(signer, me);
        let id = run_by_passkey(&mut s, &r, &pk, &create, NOW);
        let e = pk.entry(&id);
        assert_eq!(chain_tx::sig::wallet_signer(&Native, &id, 6, &e.sig, &e.proof), Ok(pk.address()));
        let g = ids::object_id(&id, 0, kind::PRIVATE_GROUP);
        let group = group_at(&s, &g);
        assert_eq!((group.payer, group.payer_wallet), (P, pk.address()));
        let bound = typed::get::<AddressBinding, _>(&s, &keys::address_binding(&group.payer_wallet)).unwrap();
        assert_eq!(bound.principal_id, P);
        assert!(payer_holds(&s, &group).unwrap().is_some_and(|p| !p.is_champion()));
        assert!(payer_can_pay(&s, &group).unwrap());
        // PAYER_SET: the payer's own cap, recorded with its wallet.
        let payer_set =
            Op::PrivateGroupPayerSet(pg::PrivateGroupPayerSet { g, day_cap: 5_000, pay_until_ms: NOW + 86_400_000 });
        assert_eq!(admit_by_passkey(&s, &r, &pk, &payer_set, NOW).1, me);
        run_by_passkey(&mut s, &r, &pk, &payer_set, NOW);
        let group = group_at(&s, &g);
        assert_eq!((group.day_cap, group.payer_wallet), (5_000, pk.address()));
        // RESTART, past T_EXCL: the successor's payer wallet is the passkey's.
        let later = NOW + pg::T_EXCL;
        let restart = Op::PrivateGroupRestart(pg::PrivateGroupRestart {
            g,
            expected_epoch: 0,
            expected_policy_version: 0,
            class: pg::RULE,
            disclosure: pg::SEALED,
            commit_key: k.public_key(),
            inbox_key: [2; 32],
            relay: [3; 32],
            day_cap: 1_000,
            pay_until_ms: later + 86_400_000,
        });
        assert_eq!(admit_by_passkey(&s, &r, &pk, &restart, later).1, me);
        let id = run_by_passkey(&mut s, &r, &pk, &restart, later);
        let g2 = ids::object_id(&id, 0, kind::PRIVATE_GROUP);
        assert_eq!(group_at(&s, &g).successor, g2);
        assert_eq!(group_at(&s, &g2).payer_wallet, pk.address());
        // REPAIR and the joiner's KEY_EPOCH_COMMIT: steps 1 to 8 pass and
        // the signer is the passkey's wallet.
        let repair =
            Op::KeyEpochRepair(pg::KeyEpochRepair { g: g2, m: 0, new_key: k.public_key(), cause: pg::CAUSE_INVALID });
        assert_eq!(admit_by_passkey(&s, &r, &pk, &repair, later).1, me);
        let joiner = Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
            g: g2,
            n: 0,
            ref_slot: 1,
            entry_hash: [2; 32],
            epoch_commitment: [3; 32],
            next_key: k.public_key(),
            next_inbox: [4; 32],
            next_relay: [5; 32],
        }));
        assert_eq!(admit_by_passkey(&s, &r, &pk, &joiner, later).1, me);
    }

    /// "No champion": a champion's wallet is never a group's payer. P
    /// creates a group, then becomes a champion (its Principal's CHAMPION
    /// flag). Its CREATE on a second wave, its PAYER_SET at a non-zero cap
    /// and its RESTART are each refused 0x3153 CHAMPION_WALLET, detail 0,
    /// and change no group; its stop at cap 0 passes, so it can still stop
    /// paying. `payer_holds` gives the payer's Principal, a champion's, and
    /// `payer_can_pay` says no. Step 9's refusal of the group's entries is
    /// `step_9_refuses_an_entry_a_champion_would_pay_for`'s, and the
    /// vectors' `championPayer` run all of it from signed bytes
    /// (`handlers::private_groups_vectors::champion_payer`).
    #[test]
    fn a_champion_pays_for_no_group() {
        let r = with();
        let pk = Passkey::new(b"champion passkey wallet", "6529.io");
        let k = key();
        let mut s = passkey_state(&pk);
        let second: B32 = [0x78; 32];
        put(&mut s, &keys::wave(&second), &Wave { controller: P, status: wave::OPEN, ..Wave::default() }).unwrap();
        let create = |wave_id: B32| {
            Op::PrivateGroupCreate(pg::PrivateGroupCreate {
                wave_id,
                class: pg::RULE,
                disclosure: pg::SEALED,
                commit_key: k.public_key(),
                inbox_key: [2; 32],
                relay: [3; 32],
                day_cap: 1_000,
                pay_until_ms: NOW + 86_400_000,
            })
        };
        let id = run_by_passkey(&mut s, &r, &pk, &create(WAVE), NOW);
        let g = ids::object_id(&id, 0, kind::PRIVATE_GROUP);
        let champion = Principal { flags: chain_tx::champions::PRINCIPAL_CHAMPION, ..principal() };
        put(&mut s, &keys::principal(&P), &champion).unwrap();
        assert!(payer_holds(&s, &group_at(&s, &g)).unwrap().is_some_and(|p| p.is_champion()));
        assert!(!payer_can_pay(&s, &group_at(&s, &g)).unwrap());
        let refused = (codes::CHAMPION_WALLET, 0);
        let before = group_at(&s, &g);
        let (_, code, detail) = send_by_passkey(&mut s, &r, &pk, &create(second), NOW);
        assert_eq!((code, detail), refused, "CREATE");
        assert!(!records::exists(&s, &keys::wave_group(&second)).unwrap(), "no group on the second wave");
        let pay = |day_cap| Op::PrivateGroupPayerSet(pg::PrivateGroupPayerSet { g, day_cap, pay_until_ms: NOW + 1 });
        let (_, code, detail) = send_by_passkey(&mut s, &r, &pk, &pay(5_000), NOW);
        assert_eq!((code, detail), refused, "PAYER_SET at a non-zero cap");
        let later = NOW + pg::T_EXCL;
        let restart = Op::PrivateGroupRestart(pg::PrivateGroupRestart {
            g,
            expected_epoch: 0,
            expected_policy_version: 0,
            class: pg::RULE,
            disclosure: pg::SEALED,
            commit_key: k.public_key(),
            inbox_key: [2; 32],
            relay: [3; 32],
            day_cap: 1_000,
            pay_until_ms: later + 86_400_000,
        });
        let (_, code, detail) = send_by_passkey(&mut s, &r, &pk, &restart, later);
        assert_eq!((code, detail), refused, "RESTART");
        assert_eq!(group_at(&s, &g), before, "no refused one changes the group");
        // The stop at cap 0 passes; its end date is not read either.
        run_by_passkey(&mut s, &r, &pk, &pay(0), later);
        assert_eq!(group_at(&s, &g).day_cap, 0);
    }

    /// "No champion" at step 9: the group's epoch-key commit, signed with
    /// no `maxFee`, passes items 1 to 7 while its payer is no champion and
    /// is refused at item 8 (0x0305, header field 13); once the payer is a
    /// champion the same entry is refused at item 6, 0x3153 CHAMPION_WALLET
    /// with no detail, before any coverage is read. Each is inadmissible:
    /// no fee and no change.
    #[test]
    fn step_9_refuses_an_entry_a_champion_would_pay_for() {
        let r = with();
        let pk = Passkey::new(b"champion passkey wallet", "6529.io");
        let k = key();
        let mut s = passkey_state(&pk);
        let create = Op::PrivateGroupCreate(pg::PrivateGroupCreate {
            wave_id: WAVE,
            class: pg::RULE,
            disclosure: pg::SEALED,
            commit_key: k.public_key(),
            inbox_key: [2; 32],
            relay: [3; 32],
            day_cap: 1_000,
            pay_until_ms: NOW + 86_400_000,
        });
        let id = run_by_passkey(&mut s, &r, &pk, &create, NOW);
        let g = ids::object_id(&id, 0, kind::PRIVATE_GROUP);
        let commit = Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
            g,
            n: 0,
            ref_slot: 99,
            entry_hash: [2; 32],
            epoch_commitment: [3; 32],
            next_key: k.public_key(),
            next_inbox: [4; 32],
            next_relay: [5; 32],
        }));
        let h = TxHeader {
            principal: g,
            key_type: pg::KEY_TYPE_EPOCH,
            key_id: pg::epoch_key_id(&k.public_key()),
            max_work: pg::max_work_range(code_of(&commit), &r).unwrap().0,
            ..header(&r, 4, [0; 32], [0; 32])
        };
        assert_eq!((h.nonce, h.max_fee), (0, 0), "epoch 0, no fee offered");
        let sign =
            |id: &B32| SigEntry { role: 0, key_type: pg::KEY_TYPE_EPOCH, sig: k.sign(id).to_vec(), proof: vec![] };
        let raw = signed(h, &commit, sign);
        let fee_rules = fees::FeeRules::v1();
        let block_fees = fees::BlockFees {
            fee_rules: &fee_rules,
            base_fees: fee_rules.first_base_fees(),
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let params = Params::new(r.clone());
        let env = Env { block: BLOCK, params: &params, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
        // Steps 1 to 8, then step 9 at block slot 100 of 30-second slots,
        // so reference slot 99 is within REF_MAX_AGE.
        let entry = |s: &State| {
            let (a, signers) = tx::admit_signed_at(s, &raw, &r, &BLOCK, &Native).unwrap();
            let step = FeeStep::new(&block_fees, signers.fee_allowance, &r).at_slot(pg::RefSlots::uniform(100, 30_000));
            run_epoch(s, &env, &crate::consensus::NoRosters, &a, Some(&step)).unwrap()
        };
        assert_eq!(entry(&s), TxOutcome::Inadmissible(Reject::header(codes::FEE_UNCOVERED, 13)), "past item 6");
        let champion = Principal { flags: chain_tx::champions::PRINCIPAL_CHAMPION, ..principal() };
        put(&mut s, &keys::principal(&P), &champion).unwrap();
        assert_eq!(entry(&s), TxOutcome::Inadmissible(Reject::new(codes::CHAMPION_WALLET)), "item 6");
    }
}
