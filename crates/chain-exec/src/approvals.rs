//! Contract wallets' approvals read from Ethereum (P61 "6529 Approvals v2
//! on Ethereum: rule version 18", proposed): the parts that read state.
//! chain-tx's `approvals` has the rest, and its gate: nothing here runs
//! while approvalsContract is zero, since step 1 and step 5 refuse
//! APPROVAL_PROVE and keyType 3 first, but the one way to sign's key
//! side, which runs from rule version 18 whatever the gate.
//!
//! - **Step 8's second pass** (`step8`): over a list that holds a
//!   keyType-3 entry, after the first pass has found every entry's address
//!   (`envelope::list_addresses`), each keyType-3 entry's approval of this
//!   transaction with this list is on record and live (`approved`), else
//!   0x020F, its item. The third pass, the order rules, is chain-tx's
//!   `verify_signature_under`, after it. Each signature is recovered once:
//!   the third pass is answered from the first's recoveries
//!   (`AnsweredOnce`), and the first's addresses go on to execution, where
//!   the envelope uses the records (`use_records`).
//! - **Step 9's principal rule** (`step9`): a principal that is neither
//!   zero nor a shared account takes no keyType-3 entry, else 0x0205, the
//!   first one's item.
//! - **The records a transaction uses** (`use_records`): deleted as it
//!   executes, success or failure, so an approval is used once.
//! - **A contract wallet's Receivable** (`prove_signer`): the envelope
//!   writes a keyType-3 signer's, where none is, at schemaVersion 2 with
//!   APPROVAL_SIGNER; an identity's POLICY_SET and RECOVERY_START read the
//!   bit of a new member (`is_approval_signer`, 0x2206).
//! - **APPROVAL_PROVE** (0x0128, `prove`) and **APPROVAL_PROVEN_END**
//!   (queue item 0x0F44, `proven_end`).
//! - **One way to sign** (`Side`, `side_of`): an address signs by key or
//!   by approval, never both, and its Receivable says which. Step 8's
//!   one-way pass (`one_way`) refuses a key signature for an approval
//!   signer, 0x021A, and a keyType-3 entry for a key signer, 0x021B, each
//!   naming its entry; APPROVAL_PROVE's check 8 a key signer's wallet,
//!   0x2128, and its proof marks the wallet; each key signature outside the
//!   list refuses an approval signer with its own code (`key_refused`).
//!   The envelope's writes stop the block on a value of the other way
//!   (`prove_signer`, `tx::envelope_writes`), which these checks leave none
//!   of.

use std::cell::RefCell;

use chain_state::keys;
use chain_state::queue::{self, Item};
use chain_state::records::{self, AccessError};
use chain_state::state::{StateView, StateWrite};
use chain_tx::approvals::{self as ap, ApprovalProve, ListEntry, KEY_TYPE_CONTRACT};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{first_cosigner_index, list_addresses, Admitted, Recovered, WalletPolicy};
use chain_tx::hash::{address_word, word_address, B32};
use chain_tx::header::{SigEntry, ROLE_WALLET_COSIGNER};
use chain_tx::ops::{code, Op};
use chain_tx::passkeys::{KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use chain_tx::rules::Rules;
use chain_tx::schema::Value;
use chain_tx::sig::{Ed25519Batch, Native, P256Key, SigError, Verifier};
use chain_tx::wallet_delegates::{self as wd, KEY_TYPE_DELEGATE};
use chain_tx::wallet_rules::ROLE_NEW_SIGNER;

use crate::error::{ExecError, Fail};
use crate::handlers::Cx;
use crate::typed::{self, EthAccount, EthApprovalProven, EthHeader, EthSlot, Principal};
use crate::wallet_delegates::wallet_delegate;

/// The `expiresMs` of the record of (`w`, `change`), `None` when there is
/// none.
pub fn expires<V: StateView + ?Sized>(view: &V, w: &[u8; 20], change: &B32) -> Result<Option<u64>, ExecError> {
    let k = keys::eth_approval_proven(w, change);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<EthApprovalProven, _>(view, &k)?.expires_ms))
}

/// `eth_approved(w, 1, id)` at block time `now`, its changeId `change`
/// already formed: `ethInputFrozen` 0 and the record of (w, changeId) live
/// (`approvals::eth_approved`). Frozen, it reads nothing.
pub fn approved<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    w: &[u8; 20],
    change: &B32,
    now: u64,
) -> Result<bool, ExecError> {
    if rules.eth_input_frozen != 0 {
        return Ok(false);
    }
    Ok(ap::eth_approved(rules.eth_input_frozen, expires(view, w, change)?, now))
}

/// Step 8's first two passes over a list that holds a keyType-3 entry, at
/// block time `now`: every entry's address in list order, each failure its
/// own code naming its entry (`envelope::list_addresses`, under `policy`,
/// what state says of W as for the whole of step 8); then signersHash, and
/// for each keyType-3 entry in list order its approval on record
/// (`approved`), else 0x020F CONTRACT_PROOF_INVALID, its item. From rule
/// version 19 a list that holds a keyType-24 entry takes the same passes:
/// in the same list order, each keyType-24 entry's wallet w has the key
/// address d the first pass recovered as its delegate
/// (`wallet_delegates::wallet_delegate`), else 0x0205 KEY_NOT_BOUND, its
/// item, inadmissible and free. Returns the first pass's addresses, the
/// list as signersHash covers it, each delegate's key address beside its
/// wallet; nothing for any other list. The caller then runs the third
/// pass, the order rules (`verify_signature_under`), which proves the list
/// again: with `v` an `AnsweredOnce`, from the first pass's answers.
pub fn step8<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    policy: WalletPolicy,
    now: u64,
    v: &impl Verifier,
) -> Result<Vec<ListEntry>, Fail> {
    if !ap::holds_contract(&a.tx.signatures) && !wd::holds_delegate(&a.tx.signatures) {
        return Ok(Vec::new());
    }
    let entries = list_addresses(a, policy, v)?;
    // Rule version 19: in list order, a keyType-3 entry's approval and a
    // keyType-24 entry's record, whose delegate must be the key address
    // the first pass recovered, else 0x0205 KEY_NOT_BOUND, its item. Every
    // keyType-3 entry approves the one signersHash, so one changeId.
    let change = ap::used(&a.tx_id, &entries).first().map(|(_, _, c)| *c);
    for (i, e) in entries.iter().enumerate() {
        let entry = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let approval = match (e.key_type, change) {
            (KEY_TYPE_CONTRACT, Some(c)) => approved(view, rules, &e.address, &c, now)?,
            _ => true,
        };
        if !approval {
            return Err(Fail::Rule(Reject::signatures(codes::CONTRACT_PROOF_INVALID, entry)));
        }
        let delegate = match (e.key_type, e.key) {
            (KEY_TYPE_DELEGATE, key) => key.is_some() && wallet_delegate(view, rules, &e.address)? == key,
            _ => true,
        };
        if !delegate {
            return Err(Fail::Rule(Reject::signatures(codes::KEY_NOT_BOUND, entry)));
        }
    }
    Ok(entries)
}

/// A secp256k1 question a verifier answered: the digest, the signature,
/// and the address or the fault.
type SecpAnswer = (B32, [u8; 65], Result<[u8; 20], SigError>);

/// A P-256 question a verifier answered: the key, `e`, the signature, and
/// the outcome.
type P256Answer = (P256Key, B32, [u8; 64], Result<(), SigError>);

/// A verifier that answers each question once (rule version 18): `inner`
/// answers it the first time, and the same question again, the same
/// signature over the same digest by the same key, gets that answer. Step
/// 8 over a list that holds a keyType-3 entry asks every entry's question
/// in its first pass (`step8`) and again in its third
/// (`verify_signature_under`), so with this verifier each signature is
/// recovered once, as sigWork pays. Every answer is `inner`'s own, so the
/// passes find what they would find without it. No Ed25519 key signs in
/// such a list (a session key carries no other entry); those questions go
/// to `inner` each time.
pub struct AnsweredOnce<'v, V: Verifier> {
    inner: &'v V,
    secp: RefCell<Vec<SecpAnswer>>,
    p256: RefCell<Vec<P256Answer>>,
}

impl<'v, V: Verifier> AnsweredOnce<'v, V> {
    /// No question answered yet.
    pub fn new(inner: &'v V) -> Self {
        AnsweredOnce { inner, secp: RefCell::default(), p256: RefCell::default() }
    }
}

impl<V: Verifier> Verifier for AnsweredOnce<'_, V> {
    fn recover_secp256k1(&self, digest: &B32, sig: &[u8; 65]) -> Result<[u8; 20], SigError> {
        let known = self.secp.borrow().iter().find(|x| x.0 == *digest && x.1 == *sig).map(|x| x.2);
        if let Some(answer) = known {
            return answer;
        }
        let answer = self.inner.recover_secp256k1(digest, sig);
        self.secp.borrow_mut().push((*digest, *sig, answer));
        answer
    }

    fn verify_ed25519(&self, public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), SigError> {
        self.inner.verify_ed25519(public_key, msg, sig)
    }

    fn verify_ed25519_batch(&self, batch: &Ed25519Batch) -> bool {
        self.inner.verify_ed25519_batch(batch)
    }

    fn verify_p256(&self, key: &P256Key, e: &B32, sig: &[u8; 64]) -> Result<(), SigError> {
        let known = self.p256.borrow().iter().find(|x| x.0 == *key && x.1 == *e && x.2 == *sig).map(|x| x.3);
        if let Some(answer) = known {
            return answer;
        }
        let answer = self.inner.verify_p256(key, e, sig);
        self.p256.borrow_mut().push((*key, *e, *sig, answer));
        answer
    }
}

/// Step 9's one rule for keyType 3 (the operations it signs are step 5's,
/// `approvals::check_key_type` and `cosigner_signs`): a transaction whose
/// principal is neither zero nor a SHARED principal, an identity's, holds
/// no keyType-3 entry, else 0x0205 KEY_NOT_BOUND naming the first one.
/// `kind` is the principal's, `None` for principal zero. A contract wallet
/// acts for an identity only from a later rule version. Its place is 5.7's
/// part 2, after the principal's own checks and before every check of the
/// wallet signers, the signer rule (0x3152) first: admission runs it just
/// before `champions::signer_rule_in_order` (`tx::admit_signed_at`), under
/// every rule set, and execution, which follows it, need not run it again.
pub fn step9(a: &Admitted, kind: Option<u8>) -> Result<(), Reject> {
    if kind.is_none() || kind == Some(Principal::SHARED) {
        return Ok(());
    }
    match a.tx.signatures.iter().position(|s| s.key_type == KEY_TYPE_CONTRACT) {
        Some(i) => Err(Reject::signatures(codes::KEY_NOT_BOUND, u32::try_from(i + 1).unwrap_or(u32::MAX))),
        None => Ok(()),
    }
}

/// The envelope's use of the approvals (rule version 18): as a transaction
/// whose list holds a keyType-3 entry executes, success or failure, each
/// such entry's record, EthApprovalProven[(w, changeId)], is deleted, so an
/// approval is used once. An inadmissible transaction never gets here.
/// Step 8 proved the list at admission, at this state, and `listed` is its
/// first pass's addresses (`step8`), which a block's execution hands on
/// (`tx::admit_listed`, `tx::execute_charged_in`), so no signature is
/// recovered here. A debug build checks them against the list proven again
/// with `Native`, which finds the same: entry 0's as under a policy on W,
/// its own key address, which without one step 8 held equal to keyId's. A
/// caller that hands on none, a test's or a tool's that executes through
/// `execute_charged`, `execute_signed` or `execute_with`, has them found
/// so. Only a release build shows that a list handed on is the one used:
/// `a_release_build_uses_the_list_handed_on`, which runs only under
/// `cargo test --release`, with the command in docs/TESTING.md; CI doesn't
/// run it. A debug build, as CI's tests run, finds the list again for its
/// check. That a block's execution hands the list on rests on review: a
/// block that handed on none would find the same list again, and no test
/// would fail.
pub fn use_records(s: &mut dyn StateWrite, a: &Admitted, listed: &[ListEntry]) -> Result<(), ExecError> {
    if !ap::holds_contract(&a.tx.signatures) {
        return Ok(());
    }
    let again = || {
        list_addresses(a, WalletPolicy::Present, &Native)
            .map_err(|_| ExecError::Invariant("an admitted list whose addresses step 8 can't find again"))
    };
    let found;
    let entries = if listed.is_empty() {
        found = again()?;
        &found[..]
    } else {
        debug_assert_eq!(again().ok().as_deref(), Some(listed), "the addresses admission handed on");
        listed
    };
    for (_, w, change) in ap::used(&a.tx_id, entries) {
        let k = keys::eth_approval_proven(&w, &change);
        if records::exists(&*s, &k)? {
            records::remove(s, &k)?;
        }
    }
    Ok(())
}

/// 1.10's proof of a keyType-3 signer's address, entry 0's or a
/// co-signer's (rule version 18): its Receivable at schemaVersion 2 with
/// APPROVAL_SIGNER (`ap::RECEIVABLE_APPROVAL_SIGNER`), `09 04 00 02 02`,
/// written only where none is, as every other proof is, so an approval
/// signer's stays byte for byte. The envelope's (`tx::envelope_writes`)
/// and APPROVAL_PROVE's, which marks the wallet it proves.
///
/// The one way to sign's guard: a value of a key signer here stops the
/// block. Step 8's one-way pass refuses a keyType-3 entry for a key signer
/// (`one_way`) and APPROVAL_PROVE's check 8 a key signer's wallet, each on
/// the same state, so the guard never fires.
pub fn prove_signer(s: &mut dyn StateWrite, w: &[u8; 20]) -> Result<(), ExecError> {
    match side_of(&*s, w)? {
        None => {
            let flags = Value::Uint(u128::from(ap::RECEIVABLE_APPROVAL_SIGNER));
            records::write_in(s, &keys::receivable(w), crate::champions::RECEIVABLE_SCHEMA_VERSION, vec![flags])?;
            Ok(())
        }
        Some(Side::Approval) => Ok(()),
        Some(Side::Key) => Err(ExecError::Invariant("a key signer's address proven as an approval signer")),
    }
}

/// Which way an address signs, by its Receivable (rule version 18, the one
/// way to sign): an address signs by key or by approval, never both, and
/// the first signature either way sets the mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// A key signer: a Receivable at version 1, or at version 2 without
    /// APPROVAL_SIGNER, a champion's wallet's among them.
    Key,
    /// An approval signer: a Receivable at version 2 with APPROVAL_SIGNER
    /// (`prove_signer`).
    Approval,
}

/// `w`'s side by its Receivable, `None` for an address with none, which has
/// not signed yet. A version 2 value whose `flags` are 0 or set a bit no
/// rule defines, which no writer writes, is malformed: its decode refuses
/// it, a broken record.
pub fn side_of<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<Option<Side>, ExecError> {
    let Some(v) = view.get(&keys::receivable(w)).map_err(AccessError::State)? else { return Ok(None) };
    if records::schema_version_of(&v) == Some(records::SCHEMA_VERSION) {
        records::decode_value(keys::family::RECEIVABLE, &v).map_err(AccessError::Record)?;
        return Ok(Some(Side::Key));
    }
    let (_, f) = records::decode_value_in(keys::family::RECEIVABLE, &v).map_err(AccessError::Record)?;
    let flags = f.first().and_then(Value::as_uint).ok_or(ExecError::Invariant("a Receivable's flags that aren't"))?;
    let approval = flags & u128::from(ap::RECEIVABLE_APPROVAL_SIGNER) != 0;
    Ok(Some(if approval { Side::Approval } else { Side::Key }))
}

/// Whether `w`'s Receivable has APPROVAL_SIGNER, bit 1 of its
/// schemaVersion 2 `flags`: a contract wallet's (`prove_signer`). `false`
/// for none, a version 1 value, or a version 2 value without the bit, a
/// champion's wallet's (`side_of`).
pub fn is_approval_signer<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<bool, ExecError> {
    Ok(side_of(view, w)? == Some(Side::Approval))
}

/// Whether the one way to sign's key side runs under `rules`: where the
/// rule set runs the approvals (`Rules::eth_approvals`, from rule version
/// 18), whatever approvalsContract holds, so a later row that closes the
/// gate leaves every approval signer refused to keys. No mark exists
/// below rule version 18.
pub fn one_way_runs(rules: &Rules) -> bool {
    rules.eth_approvals()
}

/// Whether a key signature by `w` outside the list (a champion's consent,
/// a validator authorization, a member's approval, a serving grant, a
/// channel close's provider signature) is refused: where the one way to
/// sign runs and `w` signs by approval. Each caller refuses it with its
/// own code, field and position.
pub fn key_refused<V: StateView + ?Sized>(view: &V, rules: &Rules, w: &[u8; 20]) -> Result<bool, ExecError> {
    Ok(one_way_runs(rules) && side_of(view, w)? == Some(Side::Approval))
}

/// Every address a signature list proves, as step 8 proved it, with its
/// item (the entry counted from 1) and the way it signs:
/// - entry 0: keyType 3's keyId address by approval; a wallet's (keyType
///   1, 5 or 6 with no authRef) keyId address by key, and under its own
///   rules (1.29) the key address that signed too; a session key's none;
/// - a fee mode 2 sponsor's address, and IDENTITY_JOIN's joiner, by key;
/// - each later entry in list order: a WALLET_COSIGNER entry's wallet and
///   key address by key, a NEW_SIGNER entry's key address by key, and a
///   co-signer's or a merge's entry by approval for keyType 3 and by key
///   otherwise.
///
/// From rule version 19 (`wallet_delegates`) a keyType-3 entry's address
/// is taken by approval in every role it stands in, IDENTITY_JOIN's joiner
/// too. A keyType-24 entry gives two, with its item: its wallet w by
/// approval, then its key address d by key. So a delegate whose address
/// signs by approval fails 0x021A.
///
/// They come from what `verify_signature_under` recovered (`r`), so no
/// signature is recovered twice. A list whose entries don't match what
/// was recovered stops the block, since step 8 made both.
pub fn signing_sides(a: &Admitted, r: &Recovered) -> Result<Vec<(u32, [u8; 20], Side)>, ExecError> {
    let mismatch = || ExecError::Invariant("a signature list that doesn't match what step 8 recovered");
    let h = &a.tx.header;
    let sigs = &a.tx.signatures;
    let mut out = Vec::with_capacity(sigs.len() + 2);
    let item = |i: usize| u32::try_from(i + 1).unwrap_or(u32::MAX);
    let side = |s: &SigEntry| if wd::contract_key_type(s.key_type) { Side::Approval } else { Side::Key };
    // A keyType-24 entry's key address, by its list index, by key.
    let key_of = |i: usize| r.delegate_keys().iter().find(|(j, _)| *j == i).map(|(_, d)| (item(i), *d, Side::Key));
    let delegate = |i: usize, s: &SigEntry| match s.key_type {
        KEY_TYPE_DELEGATE => key_of(i).map(Some).ok_or_else(mismatch),
        _ => Ok(None),
    };
    if wd::contract_key_type(h.key_type) {
        out.push((1, word_address(&h.key_id).ok_or_else(mismatch)?, Side::Approval));
        out.extend(delegate(0, sigs.first().ok_or_else(mismatch)?)?);
    } else if !h.is_session_key() && matches!(h.key_type, 1 | KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN) {
        let w = word_address(&h.key_id).ok_or_else(mismatch)?;
        out.push((1, w, Side::Key));
        if let Some(k) = r.signer().filter(|k| *k != w) {
            out.push((1, k, Side::Key));
        }
    }
    if let Some(sponsor) = chain_tx::sponsor::mode2_sponsor(h) {
        out.push((2, sponsor, Side::Key));
    }
    if let Op::IdentityJoin(j) = &a.op {
        let joiner = sigs.get(1).ok_or_else(mismatch)?;
        out.push((2, j.wallet, side(joiner)));
        out.extend(delegate(1, joiner)?);
    }
    let mut cosigners = r.cosigners().iter();
    if a.tx.op_type == code::IDENTITY_MERGE {
        for (i, s) in sigs.iter().enumerate().skip(1) {
            out.push((item(i), *cosigners.next().ok_or_else(mismatch)?, side(s)));
            out.extend(delegate(i, s)?);
        }
    } else {
        let (mut news, mut role8) = (r.new_signers().iter(), r.wallet_cosigners().iter());
        for (i, s) in sigs.iter().enumerate().skip(first_cosigner_index(&a.tx)) {
            if s.role == ROLE_WALLET_COSIGNER {
                let (w, k) = role8.next().ok_or_else(mismatch)?;
                out.extend([(item(i), *w, Side::Key), (item(i), *k, Side::Key)]);
            } else if s.role == ROLE_NEW_SIGNER {
                out.push((item(i), *news.next().ok_or_else(mismatch)?, Side::Key));
            } else {
                out.push((item(i), *cosigners.next().ok_or_else(mismatch)?, side(s)));
                out.extend(delegate(i, s)?);
            }
        }
        if news.next().is_some() || role8.next().is_some() {
            return Err(mismatch());
        }
    }
    if cosigners.next().is_some() {
        return Err(mismatch());
    }
    Ok(out)
}

/// Step 8's one-way pass (rule version 18), after the third pass
/// (`verify_signature_under`), over every address the list proves
/// (`signing_sides`), in list order:
/// - a key signature for an address that signs by approval fails
///   KEY_ON_APPROVAL_WALLET (0x021A), its item;
/// - a keyType-3 entry for an address that signs by key fails
///   APPROVAL_ON_KEY_WALLET (0x021B), its item.
///
/// Within the list the first entry for an address sets its way, as its
/// first signature would: a later entry for it the other way fails the
/// same, so the envelope never proves one address both ways. The key side
/// runs from rule version 18 whatever the gate (`one_way_runs`); a
/// keyType-3 entry stands only where the gate is open. Which code a
/// transaction with several faults reports is not consensus (1.5).
pub fn one_way<V: StateView + ?Sized>(view: &V, rules: &Rules, a: &Admitted, r: &Recovered) -> Result<(), Fail> {
    if !one_way_runs(rules) {
        return Ok(());
    }
    let mut seen: Vec<([u8; 20], Side)> = Vec::new();
    for (item, w, side) in signing_sides(a, r)? {
        let way = match seen.iter().find(|(x, _)| *x == w) {
            Some((_, earlier)) => Some(*earlier),
            None => side_of(view, &w)?,
        };
        let refusal = match (side, way) {
            (Side::Key, Some(Side::Approval)) => codes::KEY_ON_APPROVAL_WALLET,
            (Side::Approval, Some(Side::Key)) => codes::APPROVAL_ON_KEY_WALLET,
            _ => {
                seen.push((w, side));
                continue;
            }
        };
        return Err(Fail::Rule(Reject::signatures(refusal, item)));
    }
    Ok(())
}

/// 0x0128 APPROVAL_PROVE's handler: checks 1 to 8 in order, then the
/// effects. Its opWork was added in full as it started
/// (`approvals::PROVE_OP_WORK`), so a failure at any check pays all of it.
/// The handler does not ask what the approval is for: one step 9 will
/// refuse is recorded, paid for and never used. Check 8 and the mark are
/// the one way to sign's: a key signer's wallet fails
/// APPROVER_SIGNS_BY_KEY (0x2128), field 1, before any effect, and a proof
/// that passes marks the wallet as an approval signer where it has no
/// Receivable (`prove_signer`), a repeat too, so from the proof on a key
/// signature for it fails step 8.
pub fn prove(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ApprovalProve) -> Result<(), Fail> {
    let r = &cx.params.rules;
    let now = cx.block.time_ms;
    // 1. The input not frozen.
    if r.eth_input_frozen != 0 {
        return Err(Fail::Rule(Reject::new(codes::INPUT_FROZEN)));
    }
    // 2. H held, its timestamp below approvalFactsUntil.
    let hk = keys::eth_header(o.number);
    if !records::exists(&*s, &hk)? {
        return Err(Fail::Rule(Reject::field(codes::STALE_REFERENCE, 4, 0)));
    }
    ap::check_facts_until(typed::get::<EthHeader, _>(&*s, &hk)?.timestamp, r.approval_facts_until)?;
    // 3. The contract's slot for (wallet, NETWORK_ID, changeId), root 0,
    // proven at H.
    let change = ap::change_id(o.kind, &o.id);
    let sk = keys::eth_slot(o.number, &r.approvals_contract, &ap::prove_slot(&o.wallet, &r.network_id, &change));
    if !records::exists(&*s, &sk)? {
        return Err(Fail::Rule(Reject::field(codes::NOT_FOUND, 4, 0)));
    }
    // 4 to 6. The word: not zero, well formed, a contract's facts.
    let approval = ap::check_word(&typed::get::<EthSlot, _>(&*s, &sk)?.word, o.number)?;
    // 7. G below B, and the wallet's account at G proven with code.
    ap::check_code_at(o.code_at, approval.block)?;
    let ak = keys::eth_account(o.code_at, &o.wallet);
    if !records::exists(&*s, &ak)? {
        return Err(Fail::Rule(Reject::field(codes::NOT_FOUND, 5, 0)));
    }
    let account = typed::get::<EthAccount, _>(&*s, &ak)?;
    ap::check_code(account.exists, &account.code_hash)?;
    // 8. The wallet signs by approval or has not signed yet: a key signer's
    // fails, so a wallet that signed by key never signs by approval.
    if side_of(&*s, &o.wallet)? == Some(Side::Key) {
        return Err(Fail::Rule(Reject::field(codes::APPROVER_SIGNS_BY_KEY, 1, 0)));
    }
    // The effects: the wallet's mark where it has none, then a live record
    // makes this a repeat, which writes nothing more; else the record, over
    // an expired one, and its end queued.
    prove_signer(s, &o.wallet)?;
    if ap::live(expires(&*s, &o.wallet, &change)?, now) {
        return Ok(());
    }
    let end = ap::record_end(now, r.eth_approval_lifetime_ms)
        .ok_or(Fail::Stop(ExecError::Invariant("a proven approval's expiresMs past 2^64 - 1")))?;
    let rec = EthApprovalProven {
        expires_ms: end,
        number: o.number,
        eth_block: approval.block,
        code_at: o.code_at,
        facts: approval.facts,
    };
    typed::put(s, &keys::eth_approval_proven(&o.wallet, &change), &rec)?;
    queue::add(s, queue::EXPIRY, now, proven_end_item(&o.wallet, &change, end))?;
    Ok(())
}

/// The APPROVAL_PROVEN_END a record of (`w`, `change`) that ends at
/// `end_ms` queues: due at its end, `objectRef` the wallet's address word,
/// `data` the changeId.
pub fn proven_end_item(w: &[u8; 20], change: &B32, end_ms: u64) -> Item {
    Item { kind: ap::APPROVAL_PROVEN_END, due_time: end_ms, object_ref: address_word(w), data: change.to_vec() }
}

/// APPROVAL_PROVEN_END's one case: the record its `objectRef` and `data`
/// name exists with its `expiresMs` the item's due time, and is deleted.
/// Any other item does nothing: its record was used, or written again with
/// a later end, whose own item ends it. The queue hands it over at its due
/// time or later (`items::run_item_with`).
pub fn proven_end(s: &mut dyn StateWrite, it: &Item) -> Result<(), ExecError> {
    let Some(w) = word_address(&it.object_ref) else { return Ok(()) };
    let change: B32 =
        it.data.as_slice().try_into().map_err(|_| ExecError::Invariant("an APPROVAL_PROVEN_END item's data"))?;
    if expires(&*s, &w, &change)? == Some(it.due_time) {
        records::remove(s, &keys::eth_approval_proven(&w, &change))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
