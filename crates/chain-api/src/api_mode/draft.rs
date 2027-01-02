//! API mode's writes: `POST /v1/draft`, `POST /v1/submit`, and where a
//! submitted operation stands (`GET /v1/tx/{id}`), with the operations the
//! head's rule version admits (`GET /v1/ops`).
//!
//! **A draft** is any operation the rule version at the head's next slot
//! runs, built from chain-tx's schema table: the request names the
//! operation, its principal, its signer and its body as JSON by field
//! name; the answer is the EIP-712 typed data the wallet signs (its
//! digest is the txId), the unsigned envelope's bytes and fields, the
//! signature entries it needs (IDENTITY_JOIN: the signer's and the
//! joiner's; IDENTITY_MERGE: the signer's, each other wallet of the
//! principal's as role 2 and each wallet of the identity merged as role 5),
//! and its fee figures at the next slot's base fees. Nothing is kept: the
//! client holds the draft until it is signed (a join until its second
//! wallet signs, a merge until every wallet of both sides has).
//!
//! A submit's `signatures` name each entry's `role`; without one, entry 0
//! is the signer's and a later entry IDENTITY_JOIN's joiner's.
//!
//! The request's fields: `opType` (a code or a name), `opVersion` (1 when
//! absent), `principal`, `keyType`, `signer` or, for a session key, `keyId`
//! and `authRef`, `body`, and optionally `nonceLane`, `nonce`, `notBefore`,
//! `validForMs` or `expiresAt`, `maxWork`, `maxFee` and `tipPerRu`. An
//! operation whose body is a variant, SERVING_GRANT's (P61 1.17), takes
//! `variantCase` as well: the case to draft, 1 when absent, whose fields
//! `body` holds. Its CE body is the case as a uint16, then those fields in
//! order.
//!
//! **`GET /v1/ops`** lists each operation the rule version runs, with its
//! primary type and body fields in order. A variant operation's row has no
//! `primaryType` or `body` of its own: its `variant` gives the case's CE
//! type, uint16, and each case's `variantCase`, primary type and body
//! fields. Every other row's `variant` is null.
//!
//! **A sponsored draft** (P61 "Fee sponsors: rule version 11"): `feeMode` 1
//! with `sponsorRef` an allowance's id, or 2 with the sponsor's address;
//! 3, the default, is the signer's side. The header carries both, so the
//! txId covers them; the nonce and every other field are as for mode 3.
//! The draft runs step 9's sponsor checks as the head stands
//! ([`sponsored`]), so one the sponsor wouldn't pay is refused with step
//! 9's code before anything is signed. A mode-2 draft also names the
//! sponsor's signature entry (role 1) and gives what its wallet signs,
//! SponsorApproval(txId, maxFee), as typed data with its digest
//! (`sponsorApproval`); a submit takes that signature as entry 1.
//! A wallet signs with keyType 1 (an Ethereum key), or from rule version 9
//! with keyType 5 (a raw P-256 key, such as a recovery code) or 6 (a
//! passkey), its `signer` the wallet's address and its proof sized by
//! `proofBytes` ([`stand_in_proof`]).
//!
//! **A group's epoch key** (keyType 4, P61 "Private groups"), for the
//! devnet's test client: a KEY_EPOCH_COMMIT or KEY_EPOCH_PROPOSAL whose
//! principal is the group handle g, its keyId the group's key's unless
//! given, its nonce the group's epoch, lane 0, no tip, no co-signer, fee
//! mode 3 (the group's payer pays) and `maxWork` the key-epoch bound B
//! unless given within B to its ceiling; one 64-byte signature.
//!
//! **A submit** takes the signed bytes (or the unsigned bytes and the
//! signatures, each with its `proof` for keyTypes 5 and 6), checks steps 1
//! to 7 here and, for a wallet's or a group's epoch key's signature, step
//! 8, then hands it to the driver's pool as a relayed copy, which
//! judges it against the head (steps 1 to 9), holds it and gossips it. It
//! is never this node's own: own.log never sees it.

use std::time::Duration;

use chain_econ::fees::{FeeRules, Payer, TxTerms};
use chain_exec::fees::sponsor::Sponsor;
use chain_exec::tdh::TdhInputs;
use chain_tx::codes::Reject;
use chain_tx::envelope::{self, SignedTx};
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::header::{
    encode_signatures, SigEntry, TxHeader, ROLE_COSIGNER, ROLE_JOINER, ROLE_MERGE_SOURCE, ROLE_SIGNER, ROLE_SPONSOR,
};
use chain_tx::ops::{code, Op, GRANTEE_KEY};
use chain_tx::passkeys::{KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use chain_tx::rules::Rules;
use chain_tx::schema::devnet_registry as registry;
use chain_tx::schema::{Ty, Value};
use chain_tx::sig::{Native, WEBAUTHN_PROOF_MAX, WEBAUTHN_TAIL_MAX};
use chain_tx::wallet_delegates::{self as wd, KEY_TYPE_DELEGATE};
use chain_tx::wallet_rules::ROLE_NEW_SIGNER;
use node_api::hex::{h, h32};
use serde_json::{json, Map, Value as J};

use super::json::{address, from_json, word};
use super::reads::ApiError;
use super::{Hub, Views};

/// How long a draft is valid by default, and how far before the node's
/// time its default start is at the least: it is earlier while the head
/// block is behind ([`default_not_before`]). The local API's transfer
/// drafts start the same way.
pub const VALID_MS: u64 = 3_600_000;
pub const EARLY_MS: u64 = 60_000;
/// What a draft's default `maxWork` adds to step 9's bound (`admission_bound`),
/// which counts the envelope's 236 state bytes but none of the records a
/// handler writes: chain-tx's `CLIENT_WORK_MARGIN`, 150,000 RU (P61 5.4's
/// client guidance, set by row 6's worst new state). The bound plus it,
/// capped at the rule set's maxTxWork ([`least_max_work`]), is also the
/// floor: a caller's own `maxWork` below it is refused. Only the
/// reservation grows; the charge is `ruUsed`.
pub const DRAFT_WORK_MARGIN: u64 = chain_tx::work::CLIENT_WORK_MARGIN;

/// The default and least `maxWork` of a draft whose step 9 bound is
/// `bound` under a rule set whose maxTxWork is `most`: the bound plus
/// DRAFT_WORK_MARGIN, but never past `most`, since admission takes any
/// maxWork from the bound up to maxTxWork. Refused (400) only when the
/// bound itself is past `most`: no maxWork is admissible then.
pub fn least_max_work(bound: u64, most: u64) -> Result<u64, ApiError> {
    least_max_work_with(bound, DRAFT_WORK_MARGIN, most)
}

/// [`least_max_work`] with `room` in place of DRAFT_WORK_MARGIN: what a
/// draft of the operation adds to the bound ([`draft_room`]).
pub fn least_max_work_with(bound: u64, room: u64, most: u64) -> Result<u64, ApiError> {
    if bound > most {
        return Err(bad(format!(
            "This transaction needs at least {bound}, more than the {most} a transaction may reserve, so it \
             can't be drafted."
        )));
    }
    Ok(bound.saturating_add(room).min(most))
}

/// Extra room above admission for the journal and channel voucher checks.
/// On the registered basket schedule the admission limit excludes all
/// handler growth. Price the possible first credits and holdings here.
pub fn draft_room(op: &Op, rules: &Rules) -> Result<u64, ApiError> {
    if chain_tx::work::ai_channels::prices(op.code()) {
        chain_tx::work::ai_channels::handler_room(op, rules)
            .ok_or_else(|| bad("Cannot calculate the channel work for this body."))
    } else if matches!((op.code(), op.version()), (0x142c, 1 | 2)) && chain_tx::work::market::catalogue::active(rules) {
        let bytes = chain_tx::work::handler_bound_bytes_under(op, rules);
        Ok(DRAFT_WORK_MARGIN.max(bytes.saturating_mul(u64::from(rules.state_ru_per_byte))))
    } else {
        Ok(DRAFT_WORK_MARGIN)
    }
}

/// A draft's default `notBefore` for an `expiresAt` of `end`: the head
/// block's slot start `head_ms`, but at least rule 9's earliest for `end`
/// (`most` before it) and the operation's own `floor`, and never past
/// EARLY_MS before `now`. While the head is at most EARLY_MS behind, it is
/// EARLY_MS before now as it always was; a validForMs past the longest
/// keeps that start, and [`window`] refuses it. The local API's transfer
/// drafts start the same way.
pub fn default_not_before(now: u64, head_ms: u64, end: u64, most: u64, floor: u64) -> u64 {
    head_ms.max(end.saturating_sub(most)).max(floor).min(now.saturating_sub(EARLY_MS))
}

/// The earliest default `notBefore` of operation `op` under a rule set
/// whose maxSessionLifetimeMs is `lifetime`: for a session key's
/// CAPABILITY_GRANT whose body `notBefore` is 0, its `expiresAt` less the
/// lifetime, as the chain measures that grant's lifetime from the header's
/// `notBefore` (chain-tx's grant rules, field 10); 0 for any other.
pub fn grant_floor(op: Option<&Op>, lifetime: u64) -> u64 {
    match op {
        Some(Op::CapabilityGrant(g)) if g.grantee_kind == GRANTEE_KEY && g.not_before == 0 => {
            g.expires_at.saturating_sub(lifetime)
        }
        _ => 0,
    }
}

/// A draft's validity window, `(notBefore, expiresAt)`, from what the
/// caller gave, with `now` the node's time and `head_ms` the head block's
/// slot start: `expiresAt`, by default `now` plus `validForMs`, itself by
/// default VALID_MS (an hour) or, for a rule set shorter than that, its
/// maxValidityMs less EARLY_MS; `notBefore`, by default EARLY_MS before
/// `now` or the head's slot start, whichever is earlier, unless rule 9 or
/// a session key's lifetime needs a later one ([`default_not_before`]).
/// A submit is checked at the head's next slot, and every block that can
/// take the transaction has a slot after the head's, so a head some slots
/// behind the node's clock (a gap of missing blocks) doesn't make a
/// default draft NOT_YET_VALID (0x0302), while it lags by at most
/// maxValidityMs less validForMs (23 hours at the default hour). Admission
/// takes a transaction whose window has notBefore before expiresAt and
/// lasts at most the rule set's maxValidityMs, `most` (a day at rule
/// version 6; 1.5's rule 9, 0x0304 VALIDITY_TOO_LONG), so the default
/// notBefore is also never more than `most` before expiresAt: a head
/// slot start earlier than that gives the earliest notBefore rule 9
/// allows, and the submit's own check refuses it NOT_YET_VALID once that
/// start is after the head's next slot, never VALIDITY_TOO_LONG. A
/// caller's own notBefore is used as given, and a draft outside rule 9 is
/// refused (400) in plain words naming the most allowed, never drafted to
/// fail.
///
/// `floor` is the operation's own earliest default `notBefore`, 0 for
/// none ([`grant_floor`]): a session key's CAPABILITY_GRANT whose body
/// `notBefore` is 0 measures its lifetime from this header `notBefore`, so
/// the default start never makes one outlive maxSessionLifetimeMs where a
/// start EARLY_MS before now would not. A grant whose lifetime needs a
/// start later than the head's gets it, but never later than EARLY_MS
/// before now, the old start: one that outlives its lifetime even from
/// there is refused (field 10) as before. The submit refuses it
/// NOT_YET_VALID (0x0302) when that start is after the head's next slot,
/// as before.
///
/// A `validForMs` too long is refused, not shortened: a draft held for a
/// second signature must not expire sooner than its caller asked. With the
/// default start EARLY_MS before now, the longest `validForMs` is `most`
/// less EARLY_MS: 86,340,000 at rule version 6; a longer one keeps that
/// start, and is refused.
pub fn window(
    now: u64,
    head_ms: u64,
    floor: u64,
    not_before: Option<u64>,
    valid_for: Option<u64>,
    expires_at: Option<u64>,
    most: u64,
) -> Result<(u64, u64), ApiError> {
    // The default validForMs depends on the rule set alone.
    let default = VALID_MS.min(most.saturating_sub(EARLY_MS));
    let valid = valid_for.unwrap_or(default);
    let end = match expires_at {
        Some(e) => e,
        None => now.saturating_add(valid),
    };
    let start = not_before.unwrap_or_else(|| default_not_before(now, head_ms, end, most, floor));
    if end <= start {
        if expires_at.is_none() {
            return Err(bad(format!(
                "notBefore {start} is not before the draft's expiresAt {end} (now plus validForMs {valid}). Give \
                 expiresAt too."
            )));
        }
        return Err(bad(format!("expiresAt {end} is not after notBefore {start}.")));
    }
    // A window that has already closed: the node would refuse it EXPIRED.
    if end <= now {
        if expires_at.is_none() {
            return Err(bad(format!(
                "validForMs {valid} ends the window at {end}, already past. Give a longer validForMs, or leave it \
                 out."
            )));
        }
        return Err(bad(format!(
            "expiresAt {end} is already past. Leave notBefore and expiresAt out, or give a later expiresAt."
        )));
    }
    if end - start > most {
        if let (None, None, Some(v)) = (not_before, expires_at, valid_for) {
            let lead = now - start;
            let longest = most.saturating_sub(lead);
            return Err(bad(format!(
                "validForMs {v} is too long: a transaction may be valid for at most {most} ms, and a draft's \
                 window starts {lead} ms before now, so validForMs may be at most {longest}. Leave validForMs out \
                 to get {default}."
            )));
        }
        let latest = start.saturating_add(most);
        // A notBefore so early that no window from it is still open: ask
        // for a later one, not for an expiresAt already past.
        if latest <= now {
            return Err(bad(format!(
                "The window from notBefore {start} to expiresAt {end} is {} ms, longer than the {most} ms a \
                 transaction may be valid, and every window from that notBefore has closed: give a notBefore \
                 after {}, or leave it out.",
                end - start,
                now - most
            )));
        }
        return Err(bad(format!(
            "The window from notBefore {start} to expiresAt {end} is {} ms, longer than the {most} ms a \
             transaction may be valid: expiresAt may be at most {latest}.",
            end - start
        )));
    }
    Ok((start, end))
}

/// How long a submit waits for the driver's verdict.
pub const SUBMIT_WAIT: Duration = Duration::from_secs(5);

const SECP256K1: u8 = 1;
const ED25519: u8 = 2;
/// A private group's epoch key (P61 "Private groups").
const GROUP_EPOCH: u8 = chain_tx::private_groups::KEY_TYPE_EPOCH;
const FEE_MODE_SIGNER: u8 = 3;

/// A keyType-5 proof: the key, SEC1 compressed.
const P256_PROOF_BYTES: usize = 33;
/// The smallest WebAuthnProof: a 36-byte key description, no batch and the
/// tail `}`.
const WEBAUTHN_PROOF_MIN: usize = 57;
/// A passkey's proof by default: a 99-byte key description (a 64-byte
/// rpId), no batch and a full tail, so Chrome's occasional extra member
/// and any rpId fit. A batch adds 32 bytes an id: its caller says so in
/// `proofBytes`.
pub const WEBAUTHN_DRAFT_PROOF: usize = 4 + 99 + 1 + 4 + 1 + 2 + 4 + 4 + WEBAUTHN_TAIL_MAX;

/// The words for a wallet key type the rule version doesn't take yet.
pub const NO_PASSKEY_WALLETS_WORDS: &str =
    "This chain doesn't take passkey or P-256 wallets yet. Sign with an Ethereum wallet.";

/// Whether `key_type` is a wallet's (1, 5 or 6) under `rules`: 5 and 6
/// from the rule version that lists them (`passkeys::open`).
fn wallet_key_type(key_type: u8, rules: &chain_tx::rules::Rules) -> bool {
    key_type == SECP256K1
        || (matches!(key_type, KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN) && rules.key_types.contains(&key_type))
}

/// The words for a contract wallet's delegate under a rule version that
/// doesn't take one.
pub const NO_DELEGATES_WORDS: &str = "This chain doesn't take signatures by a contract wallet's delegate yet.";

/// The words for an entry 0 that step 5's exceptions refuse (rule version
/// 19). The operation is one a contract wallet's delegate doesn't sign for
/// the wallet, or an appointment the contract wallet itself didn't sign.
pub const DELEGATE_EXCEPTION_WORDS: &str =
    "A contract wallet's delegate doesn't sign this for the wallet, and only the wallet appoints its delegate.";

/// The words for a delegate's entry 0 in lane 15 of the wallet's own
/// address account (rule version 19).
pub const DELEGATE_LANE_WORDS: &str =
    "A contract wallet's delegate signs in lanes 0 to 14. Lane 15 is kept for the wallet's own appointments.";

/// A joiner's or a co-signer's key type as the caller gave it (1 when
/// absent), refused (400) unless it is a wallet's under `rules`.
/// `delegates` is the operation's opType where a delegate may sign. There
/// keyType 24 is taken too if a contract wallet's delegate signs for it on
/// that operation (`wallet_delegates::wallet_signer`, rule version 19). It
/// never does on the operations that carry Ethereum's facts and approvals
/// (exception 3). That is for a role a later keyType-24 entry takes: a
/// co-signer, a joiner or a merge's entry.
fn wallet_key_type_of(
    given: Option<u64>,
    rules: &chain_tx::rules::Rules,
    what: &str,
    delegates: Option<u16>,
) -> Result<u8, ApiError> {
    let kt = given.unwrap_or(1);
    let delegate = delegates.is_some_and(|op_type| wd::wallet_signer(KEY_TYPE_DELEGATE, op_type, rules));
    let takes = if delegate { "1, 5, 6 or 24" } else { "1, 5 or 6" };
    u8::try_from(kt)
        .ok()
        .filter(|k| wallet_key_type(*k, rules) || (delegate && *k == KEY_TYPE_DELEGATE))
        .ok_or_else(|| bad(format!("{what} {kt}: a wallet's key type this rule version takes ({takes})")))
}

/// A signature entry's stand-in for the draft's size and work. Its
/// signature has its key type's length, 65 bytes for keyTypes 1 and 24.
/// Its proof is `proof_bytes` long (keyTypes 5 and 6), by default a
/// keyType-5 key's 33 bytes and [`WEBAUTHN_DRAFT_PROOF`] for a passkey. A
/// `proofBytes` a proof of that key type can't have is refused (400).
pub fn stand_in_proof(key_type: u8, proof_bytes: Option<u64>) -> Result<(usize, usize), ApiError> {
    let sig = if matches!(key_type, SECP256K1 | KEY_TYPE_DELEGATE) { 65 } else { 64 };
    let proof = match key_type {
        KEY_TYPE_P256 => match proof_bytes {
            None => P256_PROOF_BYTES,
            Some(n) if n == P256_PROOF_BYTES as u64 => P256_PROOF_BYTES,
            Some(n) => return Err(bad(format!("proofBytes {n}: a P-256 key's proof is 33 bytes"))),
        },
        KEY_TYPE_WEBAUTHN => match proof_bytes {
            None => WEBAUTHN_DRAFT_PROOF,
            Some(n) if (WEBAUTHN_PROOF_MIN as u64..=WEBAUTHN_PROOF_MAX as u64).contains(&n) => n as usize,
            Some(n) => {
                return Err(bad(format!(
                    "proofBytes {n}: a passkey's proof is {WEBAUTHN_PROOF_MIN} to {WEBAUTHN_PROOF_MAX} bytes"
                )))
            }
        },
        _ => match proof_bytes {
            None | Some(0) => 0,
            Some(n) => return Err(bad(format!("proofBytes {n}: keyType {key_type} carries no proof"))),
        },
    };
    Ok((sig, proof))
}

/// A stand-in entry of `role` and `key_type`, its proof `proof_bytes` long.
fn stand_in(role: u8, key_type: u8, proof_bytes: Option<u64>) -> Result<SigEntry, ApiError> {
    let (sig, proof) = stand_in_proof(key_type, proof_bytes)?;
    Ok(SigEntry { role, key_type, sig: vec![0; sig], proof: vec![0; proof] })
}

/// [`stand_in`] for an entry after entry 0 that signs for the wallet `w`.
/// A keyType-24 entry carries `w` as its proof, the later entry's form
/// that step 5 holds it to (`wallet_delegates::entry_form`).
fn stand_in_for(role: u8, key_type: u8, proof_bytes: Option<u64>, w: &[u8; 20]) -> Result<SigEntry, ApiError> {
    let mut e = stand_in(role, key_type, proof_bytes)?;
    if key_type == KEY_TYPE_DELEGATE {
        e.proof = w.to_vec();
    }
    Ok(e)
}

/// A signature row of the draft's answer: the role, the key type and the
/// address that signs, and for keyTypes 5 and 6 the proof's bytes counted.
fn sig_row(e: &SigEntry, signer: Option<&[u8; 20]>) -> J {
    let mut row = json!({ "role": e.role, "keyType": e.key_type, "signer": signer.map(|a| h(a)) });
    if matches!(e.key_type, KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN) {
        row["proofBytes"] = json!(e.proof.len());
    }
    row
}

/// Whether the wallet entry 0 acts for, the keyId's address W, holds a
/// policy in force at `t_ms` (`AccountPolicy[ADDRESS W]`, rule version 9,
/// chain-exec's `wallet::of_tx`): step 8 then proves entry 0's own key
/// address, a member's, instead of holding it to W (1.4's check 5,
/// `envelope::verify_signature_with`). A record that can't be read is
/// refused as the block refuses it ([`wallet_read_error`]).
fn wallet_policy(
    views: &Views,
    rules: &chain_tx::rules::Rules,
    a: &envelope::Admitted,
    t_ms: u64,
) -> Result<envelope::WalletPolicy, ApiError> {
    Ok(match chain_exec::wallet::of_tx(&views.head.state, rules, a, t_ms).map_err(wallet_read_error)? {
        Some(_) => envelope::WalletPolicy::Present,
        None => envelope::WalletPolicy::Absent,
    })
}

/// A wallet's rules record that steps 8 and 9 can't take, as a draft's or a
/// submit's answer: under the strict reading (chain-tx's `wallet_record`)
/// the refusal the block gives, 0x1009 for a record too long or 0x0219, as
/// 422 `inadmissible` with its code and words; under rule versions 9 to 11
/// a record that doesn't decode, 422 `unreadable_rules`
/// (`wallets::read_error`), never a 500.
pub(super) fn wallet_read_error(f: chain_exec::Fail) -> ApiError {
    match f {
        chain_exec::Fail::Rule(r) => reject_error(r, crate::words::UNREADABLE_RULES),
        chain_exec::Fail::Stop(e) => super::wallets::read_error(e),
    }
}

/// A signer a request names: its key address, its key type (`None` when
/// the draft found it and the client chooses) and its proof's bytes.
type NamedSigner = ([u8; 20], Option<u8>, Option<u64>);

/// A list of signers a request names (`cosigners`, `newSigners`): each a
/// key address, keyType 1, or an object `{ signer, keyType, proofBytes }`
/// for a keyType-5 or 6 key. With `delegates` the operation's opType, the
/// object can also be a contract wallet's delegate: keyType 24, its
/// `signer` the contract wallet's address ([`wallet_key_type_of`]). `what`
/// names it in a refusal.
fn signer_list(
    list: &J,
    rules: &chain_tx::rules::Rules,
    what: &str,
    delegates: Option<u16>,
) -> Result<Vec<NamedSigner>, ApiError> {
    let list = list.as_array().ok_or_else(|| bad(format!("{what}: a list of addresses")))?;
    let mut out = Vec::with_capacity(list.len());
    for c in list {
        let addr_of = |s: Option<&str>| {
            s.and_then(|s| address(&s.to_ascii_lowercase()))
                .ok_or_else(|| bad(format!("{what}: each 0x and 40 hex digits")))
        };
        out.push(match c {
            J::Object(m) => {
                let given = u64_of(m.get("keyType"), "keyType")?;
                let kt = wallet_key_type_of(given, rules, &format!("{what}: keyType"), delegates)?;
                (addr_of(m.get("signer").and_then(J::as_str))?, Some(kt), u64_of(m.get("proofBytes"), "proofBytes")?)
            }
            _ => (addr_of(c.as_str())?, Some(SECP256K1), None),
        });
    }
    out.sort_unstable_by_key(|c| c.0);
    out.dedup_by_key(|c| c.0);
    Ok(out)
}

/// The members of a new wallet policy that need a NEW_SIGNER entry (B5,
/// chain-tx's `wallet_rules::needs_new_signer`): not kept from `old`, not
/// among `signed`, and a HELPER or with no Receivable in the head's state.
fn needed_new_signers(
    state: &chain_state::State,
    new: &chain_tx::wallet_rules::WalletPolicy,
    old: Option<&chain_tx::wallet_rules::WalletPolicy>,
    signed: &[[u8; 20]],
) -> Result<Vec<[u8; 20]>, ApiError> {
    let mut proven = Vec::new();
    for m in &new.policy.members {
        let Some(a) = chain_tx::hash::word_address(&m.id) else { continue };
        if chain_state::records::exists(state, &chain_state::keys::receivable(&a))? {
            proven.push(a);
        }
    }
    Ok(chain_tx::wallet_rules::needs_new_signer(new, old, signed, &|a| proven.contains(a)))
}

fn bad(m: impl Into<String>) -> ApiError {
    ApiError::bad(m)
}

/// 0x2112 REMOVE_NOT_SELF's words, after its code and name.
pub const REMOVE_NOT_SELF_WORDS: &str =
    "A wallet can remove only itself from an identity. Sign with the wallet you want to remove.";

/// 0x010A's words for a transfer to an identity under a rule version that
/// takes an address recipient alone (rule version 7 on, P61 1.15, 6.3).
pub const NO_TRANSFER_INTO_IDENTITY_WORDS: &str = "Identities don't hold money; send to one of its wallets.";

/// 0x0305's words for a session key's tip that the identity's anchor
/// wallet would pay (rule version 7 on, P61 6.3).
pub const NO_SESSION_KEY_TIP_WORDS: &str =
    "A session key can't add a tip when your wallet pays its fee. Set tipPerRu to 0, or sign with a wallet.";

/// The words for a merge's key that can't sign for its wallet under the
/// wallet's own rule (P61, rule version 10, under wallet rules): no member
/// or a recovery helper (0x0205), short of its rule (0x0212), or a tip
/// without its money rule (0x0213).
pub const MERGE_WALLET_KEY_WORDS: &str = "This key can't sign for this wallet in a merge. Sign with one of the \
                                          wallet's own keys that meets its rule, not a recovery helper's. A tip \
                                          needs the keys of its money rule.";

/// 0x2212's words for a merge whose wallet has its own rule that one key
/// does not meet (P61, rule version 10, under wallet rules).
pub const MERGE_WALLET_RULE_WORDS: &str = "This wallet has its own rule that needs more than one key to sign, so it \
                                           can't take part in a merge. Sign with a wallet one key controls.";

/// Words for step 9's refusals of a sponsored transaction (P61 "Fee
/// sponsors"), after its code and name: what the sponsor won't pay, and why.
/// Empty for a code these don't word. 0x0309's depend on the transaction's
/// operation `op`, its fee mode `mode` and the fee modes its rule set opens
/// for its signer, `modes` ([`fee_mode_words`]).
pub(crate) fn sponsor_words(r: Reject, op: u16, mode: u8, modes: &[u8]) -> &'static str {
    use chain_tx::codes as c;
    match r.code {
        // In fee mode 2, from rule version 12: the sponsor's wallet has rules.
        c::SPONSOR_INVALID if mode == 2 => {
            "The sponsor's wallet has its own rules, so it can't sign to pay a fee. It can pay through a sponsorship \
             allowance instead."
        }
        c::SPONSOR_INVALID => "The sponsorship has ended, was revoked, or doesn't exist.",
        c::SPONSOR_NOT_ELIGIBLE => {
            "The sponsorship doesn't pay for this wallet or identity, or for this kind of transaction, or it has \
             paid for as many failed transactions today as it will."
        }
        c::SPONSOR_CAP => {
            "The sponsorship can't pay this fee: it would pass one of its limits, or too little is left in it."
        }
        c::TIP_NEEDS_MONEY => "A sponsorship pays a tip only when it allows tips and pays failures. Set tipPerRu to 0.",
        c::FEE_UNCOVERED if r == Reject::header(c::FEE_UNCOVERED, chain_exec::fees::sponsor::SPONSOR_REF_FIELD) => {
            "The sponsor's wallet doesn't hold enough to pay this fee."
        }
        c::FEE_UNCOVERED if r.detail == 0 => {
            "This sponsorship doesn't pay the fee if the transaction fails, and the wallet or identity that would pay \
             it holds too little."
        }
        c::FEE_MODE_NOT_ALLOWED => fee_mode_words(op, mode, modes),
        _ => "",
    }
}

/// 0x0309's words for a sponsored transaction (header field 11), where step
/// 5 refuses its fee mode: `op` its operation, `mode` its fee mode, 1 or
/// 2, and `modes` the fee modes its rule set opens for its signer
/// (`pre_identity_fee_modes` with principal zero, else `fee_modes`). An
/// operation no sponsor may pay for, `chain_tx::sponsor::mode_refused`, says
/// so; a mode the chain doesn't open beside one it does says that; a chain
/// that opens neither says sponsorship hasn't opened.
pub(crate) fn fee_mode_words(op: u16, mode: u8, modes: &[u8]) -> &'static str {
    use chain_tx::sponsor;
    if sponsor::mode_refused(op, mode) {
        refused_fee_mode_words(op, mode)
    } else if modes.iter().any(|m| matches!(m, 1 | 2)) {
        "The chain doesn't take this kind of sponsored fee yet."
    } else {
        "The chain doesn't take sponsored fees yet."
    }
}

fn refused_fee_mode_words(op: u16, mode: u8) -> &'static str {
    if mode == 2 && chain_tx::sponsor::NO_MODE2.contains(&op) {
        "A sponsor who signs the transaction can't pay for joining an identity. A sponsorship allowance can."
    } else {
        "A sponsor can't pay the fee for this kind of transaction."
    }
}

/// Price both the first draft and later signature lists with the same
/// records that admission reads for this job.
pub(super) fn delivery_inputs(state: &chain_state::State, op: &Op) -> Result<(u32, bool), ApiError> {
    Ok(match op {
        Op::DecisionExport(o) => (chain_exec::jobs::stored_export_head(state, &o.decision_id)?, false),
        Op::DeliveryJobFund(o) => (0, chain_exec::jobs::stored_first_job(state, o.index)?),
        _ => (0, false),
    })
}

/// The draft's `handleClaimTdh` note when this node lacks the head's TDH
/// lists. A test handle needs no check on those lists.
pub const TDH_AT_SUBMIT_WORDS: &str = "TDH checked when the transaction runs";
pub const LEVEL_AT_SUBMIT_WORDS: &str = "Level checked when the transaction runs";
/// Rule version 10's refusal of a bound wallet's own delegation of a MONEY
/// use case while its identity has signing rules (0x0212, E29).
pub const BOUND_DELEGATION_WORDS: &str = concat!(
    "This wallet belongs to an identity with signing rules. ",
    "Set the delegation for the identity; its money rule applies."
);

/// 0x010D's words for an IDENTITY_CREATE with a handle from rule version 8.
pub const CREATE_NO_HANDLE_WORDS: &str = "Create the identity first, then claim a handle.";

/// Words for a HANDLE_CLAIM refusal, with the rule set's values.
pub fn handle_claim_words(code: u16, rules: &chain_tx::rules::Rules) -> String {
    match code {
        chain_tx::codes::HANDLE_TOO_SHORT => "Short handles open later.".into(),
        chain_tx::codes::HANDLE_CLAIM_WAIT => {
            format!("One handle change per {} days.", rules.handle_claim_wait_ms / 86_400_000)
        }
        chain_tx::codes::HANDLE_LEVEL_LOW => {
            format!("Regular handles need Level {} or higher.", rules.handle_min_level)
        }
        _ if rules.level_handles() => String::new(),
        _ => format!(
            "Handles need {} TDH from wallets held {} days.",
            thousands(u128::from(rules.handle_min_tdh)),
            rules.handle_season_days
        ),
    }
}

/// `n` with commas between thousands.
fn thousands(n: u128) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Rule version 8's limits on principal p's HANDLE_CLAIM of `handle` at
/// `now`, as the handler checks them (`claim_checks_at`, then
/// `claim_limits_draft`, no work charged), a refusal with its plain words.
/// A take-back of p's own reserved name under the identity extras' rules
/// (E7) skips the limits, as the handler does.
fn handle_limits(
    state: &chain_state::State,
    rules: &chain_tx::rules::Rules,
    tdh: Option<&dyn TdhInputs>,
    p: &B32,
    c: &chain_tx::ops::HandleClaim,
    now: u64,
) -> Result<chain_exec::handlers::handle::draft::Limits, ApiError> {
    use chain_exec::handlers::handle;
    let checked = handle::claim_checks_at(state, rules, p, c, now).and_then(|(_, take_back)| {
        if take_back {
            return Ok(handle::draft::Limits::Checked);
        }
        handle::draft::claim_limits_draft(state, rules, tdh, p, &c.handle, now)
    });
    match checked {
        Ok(l) => Ok(l),
        Err(chain_exec::Fail::Rule(r)) => Err(reject_error(r, &handle_claim_words(r.code, rules))),
        Err(chain_exec::Fail::Stop(e)) => Err(e.into()),
    }
}

pub(super) fn reject_error(r: Reject, words: &str) -> ApiError {
    let name = chain_tx::codes::name(r.code);
    let mut m = format!("0x{:04X} {name}, detail {}", r.code, r.detail);
    if !words.is_empty() {
        m = format!("{m}: {words}");
    }
    ApiError::new(422, "inadmissible", m)
}

fn u64_of(j: Option<&J>, what: &str) -> Result<Option<u64>, ApiError> {
    match j {
        None | Some(J::Null) => Ok(None),
        Some(J::Number(n)) => n.as_u64().map(Some).ok_or_else(|| bad(format!("{what}: an unsigned integer"))),
        Some(J::String(s)) => s.parse::<u64>().map(Some).map_err(|_| bad(format!("{what}: an unsigned integer"))),
        _ => Err(bad(format!("{what}: an unsigned integer"))),
    }
}

fn u128_of(j: Option<&J>, what: &str) -> Result<Option<u128>, ApiError> {
    match j {
        None | Some(J::Null) => Ok(None),
        Some(J::Number(n)) => n.as_u64().map(|x| Some(u128::from(x))).ok_or_else(|| bad(format!("{what}: an amount"))),
        Some(J::String(s)) => s.parse::<u128>().map(Some).map_err(|_| bad(format!("{what}: a decimal amount"))),
        _ => Err(bad(format!("{what}: an amount"))),
    }
}

fn network_pairs(rules: &Rules, op_type: u16) -> impl Iterator<Item = chain_tx::network::Pair> + '_ {
    let enabled =
        op_type == code::PROPOSAL_CREATE && chain_tx::network::OPS.iter().all(|&(op, version)| rules.runs(op, version));
    chain_tx::network::listed_pairs(rules).filter(move |_| enabled)
}

fn op_type_of(j: Option<&J>) -> Result<u16, ApiError> {
    match j {
        Some(J::Number(n)) => n.as_u64().and_then(|x| u16::try_from(x).ok()).ok_or_else(|| bad("opType: 0 to 65535")),
        Some(J::String(s)) => {
            let parsed = match s.strip_prefix("0x") {
                Some(hex) => u16::from_str_radix(hex, 16).ok(),
                None if s.eq_ignore_ascii_case("MIXED_REQUEST") => Some(chain_tx::mixed::MIXED_REQUEST),
                None if s.eq_ignore_ascii_case("BIND_RELEASE") => Some(chain_tx::binding_release::OPEN),
                None if s.eq_ignore_ascii_case("CHAMPION_ACT") => Some(0x1103),
                None if s.eq_ignore_ascii_case("MANDATE_SET") => Some(0x110d),
                None if s.eq_ignore_ascii_case("KEY_COMMITTEE_RESHARE") => Some(0x1112),
                None if s.eq_ignore_ascii_case("CHAMPION_VOTE") => Some(0x1113),
                None if s.eq_ignore_ascii_case("CHAMPION_FINDING") => Some(0x1114),
                None => registry().ops().iter().find(|o| o.name.eq_ignore_ascii_case(s)).map(|o| o.code),
            };
            parsed.ok_or_else(|| bad(format!("{s}: opType is a number, 0x hex, or an operation's name")))
        }
        _ => Err(bad("opType: the operation's code or name")),
    }
}

/// A draft request's `feeMode` and `sponsorRef`: 3, the default, with no
/// sponsor; 1 with an allowance's id; 2 with the sponsor's address (or its
/// address word), kept as the header carries it, the address word.
fn fee_mode_of(o: &Map<String, J>) -> Result<(u8, B32), ApiError> {
    let mode = u64_of(o.get("feeMode"), "feeMode")?.unwrap_or(u64::from(FEE_MODE_SIGNER));
    let given = match o.get("sponsorRef") {
        None | Some(J::Null) => None,
        Some(J::String(s)) => Some(s.as_str()),
        Some(_) => return Err(bad("sponsorRef: 0x hex")),
    };
    match (mode, given) {
        (3, None) => Ok((FEE_MODE_SIGNER, ZERO32)),
        (3, Some(_)) => Err(bad("sponsorRef: only with feeMode 1 (an allowance) or 2 (a sponsor that signs)")),
        (1, Some(s)) => {
            word(s).map(|id| (1, id)).ok_or_else(|| bad("sponsorRef: the allowance's id, 0x and 64 hex digits"))
        }
        (2, Some(s)) => address(&s.to_ascii_lowercase())
            .or_else(|| word(s).and_then(|w| word_address(&w)))
            .map(|a| (2, address_word(&a)))
            .ok_or_else(|| bad("sponsorRef: the sponsor's address, 0x and 40 hex digits")),
        (1 | 2, None) => Err(bad(format!("sponsorRef: feeMode {mode} names its sponsor"))),
        _ => Err(bad("feeMode: 1 (an allowance), 2 (a sponsor that signs) or 3 (the signer's side)")),
    }
}

/// A fee's second payer, as `feePayer` names one: an identity's own
/// balance, or a wallet's.
fn holder_json(kind: chain_state::keys::HolderKind, w: &B32) -> J {
    match (kind, word_address(w)) {
        (chain_state::keys::HolderKind::Address, Some(a)) => json!({ "kind": "wallet", "account": h(&a) }),
        _ => json!({ "kind": "identity", "account": h32(w) }),
    }
}

/// Fee modes 1 and 2: step 9's sponsor checks on transaction `tx`, signed
/// with stand-ins of its signatures' lengths, at the next slot's time and
/// `base` fees over the head's state, as admission will run them
/// (`fees::sponsor::resolve`, then fee coverage with work bound `bound`).
/// Steps 1 to 7 first (`envelope::admit`): a rule set that doesn't open
/// the mode, or an operation neither mode takes, is refused 0x0309. Then
/// 0x0306 an allowance that is gone, ended or in another asset, or from
/// rule version 12 a mode-2 sponsor whose wallet has rules; 0x0308 one
/// that doesn't take this signer or operation, or has paid its failures
/// for today; 0x0213 a tip it doesn't allow; 0x0307 a cap the fee passes;
/// 0x0305 a mode-2 sponsor's address that can't hold the reservation
/// (header field 12), or, where the allowance doesn't pay a failure, a
/// second payer that can't (detail 0). A guide, as the draft's other
/// figures are: the block decides.
///
/// Returns `feePayer`: `{ kind: "sponsor", mode, account: the sponsor's
/// address, allowanceId (null in mode 2), paysFailure, failurePayer }`,
/// `failurePayer` the identity or wallet charged when the transaction
/// fails and the allowance doesn't pay that (null when it does).
#[allow(clippy::too_many_arguments)]
fn sponsored(
    views: &Views,
    rules: &Rules,
    fee_rules: &FeeRules,
    base: &[(u8, u128)],
    tx: &SignedTx,
    bound: u64,
    signers: (&[[u8; 20]], &[[u8; 20]]),
) -> Result<J, ApiError> {
    let slot = views.head.at.slot.saturating_add(1);
    let now = views.schedule.slot_start_ms(slot).unwrap_or(views.made_ms);
    let sponsor = match sponsor_check(&views.head.state, rules, fee_rules, base, now, tx, bound, signers) {
        Ok(s) => s,
        Err(chain_exec::Fail::Rule(r)) => {
            let h = &tx.header;
            let modes = if h.principal == ZERO32 { &rules.pre_identity_fee_modes } else { &rules.fee_modes };
            return Err(reject_error(r, sponsor_words(r, tx.op_type, h.fee_mode, modes)));
        }
        Err(chain_exec::Fail::Stop(e)) => return Err(e.into()),
    };
    Ok(match sponsor {
        Some(Sponsor::Allowance { id, sponsor, pays_failure, second, .. }) => json!({
            "kind": "sponsor",
            "mode": 1,
            "account": h(&sponsor),
            "allowanceId": h32(&id),
            "paysFailure": pays_failure,
            "failurePayer": second.map(|(k, w)| holder_json(k, &w)),
        }),
        Some(Sponsor::Address(s)) => json!({
            "kind": "sponsor",
            "mode": 2,
            "account": h(&s),
            "allowanceId": J::Null,
            "paysFailure": true,
            "failurePayer": J::Null,
        }),
        None => J::Null,
    })
}

/// Steps 1 to 7 on sponsored transaction `tx` as signed (its signatures
/// stand-ins of their lengths), then step 9's checks over `state` at block
/// time `now` and `base` fees as a block runs them
/// (`fees::sponsor::draft_checks`): the wallet's judgement and the
/// signers' count of the daily fee allowance over `signers` (role 0's key
/// address then the co-signers'; the wallet's own key when empty) and
/// `new_signers`, the sponsor's checks, fee coverage with work bound
/// `bound`, then the money checks on the account (P61 1.34). The sponsor
/// step 9 resolved, as fee coverage completed it; a refusal as
/// `Fail::Rule`. API mode's draft and the local API's transfer draft both
/// run it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sponsor_check<V: chain_state::state::StateView + ?Sized>(
    state: &V,
    rules: &Rules,
    fee_rules: &FeeRules,
    base: &[(u8, u128)],
    now: u64,
    tx: &SignedTx,
    bound: u64,
    (signers, new_signers): (&[[u8; 20]], &[[u8; 20]]),
) -> Result<Option<Sponsor>, chain_exec::Fail> {
    let bytes = tx.encode().map_err(|_| chain_exec::ExecError::Invariant("a draft that doesn't encode"))?;
    let a = envelope::admit(&bytes, rules).map_err(chain_exec::Fail::Rule)?;
    let block =
        chain_exec::fees::BlockFees { fee_rules, base_fees: base.to_vec(), ru_so_far: 0, proposer: (ZERO32, ZERO32) };
    chain_exec::fees::sponsor::draft_checks(state, &a, &block, rules, bound, signers, new_signers, now)
}

pub(super) fn header_json(hd: &TxHeader) -> J {
    json!({
        "ruleVersion": hd.rule_version,
        "principal": h32(&hd.principal),
        "keyType": hd.key_type,
        "keyId": h32(&hd.key_id),
        "authRef": h32(&hd.auth_ref),
        "nonceLane": hd.nonce_lane,
        "nonce": hd.nonce.to_string(),
        "notBefore": hd.not_before.to_string(),
        "expiresAt": hd.expires_at.to_string(),
        "ethRefNumber": hd.eth_ref_number.to_string(),
        "ethRefHash": h32(&hd.eth_ref_hash),
        "feeMode": hd.fee_mode,
        "sponsorRef": h32(&hd.sponsor_ref),
        "maxFee": hd.max_fee.to_string(),
        "maxWork": hd.max_work.to_string(),
        "tipPerRu": hd.tip_per_ru.to_string(),
    })
}

/// `POST /v1/draft`.
pub fn draft(hub: &Hub, body: &[u8]) -> Result<J, ApiError> {
    draft_at(hub, body, hub.views().as_deref())
}

pub(super) fn draft_at(hub: &Hub, body: &[u8], views: Option<&Views>) -> Result<J, ApiError> {
    let views = views.ok_or_else(|| ApiError::unavailable("no chain state yet"))?;
    let req: J = serde_json::from_slice(body).map_err(|e| bad(format!("a JSON object: {e}")))?;
    let o = req.as_object().ok_or_else(|| bad("a JSON object"))?;
    if op_type_of(o.get("opType"))? == chain_tx::mixed::MIXED_REQUEST {
        return build_draft_with(views, o, None, None);
    }
    let base_fees = hub.driver().and_then(|d| (d.read)()).map(|r| r.base_fees.clone());
    // The TDH day the head reads, when this node holds its lists: rule
    // version 8's handle claims read it.
    let day = chain_exec::tdh::current_day(&views.head.state).ok().flatten();
    let tdh = day.and_then(|d| hub.tdh(d.day, &d.wallet_root));
    let built = build_draft_with(views, o, base_fees.as_deref(), tdh.as_ref().map(|t| &*t.lists as &dyn TdhInputs))?;
    hub.wallet_review(views, None, built)
}

/// Step 1's test for a draft (P61 1.3): the rule set in force at the next
/// slot accepts the operation at this opVersion (`Rules::accepts_op`) and,
/// for APPROVAL_PROVE, has its gate open (`approvals::runs`), else 422
/// `not_admitted`. One it runs but refuses is named as that: DECISION_EXPORT
/// or DELIVERY_JOB_FUND while deliveryOpen is 0 (1.31), and APPROVAL_PROVE
/// while approvalsContract is zero ("6529 Approvals v2 on Ethereum").
pub fn check_op(rules: &Rules, op_type: u16, op_version: u16) -> Result<(), ApiError> {
    if rules.accepts_op(op_type, op_version) && chain_tx::approvals::runs(rules, op_type, op_version) {
        return Ok(());
    }
    if matches!((op_type, op_version), (0x1435 | 0x1436, 1))
        && chain_tx::actions::active(rules)
        && !chain_tx::nft_works::seed::available(rules)
    {
        return Err(ApiError::new(422, "not_admitted", "This chain has no seed provider for NFT classes."));
    }
    let proves = op_type == code::APPROVAL_PROVE;
    let message = if !rules.runs(op_type, op_version)
        || (proves && !rules.eth_approvals())
        || crate::send::needs_action_rules(op_type, op_version)
    {
        format!("rule version {} doesn't run operation 0x{op_type:04x} version {op_version}", rules.version)
    } else if proves {
        format!(
            "approvalsContract is zero: rule version {} takes no APPROVAL_PROVE (operation 0x{op_type:04x})",
            rules.version
        )
    } else {
        format!(
            "deliveryOpen is 0: rule version {} starts no export and no delivery job (operation 0x{op_type:04x})",
            rules.version
        )
    };
    Err(ApiError::new(422, "not_admitted", message))
}

// The earlier test calendar let a wallet act alone. Under the registered
// mirror rules the signed request must always name a principal.
fn mirror_requires_principal(rules: &Rules, code: u16) -> bool {
    use chain_tx::r19_bridge::{EXPORT, OPEN, RECLAIM, RETURN};
    matches!(code, EXPORT | OPEN | RETURN | RECLAIM) && chain_tx::r19_bridge::registered_mirrors(rules)
}

pub(super) fn check_mirror_principal(rules: &Rules, code: u16, principal: &B32) -> Result<(), ApiError> {
    if *principal == ZERO32 && mirror_requires_principal(rules, code) {
        let r = Reject::header(chain_tx::codes::PRE_IDENTITY_OP, 2);
        return Err(reject_error(r, "Choose an identity for this bridge request."));
    }
    Ok(())
}

/// Classes and offers remain available without a seed provider. Check their
/// actual fields on the same rules as admission before asking for a signature.
pub(super) fn check_seed_fields(tx: &SignedTx, op: &Op, rules: &Rules) -> Result<(), ApiError> {
    if matches!((tx.op_type, tx.op_version), (code::CLASS_ADD | 0x142d | 0x1435 | 0x1436, 1))
        && chain_tx::actions::active(rules)
        && !chain_tx::nft_works::seed::available(rules)
    {
        check_op(rules, tx.op_type, tx.op_version)?;
        op.check(&tx.header, rules).map_err(|r| reject_error(r, "Check the fields for this operation."))?;
    }
    Ok(())
}

// A mixed request has one envelope. The admission calculation already charges
// its shared reads and advances each vote prefix. Read one budget per decision,
// then price a second pass from exactly that snapshot with eight votes of drift.
fn mixed_work(head: &super::Side, rules: &Rules, tx: &SignedTx, op: &Op) -> Result<(u64, u64), ApiError> {
    use chain_tx::work::{mixed_admission_bound_for, Stored};
    let Op::MixedRequest(batch) = op else {
        return Err(bad("Expected a mixed request."));
    };
    let p = &tx.header.principal;
    let cap = u32::from(rules.max_votes_per_voter);
    let mut votes = std::collections::BTreeMap::new();
    let mut read_error = None;
    let exact = mixed_admission_bound_for(op, *p == ZERO32, &tx.signatures, rules, false, |child| {
        let Op::VoteSet(v) = child else { return None };
        match chain_exec::tx::stored_for_admission(&head.state, child, p) {
            Ok(st) if st.active_votes <= cap => {
                votes.insert(v.decision_id, st.active_votes);
                Some(st)
            }
            Ok(_) => None,
            Err(error) => {
                read_error = Some(error);
                None
            }
        }
    });
    if let Some(error) = read_error {
        return Err(error.into());
    }
    let exact = exact.ok_or_else(|| bad("Cannot price all items in this request."))?;
    let forecast = mixed_admission_bound_for(op, *p == ZERO32, &tx.signatures, rules, false, |child| {
        let Op::VoteSet(v) = child else { return None };
        let active_votes = votes.get(&v.decision_id)?.checked_add(STORED_VOTES_MARGIN)?.min(cap);
        Some(Stored { active_votes, live_pauses: 0 })
    })
    .ok_or_else(|| bad("Cannot estimate the voting allowance."))?;
    let room = u64::try_from(batch.entries.len())
        .ok()
        .and_then(|n| DRAFT_WORK_MARGIN.checked_mul(n))
        .and_then(|room| room.checked_add(forecast.checked_sub(exact)?))
        .ok_or_else(|| bad("The work allowance is too large."))?;
    Ok((exact, least_max_work_with(exact, room, rules.max_tx_work)?))
}

fn mixed_refusal(f: chain_exec::Fail) -> ApiError {
    match f {
        chain_exec::Fail::Rule(r) => reject_error(r, "This request cannot be admitted at the selected block."),
        chain_exec::Fail::Stop(e) => e.into(),
    }
}

/// Quote an ordinary mixed request from one completed view, including the
/// candidate next-slot rules and fees. No execution or signing occurs here.
fn build_mixed_draft(views: &Views, o: &Map<String, J>, rules: &Rules, op_version: u16) -> Result<J, ApiError> {
    use chain_tx::mixed::{MIXED_REQUEST, VERSION};
    if !rules.joint_19()
        || !rules.accepts_op(MIXED_REQUEST, VERSION)
        || op_version != VERSION
        || views.network_id != rules.network_id
        || views.head.at.slot == u64::MAX
        || u64_of(o.get("ruleVersion"), "ruleVersion")?.is_some_and(|v| v != u64::from(rules.version))
    {
        return Err(ApiError::new(422, "not_admitted", "Mixed requests are unavailable under the selected rules."));
    }
    if o.keys().any(|k| {
        !matches!(
            k.as_str(),
            "opType"
                | "opVersion"
                | "ruleVersion"
                | "principal"
                | "signer"
                | "keyType"
                | "nonceLane"
                | "nonce"
                | "notBefore"
                | "expiresAt"
                | "validForMs"
                | "feeMode"
                | "proofBytes"
                | "maxWork"
                | "maxFee"
                | "tipPerRu"
                | "body"
        )
    }) || u64_of(o.get("keyType"), "keyType")?.unwrap_or(1) != u64::from(SECP256K1)
        || fee_mode_of(o)? != (FEE_MODE_SIGNER, ZERO32)
    {
        return Err(bad("Use one linked wallet signing for its own identity and paying the fee directly."));
    }
    let head = &views.head;
    let principal = o
        .get("principal")
        .and_then(J::as_str)
        .and_then(word)
        .filter(|p| *p != ZERO32)
        .ok_or_else(|| bad("Give the signing identity."))?;
    let signer = o
        .get("signer")
        .and_then(J::as_str)
        .and_then(|s| address(&s.to_ascii_lowercase()))
        .filter(|a| *a != [0; 20])
        .ok_or_else(|| bad("Give the signing wallet."))?;
    let key_id = address_word(&signer);
    let nonce_lane =
        u32::try_from(u64_of(o.get("nonceLane"), "nonceLane")?.unwrap_or(0)).map_err(|_| bad("nonceLane"))?;
    let nonce = chain_exec::nonce::expected(&head.state, &principal, &key_id, nonce_lane)?;
    if u64_of(o.get("nonce"), "nonce")?.is_some_and(|n| n != nonce) {
        return Err(bad("The nonce has changed. Request a new draft."));
    }
    let now = views.made_ms.max(head.at.time_ms);
    let (not_before, expires_at) = window(
        now,
        head.at.time_ms,
        0,
        u64_of(o.get("notBefore"), "notBefore")?,
        u64_of(o.get("validForMs"), "validForMs")?,
        u64_of(o.get("expiresAt"), "expiresAt")?,
        rules.max_validity_ms,
    )?;
    let tip = u128_of(o.get("tipPerRu"), "tipPerRu")?.unwrap_or(0);
    let header = TxHeader {
        rule_version: rules.version,
        principal,
        key_type: SECP256K1,
        key_id,
        nonce_lane,
        nonce,
        not_before,
        expires_at,
        fee_mode: FEE_MODE_SIGNER,
        tip_per_ru: tip,
        ..TxHeader::default()
    };
    let reg = chain_tx::schema::mixed_registry();
    let given = o.get("body").ok_or_else(|| bad("Give the items in body.entries."))?;
    let body = from_json(reg, &Ty::Struct("MixedRequestBody"), given).map_err(|e| bad(format!("body: {e}")))?;
    let op = Op::from_value(MIXED_REQUEST, &body).ok_or_else(|| bad("Invalid mixed request item."))?;
    let Op::MixedRequest(batch) = &op else { return Err(bad("Expected a mixed request.")) };
    let signature = stand_in(ROLE_SIGNER, SECP256K1, u64_of(o.get("proofBytes"), "proofBytes")?)?;
    let row = sig_row(&signature, Some(&signer));
    let mut tx = SignedTx {
        network_id: views.network_id,
        header,
        op_type: MIXED_REQUEST,
        op_version,
        body,
        signatures: vec![signature],
    };
    op.check(&tx.header, rules).map_err(|r| reject_error(r, "Check the indicated request item."))?;
    let size = tx.encode().map_err(|_| bad("Cannot encode this request."))?.len();
    if size > rules.max_tx_bytes {
        return Err(reject_error(Reject::new(chain_tx::codes::OVERSIZE), "The signed request is too large."));
    }
    chain_exec::tx::check_mixed_for_draft(&head.state, &tx, rules, batch).map_err(mixed_refusal)?;
    let (required, suggested) = mixed_work(head, rules, &tx, &op)?;
    let max_work = u64_of(o.get("maxWork"), "maxWork")?.unwrap_or(suggested);
    if !(suggested..=rules.max_tx_work).contains(&max_work) {
        return Err(bad(format!("Choose maxWork between {suggested} and {}.", rules.max_tx_work)));
    }
    tx.header.max_work = max_work;
    let fee_rules = chain_node::read::fee_rules_of(rules).ok_or_else(|| ApiError::unavailable("no fee rules"))?;
    let base = chain_exec::fees::base_fees_of(&head.state, &fee_rules)?;
    let terms = TxTerms::new(size as u64, max_work, u128::MAX, tip);
    let worst = fee_rules
        .fee(&base, terms, Payer::Principal, u128::MAX, None)
        .map_err(|_| ApiError::unavailable("Cannot calculate this request's fee."))?
        .worst();
    tx.header.max_fee = u128_of(o.get("maxFee"), "maxFee")?
        .unwrap_or_else(|| node_api::chain::transfer_most(node_api::chain::Amount(worst)).0);
    let bytes = tx.encode().map_err(|_| bad("Cannot encode this request."))?;
    let admitted = envelope::admit(&bytes, rules).map_err(|r| reject_error(r, "Check this request."))?;
    if admitted.tx != tx || admitted.op != op || admitted.size != size {
        return Err(bad("The encoded request does not match the items reviewed."));
    }
    let block = chain_exec::fees::BlockFees {
        fee_rules: &fee_rules,
        base_fees: base,
        ru_so_far: 0,
        proposer: (ZERO32, ZERO32),
    };
    let step = chain_exec::fees::FeeStep::new(&block, true, rules);
    let fee = chain_exec::fees::cover(&head.state, &admitted, &step, required, now).map_err(mixed_refusal)?;
    let payer = match step.wallet() {
        Some(w) => json!({ "kind": "wallet", "account": h(&w) }),
        None => json!({ "kind": "identity", "account": h32(&principal) }),
    };
    tx.signatures.clear();
    let typed =
        crate::send::mixed_typed_data(&tx, rules).ok_or_else(|| bad("Cannot show this request for signing."))?;
    let unsigned = tx.unsigned_bytes().map_err(|_| bad("Cannot encode the unsigned request."))?;
    let (app, registration) = head.state.roots();
    Ok(json!({
        "txId": h32(&admitted.tx_id),
        "opType": MIXED_REQUEST,
        "opName": "MIXED_REQUEST",
        "opVersion": op_version,
        "typedData": typed,
        "unsigned": h(&unsigned),
        "envelope": { "networkId": h32(&tx.network_id), "header": header_json(&tx.header) },
        "signatures": [row],
        "fee": { "maxWork": max_work.to_string(), "worst": fee.worst().to_string(),
            "maxFee": tx.header.max_fee.to_string(), "sizeBytes": size },
        "feePayer": payer, "sponsorApproval": null, "handleClaimTdh": null,
        "readAt": head.at.height, "walletPolicy": false,
        "mixed": {
            "blockRoot": h32(&head.at.root), "appRoot": h32(&app), "registrationRoot": h32(&registration),
            "height": head.at.height, "slot": head.at.slot, "time": head.at.time_ms,
            "ruleVersion": rules.version, "feeAsset": h32(&rules.currency_asset),
            "basePerByte": fee.b1().to_string(), "basePerWork": fee.b2().to_string(),
            "requiredWork": required.to_string(), "reserve": fee.reserve().to_string(),
            "simulationAvailable": false
        }
    }))
}

/// Opening a vote earmarks funds in addition to paying for this transaction.
/// Resolve the signed plan against this head, including the two slot crossings.
pub(super) fn champion_funding(
    views: &Views,
    rules: &Rules,
    tx: &SignedTx,
    size: u64,
    base_fees: Option<&[(u8, u128)]>,
) -> Result<J, ApiError> {
    if (tx.op_type, tx.op_version) == (0x1103, 3) {
        let bad_terms = || bad("The payment doesn't match its signed network fee limits.");
        let terms = tx.body.as_struct().and_then(|b| b.get(5)).and_then(|v| v.as_struct());
        let Some([asset, fee, work, expiry, tip, bytes]) = terms else { return Err(bad_terms()) };
        if asset.as_b32() != Some(rules.currency_asset)
            || fee.as_uint() != Some(tx.header.max_fee)
            || work.as_uint() != Some(tx.header.max_work.into())
            || expiry.as_uint() != Some(tx.header.expires_at.into())
            || tip.as_uint() != Some(0)
            || tx.header.tip_per_ru != 0
            || !bytes.as_uint().is_some_and(|n| (u128::from(size)..=rules.max_tx_bytes as u128).contains(&n))
        {
            return Err(bad_terms());
        }
    }
    if (tx.op_type, tx.op_version) != (0x1103, 4) {
        return Ok(J::Null);
    }
    use chain_tx::champion_lifecycle::voted;
    let x = voted::Body::parse(&tx.body).map_err(|r| reject_error(r, "the payment choices"))?;
    if x.max_bytes as usize > rules.max_tx_bytes || u64::from(x.max_bytes) < size {
        return Err(bad("The signed size limit doesn't fit this payment."));
    }
    if x.phase != voted::OPEN {
        return Ok(J::Null);
    }
    let unavailable = || bad("Can't confirm the cost of counting this vote at the current rates.");
    let fees = chain_node::read::fee_rules_of(rules).ok_or_else(unavailable)?;
    let (b1, b2) = fees.txs_base_fees(base_fees.ok_or_else(unavailable)?).map_err(|_| unavailable())?;
    let crossing = |t: u64| views.schedule.slot_at_ms(t.checked_sub(1)?)?.checked_add(1);
    let (plan, prepaid, liquidity) = chain_exec::voted_funding_quote(
        rules,
        tx.header.principal,
        x.bound,
        crossing(x.closes).ok_or_else(unavailable)?,
        crossing(x.deadline).ok_or_else(unavailable)?,
        b1,
        b2,
    )
    .filter(|(plan, _, _)| *plan == x.plan)
    .ok_or_else(unavailable)?;
    Ok(json!({
        "plan": h32(&plan),
        "prepaid": prepaid.to_string(),
        "liquidity": liquidity.to_string(),
    }))
}

/// A draft over `views`' head from request `o`, at `base_fees` (the
/// floors when `None`), with no TDH lists: a HANDLE_CLAIM's TDH is left to
/// step 9 (`build_draft_with`).
pub fn build_draft(views: &Views, o: &Map<String, J>, base_fees: Option<&[(u8, u128)]>) -> Result<J, ApiError> {
    build_draft_with(views, o, base_fees, None)
}

/// `build_draft` with the head's TDH lists when this node holds them.
/// Without them the draft defers the Level or seasoned TDH check to execution.
pub fn build_draft_with(
    views: &Views,
    o: &Map<String, J>,
    base_fees: Option<&[(u8, u128)]>,
    tdh: Option<&dyn TdhInputs>,
) -> Result<J, ApiError> {
    let head = &views.head;
    let slot = head.at.slot.saturating_add(1);
    let rules = views.schedule.rules_at(slot).ok_or_else(|| ApiError::unavailable("no rule set at the next slot"))?;
    let op_type = op_type_of(o.get("opType"))?;
    let op_version = u64_of(o.get("opVersion"), "opVersion")?.unwrap_or(1);
    let op_version = u16::try_from(op_version).map_err(|_| bad("opVersion"))?;
    check_op(rules, op_type, op_version)?;
    if crate::send::needs_action_rules(op_type, op_version)
        && (views.network_id != rules.network_id
            || !(chain_tx::actions::active(rules)
                || crate::send::prior_mirror(op_type, op_version, rules)
                || crate::send::rehearsal_form(op_type, op_version, rules)))
    {
        return Err(bad("This chain doesn't accept that form of the operation."));
    }
    if op_type == chain_tx::mixed::MIXED_REQUEST {
        return build_mixed_draft(views, o, rules, op_version);
    }
    // Rule version 15's variant forms (proposed): PROPOSAL_CREATE at
    // opVersion 2 and PROPOSAL_APPROVE at opVersion 3 take the primary type
    // of the pair the body names in its `opType` and `opVersion`.
    let champion = matches!(op_type, 0x1103 | 0x1109 | 0x110d | 0x1112..=0x1114);
    let extra = envelope::wallet_form_registry_in(&views.network_id, rules.version, op_type, op_version, Some(rules))
        .map_err(|_| bad("This chain doesn't accept that form of the operation."))?;
    let reg = if let Some(reg) = extra {
        reg
    } else if champion {
        envelope::champion_registry_in(&views.network_id, rules.version, op_type, op_version, Some(rules))
            .ok_or_else(|| bad("This chain doesn't accept that form of the operation."))?
    } else {
        registry()
    };
    let given_body = o.get("body");
    let pair_primary = match chain_tx::proposal_actions::is_variant_form(op_type, op_version) {
        true => {
            let at = |k: &str| -> Result<u16, ApiError> {
                let x =
                    u64_of(given_body.and_then(|b| b.get(k)), k)?.ok_or_else(|| bad(format!("body.{k}: the pair")))?;
                u16::try_from(x).map_err(|_| bad(format!("body.{k}")))
            };
            let pair = (at("opType")?, at("opVersion")?);
            if chain_tx::network::names(pair).is_some() && !network_pairs(rules, op_type).any(|p| p == pair) {
                return Err(bad(if pair == chain_tx::network::PAIR {
                    "this rule set cannot approve and execute a Main Stage proposal"
                } else {
                    "this rule set cannot carry this NETWORK action"
                }));
            }
            let p = chain_tx::proposal_actions::variant_primary(op_type, op_version, pair);
            Some(p.ok_or_else(|| bad(format!("body: the pair 0x{:04x} version {} has no type", pair.0, pair.1)))?)
        }
        false => None,
    };
    let primary = match pair_primary {
        Some(p) => p,
        None => reg
            .primary_type(op_type, op_version)
            .ok_or_else(|| bad(format!("0x{op_type:04x} version {op_version} has no schema")))?,
    };
    // A variant body (SERVING_GRANT's) is drafted in the case the request
    // names, `variantCase`, 1 when it names none: its body is that case's
    // struct.
    let cases = reg.variant_cases(op_type, op_version);
    let (case, primary) = match cases {
        Some(cases) => {
            let c = u64_of(o.get("variantCase"), "variantCase")?.unwrap_or(1);
            let found = cases.iter().find(|(k, _)| u64::from(*k) == c);
            let (k, p) = found.ok_or_else(|| bad(format!("variantCase {c}: not a case of 0x{op_type:04x}")))?;
            (Some(*k), *p)
        }
        None => (None, primary),
    };
    let body_ty =
        Ty::Struct(reg.struct_names().find(|n| *n == format!("{primary}Body")).ok_or_else(|| bad("no body struct"))?);
    // P61, rule version 10: IDENTITY_MERGE's `maxUnits` may be "max", the
    // most units, to 48, whose room fits maxTxWork with the list and the
    // rule set drafted (`chain_tx::merges::units_that_fit`), which the draft
    // fills in once it has the list.
    let mut given = o.get("body").cloned().unwrap_or(J::Object(Map::new()));
    // Accept the displayed T- only at draft input. The typed message,
    // envelope and digest must all bind the same lowercase handle.
    if rules.level_handles() && matches!(op_type, code::HANDLE_CLAIM | code::HANDLE_RELEASE) {
        for field in ["handle", "expectedCurrent"] {
            if let Some(J::String(name)) = given.get_mut(field) {
                if name.starts_with("T-") {
                    name[..1].make_ascii_lowercase();
                }
            }
        }
    }
    let units_max = op_type == code::IDENTITY_MERGE && given.get("maxUnits").and_then(J::as_str) == Some("max");
    let given = match units_max {
        true => {
            let mut b = given;
            b["maxUnits"] = json!(0);
            b
        }
        false => given,
    };
    let body = from_json(reg, &body_ty, &given).map_err(|e| bad(format!("body: {e}")))?;
    let mut body = match case {
        Some(c) => Value::Struct(vec![Value::Uint(c.into()), body]),
        None => body,
    };
    let mut op = if extra.is_some() {
        Some(
            envelope::wallet_form_draft(rules, op_type, op_version, &body)
                .ok_or_else(|| bad("Check the fields for this operation."))?,
        )
    } else if champion {
        Some(
            envelope::champion_draft(rules, op_type, op_version, &body)
                .ok_or_else(|| bad("Check the fields for this champion action."))?,
        )
    } else {
        Op::from_value(op_type, &body)
    };
    // Step 6's recipient rule before anything is signed: from rule version
    // 7 no transfer goes into an identity (P61 1.15, 6.3), which submit
    // refuses 0x010A naming field 3, so no draft of one is made.
    if let Some(Op::BalanceTransfer(t)) = &op {
        let kind = chain_tx::ops::RECIPIENT_PRINCIPAL;
        if t.recipient_kind == kind && !rules.transfer_recipient_kinds.contains(&kind) {
            let r = Reject::field(chain_tx::codes::BAD_ENUM, 3, 0);
            return Err(reject_error(r, NO_TRANSFER_INTO_IDENTITY_WORDS));
        }
    }
    // The signer: a wallet (keyType 1, or 5 or 6 where the rule version
    // takes them; keyId its address word), a contract wallet's delegate
    // (keyType 24 where the rule set admits it; `signer` and keyId the
    // contract wallet's) or a session key (keyType 2, keyId and the
    // grant's authRef given).
    let principal = match o.get("principal") {
        None | Some(J::Null) => ZERO32,
        Some(J::String(s)) => word(s).ok_or_else(|| bad("principal: 0x and 64 hex digits"))?,
        _ => return Err(bad("principal: 0x and 64 hex digits")),
    };
    check_mirror_principal(rules, op_type, &principal)?;
    let key_type = u64_of(o.get("keyType"), "keyType")?.unwrap_or(1);
    let key_type = u8::try_from(key_type).map_err(|_| bad("keyType"))?;
    // A group's epoch key signs for its group, which the head holds.
    let group = match key_type {
        GROUP_EPOCH => Some(
            chain_exec::private_groups::group_of(&head.state, &principal)?
                .ok_or_else(|| bad("principal: no private group has this handle"))?,
        ),
        _ => None,
    };
    let (key_id, auth_ref, signer) = match key_type {
        KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN if !wallet_key_type(key_type, rules) => {
            let r = Reject::header(chain_tx::codes::KEY_TYPE_NOT_ALLOWED, 3);
            return Err(reject_error(r, NO_PASSKEY_WALLETS_WORDS));
        }
        KEY_TYPE_DELEGATE if !wd::signs(rules) => {
            let r = Reject::header(chain_tx::codes::KEY_TYPE_NOT_ALLOWED, 3);
            return Err(reject_error(r, NO_DELEGATES_WORDS));
        }
        chain_tx::approvals::KEY_TYPE_CONTRACT if op_type == wd::WALLET_DELEGATE_SET && op_version == 1 => {
            // Draft only the wallet's own direct appointment. A draft neither
            // identifies a contract by its address nor proves an approval.
            use chain_tx::approvals as ap;
            if rules.joint_version() != wd::RULE_VERSION
                || !wd::signs(rules)
                || !ap::prove_open(rules)
                || !ap::contract_wallets(rules)
                || rules.eth_input_frozen != 0
            {
                return Err(bad("This chain cannot draft a contract wallet's appointment now."));
            }
            if principal != ZERO32
                || u64_of(o.get("nonceLane"), "nonceLane")? != Some(u64::from(ap::KEPT_LANE))
                || fee_mode_of(o)?.0 != FEE_MODE_SIGNER
                || o.keys().any(|k| {
                    !matches!(
                        k.as_str(),
                        "opType"
                            | "opVersion"
                            | "signer"
                            | "keyType"
                            | "principal"
                            | "nonceLane"
                            | "nonce"
                            | "notBefore"
                            | "expiresAt"
                            | "validForMs"
                            | "feeMode"
                            | "maxWork"
                            | "maxFee"
                            | "tipPerRu"
                            | "body"
                            | "proofBytes"
                    )
                })
            {
                return Err(bad("Use the contract wallet alone in lane 15. The wallet pays its own fee."));
            }
            let a = o
                .get("signer")
                .and_then(J::as_str)
                .and_then(|s| address(&s.to_ascii_lowercase()))
                .filter(|a| *a != [0; 20])
                .ok_or_else(|| bad("Give the contract wallet's address."))?;
            let Some(Op::WalletDelegateSet(set)) = &op else {
                return Err(bad("Give the delegate's address."));
            };
            let id = address_word(&a);
            wd::check_set(set, &TxHeader { key_id: id, ..TxHeader::default() })
                .map_err(|r| reject_error(r, "A wallet cannot appoint itself."))?;
            let at = views.made_ms.max(head.at.time_ms);
            if chain_exec::wallet::in_force_in(&head.state, rules, &a, at).map_err(wallet_read_error)?.is_some() {
                return Err(bad("A wallet with its own rules cannot appoint a delegate here."));
            }
            (id, ZERO32, Some(a))
        }
        SECP256K1 | KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN | KEY_TYPE_DELEGATE => {
            let s = o.get("signer").and_then(J::as_str).ok_or_else(|| bad("signer: the signing wallet's address"))?;
            let a = address(&s.to_ascii_lowercase()).ok_or_else(|| bad("signer: 0x and 40 hex digits"))?;
            (address_word(&a), ZERO32, Some(a))
        }
        ED25519 => {
            let k =
                o.get("keyId").and_then(J::as_str).and_then(word).ok_or_else(|| bad("keyId: the session key's id"))?;
            let g =
                o.get("authRef").and_then(J::as_str).and_then(word).ok_or_else(|| bad("authRef: the grant's id"))?;
            (k, g, None)
        }
        GROUP_EPOCH => {
            let own = group.as_ref().map(|g| chain_tx::private_groups::epoch_key_id(&g.commit_key));
            let k = match o.get("keyId").and_then(J::as_str) {
                Some(s) => word(s).ok_or_else(|| bad("keyId: 0x and 64 hex digits"))?,
                None => own.ok_or_else(|| bad("keyId: the group's key"))?,
            };
            (k, ZERO32, None)
        }
        k => {
            return Err(bad(format!(
                "keyType {k}: 1 (an Ethereum wallet), 2 (a session key), 4 (a private group's epoch key), 5 (a \
                 P-256 key) 6 (a passkey) or 24 (a contract wallet's delegate)"
            )))
        }
    };
    // Fee modes 1 and 2 (P61 "Fee sponsors"): who pays, as the header will
    // name it.
    let (fee_mode, sponsor_ref) = fee_mode_of(o)?;
    if chain_tx::actions::active(rules)
        && chain_tx::delivery::OPS.contains(&op_type)
        && chain_tx::sponsor::mode_refused_in(op_type, fee_mode, rules)
    {
        return Err(reject_error(
            Reject::header(chain_tx::codes::FEE_MODE_NOT_ALLOWED, 11),
            refused_fee_mode_words(op_type, fee_mode),
        ));
    }
    // A wallet removes only itself (1.14): IDENTITY_REMOVE signed by a
    // wallet and naming another is refused 0x2112 REMOVE_NOT_SELF in its
    // handler, its fee charged, so no draft of one is made, for any client.
    // (A session key can't sign IDENTITY_REMOVE at all: admission refuses
    // it 0x020D WALLET_ONLY_OP.)
    // Under identity policies (rule version 9) a policy in force lets its
    // POLICY rule remove another wallet, so the draft is made then; and
    // under the identity control rule, an identity with no policy removes
    // another wallet by its senior wallets, at once or after a wait.
    let p_has_policy = principal != ZERO32
        && chain_state::records::exists(&head.state, &chain_state::keys::account_policy(&principal))?;
    if let (Some(Op::IdentityRemove(r)), Some(s)) = (&op, signer) {
        if s != r.wallet && !(rules.identity_policies() && p_has_policy) && !rules.control_rule() {
            return Err(reject_error(Reject::field(chain_tx::codes::REMOVE_NOT_SELF, 1, 0), REMOVE_NOT_SELF_WORDS));
        }
    }
    // Rule version 10 (E29): step 9 refuses a bound wallet's principal-zero
    // DELEGATION_SET of a MONEY use case while its identity has a policy
    // (0x0212 naming header field 2), so no draft of one is made.
    if let (Some(op), Some(s)) = (&op, signer) {
        if let Some(r) = chain_exec::delegations::bound_set_refusal(&head.state, rules, &principal, op, &s)? {
            return Err(reject_error(r, BOUND_DELEGATION_WORDS));
        }
    }
    let lane = u64_of(o.get("nonceLane"), "nonceLane")?.unwrap_or(0);
    let lane = u32::try_from(lane).map_err(|_| bad("nonceLane"))?;
    // A key-epoch transaction's nonce is its group's epoch, its lane 0,
    // and it tips nothing (step 5 of P61's "Private groups").
    if group.is_some() && lane != 0 {
        return Err(bad("nonceLane: 0 for a group's epoch key"));
    }
    // From rule version 19 step 5's exceptions for entry 0 (P61 "A
    // contract wallet's delegate"), each 0x0204 on header field 3, so no
    // draft the submit refuses is signed: WALLET_DELEGATE_SET by the
    // contract wallet alone (1); WALLET_DELEGATE_RENOUNCE (2), the
    // operations that carry Ethereum's facts and approvals (3), and at
    // principal zero the four that give an address account rules (6), none
    // by a delegate (`wallet_delegates::check_exceptions`). Row 6 keeps
    // lane 15 of the wallet's own address account for its appointment. So
    // a delegate's entry 0 at principal zero signs in lanes 0 to 14, else
    // 0x010E on header field 6.
    let hd0 = TxHeader { principal, key_type, key_id, auth_ref, nonce_lane: lane, ..TxHeader::default() };
    wd::check_exceptions(&hd0, op_type, rules).map_err(|r| reject_error(r, DELEGATE_EXCEPTION_WORDS))?;
    if key_type == KEY_TYPE_DELEGATE && principal == ZERO32 && lane >= chain_tx::approvals::KEPT_LANE {
        let r = Reject::header(chain_tx::codes::HEADER_RULE, 6);
        return Err(reject_error(r, DELEGATE_LANE_WORDS));
    }
    // A shared account's namespace is (account, 0, lane), whoever signs
    // first (P61 1.9, `nonce::namespace`); any other principal's is entry
    // 0's keyId's. A group handle is no account.
    let shared = group.is_none()
        && principal != ZERO32
        && chain_exec::typed::get::<chain_exec::typed::Principal, _>(
            &head.state,
            &chain_state::keys::principal(&principal),
        )?
        .kind
            == chain_exec::typed::Principal::SHARED;
    if (op_type, op_version) == (0x110d, 2) && !shared {
        return Err(bad("A payment mandate requires a shared wallet."));
    }
    let nonce_key = if shared { ZERO32 } else { key_id };
    let nonce = match (u64_of(o.get("nonce"), "nonce")?, &group) {
        (Some(n), _) => n,
        (None, Some(g)) => u64::from(g.epoch),
        (None, None) => chain_exec::nonce::expected(&head.state, &principal, &nonce_key, lane)?,
    };
    let now = views.made_ms.max(head.at.time_ms);
    // Rule version 8's handle limits before anything is signed, in the
    // transaction's order: step 6 (`Op::check`), then the handler's P40
    // checks 1 and 2 and the claim's short-name rule, its wait and its
    // Level or seasoned TDH (`claim_checks_at`, `claim_limits_draft`); and no handle on
    // IDENTITY_CREATE, step 6's own field 2 rule after its alphabet check.
    let mut tdh_note = None;
    if rules.handle_limits() {
        let header = chain_tx::header::TxHeader::default();
        match &op {
            Some(claim @ Op::HandleClaim(c)) => {
                if let Err(r) = claim.check(&header, rules) {
                    return Err(reject_error(r, ""));
                }
                match handle_limits(&head.state, rules, tdh, &principal, c, now)? {
                    chain_exec::handlers::handle::draft::Limits::Checked => {}
                    chain_exec::handlers::handle::draft::Limits::TdhNotRead => {
                        tdh_note =
                            Some(if rules.level_handles() { LEVEL_AT_SUBMIT_WORDS } else { TDH_AT_SUBMIT_WORDS });
                    }
                }
            }
            Some(release @ Op::HandleRelease(_)) if rules.level_handles() => {
                release.check(&header, rules).map_err(|r| reject_error(r, ""))?;
            }
            Some(create @ Op::IdentityCreate(c)) if !c.handle.is_empty() => {
                let r = create.check(&header, rules).err().unwrap_or(Reject::field(chain_tx::codes::FIELD_RULE, 2, 0));
                // The words for the handle's own rule alone: field 2.
                let handle_rule = r.code == chain_tx::codes::FIELD_RULE && r.detail >> 16 == 2;
                let words = if handle_rule { CREATE_NO_HANDLE_WORDS } else { "" };
                return Err(reject_error(r, words));
            }
            _ => {}
        }
    }
    let rotation = super::wallet_committee::rotation_quote(rules, (op_type, op_version), &body)?;
    let given_not_before = u64_of(o.get("notBefore"), "notBefore")?;
    let valid_for = u64_of(o.get("validForMs"), "validForMs")?;
    let mut expiry = u64_of(o.get("expiresAt"), "expiresAt")?;
    let mut given_work = u64_of(o.get("maxWork"), "maxWork")?;
    let mut given_fee = u128_of(o.get("maxFee"), "maxFee")?;
    // The relay signs the committee's limits. Do not replace an explicit
    // request or offer the wallet an independently estimated header.
    let mut start = given_not_before;
    if let Some(q) = &rotation {
        if valid_for.is_some_and(|ms| now.checked_add(ms) != Some(q.expires_at())) {
            return Err(bad("The requested duration differs from the committee's expiry."));
        }
        start.get_or_insert(q.valid_from().max(q.expires_at().saturating_sub(rules.max_validity_ms)));
        expiry.get_or_insert(q.expires_at());
        given_work.get_or_insert(q.max_work());
        given_fee.get_or_insert(q.max_fee());
    }
    let (mut not_before, expires_at) = window(
        now,
        head.at.time_ms,
        grant_floor(op.as_ref(), rules.max_session_lifetime_ms),
        start,
        valid_for,
        expiry,
        rules.max_validity_ms,
    )?;
    // Rule version 8: a HANDLE_CLAIM by an identity in its wait starts no
    // earlier than the wait's end, `nextClaimAt`, so no block before it can
    // take the claim and charge it 0x2131: admission refuses a transaction
    // before its notBefore, free (NOT_YET_VALID). The draft's own check (b)
    // ran at `now`, so `nextClaimAt` is at most `now`, before expiresAt. A
    // caller's own notBefore is used as given. A take-back (the identity
    // extras' E7) waits for nothing: it is p's only until reservedUntil.
    if let (Some(Op::HandleClaim(hc)), true, None) = (&op, rules.handle_limits(), given_not_before) {
        let back = chain_exec::handlers::handle::claim_checks_at(&head.state, rules, &principal, hc, now)
            .is_ok_and(|(_, back)| back);
        if !back {
            let next = chain_exec::handlers::handle::next_claim_at(&head.state, rules, &principal)?;
            not_before = not_before.max(next.unwrap_or(0));
        }
    }
    let tip = u128_of(o.get("tipPerRu"), "tipPerRu")?.unwrap_or(0);
    if group.is_some() && tip != 0 {
        return Err(bad("tipPerRu: a group's epoch key tips nothing"));
    }
    // The signature entries the operation needs, each with a stand-in
    // signature of its length and, for keyTypes 5 and 6, a stand-in proof
    // (`proofBytes`, [`stand_in_proof`]), for the size and the work.
    // A wallet with a policy in force (rule version 9, AccountPolicy[ADDRESS
    // W]) signs through its members: entry 0 is the key of `member`, by
    // default W's own; with none, entry 0 is W's own key.
    let wallet_entry = auth_ref == ZERO32 && matches!(key_type, SECP256K1 | KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN);
    let w_record = match signer {
        Some(w) if wallet_entry && rules.wallet_policies() => {
            chain_exec::wallet::in_force_in(&head.state, rules, &w, now).map_err(wallet_read_error)?
        }
        _ => None,
    };
    let member = match o.get("member") {
        None | Some(J::Null) => None,
        Some(J::String(s)) => {
            Some(address(&s.to_ascii_lowercase()).ok_or_else(|| bad("member: 0x and 40 hex digits"))?)
        }
        _ => return Err(bad("member: 0x and 40 hex digits")),
    };
    let entry0 = match (&w_record, member) {
        (Some(rec), Some(m)) if rec.policy.member_index(&m).is_none() => {
            return Err(bad("member: not a member of the wallet's policy"))
        }
        (Some(_), m) => m.or(signer),
        (None, Some(m)) if Some(m) != signer => {
            return Err(bad("member: this wallet has no policy, so its own key signs"))
        }
        (None, _) => signer,
    };
    // A contract's approval is read from state. Entry zero carries
    // neither signature nor proof bytes, including in the fee estimate.
    let proof = u64_of(o.get("proofBytes"), "proofBytes")?;
    let first = if key_type == chain_tx::approvals::KEY_TYPE_CONTRACT && op_type == wd::WALLET_DELEGATE_SET {
        if proof.unwrap_or(0) != 0 {
            return Err(bad("The appointment carries no proof bytes."));
        }
        SigEntry { role: ROLE_SIGNER, key_type, sig: Vec::new(), proof: Vec::new() }
    } else {
        stand_in(ROLE_SIGNER, key_type, proof)?
    };
    let mut sig_rows = vec![sig_row(&first, entry0.as_ref())];
    let mut sigs = vec![first];
    // Fee mode 2: entry 1, the sponsor's signature over SponsorApproval.
    if let Some(s) = (fee_mode == 2).then(|| word_address(&sponsor_ref)).flatten() {
        let e = SigEntry { role: ROLE_SPONSOR, key_type: SECP256K1, sig: vec![0; 65], proof: Vec::new() };
        sig_rows.push(sig_row(&e, Some(&s)));
        sigs.push(e);
    }
    if op_type == code::IDENTITY_JOIN {
        let joiner = match &op {
            Some(Op::IdentityJoin(j)) => j.wallet,
            _ => return Err(bad("IDENTITY_JOIN's body names the joining wallet")),
        };
        // The joining wallet's key type: 1, or 5 or 6 where the rule
        // version takes them, or 24 for a contract wallet's delegate where
        // the rule set admits it (`joinerKeyType`, `joinerProofBytes`).
        let given = u64_of(o.get("joinerKeyType"), "joinerKeyType")?;
        let kt = wallet_key_type_of(given, rules, "joinerKeyType", Some(op_type))?;
        let e = stand_in_for(ROLE_JOINER, kt, u64_of(o.get("joinerProofBytes"), "joinerProofBytes")?, &joiner)?;
        sig_rows.push(sig_row(&e, Some(&joiner)));
        sigs.push(e);
    }
    // A key-epoch transaction's `maxWork` lies from its bound B to B + B
    // div 10 (step 5 of P61's "Private groups"), B by default.
    let epoch_range = match &group {
        Some(_) => Some(
            chain_tx::private_groups::max_work_range(op_type, rules)
                .ok_or_else(|| bad("keyType 4 signs KEY_EPOCH_COMMIT and KEY_EPOCH_PROPOSAL alone"))?,
        ),
        None => None,
    };
    // P61, rule version 10: IDENTITY_MERGE's two sides in one list, from
    // the head's state: the principal's other wallets as role 2, then the
    // wallets of the identity merged as role 5, each ascending by address.
    // A side with no identity policy signs with every wallet bound to it
    // (0x2115 otherwise), so the draft lists them all, each of a key type
    // the client chooses: where the rule version takes passkeys the row's
    // `keyType` is null and its stand-in a passkey's, the largest. A side
    // under an identity policy in force (`merge_side`) signs by its POLICY
    // rule's minimal set, which the caller names as it names `cosigners`:
    // `cosigners` for p's side beside the signer, `mergeSources` for the
    // identity merged; the draft refuses a list step 9 would, and under
    // wallet rules a wallet whose own rule one key does not meet
    // (`merge_wallet_rules`). The client adds the start's state
    // (`chain_tx::merges::start_state_bytes`, and with P65's row p's
    // PtdhHolder), which no bound counts: below, `merge_state`. Any other
    // operation takes the co-signers its caller names.
    let mut merge_state = 0u64;
    let mut merge_sides: Option<(B32, [u8; 20])> = None;
    let mut cosigners: Vec<NamedSigner> = Vec::new();
    // NEW_SIGNER entries, on the operations that take them (below); a
    // sponsored draft hands them to step 9's judgement too.
    let mut new_signers: Vec<NamedSigner> = Vec::new();
    let mut merge_later: Vec<[u8; 20]> = Vec::new();
    if op_type == code::IDENTITY_MERGE {
        let from = match &op {
            Some(Op::IdentityMerge(m)) => m.from,
            _ => return Err(bad("IDENTITY_MERGE's body names the identity it merges")),
        };
        let me = signer.ok_or_else(|| bad("IDENTITY_MERGE is signed by a wallet of the principal"))?;
        merge_sides = Some((from, me));
        let (mine, _) = merge_side(&head.state, rules, now, &principal, Some(me), o.get("cosigners"), "cosigners")?;
        let (theirs, moved) = merge_side(&head.state, rules, now, &from, None, o.get("mergeSources"), "mergeSources")?;
        merge_later = mine.iter().chain(&theirs).map(|c| c.0).collect();
        let unknown = if rules.key_types.contains(&KEY_TYPE_WEBAUTHN) { KEY_TYPE_WEBAUTHN } else { SECP256K1 };
        for (role, list) in [(ROLE_COSIGNER, &mine), (ROLE_MERGE_SOURCE, &theirs)] {
            for (a, kt, proof) in list {
                let e = stand_in_for(role, kt.unwrap_or(unknown), *proof, a)?;
                let mut row = sig_row(&e, Some(a));
                if kt.is_none() && unknown != SECP256K1 {
                    row["keyType"] = J::Null;
                }
                sig_rows.push(row);
                sigs.push(e);
            }
        }
        let entries = (mine.len() + theirs.len()) as u64;
        let rpb = u64::from(rules.state_ru_per_byte);
        // The start moves every wallet bound to q (chain-exec's
        // `merges::start`), `moved`, whichever of them sign: under q's
        // identity policy its side signs with its POLICY rule's minimal set,
        // which can be one wallet of fifteen.
        merge_state = chain_tx::merges::start_state_bytes(moved, entries).saturating_mul(rpb);
        if rules.ptdh() {
            merge_state = merge_state.saturating_add(chain_tx::merges::START_BYTES_P65_HOLDER.saturating_mul(rpb));
        }
        // With identity policies step 9 reads q's AccountPolicy, which the
        // bound counts at its CE maximum when q holds one; and a p with none
        // takes q's policy at the start, new state the client adds: at most
        // q's value, its key and 64 bytes.
        if rules.identity_policies() {
            if let Some(v) = chain_exec::tx::policy_read_bytes(&head.state, &from)? {
                merge_state = merge_state.saturating_add(chain_tx::work::POLICY_READ_MAX);
                if !p_has_policy {
                    let record = (v as u64).saturating_add(2 + 32 + 64);
                    merge_state = merge_state.saturating_add(record.saturating_mul(rpb));
                }
            }
        }
        // Rule version 12's validator seat (P61,
        // "Identity validator seat: rule version 12", "When the seat
        // goes"): the start moves each of q's wallets by an unbinding that
        // reads q's seat, charged as made (chain-exec's `merges::start`),
        // which step 9's bound doesn't count before rule version 14, so the
        // client adds it: to the units "max" offers and to the default
        // maxWork. From the row that counts them in the bound
        // (`seat_admission::merge_extra`), `seat_reads` adds none.
        merge_state = merge_state.saturating_add(seat_reads(rules, moved));
    } else {
        // The co-signers a caller names (`cosigners`: wallet addresses, or
        // objects `{ signer, keyType, proofBytes }` for a keyType-5 or 6 key
        // or, with keyType 24, a contract wallet's delegate signing for the
        // wallet `signer`), in ascending order of address as step 8 asks,
        // each a role-2 entry
        // with a stand-in signature, so the size, the work bound and the fee
        // count them: a policy's members (P61 1.9), every bound wallet for an
        // identity's first policy under rule version 9, or the senior wallets
        // that sign a control change under the identity control rule. At most
        // the rule set's `max_cosigners`, and at most what the list's 16
        // entries leave after entry 0 and IDENTITY_JOIN's joiner: 14 on a join.
        cosigners = match o.get("cosigners") {
            Some(_) if group.is_some() => return Err(bad("cosigners: a group's epoch key signs alone")),
            Some(list) => signer_list(list, rules, "cosigners", Some(op_type))?,
            None => Vec::new(),
        };
        let most = rules.max_cosigners.min(chain_tx::header::MAX_SIGNATURES as usize - sigs.len());
        if cosigners.len() > most {
            return Err(bad(format!("cosigners: at most {most} for this operation under this rule version")));
        }
        if entry0.is_some_and(|s| cosigners.iter().any(|c| c.0 == s)) {
            return Err(bad("cosigners: the signer is entry 0, not a co-signer"));
        }
        for (a, kt, proof) in &cosigners {
            let e = stand_in_for(ROLE_COSIGNER, kt.unwrap_or(SECP256K1), *proof, a)?;
            sig_rows.push(sig_row(&e, Some(a)));
            sigs.push(e);
        }
        // NEW_SIGNER entries (`wallet_rules::ROLE_NEW_SIGNER`, rule version 9,
        // B5): on a POLICY_SET or
        // RECOVERY_START at opVersion 2, after the co-signers, ascending, one
        // for each new member that has never signed on the chain, so the size,
        // the work bound and the fee count them. The caller names them
        // (`newSigners`, as `cosigners`), or the draft finds them from the
        // head's state: those rows' `keyType` is null (any wallet key type) and
        // their stand-in a passkey's, the largest.
        let new_policy = match &op {
            Some(Op::PolicySet2(p)) => Some(p),
            Some(Op::RecoveryStart2(r)) => Some(&r.policy),
            _ => None,
        };
        new_signers = match (o.get("newSigners"), new_policy) {
            (Some(list), Some(_)) => signer_list(list, rules, "newSigners", None)?,
            (Some(_), None) => return Err(bad("newSigners: only on a POLICY_SET or RECOVERY_START at opVersion 2")),
            (None, Some(new)) => {
                let signed: Vec<[u8; 20]> = entry0.into_iter().chain(cosigners.iter().map(|c| c.0)).collect();
                let old = w_record.as_ref().map(|r| &r.policy);
                needed_new_signers(&head.state, new, old, &signed)?.into_iter().map(|a| (a, None, None)).collect()
            }
            (None, None) => Vec::new(),
        };
        for (a, kt, proof) in &new_signers {
            let e = stand_in(ROLE_NEW_SIGNER, kt.unwrap_or(KEY_TYPE_WEBAUTHN), *proof)?;
            let mut row = sig_row(&e, Some(a));
            if kt.is_none() {
                row["keyType"] = J::Null;
            }
            sig_rows.push(row);
            sigs.push(e);
        }
    }
    let has_policy = p_has_policy && group.is_none();
    // A wallet's AccountPolicy, which step 8 reads, at its CE maximum, and
    // the records its class reads, for a payment its EverydaySpend and for
    // an escrow operation the Escrow, each at the read price, as step 9's
    // bound counts them (chain-exec's `tx`, `wallet::class_reads`). A
    // wallet with no policy yet that names co-signers at principal zero is
    // drafted for the policy a first POLICY_SET drafted before it brings (a
    // sign-up's batch, each with its nonce): only a wallet with a policy
    // takes co-signers.
    // From rule version 10 a shared account's operation reads no wallet's
    // class records, as chain-exec's `tx` counts it: its members' wallet
    // records instead (`members_read`, below).
    let pending_first =
        w_record.is_none() && wallet_entry && rules.wallet_policies() && principal == ZERO32 && !cosigners.is_empty();
    let shared = chain_exec::signer::shared_by_wallets_at(&head.state, rules, &principal)?;
    // Both a policy in force and a first POLICY_SET's come with a wallet
    // signer (`wallet_entry`), and the count of the class's reads does not
    // depend on which address signs: whether an escrow's refundTo is W
    // decides EVERYDAY or MONEY, never a payment. An operation with no
    // typed body was refused above.
    let wallet_read = match &op {
        Some(op) if w_record.is_some() || pending_first => {
            let reads = match shared {
                true => 0,
                false => chain_exec::wallet::class_reads(&head.state, rules, op, &signer.unwrap_or_default(), now)?,
            };
            // Rule version 19: W's own change that an approval or a
            // delegate signed, where W holds a record, as step 9 counts it.
            let flagged = match w_record.is_some() {
                true => chain_tx::work::wallet_flagged_change_bound(op, &sigs, rules),
                false => 0,
            };
            chain_tx::wallet_rules::WALLET_POLICY_READ_MAX + reads * rules.prices().read() + flagged
        }
        None if w_record.is_some() || pending_first => chain_tx::wallet_rules::WALLET_POLICY_READ_MAX,
        _ => 0,
    };
    // From rule version 17 the envelope's Receivable check of entry 0's
    // key when it is not W's own, W a wallet with a policy in force: a
    // read, 3,700 (P61 5.4 [16]; 1.29 "Receivables"). Step 9's bound
    // counts it whatever the operation, W's own step, an IDENTITY_MERGE
    // and a shared account's operation alike (chain-exec's
    // `holds::step_bound` and `holds::entry0_without_step`), so the draft
    // counts it in the bound and in the units a merge asks.
    let entry0_read = match (&w_record, entry0) {
        (Some(_), Some(k)) if rules.payments_held() && Some(k) != signer => chain_tx::work::COLD_PRESENT_READ,
        _ => 0,
    };
    // From rule version 17 the section's own addition to step 9's bound
    // (`holds_bound`): W's own step's payment or tip, and a tip whose
    // charge falls on a wallet that pays the account's fee. W's own step is
    // built for a wallet with a policy in force, but for an IDENTITY_MERGE
    // and a shared account's operation (chain-exec's `wallet::resolve`).
    let holds_read = match &op {
        Some(op) if rules.payments_held() => {
            let hd =
                TxHeader { principal, key_type, key_id, auth_ref, fee_mode, tip_per_ru: tip, ..TxHeader::default() };
            let step = w_record.as_ref().filter(|_| !shared && !matches!(op, Op::IdentityMerge(_)));
            let body_len = || -> Result<u64, ApiError> {
                let tx = SignedTx {
                    network_id: views.network_id,
                    header: TxHeader::default(),
                    op_type,
                    op_version,
                    body: body.clone(),
                    signatures: Vec::new(),
                };
                let bytes = tx.body_bytes().map_err(|e| bad(format!("the operation doesn't encode: {}", e.0)))?;
                Ok(bytes.len() as u64)
            };
            holds_bound(&head.state, rules, op, &body_len, step, &hd, entry0, now)?
        }
        _ => 0,
    };
    let to_fill = match (&op, units_max) {
        (Some(Op::IdentityMerge(m)), true) => Some(*m),
        _ => None,
    };
    if let Some(m) = to_fill {
        let stored = stored_bound(head, &Op::IdentityMerge(m), &principal, rules);
        let extra = merge_state.saturating_add(wallet_read).saturating_add(entry0_read).saturating_add(holds_read);
        let units = chain_tx::merges::units_that_fit(&m, &sigs, rules, has_policy, &stored, extra).unwrap_or(0);
        let filled = Op::IdentityMerge(chain_tx::merges::IdentityMerge { max_units: units, ..m });
        body = filled.to_value();
        op = Some(filled);
    }
    // Founder-run champions (rule version 17): whose transaction this is,
    // as step 9 finds it (chain-exec's `champions::of_tx`), by the
    // principal, and by the header keyId's wallet when entry 0 is that
    // wallet's own key (`Admitted::wallet_address`).
    let whose = chain_exec::champions::of_signer(&head.state, rules, &principal, signer.filter(|_| wallet_entry))?;
    // Step 9 uses the principal in the header to distinguish a currency
    // claim from an identity claim. Preserve earlier clocks' larger quote.
    let with_header = champion
        || extra.is_some()
        || (chain_tx::actions::active(rules) && op_type == chain_tx::r19_bridge::CLAIM && principal == ZERO32);
    let bound = match &op {
        Some(op) if chain_tx::delivery::OPS.contains(&op.code()) && chain_tx::actions::active(rules) => {
            let (export, first) = delivery_inputs(&head.state, op)?;
            chain_tx::work::delivery::admission_bound(op, &sigs, rules, has_policy, export, first)
                .ok_or_else(|| bad("The rule set has no price for this job."))?
        }
        Some(op) => if with_header {
            let hd = TxHeader {
                rule_version: rules.version,
                principal,
                key_type,
                key_id,
                auth_ref,
                fee_mode,
                sponsor_ref,
                tip_per_ru: tip,
                nonce_lane: lane,
                nonce,
                not_before,
                expires_at,
                eth_ref_number: 0,
                eth_ref_hash: ZERO32,
                // Header-aware pricing validates fees and work before it
                // computes their floors. ACT already commits both in its proof.
                max_work: given_work.unwrap_or(rules.max_tx_work),
                max_fee: given_fee.unwrap_or(u128::MAX),
            };
            if extra.is_some() {
                // Give the wallet the actual field rejection before pricing
                // reduces it to an unavailable estimate.
                op.check(&hd, rules).map_err(|r| reject_error(r, "Check the fields for this operation."))?;
            }
            chain_tx::work::admission_bound_for_header(
                op,
                &sigs,
                rules,
                has_policy,
                &stored_bound(head, op, &principal, rules),
                &hd,
            )
        } else {
            chain_tx::work::admission_bound_for(
                op,
                principal == ZERO32,
                &sigs,
                rules,
                has_policy,
                &stored_bound(head, op, &principal, rules),
            )
        }
        .ok_or_else(|| bad("the rule set prices no such operation"))?
        // A CHAMPION_LIST's new state at the maxRosterKeys in force, as step 9
        // adds it (chain-exec's `tx::least_of`); chain-tx's bound leaves it out.
        .saturating_add(chain_tx::work::champions::admission_state(op, rules))
        // Step 9's champion terms, through the function step 9 calls.
        .saturating_add(
            chain_exec::champions::terms(rules, &principal, key_type, op, whose.as_ref()).bound_for(rules, fee_mode),
        )
        .saturating_add(merge_state),
        None => return Err(bad(format!("0x{op_type:04x}: no typed body for this operation here"))),
    };
    let bound = chain_exec::handlers::standing::price_bound(
        &head.state,
        op.as_ref().ok_or_else(|| bad("missing operation"))?,
        bound,
    )?;
    // A v1 refund has no asset field. Use the stored lock just as step 9
    // does, before applying the wallet's usual work margin.
    let bound = if chain_tx::actions::active(rules) && (op_type, op_version) == (chain_tx::r19_bridge::REFUND, 1) {
        chain_exec::tx::lock_trigger_bound(&head.state, (op_type, op_version), &body, rules, bound)?
    } else {
        bound
    };
    // From rule version 10, a shared account's members' wallet records,
    // which step 9's signer check reads, as chain-exec's `tx` counts them.
    let members_read =
        chain_exec::signer::member_wallets_read(&head.state, rules, &principal, now).map_err(wallet_read_error)?;
    // A sponsored transaction's sponsorWork and sponsorState, as step 9
    // adds them (its sigWork counts a mode-2 sponsor's signature already).
    let bound = bound
        .saturating_add(wallet_read)
        .saturating_add(entry0_read)
        .saturating_add(holds_read)
        .saturating_add(members_read)
        .saturating_add(chain_exec::fees::sponsor::bound(fee_mode, rules));
    // Step 9's bound covers the envelope's state alone, not the records a
    // handler writes: the default, `least`, adds DRAFT_WORK_MARGIN (P61
    // 5.4's client guidance), up to maxTxWork ([`least_max_work`]). A
    // caller's own maxWork is kept as given when it is at least the
    // default; below it, a transaction could pass admission and still fail
    // 0x1009 in its handler, paying the fee, so the draft is refused (the
    // identity lead's ruling of 22 Nov). Above the rule set's maxTxWork
    // admission refuses it (0x030A), so the draft does too. Only the
    // reservation grows; the charge is ruUsed.
    //
    // The bound counts the signature entries built above: the signer,
    // IDENTITY_JOIN's joiner, IDENTITY_MERGE's two sides and the co-signers
    // the caller names, each co-signer's signature and reads (P61 1.9,
    // `work::cosigner_reads`). 6529 AI's paid channels add their handler's
    // reserve instead of the margin. Basket fills on the registered
    // schedule also reserve growth ([`draft_room`]). A key-epoch
    // transaction's lies from its bound B to its ceiling.
    let (least, most) = match epoch_range {
        Some((b, ceiling)) => (b, ceiling),
        None => {
            let most = rules.max_tx_work;
            let room = op.as_ref().map_or(Ok(DRAFT_WORK_MARGIN), |op| draft_room(op, rules))?;
            if op.as_ref().is_some_and(|op| chain_tx::work::ai_channels::prices(op.code()))
                && room > most.saturating_sub(bound)
            {
                return Err(bad("The channel work exceeds the transaction limit."));
            }
            (least_max_work_with(bound, room, most)?, most)
        }
    };
    let max_work = match given_work {
        Some(w) if w < least => {
            return Err(bad(format!(
                "maxWork {w} is too low: this transaction needs at least {least}. Leave maxWork out to get \
                 {least}. Only the work it uses is charged."
            )))
        }
        Some(w) if w > most => {
            return Err(bad(format!(
                "maxWork {w} is too high: a transaction may reserve at most {most}. Leave maxWork out to get \
                 {least}."
            )))
        }
        Some(w) => w,
        // A vote may need to replay its close. Reserve the full work limit
        // for that variable work. The network charges only work it uses.
        None if matches!((op_type, op_version), (0x1103, 4) | (0x1113, 2)) => most,
        None => least,
    };
    let header = TxHeader {
        rule_version: rules.version,
        principal,
        key_type,
        key_id,
        auth_ref,
        nonce_lane: lane,
        nonce,
        not_before,
        expires_at,
        eth_ref_number: 0,
        eth_ref_hash: ZERO32,
        fee_mode,
        sponsor_ref,
        max_fee: 0,
        max_work,
        tip_per_ru: tip,
    };
    let mut tx = SignedTx { network_id: views.network_id, header, op_type, op_version, body, signatures: sigs };
    if let Some(op) = &op {
        check_seed_fields(&tx, op, rules)?;
    }
    let size = tx.encode().map_err(|e| bad(format!("the operation doesn't encode: {}", e.0)))?.len() as u64;
    // IDENTITY_MERGE under wallet rules: step 9 holds each entry whose
    // wallet has a policy to it, in 1.29's order (chain-exec's
    // `signer::merge_signers`), so the draft does too, over this draft's
    // header (`merge_wallet_rules`).
    if let (true, Some(op)) = (op_type == code::IDENTITY_MERGE && rules.wallet_policies(), &op) {
        let tx_id = tx.tx_id().map_err(|e| bad(format!("no txId: {}", e.0)))?;
        let a = envelope::Admitted { tx: tx.clone(), op: op.clone(), tx_id, size: size as usize };
        let first = w_record.as_ref().zip(entry0);
        merge_wallet_rules(&head.state, rules, now, &a, first, &merge_later)?;
    }
    let fee_rules = chain_node::read::fee_rules_of(rules).ok_or_else(|| ApiError::unavailable("no fee rules"))?;
    let floors = crate::fees::floors(&fee_rules);
    let base = base_fees.map_or(floors, <[(u8, u128)]>::to_vec);
    // A sponsor pays as an address account does (6.3's numbers).
    let payer = if fee_mode != FEE_MODE_SIGNER {
        Payer::AddressAccount
    } else if principal != ZERO32 {
        Payer::Principal
    } else if op_type == code::IDENTITY_CREATE {
        Payer::Address
    } else {
        Payer::AddressAccount
    };
    let worst_at = |work: u64| {
        fee_rules.fee(&base, TxTerms::new(size, work, u128::MAX, tip), payer, u128::MAX, None).ok().map(|f| f.worst())
    };
    let worst = worst_at(max_work).ok_or_else(|| ApiError::unavailable("the fee couldn't be figured"))?;
    let most = node_api::chain::transfer_most(node_api::chain::Amount(worst)).0;
    tx.header.max_fee = given_fee.unwrap_or(most);
    if champion {
        let encoded = tx.encode().map_err(|_| bad("Check the champion action."))?;
        envelope::admit(&encoded, rules).map_err(|r| reject_error(r, "the champion action"))?;
    }
    let fee_payer = match (&op, &rotation) {
        (Some(_), Some(q)) => super::wallet_committee::rotation_payer(q, &tx.header, size)?,
        (Some(_), None) if fee_mode != FEE_MODE_SIGNER => {
            // The key addresses the signatures will carry, for step 9's
            // judgement: entry 0's, then the co-signers' and the NEW_SIGNER
            // entries'.
            let signed: Vec<[u8; 20]> = entry0.into_iter().chain(cosigners.iter().map(|c| c.0)).collect();
            let news: Vec<[u8; 20]> = new_signers.iter().map(|c| c.0).collect();
            sponsored(views, rules, &fee_rules, &base, &tx, max_work, (&signed, &news))?
        }
        (Some(op), None) => {
            // An earned delivery job has a strict claim deadline. It
            // cannot pay for a draft that already misses the next slot.
            let at = if matches!(op, Op::DeliveryFeeClaim(_)) && chain_tx::actions::active(rules) {
                let next = views.schedule.slot_start_ms(slot).ok_or_else(|| ApiError::unavailable("no next slot"))?;
                now.max(next).max(tx.header.not_before)
            } else {
                now
            };
            fee_payer(&head.state, rules, &fee_rules, &base, size, &tx.header, op, at, entry0)?
        }
        (None, _) => return Err(bad("no typed body for this operation here")),
    };
    let merge = match merge_sides {
        Some((from, payer)) => merge_reserve(&head.state, rules, &fee_rules, &base, &principal, &from, &payer)?,
        None => J::Null,
    };
    tx.signatures = Vec::new();
    let tx_id = tx.tx_id().map_err(|e| bad(format!("no txId: {}", e.0)))?;
    let unsigned = tx.unsigned_bytes().map_err(|e| bad(format!("no bytes: {}", e.0)))?;
    let typed = crate::send::draft_data(&tx, rules).ok_or_else(|| bad("no typed data for this operation"))?;
    // Fee mode 2: what the sponsor's wallet signs, and its digest.
    let approval = if fee_mode == 2 {
        let max_fee = tx.header.max_fee;
        json!({
            "typedData": crate::send::approval_typed_data(&tx.network_id, &tx_id, max_fee),
            "digest": h32(&chain_tx::sponsor::approval_digest(&tx.network_id, &tx_id, max_fee)),
        })
    } else {
        J::Null
    };
    let mut out = json!({
        "txId": h32(&tx_id),
        "opType": op_type,
        "opName": reg.op(op_type).map(|d| d.name),
        "opVersion": op_version,
        "typedData": typed,
        "unsigned": h(&unsigned),
        "envelope": { "networkId": h32(&tx.network_id), "header": header_json(&tx.header) },
        "signatures": sig_rows,
        "fee": { "maxWork": max_work.to_string(), "worst": worst.to_string(), "maxFee": tx.header.max_fee.to_string(), "sizeBytes": size },
        "feePayer": fee_payer,
        "sponsorApproval": approval,
        "handleClaimTdh": tdh_note,
        "readAt": head.at.height,
        "walletPolicy": rules.wallet_policies().then_some(w_record.is_some()),
    });
    let funding = champion_funding(views, rules, &tx, size, base_fees)?;
    if !funding.is_null() {
        out["championFunding"] = funding;
    }
    // IDENTITY_MERGE alone: the reserve its start puts down, and the units
    // it asks (`maxUnits`, the body's, filled in for "max").
    if !merge.is_null() {
        out["merge"] = merge;
        if let Some(Op::IdentityMerge(m)) = &op {
            out["merge"]["maxUnits"] = json!(m.max_units);
        }
    }
    Ok(out)
}

/// The seat's reads an IDENTITY_MERGE's start makes when it moves `moved`
/// of q's wallets, which a client adds to step 9's bound (P61 in
/// draft A, "Identity validator seat: rule version 12", "When the seat
/// goes"): under the validator seat (`Rules::validator_seat`, rule version
/// 12) each move reads q's ValidatorSeat once (`work::SEAT_UNBIND_READS`)
/// at the read price, found or not (chain-exec's
/// `membership::unbind_under`); none before it. 55,500 RU for 15 wallets
/// at rule version 6's prices. None either where step 9's bound counts
/// them itself (`Rules::seat_unbind_admission`, rule version 14,
/// `seat_admission::merge_extra`): adding them again would count them
/// twice.
pub(crate) fn seat_reads(rules: &chain_tx::rules::Rules, moved: u64) -> u64 {
    if !rules.validator_seat() || rules.seat_unbind_admission() {
        return 0;
    }
    moved.saturating_mul(chain_tx::work::SEAT_UNBIND_READS).saturating_mul(rules.prices().read())
}

/// One side of an IDENTITY_MERGE draft (P61, rule version 10, "Who signs a
/// merge"): the wallets of identity `x` that sign beside `signer` (p's
/// entry 0; none for the identity merged), ascending by address. With no
/// identity policy in force for x (or a rule version without identity
/// policies) every bound wallet signs, and a caller's list is refused:
/// step 9 would refuse anything less (0x2115). With one, the caller names
/// the side's minimal set in `named` (`field`), wallets bound to x, and the
/// draft checks it as step 9 does (`chain_tx::merges::side_signed`: each a
/// member, the POLICY rule met by the minimal-set rule). With them, how
/// many wallets are bound to x, from the same read: for the identity
/// merged, the wallets the start moves.
fn merge_side(
    state: &chain_state::State,
    rules: &chain_tx::rules::Rules,
    now_ms: u64,
    x: &B32,
    signer: Option<[u8; 20]>,
    named: Option<&J>,
    field: &str,
) -> Result<(Vec<NamedSigner>, u64), ApiError> {
    let bound = chain_exec::bindings::bound_wallets(state, x)?;
    let n = bound.len() as u64;
    // Each side's identity policy as step 9 reads it
    // (`signer::merge_policy_side`): one that can't be read is the chain's
    // refusal, 422, never a 500.
    let (ip, strict) = (rules.identity_policies(), rules.wallet_record_strict);
    let policy = chain_exec::signer::merge_policy_side(state, x, now_ms, ip, strict).map_err(wallet_read_error)?;
    let Some(policy) = policy else {
        if named.is_some() {
            return Err(bad(format!(
                "{field}: this identity holds no identity policy, so every wallet bound to it signs; leave {field} out"
            )));
        }
        let mut all: Vec<NamedSigner> =
            bound.into_iter().filter(|w| Some(*w) != signer).map(|w| (w, None, None)).collect();
        all.sort_unstable_by_key(|c| c.0);
        return Ok((all, n));
    };
    let list = named.ok_or_else(|| {
        bad(format!(
            "{field}: this identity's policy decides who signs: name its wallets that meet its POLICY rule{} \
             (no more than the rule needs)",
            if signer.is_some() { " with the signer" } else { "" }
        ))
    })?;
    let out = signer_list(list, rules, field, Some(code::IDENTITY_MERGE))?;
    for (a, _, _) in &out {
        if Some(*a) == signer {
            return Err(bad(format!("{field}: the signer is entry 0, not listed again")));
        }
        if !bound.contains(a) {
            return Err(bad(format!("{field}: {} is not a wallet of this identity", h(a))));
        }
    }
    let entries: Vec<(usize, [u8; 20])> = signer.into_iter().chain(out.iter().map(|c| c.0)).enumerate().collect();
    let wallets = u8::try_from(bound.len()).unwrap_or(u8::MAX);
    chain_tx::merges::side_signed(&entries, wallets, Some(&policy)).map_err(|r| {
        bad(format!(
            "{field}: these wallets don't sign for this identity under its POLICY rule (step 9 refuses it: 0x{:04X})",
            r.code
        ))
    })?;
    Ok((out, n))
}

/// Under wallet rules (rule version 9), the entries of an IDENTITY_MERGE
/// draft `a` whose wallets have a policy, as step 9 checks them
/// (`chain_tx::merges::entry_wallet_test`, 1.29's order; chain-exec's
/// `signer::merge_signers`): entry 0 by `first`, W's record and the key
/// that signs for it, when W has a policy; then each of `later`, in list
/// order, by its own key. The first refusal is the draft's, with words.
fn merge_wallet_rules(
    state: &chain_state::State,
    rules: &chain_tx::rules::Rules,
    now_ms: u64,
    a: &envelope::Admitted,
    first: Option<(&chain_exec::wallet::WalletRecord, [u8; 20])>,
    later: &[[u8; 20]],
) -> Result<(), ApiError> {
    let refused = |r: Reject| {
        let words =
            if r.code == chain_tx::codes::POLICY_ON_MEMBER { MERGE_WALLET_RULE_WORDS } else { MERGE_WALLET_KEY_WORDS };
        reject_error(r, words)
    };
    let test = |rec: &chain_exec::wallet::WalletRecord, entry: usize, key: &[u8; 20]| {
        chain_tx::merges::entry_wallet_test(&rec.policy, rec.locked(now_ms), a, entry, key).map_err(refused)
    };
    if let Some((rec, k)) = first {
        test(rec, 0, &k)?;
    }
    // Each later entry's record as step 9 reads it (`wallet::in_force_in`):
    // one that can't be read is the chain's refusal, 422, never a 500.
    for (i, w) in later.iter().enumerate() {
        if let Some(rec) = chain_exec::wallet::in_force_in(state, rules, w, now_ms).map_err(wallet_read_error)? {
            test(&rec, i + 1, w)?;
        }
    }
    Ok(())
}

/// IDENTITY_MERGE's reserve as the head stands (P61, rule version 10, "The
/// reserve"), for the app to show before any wallet signs: `units`, U, the
/// most units the merge can have, counted as the handler's check 7 counts
/// it (`chain_tx::merges::units_most`: the `count` of p's and q's
/// RaterBudget records of REP, NIC and the REP of waves, q's GRANT counter
/// and, with P65's row, q's `grantsOut` at its weight); `unitFee`, the
/// dearest unit's work at the draft's base fee for RU; `reserve`, their
/// product, null past 2^128 (no balance covers it); and `payer`, entry 0's
/// wallet, which puts it down and gets back what the merge doesn't use. A
/// guide: the handler counts U and reads the block's base fee when the
/// transaction runs, so q rating more after the draft raises it.
fn merge_reserve(
    state: &chain_state::State,
    rules: &chain_tx::rules::Rules,
    fee_rules: &chain_econ::fees::FeeRules,
    base: &[(u8, u128)],
    p: &B32,
    q: &B32,
    payer: &[u8; 20],
) -> Result<J, ApiError> {
    use chain_econ::fees::{KIND_RU, SECTION_TXS};
    use chain_exec::ratings::lists::{NIC, REP, WAVE_REP};
    use chain_exec::typed::RaterBudget;
    use chain_tx::merges as mg;
    let count = |x: &B32| -> Result<u64, ApiError> {
        let mut n = 0u64;
        for m in [REP, NIC, WAVE_REP] {
            let b: RaterBudget = chain_exec::typed::get(state, &chain_state::keys::rater_budget(x, m))?;
            n = n.saturating_add(u64::from(b.count));
        }
        Ok(n)
    };
    let grants = chain_exec::numbers::next(state, chain_exec::numbers::kind::GRANT, q)?;
    let grants_out = if rules.ptdh() { u64::from(chain_exec::ptdh::end::grants_out(state, q)?) } else { 0 };
    let units = mg::units_most(count(p)?, count(q)?, grants, grants_out, mg::p65_weight(rules.prices()));
    let (ru, resource) = fee_rules
        .resources()
        .iter()
        .find(|(_, r)| r.kind == KIND_RU && r.section_id == SECTION_TXS)
        .ok_or_else(|| ApiError::unavailable("no RU fee resource"))?;
    let ru_fee =
        base.iter().find(|(id, _)| id == ru).map_or(resource.min_base_fee, |(_, f)| *f).max(resource.min_base_fee);
    let unit_fee = mg::unit_fee(ru_fee).ok_or_else(|| ApiError::unavailable("the unit's fee couldn't be figured"))?;
    Ok(json!({
        "units": units.to_string(),
        "unitFee": unit_fee.to_string(),
        "reserve": mg::reserve_of(units, unit_fee).map_or(J::Null, |r| json!(r.to_string())),
        "payer": h(payer),
    }))
}

/// From rule version 17 what step 9 adds to a transaction's bound for the
/// delayed large payments (P61 1.29, the draft rules lines 27752-27829 and
/// 27926-27982, its prices in 5.4, lines 27984-28028, in
/// draft B; chain-exec's `holds::step9` and `holds::foreign_tip`). The
/// draft can't know the path W's signers take, nor who pays when the
/// block lands, so each term counts at its most, never under, as
/// `stampWork` counts at its most, the 6,440 "which a bound counts":
/// - W's own step (`step`: a wallet with a policy in force and an EVERYDAY
///   rule) for a payment by the section's table, as a payment under MONEY:
///   two reads, `stampWork` at its most and `holdIdWork` at the body's
///   length (`body_len`), and MoneySpend's 150 bytes and HeldPayments' 394.
///   For any other tipped transaction of W's, a read and MoneySpend's 150
///   bytes, and a read more for a stop of a recovery (PendingStarters).
///   PAYMENT_HOLD's own work is admission's. A POOL_ADD_LIQUIDITY counts
///   as a payment whatever pool it names, and its Pool record's read.
/// - A tip whose charge falls on a wallet that pays the account's fee
///   (`chain_exec::fees::wallet_payer`, here for an account short of it):
///   a read and MoneySpend's 150 bytes, when that wallet has an EVERYDAY
///   rule.
#[allow(clippy::too_many_arguments)]
fn holds_bound(
    state: &chain_state::State,
    rules: &Rules,
    op: &Op,
    body_len: &dyn Fn() -> Result<u64, ApiError>,
    step: Option<&chain_exec::wallet::WalletRecord>,
    hd: &TxHeader,
    entry0: Option<[u8; 20]>,
    t_ms: u64,
) -> Result<u64, ApiError> {
    use chain_tx::holds as h;
    let read = chain_tx::work::COLD_PRESENT_READ;
    let rate = u64::from(rules.state_ru_per_byte);
    let tipped = hd.tip_per_ru > 0;
    let tip = read + h::MONEY_SPEND_STATE_BYTES * rate;
    let recovery_stop = matches!(op, Op::PolicyCancel(c) if c.kind == chain_tx::ops::CANCEL_RECOVERY);
    let own = match step.filter(|r| h::holds_wallet(&r.policy)) {
        None => 0,
        Some(_) => match h::count(op, rules) {
            Ok(Some(_)) if !matches!(op, Op::PaymentHold(_)) => {
                h::payment_work(h::STAMP_WORK_MOST, body_len()?) + h::PAYMENT_STATE_BYTES * rate
            }
            // A POOL_ADD_LIQUIDITY counts by its Pool record, which step 9
            // reads for it under MONEY (rule version 19, "Pools"): at its
            // most, a payment and that read, whatever pool it names.
            Err(_) if matches!(op, Op::PoolAddLiquidity(_)) => {
                h::payment_work(h::STAMP_WORK_MOST, body_len()?) + h::PAYMENT_STATE_BYTES * rate + read
            }
            _ if tipped && recovery_stop => tip + read,
            _ if tipped => tip,
            _ => 0,
        },
    };
    // The account's payer as step 9 chooses it when the account is short
    // of its fee: a key that counts for a shared account's member stands
    // for entry 0, as in `fee_payer`.
    let named = match word_address(&hd.key_id).filter(|_| hd.auth_ref == ZERO32) {
        Some(k) => chain_exec::signer::shared_key_for_member(state, rules, &hd.principal, &k, op.code(), t_ms)
            .map_err(wallet_read_error)?,
        None => None,
    };
    let payer = match hd.fee_mode == FEE_MODE_SIGNER && tipped {
        true => chain_exec::fees::wallet_payer(state, rules, hd, op, 0, 1, t_ms, &|| named.or(entry0))
            .map_err(wallet_read_error)?,
        false => None,
    };
    let foreign = match payer {
        Some(w) => match chain_exec::wallet::in_force(state, &w, t_ms)? {
            Some(r) if h::holds_wallet(&r.policy) => tip,
            _ => 0,
        },
        None => 0,
    };
    Ok(own + foreign)
}

/// Who pays the draft's fee as the head stands (P61 6.3), chosen by
/// step 9's own rule (`chain_exec::fees::wallet_payer`): `{ kind:
/// "identity", account: <principal id> }` while `Balance[PRINCIPAL p]`
/// covers the whole reservation at the draft's terms, else `{ kind:
/// "wallet", account: <address> }`, the signing wallet or, for a session
/// key, the identity's anchor wallet. Before rule version 7 an identity
/// always pays its own fees; at principal zero the signing wallet's
/// address account pays. A guide: the block's base fees and the balances
/// when it lands decide, as they decide whether the payer covers it.
///
/// Null where no balance pays: AWARD_CLAIM (its claimable pays),
/// PENDING_CLAIM, STANDING_CLAIM and a currency HASHLOCK_CLAIM
/// (their claimed totals). Also null for a
/// principal-zero signer whose keyId is no address (a session key), which
/// admission refuses (header rule 4) but which the draft still makes, as it
/// did before this field. AWARD_DELIVERY_SET at principal zero is the
/// signing wallet's, its Balance[ADDRESS] paying (6.3's [L] row).
///
/// A session key's draft with a tip that the anchor wallet would pay is
/// refused, 0x0305 naming header field 15, as step 9 refuses it.
#[allow(clippy::too_many_arguments)]
pub(super) fn fee_payer(
    state: &chain_state::State,
    rules: &chain_tx::rules::Rules,
    fee_rules: &chain_econ::fees::FeeRules,
    base: &[(u8, u128)],
    size: u64,
    hd: &TxHeader,
    op: &Op,
    t_ms: u64,
    entry0: Option<[u8; 20]>,
) -> Result<J, ApiError> {
    let wallet = |a: &[u8; 20]| json!({ "kind": "wallet", "account": h(a) });
    let zero = hd.principal == ZERO32;
    // The bound relayer pays from this job's earnings. A self-paid
    // settlement may count only a return this signer can receive now.
    if zero && hd.fee_mode == FEE_MODE_SIGNER && chain_tx::actions::active(rules) {
        let currency = &rules.currency_asset;
        let coverage = match op {
            Op::DeliveryFeeClaim(o) => {
                chain_exec::jobs::check_claim(state, hd, o, t_ms, currency).map_err(|e| match e {
                    chain_exec::Fail::Rule(r) => reject_error(r, "Check the job, relayer and claim deadline."),
                    chain_exec::Fail::Stop(e) => e.into(),
                })?;
                Some((Payer::ClaimedTotal, chain_exec::jobs::claimed_pay(state, &o.job_id)?, J::Null))
            }
            Op::DeliveryJobSettle(o) => {
                let a = word_address(&hd.key_id).ok_or_else(|| bad("The settlement needs a wallet address."))?;
                Some((Payer::AddressAccount, chain_exec::jobs::settle_coverage(state, &a, o, currency)?, wallet(&a)))
            }
            _ => None,
        };
        if let Some((payer, available, result)) = coverage {
            let terms = TxTerms::new(size, hd.max_work, hd.max_fee, hd.tip_per_ru);
            fee_rules
                .fee(base, terms, payer, available, None)
                .map_err(|_| ApiError::unavailable("The job fee is unavailable."))?
                .cover(None)
                .map_err(|r| {
                    reject_error(Reject { code: r.code, detail: r.detail }, "The job payment cannot cover this fee.")
                })?;
            return Ok(result);
        }
    }
    // A standing claim pays from its proceeds even when the identity has funds.
    // The hashlock handler accepts principal zero only for a currency claim.
    // Other assets use the identity or its wallet below.
    let from_claim = matches!(op, Op::Devnet(body) if body.row().code == chain_tx::standing::CLAIM
        || (zero && body.row().code == chain_tx::r19_bridge::CLAIM));
    if from_claim || matches!(op, Op::AwardClaim(_) | Op::PendingClaim(_)) {
        return Ok(J::Null);
    }
    if zero {
        return Ok(chain_tx::hash::word_address(&hd.key_id).map_or(J::Null, |a| wallet(&a)));
    }
    let terms = TxTerms::new(size, hd.max_work, hd.max_fee, hd.tip_per_ru);
    let reserve = fee_rules
        .fee(base, terms, Payer::Principal, u128::MAX, None)
        .map_err(|_| ApiError::unavailable("the fee couldn't be figured"))?
        .reserve();
    let cur = &rules.currency_asset;
    // P61 "Private groups": a group's epoch key's entry is paid by the
    // group's payer as step 9 chooses (`fees::cover_epoch`): its leftover,
    // `Balance[PRINCIPAL payer]`, when that holds the whole reservation,
    // else `payerWallet`'s address; never the group handle. Null for a
    // handle with no group, which admission refuses (0x2510).
    if hd.is_epoch_key() {
        let Some(group) = chain_exec::private_groups::group_of(state, &hd.principal)? else { return Ok(J::Null) };
        let held = chain_exec::money::balance(state, chain_state::keys::HolderKind::Principal, &group.payer, cur)?;
        return Ok(if held >= reserve {
            json!({ "kind": "identity", "account": h32(&group.payer) })
        } else {
            wallet(&group.payer_wallet)
        });
    }
    let held = chain_exec::money::balance(state, chain_state::keys::HolderKind::Principal, &hd.principal, cur)?;
    // From rule version 10 a keyId that names a member of a shared account
    // binds entry 0's key to that member, which then pays a short
    // account's fee (`envelope::check_shared_signers`): a key that counts
    // for it stands for entry 0 here, whatever key the request shows. When
    // no key counts for this member, the request's entry 0 stands.
    let named = match chain_tx::hash::word_address(&hd.key_id).filter(|_| hd.auth_ref == ZERO32) {
        Some(k) => chain_exec::signer::shared_key_for_member(state, rules, &hd.principal, &k, op.code(), t_ms)
            .map_err(wallet_read_error)?,
        None => None,
    };
    let entry0 = named.or(entry0);
    let payer = chain_exec::fees::wallet_payer(state, rules, hd, op, held, reserve, t_ms, &|| entry0);
    Ok(match payer.map_err(wallet_read_error)? {
        // Step 9's tip rule (chain-exec's `fees::cover`): a session key's
        // transaction the anchor pays carries no tip, so no draft of one is
        // made.
        Some(_) if hd.is_session_key() && hd.tip_per_ru > 0 => {
            let r = Reject::header(chain_tx::codes::FEE_UNCOVERED, chain_exec::fees::TIP_PER_RU_FIELD);
            return Err(reject_error(r, NO_SESSION_KEY_TIP_WORDS));
        }
        Some(w) => wallet(&w),
        // The account's own balance: a shared account's or an identity's.
        None => {
            let pk = chain_state::keys::principal(&hd.principal);
            let shared = chain_state::records::exists(state, &pk)?
                && chain_exec::typed::get::<chain_exec::typed::Principal, _>(state, &pk)?.kind
                    == chain_exec::typed::Principal::SHARED;
            json!({ "kind": if shared { "shared" } else { "identity" }, "account": h32(&hd.principal) })
        }
    })
}

/// What step 9 reads of state for a rule-version-7 operation's bound
/// (P61 5.4): the named VoterBudget's `activeVotes` (VOTE_SET,
/// VOTE_RELEASE) and Decision's `livePauses` (the pauses, SETTLEMENT_REQUEST)
/// in the head's state, with room for [`STORED_VOTES_MARGIN`] more votes
/// and one more pause before the operation lands, within their bounds. The
/// most when the head can't be read.
pub(super) fn stored_bound(
    head: &super::Side,
    op: &Op,
    principal: &B32,
    rules: &chain_tx::rules::Rules,
) -> chain_tx::work::Stored {
    let most = chain_tx::work::Stored::most(rules);
    match chain_exec::tx::stored_for_admission(&head.state, op, principal) {
        Ok(st) => chain_tx::work::Stored {
            active_votes: st.active_votes.saturating_add(STORED_VOTES_MARGIN).min(most.active_votes),
            live_pauses: st.live_pauses.saturating_add(1).min(most.live_pauses),
        },
        Err(_) => most,
    }
}

/// Votes a voter may add between a draft and its block.
pub const STORED_VOTES_MARGIN: u32 = 8;

/// The signed bytes a submit carries: `signed`, or `unsigned` with
/// `signatures` (each `role`, `keyType`, `sig`, optional `proof`).
pub fn signed_bytes(o: &Map<String, J>) -> Result<Vec<u8>, ApiError> {
    signed_bytes_at(o, None)
}

pub(super) fn signed_bytes_at(o: &Map<String, J>, active: Option<&Rules>) -> Result<Vec<u8>, ApiError> {
    let hex = |s: &str, what: &str| {
        s.starts_with("0x").then(|| chain_tx::hash::unhex(s)).flatten().ok_or_else(|| bad(format!("{what}: 0x hex")))
    };
    if let Some(s) = o.get("signed").and_then(J::as_str) {
        return hex(s, "signed");
    }
    let unsigned = hex(
        o.get("unsigned").and_then(J::as_str).ok_or_else(|| bad("signed, or unsigned and signatures"))?,
        "unsigned",
    )?;
    // The unsigned bytes with an empty list read as a whole transaction;
    // the list given replaces it.
    let mut whole = unsigned;
    encode_signatures(&[], &mut whole);
    let mut tx = SignedTx::decode(&whole)
        .or_else(|original| {
            let Some(rules) = active else { return Err(original) };
            let tx = SignedTx::decode_admitted(&whole, rules).map_err(|_| original)?;
            // The wallet returns a draft as unsigned bytes and a list.
            // Select additional schemas only for joint or paid-ticket rules.
            // Require exactly the bytes the wallet saw, then attach the list.
            // Both forms of submit still pass through the same precheck.
            if !(rules.joint_19() || crate::send::ticket_payment(rules, tx.op_type, tx.op_version))
                || rules.network_id != tx.network_id
                || rules.version != tx.header.rule_version
                || tx.encode().ok().as_ref() != Some(&whole)
            {
                return Err(original);
            }
            if envelope::champion_registry_in(&tx.network_id, rules.version, tx.op_type, tx.op_version, Some(rules))
                .is_some()
                && envelope::champion_draft(rules, tx.op_type, tx.op_version, &tx.body).is_none()
            {
                return Err(original);
            }
            Ok(tx)
        })
        .map_err(|r| reject_error(r, "the unsigned bytes"))?;
    let list = o.get("signatures").and_then(J::as_array).ok_or_else(|| bad("signatures: a list"))?;
    let mut sigs = Vec::with_capacity(list.len());
    // A role left out: entry 0 the signer's; entry 1 the sponsor's in fee
    // mode 2, else the joiner's.
    let default_role = |i: usize| match i {
        0 => ROLE_SIGNER,
        1 if tx.header.fee_mode == 2 => ROLE_SPONSOR,
        _ => ROLE_JOINER,
    };
    for (i, s) in list.iter().enumerate() {
        let role = u64_of(s.get("role"), "role")?.unwrap_or(u64::from(default_role(i)));
        let key_type = u64_of(s.get("keyType"), "keyType")?.unwrap_or(1);
        let sig = hex(s.get("sig").and_then(J::as_str).ok_or_else(|| bad("sig: 0x hex"))?, "sig")?;
        let proof = match s.get("proof").and_then(J::as_str) {
            Some(p) => hex(p, "proof")?,
            None => Vec::new(),
        };
        sigs.push(SigEntry {
            role: u8::try_from(role).map_err(|_| bad("role"))?,
            key_type: u8::try_from(key_type).map_err(|_| bad("keyType"))?,
            sig,
            proof,
        });
    }
    tx.signatures = sigs;
    tx.encode().map_err(|e| bad(format!("the signed form doesn't encode: {}", e.0)))
}

/// Steps 1 to 7 at the head's next slot, and step 8 for a wallet's
/// signatures: what a submit checks before the driver sees it.
pub fn precheck(views: &Views, bytes: &[u8]) -> Result<envelope::Admitted, ApiError> {
    let slot = views.head.at.slot.saturating_add(1);
    let rules = views.schedule.rules_at(slot).ok_or_else(|| ApiError::unavailable("no rule set at the next slot"))?;
    let a = envelope::admit(bytes, rules).map_err(|r| reject_error(r, ""))?;
    let tau = views.schedule.slot_start_ms(slot).unwrap_or(views.made_ms);
    envelope::check_window(&a.tx.header, tau).map_err(|r| reject_error(r, ""))?;
    // Step 8 needs no state for a wallet's key (keyType 1, 5 or 6): a
    // keyType 5 or 6 key travels in its proof. A session key's (keyType 2)
    // is the driver's, which reads its record. A delegate's entry 0
    // (keyType 24) is recovered here too, and its order and one-entry rules
    // checked. Whether the key is the wallet's delegate reads the record,
    // so that is the driver's.
    if matches!(a.tx.header.key_type, SECP256K1 | KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN | KEY_TYPE_DELEGATE) {
        let policy = wallet_policy(views, rules, &a, tau)?;
        // From rule version 11 a merge's one key once, and from rule version
        // 17 one key signs once by key address too (`cosign`).
        envelope::verify_signature_under(&a, None, policy, rules, &Native).map_err(|r| reject_error(r, ""))?;
    }
    // P61 "Private groups": a group's epoch key, against its group's key at
    // the head (0x2510 for a handle with no group).
    if a.tx.header.key_type == GROUP_EPOCH {
        let key = match chain_exec::private_groups::epoch_key(&views.head.state, &a.tx.header) {
            Ok(k) => k,
            Err(chain_exec::Fail::Rule(r)) => return Err(reject_error(r, "")),
            Err(chain_exec::Fail::Stop(_)) => return Err(ApiError::unavailable("the group couldn't be read")),
        };
        envelope::verify_signature(&a, Some(&key), &Native).map_err(|r| reject_error(r, ""))?;
    }
    Ok(a)
}

/// `POST /v1/submit`.
pub fn submit(hub: &Hub, body: &[u8]) -> Result<J, ApiError> {
    submit_within(hub, body, SUBMIT_WAIT)
}

/// [`submit`], waiting `wait` for the pool's answer: a test's own wait, so
/// its timeout (504) is pinned without waiting [`SUBMIT_WAIT`].
pub(super) fn submit_within(hub: &Hub, body: &[u8], wait: Duration) -> Result<J, ApiError> {
    hub.count(&hub.counts.submitted);
    let views = hub.views().ok_or_else(|| ApiError::unavailable("no chain state yet"))?;
    let req: J = serde_json::from_slice(body).map_err(|e| bad(format!("a JSON object: {e}")))?;
    let o = req.as_object().ok_or_else(|| bad("a JSON object"))?;
    let active = views.schedule.rules_at(views.head.at.slot.saturating_add(1));
    let selected =
        active.is_some_and(|r| r.joint_19() || (cfg!(feature = "test-clock") && r.private_ticket_payments()));
    let bytes = if selected { signed_bytes_at(o, active)? } else { signed_bytes(o)? };
    let a = precheck(&views, &bytes)?;
    let driver = hub.driver().ok_or_else(|| ApiError::unavailable("the node's pool isn't running"))?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let reply: chain_node::read::ports::OwnReply = Box::new(move |v| {
        let _ = tx.send(v);
    });
    if !(driver.relay)(bytes, reply) {
        return Err(ApiError::unavailable(node_api::chain::POOL_BUSY));
    }
    match rx.recv_timeout(wait) {
        Ok(Some(Ok(added))) => {
            hub.count(&hub.counts.relayed);
            Ok(json!({
                "txId": h32(&added.tx_id),
                "accepted": true,
                "eligibleAt": added.eligible_ms,
                "opType": a.tx.op_type,
            }))
        }
        Ok(Some(Err(refused))) => {
            let mut e = reject_error(refused.reject, refused.words);
            e.message = format!("{} (txId {})", e.message, h32(&a.tx_id));
            Err(e)
        }
        Ok(None) => Err(ApiError::unavailable("this node runs no pool")),
        Err(_) => Err(ApiError::new(504, "timeout", "the node's pool didn't answer in time; ask GET /v1/tx/{txId}")),
    }
}

/// `GET /v1/tx/{id}`: in a block on the node's chain (final or not, with
/// its result; `final` says which, since a failed one reads "failed"
/// either way, and only a final block's result stands), held in the pool,
/// or neither (404). Neither only when the
/// node has read its chain and its pool answered: without a read, or with
/// no answer from the pool, it hasn't looked everywhere, and it says so
/// (503) rather than "not here", which a page could take for "never
/// landed". `row` is the transaction as an identity's or an account's list
/// gives it (`txs::tx_row`), its operation's body included; null when no
/// block on the chain holds it.
pub fn tx_status(hub: &Hub, id: &B32) -> Result<J, ApiError> {
    let driver = hub.driver().ok_or_else(|| ApiError::unavailable("the node's chain isn't running"))?;
    let read = (driver.read)();
    if let Some(read) = &read {
        let ix = crate::awards::lock(read);
        let found = ix.tx(id, &**read).and_then(|at| {
            let (b, t) = ix.tx_at(&at)?;
            let fin = ix.is_final_on(&b.root, &**read);
            let ok = t.result.is_none_or(|r| r.code == chain_tx::codes::OK);
            Some(json!({
                "txId": h32(id),
                "status": if !ok { "failed" } else if fin { "final" } else { "in_block" },
                "final": fin,
                "height": b.height,
                "block": h32(&b.root),
                "position": t.position,
                "opType": t.op_type,
                "result": t.result.map(|r| json!({
                    "code": format!("0x{:04x}", r.code),
                    "name": chain_tx::codes::name(r.code),
                    "detail": r.detail,
                    "feePaid": r.fee_paid.to_string(),
                    "ruUsed": r.ru_used,
                })),
            }))
        });
        // The row reads its block's bytes on the driver's thread, so the
        // index is let go first.
        drop(ix);
        if let Some(mut j) = found {
            j["row"] = super::txs::tx_row(hub, read, id);
            return Ok(j);
        }
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let reply: chain_node::read::ports::Holds = Box::new(move |v| {
        let _ = tx.send(v);
    });
    // The pool's answer: held or not, or none (the ask refused, or no
    // answer within SUBMIT_WAIT), which says nothing either way.
    let held = if (driver.holds)(vec![*id], reply) {
        rx.recv_timeout(SUBMIT_WAIT).ok().and_then(|v| v.first().copied())
    } else {
        None
    };
    match (held, read.is_some()) {
        (Some(true), _) => Ok(json!({ "txId": h32(id), "status": "pending", "row": J::Null })),
        (Some(false), true) => {
            Err(ApiError::not_found("neither a block on this node's chain nor its pool holds that transaction"))
        }
        (_, false) => Err(ApiError::unavailable("this node hasn't read its chain yet; ask again shortly")),
        (None, true) => Err(ApiError::unavailable(
            "that transaction isn't in a block on this node's chain, and its pool didn't answer; ask again shortly",
        )),
    }
}

/// `GET /v1/ops`: the operations the rule version at the head's next slot
/// runs, each with its EIP-712 primary type and body fields; a variant
/// body's (SERVING_GRANT's) with each case's instead, under `variant`.
pub fn ops_json(views: &Views) -> Result<J, ApiError> {
    let slot = views.head.at.slot.saturating_add(1);
    let rules = views.schedule.rules_at(slot).ok_or_else(|| ApiError::unavailable("no rule set at the next slot"))?;
    let fields = |reg: &chain_tx::schema::Registry, primary: &str| -> Option<Vec<J>> {
        let body = reg.fields(&format!("{primary}Body"))?;
        Some(body.iter().map(|(n, ty)| json!({ "name": n, "type": ty.eip712_name() })).collect())
    };
    let joint = views.network_id == rules.network_id && rules.joint_19();
    let actions = joint && chain_tx::actions::active(rules);
    let rehearsal = views.network_id == rules.network_id && rules.private_full_19();
    let rows: Vec<J> = rules
        .ops
        .iter()
        .filter_map(|(t, v)| {
            let form = (*t, *v);
            if crate::send::needs_action_rules(*t, *v)
                && !(actions
                    || (joint && crate::send::prior_mirror(*t, *v, rules))
                    || (rehearsal && crate::send::rehearsal_form(*t, *v, rules)))
            {
                return None;
            }
            let extra = if actions {
                envelope::wallet_form_registry_in(&views.network_id, rules.version, *t, *v, Some(rules)).ok()?
            } else {
                None
            };
            let reg = if let Some(extra) = extra {
                extra
            } else if rehearsal {
                registry()
            } else if matches!(*t, 0x1103 | 0x1109 | 0x110d | 0x1112..=0x1114) {
                envelope::champion_registry_in(&views.network_id, rules.version, *t, *v, Some(rules))?
            } else if joint && form == (chain_tx::mixed::MIXED_REQUEST, chain_tx::mixed::VERSION) {
                chain_tx::schema::mixed_registry()
            } else if joint && chain_tx::binding_release::FORMS.contains(&form) {
                chain_tx::schema::binding_registry()
            } else if joint && form == (chain_tx::r19_bridge::REFUND, 2) {
                chain_tx::schema::joint_delivery_registry()
            } else if joint && chain_tx::versions::JOINT_OPS.contains(&form) {
                chain_tx::schema::joint_registry()
            } else {
                registry()
            };
            // Rule version 15's variant forms (proposed): one case for each
            // listed pair, its primary type and body, chosen by the body's
            // `opType` and `opVersion`.
            if chain_tx::proposal_actions::is_variant_form(*t, *v) {
                let pairs = chain_tx::proposal_actions::PAIRS.iter().map(|(pair, _)| *pair);
                // Only creation shares the pair form. NETWORK approvals and
                // execution use their own forms.
                let pairs = pairs.chain(network_pairs(rules, *t));
                let cases = pairs
                    .map(|pair| {
                        let p = chain_tx::proposal_actions::variant_primary(*t, *v, pair)?;
                        Some(
                            json!({ "opType": pair.0, "opVersion": pair.1, "primaryType": p, "body": fields(reg, p)? }),
                        )
                    })
                    .collect::<Option<Vec<J>>>()?;
                return Some(json!({
                    "opType": t,
                    "opVersion": v,
                    "name": reg.op(*t).map(|d| d.name),
                    "primaryType": J::Null,
                    "body": J::Null,
                    "variant": json!({ "caseType": "pair", "cases": cases }),
                    "principalZero": rules.proposal_actions(),
                }));
            }
            let primary = reg.primary_type(*t, *v)?;
            let (primary, body, variant) = match reg.variant_cases(*t, *v) {
                Some(cases) => {
                    let cases = cases
                        .iter()
                        .map(|(c, p)| Some(json!({ "variantCase": c, "primaryType": p, "body": fields(reg, p)? })))
                        .collect::<Option<Vec<J>>>()?;
                    (J::Null, J::Null, json!({ "caseType": "uint16", "cases": cases }))
                }
                None => (json!(primary), J::Array(fields(reg, primary)?), J::Null),
            };
            Some(json!({
                "opType": t,
                "opVersion": v,
                "name": reg.op(*t).map(|d| d.name),
                "primaryType": primary,
                "body": body,
                "variant": variant,
                "principalZero": (rules.principal_zero_ops.contains(t) && !mirror_requires_principal(rules, *t)
                    && !(joint && *t == 0x1441 && *v != 2))
                    || (rules.proposal_actions() && chain_tx::proposal_actions::OPS.contains(&(*t, *v))),
            }))
        })
        .collect();
    // rejoinWaitMs: how long a wallet removed from an identity waits before
    // it joins or starts another (null where the rule set has no native
    // membership), so a client says the chain's wait, not one of its own.
    Ok(json!({
        "ruleVersion": rules.version,
        "currencyAsset": h32(&rules.currency_asset),
        "rejoinWaitMs": rules.native_membership().then_some(rules.rejoin_wait_ms),
        // maxWalletsPerIdentity (0x0613): the most wallets one identity
        // holds (null where the rule set has no identities), so a client
        // states the chain's number, not one of its own.
        "maxWalletsPerIdentity": rules.identities().then_some(rules.max_wallets_per_identity),
        // maxValidatorKeysPerAccount (0x0405): the most validator keys one
        // account's authorization lists, which every rule set sets.
        "maxValidatorKeysPerAccount": rules.max_validator_keys_per_account,
        // The longest a transaction may be valid, expiresAt - notBefore
        // (1.5's rule 9): a draft's window must fit it.
        "maxValidityMs": rules.max_validity_ms,
        // assetCreateFee: what ASSET_CREATE's handler takes from the signing
        // wallet beside the transaction's fee, in base units of the
        // currency (null where the rule set has no created assets), so a
        // client names it before anyone signs.
        "assetCreateFee": rules.assets().then(|| rules.asset_create_fee.to_string()),
        // nft: the 6529 NFT's terms a screen names before anyone signs
        // (null where the rule set has no 6529 NFT): the fees COLLECTION_
        // CREATE and WORK_CREATE take from the signing wallet beside the
        // transaction's fee, the lists' bounds, how long a draft waits for
        // its creators, and how long a held send waits to be claimed.
        "nft": rules.nft().then(|| {
            json!({
                "collectionCreateFee": rules.collection_create_fee.to_string(),
                "workCreateFee": rules.work_create_fee.to_string(),
                "maxWorkCreators": rules.max_work_creators,
                "maxWorkClasses": rules.max_work_classes,
                "maxSplitRecipients": rules.max_split_recipients,
                "maxMintRecipients": rules.max_mint_recipients,
                "maxMintUnits": rules.max_mint_units,
                "maxRoyaltyBps": rules.max_royalty_bps,
                "draftLifeMs": rules.draft_life_ms,
                "heldSends": rules.nft_held(),
                "receiptExpiryMs": rules.receipt_expiry_ms,
                "maxReceiptsPerRecipient": rules.max_receipts_per_recipient,
                "maxReceiptsPerSender": rules.max_receipts_per_sender,
            })
        }),
        // Signing rules (1.9): how long looser rules and a recovery wait,
        // and the fees, in base units, an account with rules may be
        // charged in a day for transactions whose signers don't meet its
        // MONEY rule, so a client says the chain's figures.
        "policyDelayMs": rules.policy_delay_ms.to_string(),
        "recoveryDelayMs": rules.recovery_delay_ms.to_string(),
        "policyFeePerDay": rules.policy_fee_per_day.to_string(),
        // Proposals (1.12, rule version 10): the longest a proposal takes
        // approvals, expiresAt - the block's time; null before the row.
        "maxProposalMs": rules.proposals().then(|| rules.max_proposal_ms.to_string()),
        // and the most approvals one PROPOSAL_APPROVE carries
        // (`proposals::max_approvals`: 43 under the wallet rules, 44
        // without), which an app's batch keeps to
        "maxApprovalsPerTx": rules.proposals().then(|| chain_tx::proposals::max_approvals(rules)),
        // What one transaction carries and what step 9 charges for it, so
        // an app checks that a shared wallet's rules can be met in one
        // (assets/fit.js); null where the rule set has no shared wallets.
        "fit": rules.runs(code::SHARED_CREATE, 1).then(|| fit_json(rules)),
        "ops": rows,
    }))
}

/// The figures of `ops_json`'s `fit`: the signature list's and the
/// transaction's limits (header.rs, envelope.rs, the rule set's maxTxBytes
/// and maxTxWork), sigWork by key type, and work.rs's `admission_bound`
/// parts for POLICY_SET and RECOVERY_START at the rule set's prices: the
/// co-signer's reads, the AccountPolicy read, the envelope's state and the
/// record's bound bytes, each member's reads, the subset charge and each
/// operation's opWork as it starts; and step 9's read of each member's
/// wallet record (chain-exec `signer::member_wallets_read`): the absent
/// read, or a wallet record's read at its bound.
pub fn fit_json(rules: &chain_tx::rules::Rules) -> J {
    use chain_tx::work;
    let p = rules.prices();
    let none = chain_tx::shared::Policy { version: 1, members: vec![], nodes: vec![] };
    let record = work::handler_bound_bytes_under(&Op::PolicySet(none), rules);
    json!({
        "maxSignatures": chain_tx::header::MAX_SIGNATURES,
        "maxCosigners": rules.max_cosigners,
        "maxTxBytes": rules.max_tx_bytes,
        "maxTxWork": rules.max_tx_work,
        "stateRuPerByte": rules.state_ru_per_byte,
        "sigWork": {
            "1": work::sig_work(SECP256K1),
            "5": work::sig_work(KEY_TYPE_P256),
            "6": work::sig_work(KEY_TYPE_WEBAUTHN),
        },
        "cosigner": p.cosigner(),
        "policyReadMax": work::POLICY_READ_MAX,
        "envelopeStateBytes": work::ENVELOPE_STATE_BYTES,
        "policyRecordBytes": record,
        "newMember": p.new_member(),
        "boundMember": p.bound_member(),
        "subset": p.subset(),
        "base": {
            "POLICY_SET": work::base_op_work_in(code::POLICY_SET, rules),
            "RECOVERY_START": work::base_op_work_in(code::RECOVERY_START, rules),
        },
        "absent": p.absent(),
        "memberRecordReadMax": chain_tx::wallet_rules::WALLET_POLICY_READ_MAX,
    })
}
