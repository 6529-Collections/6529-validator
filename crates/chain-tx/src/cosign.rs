//! Co-signing through a wallet's own rules (P61 "Co-signing through a
//! wallet's own rules: rule version 17"): what the
//! row puts in a rule version's definition (`open`), its key and entry
//! (`entry_params_at`, `key_faults`, 3.2's [17] floor), the WALLET_COSIGNER
//! entry (role 8) and the message its key signs (`message`), step 5's and
//! step 8's rules for it, and step 9's signer check for a shared account
//! and for an identity with a policy in force (`check`, `check_reading`),
//! with the "needs two members" test, the CoSpend bucket and the section's
//! prices. chain-exec reads state for it (its own `cosign`), only what the
//! list names, writes CoSpend and meters the reads. Rule version 17's row
//! of the first chain's table (`versions::FIRST_CHAIN`) calls `open` from
//! its `define`, last, with `params::KEYS_COSIGN` in its `keys_added` and
//! `entry_params_at(17)` in its entry; no row before it does.
//!
//! - **The entry.** Role 8's `proof` is the 20-byte address of the member
//!   wallet it signs for, then the key type's own proof: nothing for keyType
//!   1, keyDesc5 for keyType 5, a WebAuthnProof for keyType 6. Its key signs
//!   `WalletCosign(bytes32 txId,address wallet)` in the transaction's
//!   EIP-712 domain, never the txId, and a passkey's batch is empty.
//! - **Step 5.** Role-8 entries follow entry 0, a joiner and the
//!   co-signers, and come before NEW_SIGNER entries; each is keyType 1, 5 or
//!   6 with its `sig` length and a proof of at least 20 bytes, exactly 20 for
//!   keyType 1; role 8 is open only with entry 0 a wallet signer, a non-zero
//!   principal and none of IDENTITY_KEEP, IDENTITY_LEAVE and IDENTITY_MERGE.
//!   Each failure is 0x010F naming the entry (`envelope::check_signature_list`).
//! - **Step 8.** Each role-8 entry verified over its message; from the row a
//!   key signs once whatever its role, a fee mode 2 sponsor's included, by
//!   key address, beside 1.29's rule on `Q`; role-8 entries strictly
//!   ascending by (wallet, key address) (`envelope::verify_signature_under`).
//! - **Step 9** (`check`): the gate for transactions signed before the row,
//!   entry 0, the co-signers and the role-8 entries each counted for the
//!   wallet its signer chose, each wallet with rules checked by its own rule
//!   for the class its table gives, the phone-alone relief with CoSpend, the
//!   principal's rule, the tip rule and the fee allowance.

use crate::codes::{self, Reject};
use crate::envelope::{self, Admitted};
use crate::hash::{address_word, keccak256, keccak256_parts, word_address, B32, ZERO32};
use crate::header::{SigEntry, ROLE_WALLET_COSIGNER};
use crate::ops::{code, Op};
use crate::params::{key_type, Param, WALLET_COSIGN_FROM_RULE_VERSION};
use crate::passkeys::{KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use crate::rules::Rules;
use crate::shared::{self, class, Policy, PolicyNode, MEMBER_WALLET};
use crate::sig;
use crate::versions::Definition;
use crate::wallet_rules::{self, Bucket, EscrowRead, WalletOp, WalletPolicy};

// ---------------------------------------------------------------- numbers

/// The signature role (9.3, proposed): a key of a member wallet with rules,
/// naming that wallet.
pub const ROLE: u8 = ROLE_WALLET_COSIGNER;

/// CoSpend's family (4.3, proposed): `CoSpend[bytes32 account] = (uint128
/// used, uint64 atMs)`, keyed by a member wallet's address word.
pub const FAMILY_CO_SPEND: u16 = 0x0139;

/// The row's entry value of walletCosignFromRuleVersion: its own rule
/// version.
pub const FROM_RULE_VERSION: u32 = 17;

/// The bytes of the wallet a role-8 entry's `proof` starts with.
pub const WALLET_BYTES: usize = 20;

/// `encodeType(WalletCosign)`.
pub const ENCODE_TYPE: &str = "WalletCosign(bytes32 txId,address wallet)";

/// `keccak256(encodeType(WalletCosign))`, as the spec gives it.
pub const TYPE_HASH: B32 = [
    0xd6, 0x52, 0x99, 0xf1, 0xa1, 0x3a, 0x0b, 0xd4, 0xaa, 0x8b, 0x60, 0x0e, 0xbb, 0xa7, 0x29, 0x44, 0xb4, 0x76, 0x37,
    0xeb, 0x8d, 0x1f, 0x79, 0xad, 0x04, 0x73, 0xb0, 0x76, 0x48, 0xf1, 0x5e, 0xb8,
];

// ---------------------------------------------------------------- the row

/// Puts co-signing through a wallet's own rules into `d`, over the
/// definition before it, which holds the wallet rules (`wallet_rules::open`)
/// and the shared accounts row once the rows are composed. The
/// definition gains this one flag and no operation. Opening it twice
/// changes nothing.
pub fn open(d: &mut Definition) {
    d.wallet_cosign = true;
}

/// The row's entry params (3.3) at rule version `v`, the row's number:
/// walletCosignFromRuleVersion `v`, at its key's CE width. Empty if the key
/// had no width of at most 16 bytes, which every 3.2 key has: the entry
/// would then set no key, and `key_faults` refuses the rule set it makes.
pub fn entry_params_at(v: u32) -> Vec<Param> {
    let bytes = u128::from(v).to_be_bytes();
    let value = key_type(WALLET_COSIGN_FROM_RULE_VERSION)
        .and_then(|t| bytes.len().checked_sub(t.width()))
        .and_then(|from| bytes.get(from..));
    let Some(value) = value else { return Vec::new() };
    vec![(WALLET_COSIGN_FROM_RULE_VERSION, value.to_vec())]
}

/// 3.2's [17] floor's flat part: `maxTxWork` at least 5,990,000.
pub const FLOOR_FLAT: u64 = 5_990_000;
/// [16]'s formula, which [17] keeps: 5,890,804 + 1,659 x `stateRuPerByte`.
pub const FLOOR_BASE: u64 = 5_890_804;
pub const FLOOR_PER_BYTE: u64 = 1_659;
/// [17]'s bound on `stateRuPerByte`.
pub const STATE_RU_PER_BYTE_MOST: u32 = 51;

/// 3.2's [17] floor on `maxTxWork` at `stateRuPerByte` `s`: the larger of
/// 5,990,000 and 5,890,804 + 1,659 x `s`.
pub fn floor(s: u32) -> u64 {
    FLOOR_FLAT.max(FLOOR_BASE.saturating_add(FLOOR_PER_BYTE.saturating_mul(u64::from(s))))
}

/// The fault [17]'s `maxTxWork` floor names.
pub const FLOOR_FAULT: &str =
    "maxTxWork at least the larger of 5,990,000 and 5,890,804 + 1,659 x stateRuPerByte (co-signing, [17])";
/// The fault [17]'s `stateRuPerByte` bound names.
pub const STATE_RU_FAULT: &str = "stateRuPerByte at most 51 (co-signing, [17])";
/// The fault for a rule set that registers walletCosignFromRuleVersion
/// without opening the section, or opens it without the key.
pub const ONE_GATE_FAULT: &str =
    "walletCosignFromRuleVersion registered exactly where the definition opens co-signing (co-signing)";

/// 3.2's rules for the row (P61 "Co-signing through a wallet's own rules:
/// rule version 17", [17]), where the rule set registers
/// walletCosignFromRuleVersion (`has`) or its definition opens the
/// section: both, never one without the other; the key from 1 to the
/// entry's own rule version, so no entry
/// refuses a transaction signed for the version in force; `maxTxWork` at
/// least [17]'s floor, in place of [16]'s, which it passes at every
/// `stateRuPerByte`; and `stateRuPerByte` at most 51. `Rules::faults` runs
/// it, so it holds from the row that registers `KEYS_COSIGN` and calls
/// `open`, and never before it.
pub fn key_faults(r: &Rules, has: &dyn Fn(u16) -> bool) -> Vec<&'static str> {
    let mut bad = Vec::new();
    let (key, open) = (has(WALLET_COSIGN_FROM_RULE_VERSION), r.wallet_cosign_open());
    if !key && !open {
        return bad;
    }
    // The spec gives the Definition no field: the key is the gate, and the
    // flag stands for it, never apart from it.
    if key != open {
        bad.push(ONE_GATE_FAULT);
    }
    if !(1..=r.version).contains(&r.wallet_cosign_from_rule_version) {
        bad.push("walletCosignFromRuleVersion from 1 to the entry's own rule version (co-signing)");
    }
    if r.max_tx_work < floor(r.state_ru_per_byte) {
        bad.push(FLOOR_FAULT);
    }
    if r.state_ru_per_byte > STATE_RU_PER_BYTE_MOST {
        bad.push(STATE_RU_FAULT);
    }
    bad
}

/// A rule set with co-signing opened over `r`'s definition and its key's
/// value set directly, whatever `r`'s registry, as a test composes it over
/// a rule set before row 17's; walletCosignFromRuleVersion `from`.
/// Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(mut r: Rules, from: u32) -> Rules {
    let mut d = Definition::of(&r);
    open(&mut d);
    r.define(&d);
    r.wallet_cosign_from_rule_version = from;
    r
}

// ------------------------------------------------------------ the message

/// The message a role-8 key signs for `wallet` (1.1's domain, as 1.34's
/// SponsorApproval is): `m = keccak256(0x19 || 0x01 || domainSeparator ||
/// hashStruct(WalletCosign(txId, wallet)))`, with the transaction's domain
/// separator, so m binds the chain as the txId does, and the wallet, so a
/// relay can't move the signature to another wallet whose policy names the
/// key. Never a transaction's primary type, never the txId.
pub fn message(tx_id: &B32, wallet: &[u8; 20], network_id: &B32) -> B32 {
    keccak256_parts(&[b"\x19\x01", &envelope::domain_separator(network_id), &struct_hash(tx_id, wallet)])
}

/// `hashStruct(WalletCosign(txId, wallet))`: the type hash, the txId and the
/// address as a 32-byte word.
pub fn struct_hash(tx_id: &B32, wallet: &[u8; 20]) -> B32 {
    keccak256_parts(&[&TYPE_HASH, tx_id, &address_word(wallet)])
}

/// `keccak256(encodeType(WalletCosign))`, computed: `TYPE_HASH`.
pub fn type_hash() -> B32 {
    keccak256(ENCODE_TYPE.as_bytes())
}

/// A role-8 entry's `proof`: the wallet's 20 bytes, then the key type's
/// own proof.
pub fn proof(wallet: &[u8; 20], key_proof: &[u8]) -> Vec<u8> {
    [&wallet[..], key_proof].concat()
}

/// A role-8 entry's wallet and its key type's own proof; `None` for a
/// proof shorter than 20 bytes, which step 5 refuses, and step 8 too
/// (0x010F naming the entry).
pub fn split_proof(proof: &[u8]) -> Option<([u8; 20], &[u8])> {
    let (wallet, rest) = proof.split_at_checked(WALLET_BYTES)?;
    Some((wallet.try_into().ok()?, rest))
}

// ---------------------------------------------------------------- step 5

/// Step 5's own rules for a role-8 entry, `entry` counted from 1: keyType
/// 1, or 5 or 6 where the rule set lists them, with 1.29's `sig` length
/// (65, 64, 64), and a proof of at least 20 bytes, exactly 20 for
/// keyType 1. Whether role 8 is open and where it stands are the list's
/// (`role8_open`, `envelope::check_signature_list`). Else 0x010F naming
/// the entry.
pub fn check_entry(s: &SigEntry, entry: usize, rules: &Rules) -> Result<(), Reject> {
    let list = Err(Reject::signatures(codes::SIGNATURE_LIST, u32::try_from(entry).unwrap_or(u32::MAX)));
    let want = match s.key_type {
        1 => 65,
        KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN if rules.key_types.contains(&s.key_type) => 64,
        _ => return list,
    };
    if s.sig.len() != want || s.proof.len() < WALLET_BYTES || (s.key_type == 1 && s.proof.len() != WALLET_BYTES) {
        return list;
    }
    Ok(())
}

/// Whether role 8 is open for a transaction (step 5): under a rule set
/// whose definition opens the section, with entry 0 a wallet signer
/// (keyType 1, 5 or 6 with no `authRef`), a non-zero principal, and an
/// operation other than IDENTITY_KEEP, IDENTITY_LEAVE and IDENTITY_MERGE
/// (1.32 keeps its own list: roles 0, 2 and 5), and none of the AI row's
/// that take one wallet key alone (`ai::one_wallet_key`), as they take no
/// co-signer.
pub fn role8_open(op_type: u16, h: &crate::header::TxHeader, rules: &Rules) -> bool {
    rules.wallet_cosign_open()
        && !h.is_session_key()
        && matches!(h.key_type, 1 | KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN)
        && h.principal != ZERO32
        && !matches!(op_type, code::IDENTITY_KEEP | code::IDENTITY_LEAVE | code::IDENTITY_MERGE)
        && !crate::ai::one_wallet_key(op_type, rules)
}

// ---------------------------------------------------------------- step 8

/// A role-8 entry's wallet, then its key address.
pub type WalletKey = ([u8; 20], [u8; 20]);

/// What step 8 finds for a role-8 entry: its wallet, its key address and
/// its key's `Q` for keyType 5 or 6.
pub type VerifiedEntry = ([u8; 20], [u8; 20], Option<[u8; 33]>);

/// Step 8 for a role-8 entry, `entry` counted from 1: its wallet, its key
/// address and its key's `Q` for keyType 5 or 6. The key signs `message`
/// for the wallet its proof names: keyType 1 recovers its address over m,
/// as entry 0 recovers over the txId (1.4); keyType 5 signs m, e =
/// SHA-256(m); keyType 6 takes m as its WebAuthn challenge with an empty
/// batch. A passkey's checks 1 to 3 come first, as 1.29 orders them; check
/// 4 then refuses any batch, 0x0210 naming the entry. Every other failure
/// is the key type's own, naming the entry (0x0201, 0x0202, 0x0210,
/// 0x0211, 0x0215). Step 5 has checked the lengths.
pub fn verify_entry(
    v: &impl sig::Verifier,
    tx_id: &B32,
    network_id: &B32,
    s: &SigEntry,
    entry: usize,
) -> Result<VerifiedEntry, Reject> {
    let at = |code: u16| Reject::signatures(code, u32::try_from(entry).unwrap_or(u32::MAX));
    let (wallet, key_proof) = split_proof(&s.proof).ok_or(at(codes::SIGNATURE_LIST))?;
    let m = message(tx_id, &wallet, network_id);
    if s.key_type == 1 {
        let sig65: &[u8; 65] = s.sig.as_slice().try_into().map_err(|_| at(codes::SIGNATURE_LIST))?;
        sig::check_secp256k1_encoding(sig65).map_err(|_| at(codes::NONCANONICAL_SIGNATURE))?;
    }
    if s.key_type == KEY_TYPE_WEBAUTHN {
        let p = sig::WebAuthnProof::decode(key_proof).map_err(|e| at(e.code()))?;
        if !p.batch.is_empty() {
            sig::webauthn_checks_1_to_3(&p).map_err(|e| at(e.code()))?;
            return Err(at(crate::passkeys::CLIENT_DATA));
        }
    }
    let key = sig::wallet_signer(v, &m, s.key_type, &s.sig, key_proof).map_err(|e| at(e.code()))?;
    Ok((wallet, key, sig::p256_key_bytes(s.key_type, key_proof)))
}

/// The co-signer addresses step 8 hands on, split: role 2's (and an
/// IDENTITY_MERGE's role 5, which never comes beside role 8), then the
/// role-8 entries' key addresses, which admission appends to
/// `Signers::cosigners` in list order (chain-exec's `tx`). With the
/// role-8 entries' wallets, from their proofs, beside each key.
pub fn split_cosigners<'c>(a: &Admitted, cosigners: &'c [[u8; 20]]) -> Option<(&'c [[u8; 20]], Vec<WalletKey>)> {
    let n8 = a.tx.signatures.iter().filter(|s| s.role == ROLE).count();
    let (before, keys) = cosigners.split_at_checked(cosigners.len().checked_sub(n8)?)?;
    let wallets = a.tx.signatures.iter().filter(|s| s.role == ROLE).map(|s| split_proof(&s.proof).map(|(w, _)| w));
    let pairs: Option<Vec<WalletKey>> = wallets.zip(keys).map(|(w, k)| w.map(|w| (w, *k))).collect();
    Some((before, pairs?))
}

// ------------------------------------------------- the "two members" test

/// Whether a rule always needs two members (`needs_two`): no member of
/// `members` alone meets it in direct mode, where time and weight nodes
/// read false; the empty set never meets a rule of MEMBER, ALL, ANY and
/// AT_LEAST nodes. Stops at the first member that meets it. With the
/// evaluations made, at most one a member.
pub fn needs_two(nodes: &[PolicyNode], members: usize) -> (bool, u32) {
    let mut made = 0u32;
    for i in 0..members.min(16) {
        made = made.saturating_add(1);
        // No bit, no member read alone: no phone-only relief.
        let b = bit(i);
        if b == 0 || shared::evaluate(nodes, b, None) {
            return (false, made);
        }
    }
    (true, made)
}

/// "P's rule for the operation's class always needs two members", in the
/// settled policy and, when a change of P is pending and not yet due, in
/// the pending one too: a waiting easing ends phone-only approvals at once.
/// A policy with no rule for the class needs no two. With the evaluations
/// made, at most 32.
pub fn always_two(settled: &Policy, pending: Option<&Policy>, p_class: u8) -> (bool, u32) {
    let mut made = 0u32;
    for pol in std::iter::once(settled).chain(pending) {
        let Some(rule) = pol.rule(p_class) else { return (false, made) };
        let (two, n) = needs_two(rule.nodes, pol.members.len());
        made = made.saturating_add(n);
        if !two {
            return (false, made);
        }
    }
    (true, made)
}

// ---------------------------------------------------------------- CoSpend

/// CoSpend[W] for a transfer of `amount` at `t_ms`: 1.29's EVERYDAY
/// arithmetic at W's `dailyLimit` in force, compared exactly, with no
/// reserve, since the money is the principal's. The record after it, or
/// `None` when it doesn't fit.
pub fn co_spend(daily_limit: u128, rec: Bucket, t_ms: u64, amount: u128) -> Option<Bucket> {
    let used = rec.used_now(daily_limit, t_ms);
    (used.checked_add(amount)? <= daily_limit).then(|| rec.after(daily_limit, t_ms, amount))
}

/// CoSpend's state bytes: its 34-byte key (the family and the account
/// word), its value's 4-byte header and 24 bytes, and the leaf's 64.
pub const CO_SPEND_BYTES: u64 = (2 + 32) + (4 + 16 + 8) + 64;

const _: () = assert!(CO_SPEND_BYTES == 126);

// ---------------------------------------------------------------- step 9

/// What W's own table asks of its keys for an operation of the principal
/// (`w_class`), rule version 10's map with this section's changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WClass {
    /// A BALANCE_TRANSFER of the currency: MONEY, or EVERYDAY with the
    /// relief and CoSpend.
    Payment(u128),
    /// An operation W's table classes EVERYDAY: MONEY, or EVERYDAY with
    /// the relief.
    Everyday,
    Money,
    Policy,
    Recovery,
    /// POLICY_CANCEL: STOP, or POLICY without a STOP rule.
    Stop,
    /// A revoke (W's table, as composed, classes it one): an identity
    /// signs it through a member wallet by 1.29's revoke path, exactly one
    /// key of W or W's MONEY by the minimal-set rule, locked or not, so a
    /// revoke is never harder than the grant it ends. A shared account
    /// signs none (`check`: 0x0205, header field 2).
    Revoke,
}

/// The class W's own table (1.29, `wallet_rules::wallet_op_in`, as
/// composed under `rules`) gives an operation of principal P: MONEY for
/// MONEY, a BALANCE_TRANSFER of another asset among them, and UNLOCK;
/// POLICY for POLICY and a lock; RECOVERY; STOP. A BALANCE_TRANSFER of the
/// currency and an operation the table classes EVERYDAY take the phone
/// relief; any other payment the table names (an escrow's create or fund in
/// the currency) needs MONEY, as does an EVERYDAY operation that can debit
/// P's currency (`debits_currency`). A revoke is a revoke: 1.29's revoke
/// path for an identity, and refused for a shared account, which signs
/// none. `escrow` is the Escrow an escrow fund's, refund's or cancel's
/// class reads, its `refundTo` compared with W's own address
/// (`EscrowRead::NotRead` for any other operation, or when it wasn't read:
/// such an operation then has no class). `None` for an operation the table
/// gives no class: no keys of W meet it, and step 9 fails closed (0x0212,
/// no detail). Rule version 10's member check keeps its own reading
/// (`envelope::wallet_class`).
pub fn w_class(op: &Op, t_ms: u64, rules: &Rules, escrow: EscrowRead) -> Option<WClass> {
    let currency = &rules.currency_asset;
    Some(class_of(wallet_rules::wallet_op_in(op, t_ms, rules, escrow)?, op, currency))
}

/// `w_class` for the class W's table gave the operation, `w`: the map on
/// its own, so a row that changes the table (rule version 12's proxy TDH
/// classes, PTDH_REVOKE a revoke) maps through it unchanged. The phone
/// relief and CoSpend are for a BALANCE_TRANSFER of the currency alone: any
/// other payment is MONEY here.
pub fn class_of(w: WalletOp, op: &Op, currency: &B32) -> WClass {
    let transfer = matches!(op, Op::BalanceTransfer(o) if o.asset_id == *currency);
    match w {
        WalletOp::Payment { amount, .. } if transfer => WClass::Payment(amount),
        WalletOp::Payment { .. } => WClass::Money,
        WalletOp::Everyday if debits_currency(op, currency) => WClass::Money,
        WalletOp::Everyday => WClass::Everyday,
        WalletOp::Money | WalletOp::Unlock => WClass::Money,
        WalletOp::Policy | WalletOp::Lock => WClass::Policy,
        WalletOp::Recovery => WClass::Recovery,
        WalletOp::Stop => WClass::Stop,
        WalletOp::Revoke => WClass::Revoke,
        // A member approval (rule version 15, `proposal_actions`) by its
        // action's class, never EVERYDAY: no phone relief here. From rule
        // version 17 too, a payment's approval stays MONEY's on this path,
        // so a phone alone approves at a principal only off it (`on_path`,
        // `member_groups::phone_alone`; the draft rules in
        // draft A).
        WalletOp::Approve { class: c } => match c {
            class::POLICY => WClass::Policy,
            class::RECOVERY => WClass::Recovery,
            class::STOP => WClass::Stop,
            _ => WClass::Money,
        },
    }
}

/// Whether an operation W's table classes EVERYDAY can debit the
/// principal's currency, directly or into a record, a reserve or another
/// asset: "Delayed large payments: rule version 17"'s payments other than
/// a BALANCE_TRANSFER of the currency. Phone-only approval is for that
/// transfer alone, so such an operation needs W's MONEY. No operation of
/// the rows to rule version 10 is one: their only payment is the transfer.
/// A composed row that opens one (ESCROW_CREATE, ESCROW_FUND,
/// RECEIPT_ACCEPT with a fee, ORDER_FILL) names it here, from rule version
/// 17's table of counts. BATCH_TRANSFER never needs to be: step 5 admits it
/// at principal zero alone, so it has no principal to debit (P61 "Batch
/// payments").
pub fn debits_currency(_op: &Op, _currency: &B32) -> bool {
    false
}

/// A member wallet with rules as step 9 reads it: its settled policy, its
/// live lock, its CoSpend record ((0, 0) when absent; read for a transfer
/// of the currency alone), and the class its own table gives the operation (`w_class`,
/// with its own Escrow facts: an escrow refund or cancel is EVERYDAY for
/// the wallet its `refundTo` names alone), `None` to take `check`'s
/// `wclass`.
#[derive(Clone, Copy, Debug)]
pub struct MemberRules<'a> {
    pub policy: &'a WalletPolicy,
    pub locked: bool,
    pub co_spend: Bucket,
    pub class: Option<WClass>,
}

/// What step 9 has of one member of P's policy (`Principal::members`).
#[derive(Clone, Copy, Debug)]
pub enum Member<'a> {
    /// No AccountPolicy record at its address, or a member step 9 does not
    /// read: one that counts by its own address.
    Plain,
    /// A record at its address whose existence alone step 9 checks: the
    /// address of a role-2 co-signer's key (item 3), which never reads what
    /// the record holds. W0's record and each named wallet's are read in
    /// full when present (`Rules`).
    Recorded,
    /// A wallet with rules, its record read.
    Rules(MemberRules<'a>),
    /// A wallet a role-8 entry names whose record step 9 can't read, and
    /// its refusal: 0x1009 naming header field 14 over 4,020 bytes, 0x0219
    /// otherwise. Item 4 gives it at that entry, after items 1 to 3.
    Unreadable(Reject),
}

impl<'a> Member<'a> {
    /// Its rules, when it is a wallet with rules whose record step 9 read.
    pub fn rules(&self) -> Option<&MemberRules<'a>> {
        match self {
            Member::Rules(r) => Some(r),
            _ => None,
        }
    }
}

/// The principal step 9 checks: a shared account, or an identity with a
/// policy in force; its settled policy (1.9's lazy apply), the pending
/// change's policy not yet due, and each member of the settled policy, in
/// its order, as state holds it.
#[derive(Clone, Copy, Debug)]
pub struct Principal<'a> {
    pub shared: bool,
    pub policy: &'a Policy,
    pub pending: Option<&'a Policy>,
    pub members: &'a [Member<'a>],
}

impl Principal<'_> {
    /// Member `j`'s rules, if it is a wallet with rules whose record step 9
    /// read.
    fn rules_of(&self, j: usize) -> Option<&MemberRules<'_>> {
        self.members.get(j).and_then(Member::rules)
    }

    /// Whether member `j`'s address holds an AccountPolicy record, read,
    /// only found, or one step 9 can't read: a member with none counts by
    /// its own address.
    fn has_record(&self, j: usize) -> bool {
        matches!(self.members.get(j), Some(Member::Recorded | Member::Rules(_) | Member::Unreadable(_)))
    }

    /// The member at address `w`, by index.
    fn index(&self, w: &[u8; 20]) -> Option<usize> {
        self.policy.member_index(w)
    }
}

/// The signatures step 8 proved, as step 9 reads them.
#[derive(Clone, Copy, Debug)]
pub struct Signed<'a> {
    /// The header's `keyId`, an address.
    pub key_id: [u8; 20],
    /// Entry 0's key address (`Recovered::signer`): the keyId's own for a
    /// wallet with no policy, which step 8 compared; its member key for a
    /// wallet with one.
    pub entry0: [u8; 20],
    /// The role-2 entries' key addresses, in list order.
    pub role2: &'a [[u8; 20]],
    /// The role-8 entries' wallets and key addresses, in list order.
    pub role8: &'a [([u8; 20], [u8; 20])],
    /// The list position of the first co-signer, 0-based: 1, or 2 after a
    /// joiner.
    pub first: usize,
    /// The header's `ruleVersion`.
    pub rule_version: u32,
    /// Whether `tipPerRU` is above 0.
    pub tip: bool,
}

impl Signed<'_> {
    /// Item `e + 1` of the signature list: role-2 entry `j`'s.
    fn role2_item(&self, j: usize) -> u32 {
        item(self.first.saturating_add(j))
    }

    /// Role-8 entry `j`'s item.
    fn role8_item(&self, j: usize) -> u32 {
        item(self.first.saturating_add(self.role2.len()).saturating_add(j))
    }
}

/// The item a 0-based list position names, counted from 1. A list holds at
/// most 16 entries (1.1), so it never saturates.
pub(crate) fn item(e: usize) -> u32 {
    u32::try_from(e).unwrap_or(u32::MAX).saturating_add(1)
}

/// How a member counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// A member with no wallet policy, by its own address.
    Own,
    Money,
    /// Through EVERYDAY, the phone-alone relief.
    Everyday,
    Policy,
    Recovery,
    Stop,
    /// 1.29's revoke path (`WClass::Revoke`).
    Revoke,
}

/// Step 9's verdict for a transaction on this section's path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// Each member counted, by its index in P's policy, ascending, and how.
    pub how: Vec<(usize, How)>,
    /// The CoSpend records the transfer's handler writes, one for each
    /// wallet counted through EVERYDAY on a transfer of the currency, in
    /// P's member order.
    pub co_spend: Vec<([u8; 20], Bucket)>,
    /// The "needs two members" test's evaluations, 0 when not made.
    pub evaluations: u32,
    /// The wallets role-8 entries name, each once, in list order: the
    /// AccountPolicy records step 9 reads beside the keyId's.
    pub named: Vec<[u8; 20]>,
    /// Whether the transaction counts against P's daily fee allowance.
    pub fee_allowance: bool,
    /// The member `keyId` names: the signer the handler sees, and the
    /// member a short account's fee falls back to (rule version 10's; a
    /// wallet that signs through role 8 never pays).
    pub payer: [u8; 20],
    /// The keys that counted for that member when it has rules (entry 0's
    /// and its role-2 keys), for its own fee allowance when the fee falls
    /// to it; empty for a plain member.
    pub payer_keys: Vec<[u8; 20]>,
}

/// Bit `i` of a set of a policy's members or keys, at most 16 (1.9,
/// maxSharedMembers): 0 past 15. No caller passes 16 or more today
/// (`key_of` and the member loops stop at 16), and none counts a 0 bit as
/// no one: a set missing an index it was given could pass the minimal-set
/// rule, so `set_of` refuses it (`check`, 0x0212 naming the signature
/// list), `payer_counts` charges the wallet's allowance, `describe` leaves
/// that wallet out, and `needs_two` refuses the phone-only relief.
fn bit(i: usize) -> u16 {
    u32::try_from(i).ok().and_then(|i| 1u16.checked_shl(i)).unwrap_or(0)
}

/// The set of indexes `is`, or `None` when one has no bit (`bit`, 16 or
/// more): it never drops an index it is given. A key set takes the indexes
/// `key_of` gives a wallet's keys, and every key there is one `resolve`
/// accepted by `key_of` (entry 0's and role 2's as W0's WALLET keys, role
/// 8's as its own wallet's, else refused), so the filter before `set_of`
/// drops no key either: `check` and `describe` take `resolve`'s keys, and
/// `payer_counts` `Verdict::payer_keys`, W0's from it.
fn set_of(is: impl IntoIterator<Item = usize>) -> Option<u16> {
    is.into_iter().try_fold(0u16, |s, i| match bit(i) {
        0 => None,
        b => Some(s | b),
    })
}

/// The key's index in W's settled policy when it is a member of kind
/// WALLET: a HELPER, or a member of kind ACCOUNT, which names a wallet, not
/// a key, counts for nothing here.
pub fn key_of(w: &WalletPolicy, key: &[u8; 20]) -> Option<usize> {
    let (i, kind) = w.member(key)?;
    (kind == MEMBER_WALLET && i < 16).then_some(i)
}

/// Whether step 9 checks an identity's transaction by this section
/// (`check`): for an identity with a policy in force, a governed operation,
/// one with a role-8 entry, or one with a role-2 entry that is not a key of
/// the wallet with rules `keyId` names (`key_id_rules`), or that is a plain
/// member's own address. An ungoverned operation that the keyId's wallet
/// with rules signs alone, with its own keys, keeps 1.29's rule: that
/// wallet's policy decides, and the identity sees one bound wallet. A
/// shared account's every transaction is on the path.
pub fn on_path(
    p: &Principal<'_>,
    governed: bool,
    key_id_rules: Option<&WalletPolicy>,
    role2: &[[u8; 20]],
    role8: bool,
) -> bool {
    if p.shared || governed || role8 {
        return true;
    }
    let Some(w0) = key_id_rules else { return !role2.is_empty() };
    let plain = |k: &[u8; 20]| p.index(k).is_some_and(|j| !p.has_record(j));
    role2.iter().any(|k| plain(k) || key_of(w0, k).is_none())
}

/// The class step 9 evaluates P's rule for (`check`'s `p_class`): the
/// operation's class under P's policy (`Admitted::policy_class`, a
/// self-removal the POLICY rule governs when `leaving`), and MONEY for a
/// co-signed operation no rule governs (1.9) or a shared account's
/// operation with no class.
pub fn p_class(a: &Admitted, leaving: bool) -> u8 {
    a.policy_class().or(leaving.then_some(class::POLICY)).unwrap_or(class::MONEY)
}

/// Items 1 to 4 of step 9's check (`check`): the gate, entry 0, the role-2
/// co-signers and the role-8 entries. Each wallet with rules' keys by
/// member index, the plain members counted, and the wallets named, each
/// once, in list order.
fn resolve(p: &Principal<'_>, t: &Signed<'_>, from: u32) -> Result<Resolved, Reject> {
    let j0 = p.index(&t.key_id);
    let st0 = j0.and_then(|j| p.rules_of(j));
    // 1. The gate: signed for a rule version below
    // walletCosignFromRuleVersion with a member that has rules taking part.
    if t.rule_version < from && (st0.is_some() || !t.role8.is_empty()) {
        return Err(Reject::header(codes::KEY_NOT_BOUND, 1));
    }
    // 2. Entry 0: keyId names a member; a plain one by its own address,
    // which step 8 compared; one with rules by a WALLET key of it.
    let not_bound = |item: u32| Reject::signatures(codes::KEY_NOT_BOUND, item);
    let j0 = j0.ok_or(not_bound(1))?;
    let mut keys: Vec<(usize, Vec<[u8; 20]>)> = Vec::new();
    let mut plain: Vec<usize> = Vec::new();
    match st0 {
        None if t.entry0 == t.key_id => plain.push(j0),
        None => return Err(not_bound(1)),
        Some(st) if key_of(st.policy, &t.entry0).is_some() => keys.push((j0, vec![t.entry0])),
        Some(_) => return Err(not_bound(1)),
    }
    // 3. The role-2 co-signers, in list order: a plain member's own
    // address, or a WALLET key of W0's. At a member's address only whether
    // a record exists is asked, never what it holds.
    for (j, k) in t.role2.iter().enumerate() {
        match p.index(k) {
            Some(m) if !p.has_record(m) => plain.push(m),
            // W0's keys are `keys`' first, pushed above.
            _ if st0.is_some_and(|st| key_of(st.policy, k).is_some()) => match keys.first_mut() {
                Some((_, ks)) => ks.push(*k),
                None => return Err(not_bound(t.role2_item(j))),
            },
            _ => return Err(not_bound(t.role2_item(j))),
        }
    }
    // 4. The role-8 entries, in list order: a member with rules that is
    // not W0, its record read here, then a WALLET key of its settled
    // policy.
    let mut named: Vec<[u8; 20]> = Vec::new();
    for (j, (w, k)) in t.role8.iter().enumerate() {
        let item = t.role8_item(j);
        let unnamed = Reject::signatures(codes::SIGNATURE_LIST, item);
        let m = p.index(w).filter(|&m| m != j0).ok_or(unnamed)?;
        let st = match p.members.get(m) {
            Some(Member::Rules(st)) => st,
            Some(Member::Unreadable(r)) => return Err(*r),
            _ => return Err(unnamed),
        };
        if !named.contains(w) {
            named.push(*w);
        }
        if key_of(st.policy, k).is_none() {
            return Err(not_bound(item));
        }
        match keys.iter_mut().find(|(x, _)| *x == m) {
            Some((_, ks)) => ks.push(*k),
            None => keys.push((m, vec![*k])),
        }
    }
    let payer_keys = match (st0, keys.first()) {
        (Some(_), Some((_, ks))) => ks.clone(),
        _ => Vec::new(),
    };
    Ok(Resolved { keys, plain, named, payer: t.key_id, payer_keys })
}

struct Resolved {
    keys: Vec<(usize, Vec<[u8; 20]>)>,
    plain: Vec<usize>,
    named: Vec<[u8; 20]>,
    payer: [u8; 20],
    payer_keys: Vec<[u8; 20]>,
}

/// Step 9's signer check from rule version 17 (P61 "Co-signing through a
/// wallet's own rules", "Who signs"), for a transaction on the path
/// (`on_path`), in 5.7's order as part of signer resolution, P being the
/// principal and its policy the settled policy in force. Before item 1, a
/// shared account's transaction is one of its own five operations (1.9),
/// else 0x0205 naming header field 2: the executor checks the operation
/// (`SHARED_ACCOUNT_OPS`), and here a revoke, which no shared account
/// signs, is refused the same way. Then:
/// 1. the gate: signed for a rule version below `from`
///    (walletCosignFromRuleVersion) with `keyId` naming a member wallet with
///    rules or a role-8 entry, 0x0205 naming header field 1;
/// 2. entry 0: `keyId` a member of P's policy, a plain one by its own
///    address, one with rules (W0) by a key of kind WALLET of W0's settled
///    policy, else 0x0205 at entry 0;
/// 3. the role-2 co-signers, in list order: a plain member's own address,
///    or a WALLET key of W0's, else 0x0205 naming the entry;
/// 4. the role-8 entries, in list order: the wallet a member with rules that
///    is not W0, else 0x010F naming the entry; its record one step 9 can
///    read (`Member::Unreadable`), else that refusal; the key a WALLET key
///    of its settled policy, else 0x0205 naming the entry;
/// 5. each wallet with rules whose keys signed, in P's member order: its
///    keys meet its own rule for the class its table gives (`w_class`) by
///    the minimal-set rule, MONEY first for a transfer or an EVERYDAY
///    operation, then EVERYDAY when W is not locked, P's rule always needs
///    two members (`always_two`) and, for a transfer, CoSpend fits; on an
///    identity's revoke, 1.29's revoke path (`WClass::Revoke`); else
///    0x0212 naming the signature list; an operation W's table gives no
///    class 0x0212 naming no field;
/// 6. P's rule for `p_class` on the members so counted, by the minimal-set
///    rule, else 0x0212 naming the signature list;
/// 7. the tip rule: a tip needs the counted members to meet P's MONEY rule
///    as it stands, and no member counted through EVERYDAY, else 0x0213
///    naming header field 15;
/// 8. 1.29's safety namespaces, for an identity whose W0 has rules: the
///    executor's, its rule on W0's keys alone (`wallet_rules::lane_rule`,
///    `Verdict::payer_keys`);
/// 9. the daily fee allowance: counted unless the members meet P's MONEY
///    rule as it stands or its POLICY rule by the minimal-set rule.
///
/// `wclass` is `w_class`'s reading of the operation, read only when a
/// wallet with rules signs. `t_ms` is the block's time. Each member's
/// CoSpend is its `MemberRules::co_spend`; execution reads it from state
/// instead, only where step 9 needs it (`check_reading`).
pub fn check(
    p: &Principal<'_>,
    t: &Signed<'_>,
    p_class: u8,
    wclass: Option<WClass>,
    from: u32,
    t_ms: u64,
) -> Result<Verdict, Reject> {
    let mut held = |j: usize, _: &[u8; 20]| -> Result<Bucket, std::convert::Infallible> {
        Ok(p.rules_of(j).map_or_else(Bucket::default, |st| st.co_spend))
    };
    match check_reading(p, t, p_class, wclass, from, t_ms, &mut held) {
        Ok(v) => v,
        Err(never) => match never {},
    }
}

/// Reads CoSpend[W] for member `j` at address W, or fails as state fails.
pub type CoSpendReader<'r, E> = dyn FnMut(usize, &[u8; 20]) -> Result<Bucket, E> + 'r;

/// `check`, with each CoSpend read through `co_spend_of` when item 5 counts
/// a wallet through EVERYDAY on a transfer, and never otherwise: what the
/// meter charges (`reads`). The outer `Err` is the reader's.
pub fn check_reading<E>(
    p: &Principal<'_>,
    t: &Signed<'_>,
    p_class: u8,
    wclass: Option<WClass>,
    from: u32,
    t_ms: u64,
    co_spend_of: &mut CoSpendReader<'_, E>,
) -> Result<Result<Verdict, Reject>, E> {
    match items(p, t, p_class, wclass, from, t_ms, co_spend_of) {
        Ok(v) => Ok(Ok(v)),
        Err(Halt::Rule(r)) => Ok(Err(r)),
        Err(Halt::Read(e)) => Err(e),
    }
}

/// Why `items` stopped: a refusal, or the CoSpend reader's failure.
enum Halt<E> {
    Rule(Reject),
    Read(E),
}

impl<E> From<Reject> for Halt<E> {
    fn from(r: Reject) -> Self {
        Halt::Rule(r)
    }
}

/// `check_reading`'s items, in order.
fn items<E>(
    p: &Principal<'_>,
    t: &Signed<'_>,
    p_class: u8,
    wclass: Option<WClass>,
    from: u32,
    t_ms: u64,
    co_spend_of: &mut CoSpendReader<'_, E>,
) -> Result<Verdict, Halt<E>> {
    if p.shared && wclass == Some(WClass::Revoke) {
        return Err(Reject::header(codes::KEY_NOT_BOUND, 2).into());
    }
    let Resolved { mut keys, plain, named, payer, payer_keys } = resolve(p, t, from)?;
    let threshold = Reject::signatures(codes::SIGNER_THRESHOLD, 0);
    let mut how: Vec<(usize, How)> = plain.iter().map(|&j| (j, How::Own)).collect();
    let mut co_spends = Vec::new();
    let mut test: Option<(bool, u32)> = None;
    keys.sort_by_key(|(j, _)| *j);
    for (j, ks) in &keys {
        // `resolve` puts only members with rules in `keys`.
        let Some(st) = p.rules_of(*j) else { return Err(threshold.into()) };
        let w = st.policy;
        let set = set_of(ks.iter().filter_map(|k| key_of(w, k))).ok_or(threshold)?;
        let wc = st.class.or(wclass).ok_or(Reject::new(codes::SIGNER_THRESHOLD))?;
        let counted = match wc {
            WClass::Payment(_) | WClass::Everyday if w.meets_minimal(class::MONEY, set) => How::Money,
            WClass::Payment(_) | WClass::Everyday => {
                // The phone alone counts when someone else must approve
                // too: W's EVERYDAY rule, W not locked, P's rule always
                // two members, and for the transfer CoSpend[W].
                if st.locked || !w.meets_minimal(class::EVERYDAY, set) {
                    return Err(threshold.into());
                }
                let (two, _) = *test.get_or_insert_with(|| always_two(p.policy, p.pending, p_class));
                if !two {
                    return Err(threshold.into());
                }
                if let WClass::Payment(amount) = wc {
                    let member = p.policy.members.get(*j).ok_or(threshold)?;
                    let addr = word_address(&member.id).ok_or(threshold)?;
                    let rec = co_spend_of(*j, &addr).map_err(Halt::Read)?;
                    let after = co_spend(w.daily_limit, rec, t_ms, amount).ok_or(threshold)?;
                    co_spends.push((addr, after));
                }
                How::Everyday
            }
            WClass::Money if w.meets_minimal(class::MONEY, set) => How::Money,
            WClass::Policy if w.meets_minimal(class::POLICY, set) => How::Policy,
            WClass::Recovery if w.meets_minimal(class::RECOVERY, set) => How::Recovery,
            WClass::Stop if w.meets_minimal(w.stop_class(), set) => How::Stop,
            WClass::Revoke if w.meets_minimal(class::MONEY, set) => How::Money,
            WClass::Revoke if set.count_ones() == 1 => How::Revoke,
            _ => return Err(threshold.into()),
        };
        how.push((*j, counted));
    }
    how.sort_by_key(|(j, _)| *j);
    let counted = set_of(how.iter().map(|(j, _)| *j)).ok_or(threshold)?;
    let rule = p.policy.rule(p_class).ok_or(threshold)?;
    if !shared::minimal_set_ok(rule.nodes, counted) {
        return Err(threshold.into());
    }
    let money = p.policy.rule(class::MONEY).is_some_and(|r| shared::evaluate(r.nodes, counted, None));
    let everyday = how.iter().any(|(_, h)| *h == How::Everyday);
    if t.tip && (everyday || !money) {
        return Err(Reject::header(codes::TIP_NEEDS_MONEY, 15).into());
    }
    let policy_met = p.policy.rule(class::POLICY).is_some_and(|r| shared::minimal_set_ok(r.nodes, counted));
    Ok(Verdict {
        how,
        co_spend: co_spends,
        evaluations: test.map_or(0, |(_, n)| n),
        named,
        fee_allowance: !money && !policy_met,
        payer,
        payer_keys,
    })
}

/// When a shared account's fee falls back to the member `keyId` names and
/// it has rules (`Verdict::payer`, `payer_keys`), whether the charge
/// counts against that wallet's own daily fee allowance by its rule (rule
/// version 10's, `envelope::shared_wallet_counts`): unless its keys meet
/// its MONEY rule as it stands or its POLICY rule by the minimal-set rule,
/// or the operation is its RECOVERY or STOP class.
pub fn payer_counts(w: &WalletPolicy, keys: &[[u8; 20]], wclass: Option<WClass>) -> bool {
    let Some(set) = set_of(keys.iter().filter_map(|k| key_of(w, k))) else { return true };
    let exempt = matches!(wclass, Some(WClass::Recovery | WClass::Stop));
    !(exempt || w.meets(class::MONEY, set) || w.meets_minimal(class::POLICY, set))
}

/// An identity with no policy in force (P61 "Co-signing through a wallet's
/// own rules", "An identity with no policy in force"): role-8 entries are
/// admitted only on a control change, which "Identity control rule: rule
/// version 17" governs (`control_change`); on any other transaction the
/// first fails 0x010F at step 9, naming it, as 1.9 refuses co-signers with
/// no policy in force.
pub fn without_policy(a: &Admitted) -> Result<(), Reject> {
    without_policy_in(&a.tx.signatures, control_change(a))
}

/// `without_policy` over a signature list, for a transaction that is a
/// control change (`control_change`) or not.
pub fn without_policy_in(sigs: &[SigEntry], control_change: bool) -> Result<(), Reject> {
    match sigs.iter().position(|s| s.role == ROLE) {
        Some(e) if !control_change => Err(Reject::signatures(codes::SIGNATURE_LIST, item(e))),
        _ => Ok(()),
    }
}

/// What a node's describe of a draft says of each member wallet with rules
/// whose keys signed (informative, not consensus; P61 "Co-signing through a
/// wallet's own rules", "The refusal"): its index in P's policy, `locked`,
/// its live lock, and `fits`, whether its CoSpend fits the transfer when
/// its keys would count through EVERYDAY, `None` otherwise (not a
/// transfer, or its keys meet MONEY or not EVERYDAY). So a client can say
/// which member a 0x0212 is for. Items 1 to 4 of `check` first: their
/// refusals are the transaction's.
pub fn describe(
    p: &Principal<'_>,
    t: &Signed<'_>,
    wclass: Option<WClass>,
    from: u32,
    t_ms: u64,
) -> Result<Vec<(usize, bool, Option<bool>)>, Reject> {
    let mut keys = resolve(p, t, from)?.keys;
    keys.sort_by_key(|(j, _)| *j);
    Ok(keys
        .iter()
        .filter_map(|(j, ks)| {
            let st = p.rules_of(*j)?;
            let w = st.policy;
            let set = set_of(ks.iter().filter_map(|k| key_of(w, k)))?;
            let fits = match st.class.or(wclass) {
                Some(WClass::Payment(amount))
                    if !w.meets_minimal(class::MONEY, set) && w.meets_minimal(class::EVERYDAY, set) =>
                {
                    Some(co_spend(w.daily_limit, st.co_spend, t_ms, amount).is_some())
                }
                _ => None,
            };
            Some((*j, st.locked, fits))
        })
        .collect())
}

/// Whether a transaction is a control change whose role-8 groups "Identity
/// control rule: rule version 17" admits and counts toward its senior
/// majority. That half is its own row's code: until it is composed beside
/// this section, no transaction is one, and a role-8 entry on a control
/// change fails 0x010F at step 9 as on any other transaction of an identity
/// with no policy (the section's "What this section assumes").
pub fn control_change(_a: &Admitted) -> bool {
    false
}

// ---------------------------------------------------------------- prices

/// The most "needs two members" evaluations: two rules of 16 members.
pub const EVALUATIONS_MOST: u64 = 32;

/// What step 9's check reads beyond P's policy and the keyId's wallet's
/// record, as the meter starts, after those two (5.4, rule version 6's
/// table): each wallet a role-8 entry names, its AccountPolicy record at 12
/// RU a byte (`named_bytes`, once each); each role-8 entry's Receivable
/// check at the read price; each role-2 co-signer at a member's address,
/// the existence check of that address's AccountPolicy record, present or
/// absent; the test's evaluations at the subset rate; each CoSpend read,
/// one for each wallet counted through EVERYDAY on a transfer; and, when
/// `escrow`, the Escrow an escrow fund's, refund's or cancel's class reads
/// for a wallet a role-8 entry names, at the read price, when nothing else
/// prices it (the keyId's wallet has no record, so 1.29's class reads
/// count none).
pub fn reads(
    p: &Principal<'_>,
    t: &Signed<'_>,
    v: &Verdict,
    named_bytes: &[usize],
    escrow: bool,
    prices: &crate::work::Prices,
) -> u64 {
    let records = named_bytes.iter().fold(0u64, |s, &b| s.saturating_add(crate::work::policy_read(b)));
    let receivables = prices.read().saturating_mul(t.role8.len() as u64);
    let existence = t
        .role2
        .iter()
        .filter_map(|k| p.index(k))
        .map(|j| if p.has_record(j) { prices.read() } else { prices.absent() })
        .fold(0u64, u64::saturating_add);
    let evaluations = prices.subset().saturating_mul(u64::from(v.evaluations));
    let co_spend = prices.read().saturating_mul(v.co_spend.len() as u64);
    let escrow = if escrow { prices.read() } else { 0 };
    records
        .saturating_add(receivables)
        .saturating_add(existence)
        .saturating_add(evaluations)
        .saturating_add(co_spend)
        .saturating_add(escrow)
}

/// What step 9's bound adds for this section, each term at its most (5.4):
/// 48,240 for each wallet a role-8 entry names (the keyId's is the wallet
/// rules' own read, counted once); the read price for each role-8 entry's
/// Receivable check; the read price for each role-2 co-signer whose key
/// address is a member's; when a wallet with rules signs, for a transfer
/// of the currency or an operation W's table classes EVERYDAY (`wclass`,
/// the most demanding class among the wallets that sign), the test at its
/// 32 evaluations, and for the transfer, for W0 when it has rules and for
/// each wallet named, a CoSpend read and its 126 bytes at
/// `stateRuPerByte`; and, when
/// `escrow`, the read price for the Escrow `reads` counts. Rule version
/// 10's read of every member's record is gone. The role-8 entries'
/// `sigWork` is `work::signatures_work`'s.
pub fn bound_terms(
    p: &Principal<'_>,
    t: &Signed<'_>,
    wclass: Option<WClass>,
    key_id_rules: bool,
    escrow: bool,
    prices: &crate::work::Prices,
    state_ru_per_byte: u64,
) -> u64 {
    let mut named: Vec<&[u8; 20]> = Vec::new();
    for (w, _) in t.role8 {
        if !named.contains(&w) {
            named.push(w);
        }
    }
    let records = wallet_rules::WALLET_POLICY_READ_MAX.saturating_mul(named.len() as u64);
    let receivables = prices.read().saturating_mul(t.role8.len() as u64);
    let at_members = t.role2.iter().filter(|k| p.index(k).is_some()).count() as u64;
    let existence = prices.read().saturating_mul(at_members);
    let ruled = (named.len() as u64).saturating_add(u64::from(key_id_rules));
    let evaluations = EVALUATIONS_MOST.saturating_mul(prices.subset());
    let (test, co_spend) = match wclass {
        _ if ruled == 0 => (0, 0),
        Some(WClass::Payment(_)) => (
            evaluations,
            ruled.saturating_mul(prices.read().saturating_add(CO_SPEND_BYTES.saturating_mul(state_ru_per_byte))),
        ),
        Some(WClass::Everyday) => (evaluations, 0),
        _ => (0, 0),
    };
    let escrow = if escrow { prices.read() } else { 0 };
    records
        .saturating_add(receivables)
        .saturating_add(existence)
        .saturating_add(test)
        .saturating_add(co_spend)
        .saturating_add(escrow)
}

#[cfg(test)]
mod tests;
