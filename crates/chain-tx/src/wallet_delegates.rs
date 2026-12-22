//! A contract wallet's delegate (P61 "A contract wallet's delegate: rule
//! version 19", proposed): the parts that need no state. A contract wallet
//! appoints one key, its delegate, that signs for it as keyType 24
//! wherever the wallet signs, and the delegate gives the role up by its
//! own transaction. chain-exec's `wallet_delegates` reads and writes the
//! record. Like rule version 18's approvals, which it rests on, it names
//! no row of the table yet: the row that opens it calls `open` over the
//! definition before it, rule version 18's with `approvals::open`, which
//! sets the definition's flag (`Definition::wallet_delegates`, read
//! through `Rules::wallet_delegates` from `RULE_VERSION` on). `opened`
//! composes it for a test. Rule versions 1 to 18 and rule set L run none
//! of it.
//!
//! - **The gate** (`signs`): rule version 18's approvalsContract. While it
//!   is zero nothing is signed by approval, and nothing by a delegate,
//!   whose record rests on one: keyType 24 fails 0x0204 at step 5, header
//!   field 3, as entry 0 (`check_key_type`), and 0x010F, its item, as any
//!   later entry. The records stand while the gate is closed and count
//!   again when a later entry opens it.
//! - **The record**: `WalletDelegate[address w] = (address delegate,
//!   uint64 setAtMs, uint64 seq)`, family 0x012A, 126 bytes
//!   (`RECORD_BYTES`), never deleted; chain-state's
//!   `keys::wallet_delegate` and chain-exec's `typed::WalletDelegate`.
//! - **The wallet rule** (`wallet_signer`): keyType 3 and keyType 24 stand
//!   wherever a keyType-1 wallet signer does, as entry 0 and in roles 2, 4
//!   and 5, but for the section's exceptions (`check_exceptions`,
//!   `ETHEREUM_OPS`, `OWN_RULES_OPS`). Rule version 18's list is gone.
//! - **The two forms** of a keyType-24 entry (`entry_form`): entry 0 signs
//!   the txId for the wallet `keyId` names, and a later entry signs
//!   `WalletDelegateSign(txId, role, wallet)` (`later_message`) for the
//!   wallet its proof carries. Step 8 reads two addresses from each, the
//!   wallet w and the key address d (`entry_keys`), and holds d to one
//!   entry of the list (`OneEntry`).
//! - **The two operations**: WALLET_DELEGATE_SET (0x0126), the wallet's
//!   appointment, signed by its approval alone in lane 15 of its address
//!   account, and WALLET_DELEGATE_RENOUNCE (0x0127), the delegate's own,
//!   signed by its own wallet's key (`WalletDelegateSet`,
//!   `WalletDelegateRenounce`, `check_set`, `check_renounce`). chain-exec's
//!   `wallet_delegates::set` and `renounce` run them.
//! - **A key wallet's rules name a key** (`check_wallet_rules`): a key
//!   wallet's POLICY_SET and RECOVERY_START refuse a class rule that no
//!   list with a key in it can meet, 0x2218 in the handler (chain-exec's
//!   `wallet`), since a contract wallet those rules name only co-signs.
//!
//! Their numbers, the two operations' and the three result codes', are this
//! module's and their schema rows come from it (`op_rows`), outside the
//! tables scripts/check_registry.py holds to the pinned registry, which
//! reserves them. The spec commit that composes rule version 19 assigns
//! them, and they move into those tables with it, as the record's family
//! does (chain-state's `keys::WALLET_DELEGATE_FAMILY`).

use crate::approvals;
use crate::codes::{self, Reject};
use crate::envelope::{self, Admitted};
use crate::hash::{address_word, keccak256, keccak256_parts, uint_word, word_address, B32, ZERO32};
use crate::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_JOINER, ROLE_MERGE_SOURCE, ROLE_SIGNER};
use crate::ops::code;
use crate::rules::Rules;
use crate::schema::{Fields, Form, Ty, Value};
use crate::shared::{class, node, Policy, MEMBER_HELPER, MEMBER_HELPER_ACCOUNT};
use crate::sig;
use crate::versions::Definition;
use crate::wave_ops::{body, BodyField};

/// The rule version that brings contract wallets' delegates onto the
/// chain, the one place it is named: the row of that rule version calls
/// `open`, and `Rules::wallet_delegates` reads the definition's flag only
/// from it.
pub const RULE_VERSION: u32 = 19;

/// keyType 24, WALLET_DELEGATE: the entry of a contract wallet's
/// delegate, signed by the delegate's key for the wallet.
pub const KEY_TYPE_DELEGATE: u8 = 24;

/// WALLET_DELEGATE_SET, the wallet's appointment of its delegate.
pub const WALLET_DELEGATE_SET: u16 = 0x0126;
/// WALLET_DELEGATE_RENOUNCE, the delegate giving the role up.
pub const WALLET_DELEGATE_RENOUNCE: u16 = 0x0127;
/// The two operations, in code order.
pub const OPS: [u16; 2] = [WALLET_DELEGATE_SET, WALLET_DELEGATE_RENOUNCE];

// The three result codes are `codes`' own, each in its REGISTRY. 0x211A
// NOT_DELEGATE is a renounce not by the wallet's delegate. 0x211B
// NO_DELEGATE is an end for a wallet with no delegate. 0x2218
// RULE_NEEDS_KEY is a key wallet's class rule that no list with a key
// meets.
pub use crate::codes::{NOT_DELEGATE, NO_DELEGATE, RULE_NEEDS_KEY};

/// Each operation's opWork (5.4), 22,500, the same at admission and at
/// execution and all of it added when the handler starts. Its parts: the
/// envelope's 8,500 (`ENVELOPE`), the WalletDelegate record priced
/// present, 3,700, and one record's compute, 10,300 (`COMPUTE`). Each
/// read is taken at its public price name, as the AI rows' are, so no
/// literal of a price table's value stands here.
pub const OP_WORK: u64 = ENVELOPE + crate::work::COLD_PRESENT_READ + COMPUTE;
/// The envelope's reads for principal zero, where both operations are
/// signed: the address's Balance present, its Nonce and Receivable absent,
/// 8,500.
pub const ENVELOPE: u64 = crate::work::COLD_PRESENT_READ + 2 * crate::work::COLD_ABSENT_READ;
/// PROFILE_REPLACE's compute for one record rewritten [cost_bench].
pub const COMPUTE: u64 = 10_300;

/// The WalletDelegate record's size in the state's count (5.4): a key of
/// 22 bytes (the family and the wallet), a value of 40 (the family, the
/// schemaVersion, the delegate, setAtMs and seq), and 64.
pub const RECORD_BYTES: u64 = 126;

/// Whether `rules` admits keyType 24 at step 5: a rule set that runs the
/// delegates (`Rules::wallet_delegates`, from rule version 19), with the
/// key type in its definition, and the gate open, a non-zero
/// approvalsContract (`approvals::gate_open`). Below rule version 19
/// keyType 24 fails 0x0204 as entry 0 and 0x010F as a later entry even
/// where a definition lists it, and so it does while the gate is closed.
pub fn signs(rules: &Rules) -> bool {
    rules.wallet_delegates() && rules.key_types.contains(&KEY_TYPE_DELEGATE) && approvals::gate_open(rules)
}

/// Header row 3's gate for keyType 24 (step 5): where the rule set does not
/// admit it (`signs`), 0x0204 KEY_TYPE_NOT_ALLOWED, header field 3,
/// whatever the definition lists.
pub fn check_key_type(h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if h.key_type == KEY_TYPE_DELEGATE && !signs(rules) {
        return Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    }
    Ok(())
}

/// sigWork of a keyType-24 entry (5.4): keyType 1's recovery, 90,000, and
/// the reads of its record and the delegate's Receivable.
pub const SIG_WORK: u64 = 97_400;

/// The roles a keyType-3 or keyType-24 entry takes after entry 0: a
/// co-signer, IDENTITY_JOIN's joiner and a merge's entry. Never a fee mode
/// 2 sponsor's (exception 4), nor a NEW_SIGNER's or a WALLET_COSIGNER's
/// (exception 5).
pub const LATER_ROLES: [u8; 3] = [ROLE_COSIGNER, ROLE_JOINER, ROLE_MERGE_SOURCE];

/// Exception 3: the operations that carry Ethereum's facts and approvals
/// to the chain take neither key type, 0x0204 as entry 0 and 0x010F as a
/// later entry. Any key wallet sends them, a delegate's own among them.
pub const ETHEREUM_OPS: [u16; 3] =
    [code::EXTERNAL_CHECKPOINT_SUBMIT, code::EXTERNAL_INPUT_SUBMIT, code::APPROVAL_PROVE];

/// Exception 6: with principal zero these give an address account rules
/// of 1.29's, which a contract wallet's own account never takes: entry 0
/// of keyType 3 or 24 fails 0x0204. As a co-signer under a key wallet's
/// own rules both key types stand.
pub const OWN_RULES_OPS: [u16; 4] =
    [code::POLICY_SET, code::RECOVERY_START, code::POLICY_CANCEL, crate::wallet_rules::WALLET_LOCK];

/// `encodeType(WalletDelegateSign)`, the typed data a later keyType-24
/// entry signs.
pub const SIGN_ENCODE_TYPE: &str = "WalletDelegateSign(bytes32 txId,uint8 role,address wallet)";

/// `keccak256(SIGN_ENCODE_TYPE)`, as the spec gives it.
pub const SIGN_TYPE_HASH: B32 = [
    0xda, 0x87, 0x42, 0xde, 0xef, 0x9b, 0xc9, 0x2f, 0x38, 0xc7, 0xcf, 0xde, 0x50, 0xba, 0x6b, 0x2f, 0xb6, 0xc9, 0x0b,
    0xdc, 0xc1, 0xa1, 0x00, 0x89, 0xa2, 0x09, 0x0c, 0x80, 0x24, 0xbc, 0x83, 0xc3,
];

/// `keccak256(SIGN_ENCODE_TYPE)`, computed: `SIGN_TYPE_HASH`.
pub fn sign_type_hash() -> B32 {
    keccak256(SIGN_ENCODE_TYPE.as_bytes())
}

/// `hashStruct(WalletDelegateSign(txId, role, wallet))`: the type hash,
/// the txId, the role as a uint word and the wallet as an address word.
pub fn sign_struct_hash(tx_id: &B32, role: u8, wallet: &[u8; 20]) -> B32 {
    keccak256_parts(&[&SIGN_TYPE_HASH, tx_id, &uint_word(u128::from(role)), &address_word(wallet)])
}

/// The message a later keyType-24 entry signs, in the transaction's
/// EIP-712 domain: `m = keccak256(0x19 || 0x01 || domainSeparator ||
/// hashStruct(WalletDelegateSign))`. It names the wallet and the role,
/// which the txId alone names for no later entry, so one signature stands
/// for one wallet in one role of one transaction. Never the txId, so it is
/// not the key's own keyType-1 signature of the transaction.
pub fn later_message(tx_id: &B32, role: u8, wallet: &[u8; 20], network_id: &B32) -> B32 {
    keccak256_parts(&[b"\x19\x01", &envelope::domain_separator(network_id), &sign_struct_hash(tx_id, role, wallet)])
}

body! {
    /// WALLET_DELEGATE_SET (0x0126): the wallet `keyId` names appoints
    /// `delegate`, or with the zero address ends its delegate's term.
    WalletDelegateSet {
        /// The key address that signs for the wallet; not the wallet
        /// itself. Zero ends the delegation.
        delegate: [u8; 20] = "delegate",
    }
}

body! {
    /// WALLET_DELEGATE_RENOUNCE (0x0127): the signing wallet gives up its
    /// role as `wallet`'s delegate.
    WalletDelegateRenounce {
        /// The contract wallet it serves; not zero.
        wallet: [u8; 20] = "wallet",
    }
}

/// One operation's schema row, as schema.rs's own rows read: (opType,
/// name, primary type, body fields, form).
pub type OpRow = (u16, &'static str, Option<&'static str>, Option<Fields>, Form);

/// The two operations' schema rows, in code order (`OpRow`).
pub fn op_rows() -> Vec<OpRow> {
    vec![
        (
            WALLET_DELEGATE_SET,
            "WALLET_DELEGATE_SET",
            Some("WalletDelegateSet"),
            Some(vec![("delegate", Ty::Address)]),
            Form::Envelope,
        ),
        (
            WALLET_DELEGATE_RENOUNCE,
            "WALLET_DELEGATE_RENOUNCE",
            Some("WalletDelegateRenounce"),
            Some(vec![("wallet", Ty::Address)]),
            Form::Envelope,
        ),
    ]
}

/// Step 1's test for the two operations: a rule set that runs the
/// delegates (`Rules::wallet_delegates`, from rule version 19), its
/// definition running the operation at opVersion 1. Else 0x0107, whatever
/// a definition lists below rule version 19. The gate is not step 1's:
/// with approvalsContract zero both are taken, and the appointment fails at
/// step 5, its keyType 3 refused (0x0204).
pub fn ops_open(rules: &Rules, op_type: u16, op_version: u16) -> bool {
    op_version == 1 && OPS.contains(&op_type) && rules.wallet_delegates() && rules.ops.contains(&(op_type, op_version))
}

/// WALLET_DELEGATE_SET's step 6: `delegate` is not the wallet itself,
/// `keyId`'s address, else 0x010D FIELD_RULE, field 1. The zero address
/// stands: it ends the delegation.
pub fn check_set(o: &WalletDelegateSet, h: &TxHeader) -> Result<(), Reject> {
    if word_address(&h.key_id) == Some(o.delegate) {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    Ok(())
}

/// WALLET_DELEGATE_RENOUNCE's step 6: `wallet` is not zero, else 0x010D
/// FIELD_RULE, field 1. Whether the signer is its delegate is the
/// handler's (0x211A).
pub fn check_renounce(o: &WalletDelegateRenounce) -> Result<(), Reject> {
    if o.wallet == [0; 20] {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    Ok(())
}

/// Whether `key_type` is a contract wallet's: 3, by its approval, or 24,
/// by its delegate.
pub fn contract_key_type(key_type: u8) -> bool {
    matches!(key_type, approvals::KEY_TYPE_CONTRACT | KEY_TYPE_DELEGATE)
}

/// The wallet rule (rule version 19): whether an entry of `key_type` 3 or
/// 24 stands where a keyType-1 wallet signer does on an `op_type`
/// transaction, as a co-signer, a joiner or a merge's entry, and as entry
/// 0 but for the exceptions `check_exceptions` holds. Only where the rule
/// set signs by approval (`approvals::contract_wallets`) and by delegate
/// (`signs`), so never while the gate is closed, and never on
/// `ETHEREUM_OPS`. Whether the role takes a wallet signer at all is the
/// caller's.
pub fn wallet_signer(key_type: u8, op_type: u16, rules: &Rules) -> bool {
    contract_key_type(key_type)
        && signs(rules)
        && approvals::contract_wallets(rules)
        && !ETHEREUM_OPS.contains(&op_type)
}

/// Header row 3's exceptions for entry 0 from rule version 19, each 0x0204
/// header field 3. They run with the row's other rules, so before row 2.
/// WALLET_DELEGATE_SET takes keyType 3 alone, every other key type refused,
/// 1 and 2 among them: the appointment is the wallet's (exception 1).
/// WALLET_DELEGATE_RENOUNCE takes neither keyType 3 nor 24: the delegate
/// signs it as itself (exception 2). The operations that carry Ethereum's
/// facts and approvals take neither (exception 3, `ETHEREUM_OPS`). With
/// principal zero, the operations that give an address account rules of
/// 1.29's take neither (exception 6, `OWN_RULES_OPS`). Rule version 18
/// names none of these for keyType 3 (`approvals::check_key_type`), runs
/// neither operation (step 1), and keyType 24 signs no earlier rule
/// version, so below rule version 19 this refuses nothing.
pub fn check_exceptions(h: &TxHeader, op_type: u16, rules: &Rules) -> Result<(), Reject> {
    if !rules.wallet_delegates() {
        return Ok(());
    }
    let refused = Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    if op_type == WALLET_DELEGATE_SET && h.key_type != approvals::KEY_TYPE_CONTRACT {
        return refused;
    }
    if !contract_key_type(h.key_type) {
        return Ok(());
    }
    let own_rules = h.principal == ZERO32 && OWN_RULES_OPS.contains(&op_type);
    if op_type == WALLET_DELEGATE_RENOUNCE || ETHEREUM_OPS.contains(&op_type) || own_rules {
        return refused;
    }
    Ok(())
}

/// Whether `s` is a keyType-3 or keyType-24 entry in its form for its
/// role from rule version 19. Entry 0 (role 0) has an empty `proof`. A
/// later entry, role 2, 4 or 5 (`LATER_ROLES`), has exactly 20 bytes of
/// `proof`, a non-zero address, the wallet it signs for. `sig` is empty
/// for keyType 3 and 65 bytes for keyType 24. No other role takes either.
/// Step 5 checks it with the entry's role (`envelope::check_entry`).
pub fn entry_form(s: &SigEntry) -> bool {
    let sig_ok = match s.key_type {
        approvals::KEY_TYPE_CONTRACT => s.sig.is_empty(),
        KEY_TYPE_DELEGATE => s.sig.len() == 65,
        _ => return false,
    };
    let carried = s.proof.len() == 20 && s.proof.iter().any(|b| *b != 0);
    let proof_ok = match s.role {
        ROLE_SIGNER => s.proof.is_empty(),
        r if LATER_ROLES.contains(&r) => carried,
        _ => false,
    };
    sig_ok && proof_ok
}

/// Whether a list holds a keyType-24 entry: what step 8's second pass
/// reads a record for.
pub fn holds_delegate(sigs: &[SigEntry]) -> bool {
    sigs.iter().any(|s| s.key_type == KEY_TYPE_DELEGATE)
}

/// A change's flags, bit 0: a signer of the change signed for a contract
/// wallet, by its approval or by its delegate. It is bit 0 of 1.40's
/// `ControlChange.flags`, and bit 7 of a waiting policy change's
/// `PendingPolicy.kind`.
pub const BY_CONTRACT_WALLET: u8 = 1;
/// A change's flags, bit 1: a signer of the change is a delegate
/// (keyType 24). Never set without `BY_CONTRACT_WALLET`.
pub const BY_DELEGATE: u8 = 2;
/// The roles of the entries a control change rests on (1.40), in the
/// list's order: entry 0, IDENTITY_JOIN's joiner and the co-signers. A
/// mode-2 sponsor's entry is none of them.
pub const CONTROL_ROLES: [u8; 3] = [ROLE_SIGNER, ROLE_JOINER, ROLE_COSIGNER];

/// The flags of a change, from its signers: the `entries`, each a (role,
/// keyType) pair, whose role is in `roles`. `BY_CONTRACT_WALLET` is set
/// when any is keyType 3 or 24, and `BY_DELEGATE` too when any is keyType
/// 24. A change its keys alone signed carries no flag.
pub fn flags_of(entries: impl IntoIterator<Item = (u8, u8)>, roles: &[u8]) -> u8 {
    let mut flags = 0;
    for (role, key_type) in entries {
        if roles.contains(&role) && contract_key_type(key_type) {
            flags |= BY_CONTRACT_WALLET;
            if key_type == KEY_TYPE_DELEGATE {
                flags |= BY_DELEGATE;
            }
        }
    }
    flags
}

/// The most signers a control change has (1.40): entry 0 and 15
/// co-signers, so the most numbers a ControlChange's `delegateSeqs` holds.
pub const CONTROL_SIGNERS_MOST: usize = 16;

/// What a pending control change's value adds at schemaVersion 2, at its
/// most (1.40). That is its flags byte, and `delegateSeqs` with a number
/// for each of 16 signers: 1 + 4 + 16 x 8. With rule version 11's 1,000
/// that is 1,133 bytes of handler state (`work::control_flagged_bytes`).
pub const CONTROL_FLAGGED_EXTRA_BYTES: u64 = 1 + 4 + 8 * CONTROL_SIGNERS_MOST as u64;

/// How many signers a control change of `kind` with `cosigners` co-signers
/// has (1.40): entry 0, IDENTITY_JOIN's joiner, and the co-signers. A
/// ControlChange's `delegateSeqs` holds one number for each, in that
/// order, beside `proposer`, a join's `wallet`, then `cosigners`.
pub fn control_signers(kind: u8, cosigners: usize) -> usize {
    1 + usize::from(kind == crate::envelope::CHANGE_JOIN) + cosigners
}

/// Whether a ControlChange's `flags` and `delegateSeqs` at schemaVersion 2
/// are well formed for a change of `signers` signers (1.40). The flags are
/// `BY_CONTRACT_WALLET` alone or with `BY_DELEGATE`. Under `BY_DELEGATE`
/// there is one number for each signer, and at least one of them is above
/// 0; without it there is none. Any other value is malformed.
pub fn control_value_formed(flags: u8, seqs: &[u64], signers: usize) -> bool {
    if flags == 0 || flags & !(BY_CONTRACT_WALLET | BY_DELEGATE) != 0 {
        return false;
    }
    if flags & BY_DELEGATE == 0 {
        return seqs.is_empty();
    }
    flags & BY_CONTRACT_WALLET != 0 && seqs.len() == signers && seqs.iter().any(|s| *s != 0)
}

/// The list index, counted from 0, of the entry after entry 0 that signs
/// for `w` by its delegate: a keyType-24 entry in a later role whose
/// `proof` is `w`. `None` if there is none.
pub fn later_entry(sigs: &[SigEntry], w: &[u8; 20]) -> Option<usize> {
    let serves = |s: &SigEntry| LATER_ROLES.contains(&s.role) && s.proof.as_slice() == w.as_slice();
    sigs.iter().skip(1).position(|s| s.key_type == KEY_TYPE_DELEGATE && serves(s)).map(|i| i + 1)
}

/// Step 8's first pass over a keyType-24 entry at list index `i`, counted
/// from 0: its two addresses. The first is the wallet w it signs for,
/// `keyId`'s for entry 0 and the carried address for a later entry. The
/// second is the key address d its signature recovers by keyType 1's
/// rules 1 to 4, over the txId for entry 0 and over `later_message` for a
/// later entry. A signature that is not canonical fails 0x0202 and one
/// that does not recover 0x0201, each naming the entry. Rule 5 does not
/// run: d is not `keyId`'s. Step 5 has held the entry to its form
/// (`entry_form`).
pub fn entry_keys(
    v: &impl sig::Verifier,
    a: &Admitted,
    s: &SigEntry,
    i: usize,
) -> Result<([u8; 20], [u8; 20]), Reject> {
    let at = |code: u16| Reject::signatures(code, u32::try_from(i + 1).unwrap_or(u32::MAX));
    let w: [u8; 20] = match i {
        0 => word_address(&a.tx.header.key_id).ok_or(Reject::header(codes::HEADER_RULE, 4))?,
        _ => s.proof.as_slice().try_into().map_err(|_| at(codes::SIGNATURE_LIST))?,
    };
    let sig65: &[u8; 65] = s.sig.as_slice().try_into().map_err(|_| at(codes::SIGNATURE_LIST))?;
    sig::check_secp256k1_encoding(sig65).map_err(|e| at(e.code()))?;
    let m = match i {
        0 => a.tx_id,
        _ => later_message(&a.tx_id, s.role, &w, &a.tx.network_id),
    };
    let d = v.recover_secp256k1(&m, sig65).map_err(|e| at(e.code()))?;
    Ok((w, d))
}

/// One key, one entry as rule version 19 reads it, over a list in order
/// (step 8's third pass), beside rule version 17's rule on each entry's
/// address. A keyType-24 entry is read by its key address d too. No other
/// entry but a fee mode 2 sponsor's has d as its address or as its key
/// address. So a key signs one entry of a list, for itself or for one
/// wallet it serves. A sponsor's entry signs SponsorApproval and counts
/// for no rule, so a delegate's key sponsors a transaction it signs in.
/// Each failure is 0x010F naming the later of the two entries. With no
/// keyType-24 entry in the list it refuses nothing.
#[derive(Clone, Debug, Default)]
pub struct OneEntry {
    /// The addresses of the entries so far, but a sponsor's, and entry
    /// 0's own key address where it is not keyId's.
    signed: Vec<[u8; 20]>,
    /// The key addresses of the keyType-24 entries so far.
    keys: Vec<[u8; 20]>,
}

impl OneEntry {
    /// The entry `entry`, counted from 1, with its `address` (w for a
    /// keyType-24 entry) and its key address `key`, d for a keyType-24
    /// entry and `None` for any other; `sponsor` for a fee mode 2
    /// sponsor's.
    pub fn entry(
        &mut self,
        address: [u8; 20],
        key: Option<[u8; 20]>,
        sponsor: bool,
        entry: usize,
    ) -> Result<(), Reject> {
        let as_address = !sponsor && self.keys.contains(&address);
        let as_key = key.is_some_and(|d| self.keys.contains(&d) || self.signed.contains(&d));
        if as_address || as_key {
            return Err(Reject::signatures(codes::SIGNATURE_LIST, u32::try_from(entry).unwrap_or(u32::MAX)));
        }
        if !sponsor {
            self.signed.push(address);
        }
        self.keys.extend(key);
        Ok(())
    }
}

/// A key wallet's rules name a key (1.9 and 1.29, from rule version 19):
/// POLICY_SET's and RECOVERY_START's handler check for an address account
/// (principal zero), after the members' checks. A key wallet's entry 0 is
/// a member's key. A contract wallet its rules name only co-signs and is
/// never entry 0. So a class rule that no list with a key in it can meet
/// is never met. The first such rule of `policy`, in list order, fails
/// 0x2218 RULE_NEEDS_KEY: field 3 and the position in `nodes` of its root,
/// the last node of its run, counted from 1. `by_key(i)` says whether
/// member `i` signs by key: it has no Receivable, or one without
/// APPROVAL_SIGNER. The rule set at the block decides, whatever
/// `ruleVersion` the header names. Below rule version 19
/// (`Rules::wallet_delegates`) it refuses nothing. Nor does it for an
/// identity's or a shared account's policy, whose entry 0 a contract
/// wallet can sign.
///
/// Each rule is walked leaves first, as its run's inputs name earlier
/// nodes. A MEMBER is met, and holds a key when its member signs by key.
/// ALL is met when all its inputs are, ANY when one is, AT_LEAST when k
/// are; a met node holds a key when a met input does. The root must be met
/// and hold a key. The POLICY rule is read with its helpers (kinds 3 and 4)
/// unmet: 1.29 asks the members who are not helpers to meet it by
/// themselves. Every other class counts a helper as the key it is. A rule
/// names a member at most once, so for every class but POLICY this asks
/// whether the rule names a member who signs by key. A key wallet's policy
/// holds only those four node operations (`WalletPolicy::check`); any
/// other node is unmet.
pub fn check_wallet_rules(
    rules: &Rules,
    principal: &B32,
    policy: &Policy,
    by_key: impl Fn(usize) -> bool,
) -> Result<(), Reject> {
    if !rules.wallet_delegates() || *principal != ZERO32 {
        return Ok(());
    }
    let mut root: u32 = 0;
    for r in policy.rules() {
        root = root.saturating_add(u32::try_from(r.nodes.len()).unwrap_or(u32::MAX));
        // Each node of the run as (met, holds a key), in the run's order.
        let mut walked: Vec<(bool, bool)> = Vec::with_capacity(r.nodes.len());
        for n in r.nodes {
            let inputs: Vec<(bool, bool)> =
                n.inputs.iter().filter_map(|&j| walked.get(usize::from(j)).copied()).collect();
            let need = match n.op {
                node::ALL => Some(n.inputs.len()),
                node::ANY => Some(1),
                node::AT_LEAST => Some(usize::from(n.arg.first().copied().unwrap_or(0))),
                _ => None,
            };
            let this = match (n.op, need) {
                (node::MEMBER, _) => {
                    let i = usize::from(n.arg.first().copied().unwrap_or(u8::MAX));
                    let kind = policy.members.get(i).map(|m| m.kind);
                    let helper = matches!(kind, Some(MEMBER_HELPER | MEMBER_HELPER_ACCOUNT));
                    if r.class == class::POLICY && helper {
                        (false, false)
                    } else {
                        (true, by_key(i))
                    }
                }
                (_, Some(need)) => {
                    let met = inputs.iter().filter(|(m, _)| *m).count() >= need;
                    (met, met && inputs.iter().any(|&(m, k)| m && k))
                }
                _ => (false, false),
            };
            walked.push(this);
        }
        if !walked.last().is_some_and(|&(met, key)| met && key) {
            return Err(Reject::field(RULE_NEEDS_KEY, 3, root));
        }
    }
    Ok(())
}

/// The roles of the entries a waiting policy change rests on (P61 "A
/// policy's waiting change"): entry 0 and the co-signers. A mode-2
/// sponsor's entry is no signer of the change.
pub const CHANGE_ROLES: [u8; 2] = [ROLE_SIGNER, ROLE_COSIGNER];

/// The flags of a POLICY_SET or RECOVERY_START at opVersion 1 or 2 signed
/// by `sigs` under `rules` (`flags_of` over `CHANGE_ROLES`), and 0 below
/// rule version 19. A change with flags that waits carries bit 7 of its
/// `kind`, PendingTerms and its POLICY_DUE item; one with none, keys alone,
/// is written as before.
pub fn change_flags(rules: &Rules, sigs: &[SigEntry]) -> u8 {
    if !rules.wallet_delegates() {
        return 0;
    }
    flags_of(sigs.iter().map(|s| (s.role, s.key_type)), &CHANGE_ROLES)
}

/// The terms such a change holds: its keyType-24 entries in
/// `CHANGE_ROLES`, one for each delegate that signed. Its POLICY_DUE item's
/// work and the writer's grow by one WalletDelegate read for each
/// (`work::policy_due_work`).
pub fn change_terms(sigs: &[SigEntry]) -> u64 {
    sigs.iter().filter(|s| CHANGE_ROLES.contains(&s.role) && s.key_type == KEY_TYPE_DELEGATE).count() as u64
}

/// Puts contract wallets' delegates into `d`, over the definition before
/// it, rule version 18's with the approvals open: keyType 24 in the key
/// types, the definition's flag (`Definition::wallet_delegates`), and the
/// two operations at opVersion 1, each signed by a wallet alone (a session
/// key's fails 0x020D) and always with principal zero (1.3, row 2). It
/// only adds, and opening it twice changes nothing. The gate is rule
/// version 18's approvalsContract, a key, so nothing is signed by a
/// delegate until an entry sets it.
pub fn open(d: &mut Definition) {
    d.wallet_delegates = true;
    if !d.key_types.contains(&KEY_TYPE_DELEGATE) {
        d.key_types.push(KEY_TYPE_DELEGATE);
    }
    for op in OPS {
        if !d.ops.contains(&(op, 1)) {
            d.ops.push((op, 1));
        }
        for list in [&mut d.wallet_only_ops, &mut d.principal_zero_ops, &mut d.principal_zero_only_ops] {
            if !list.contains(&op) {
                list.push(op);
            }
        }
    }
}

/// `r` with rule version 18's approvals and then `open` put in force over
/// its definition, approvalsContract `contract` (`approvals::opened`). Its
/// rule version stays as it was. Test-only, as `approvals::opened` is.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(r: Rules, contract: [u8; 20]) -> Rules {
    let mut r = approvals::opened(r, contract);
    let mut d = Definition::of(&r);
    open(&mut d);
    r.define(&d);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::APPROVALS_CONTRACT;
    use crate::ids::NETWORK_ID_CHAIN_1;

    fn at(version: u32, contract: [u8; 20]) -> Rules {
        Rules { version, ..opened(Rules::with_later_ops(NETWORK_ID_CHAIN_1), contract) }
    }

    fn header(key_type: u8) -> TxHeader {
        TxHeader { key_type, ..TxHeader::default() }
    }

    /// keyType 24 signs from rule version 19 with the gate open, and from
    /// nowhere else: below it, with the gate closed, without the flag, or
    /// without the key type, header row 3 refuses it.
    #[test]
    fn the_gate() {
        let open = at(RULE_VERSION, APPROVALS_CONTRACT);
        assert!(open.wallet_delegates() && signs(&open));
        assert_eq!(check_key_type(&header(KEY_TYPE_DELEGATE), &open), Ok(()));
        let refused = Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
        let below = at(RULE_VERSION - 1, APPROVALS_CONTRACT);
        let closed = at(RULE_VERSION, [0; 20]);
        let no_flag = Rules { wallet_delegates: false, ..open.clone() };
        let no_type = Rules { key_types: vec![1, 2, 3], ..open.clone() };
        for (name, r) in [
            ("rule version 18", &below),
            ("the gate closed", &closed),
            ("no flag", &no_flag),
            ("no key type", &no_type),
        ] {
            assert!(!signs(r), "{name}");
            assert_eq!(check_key_type(&header(KEY_TYPE_DELEGATE), r), refused, "{name}");
            // Another key type is not this gate's.
            assert_eq!(check_key_type(&header(1), r), Ok(()), "{name}");
        }
        assert!(!below.wallet_delegates() && closed.wallet_delegates());
        // Without rule version 18's approvals the flag alone opens nothing.
        let alone = Rules { eth_approvals: false, ..open };
        assert!(!alone.wallet_delegates() && !signs(&alone));
    }

    /// A change's flags come from the entries of the roles it rests on: an
    /// approval sets bit 0, a delegate both bits, keys alone none, and an
    /// entry of another role, a sponsor's, nothing.
    #[test]
    fn flags_from_the_signers_key_types() {
        let roles = &CONTROL_ROLES;
        let both = BY_CONTRACT_WALLET | BY_DELEGATE;
        assert_eq!(flags_of([(ROLE_SIGNER, 1), (ROLE_COSIGNER, 2)], roles), 0);
        assert_eq!(flags_of([(ROLE_SIGNER, 1), (ROLE_COSIGNER, approvals::KEY_TYPE_CONTRACT)], roles), 1);
        assert_eq!(flags_of([(ROLE_SIGNER, KEY_TYPE_DELEGATE)], roles), both);
        assert_eq!(flags_of([(ROLE_SIGNER, 1), (ROLE_JOINER, KEY_TYPE_DELEGATE)], roles), both);
        let sponsor = crate::header::ROLE_SPONSOR;
        assert_eq!(flags_of([(ROLE_SIGNER, 1), (sponsor, KEY_TYPE_DELEGATE)], roles), 0, "a sponsor");
        assert_eq!(flags_of([(ROLE_JOINER, KEY_TYPE_DELEGATE)], &[ROLE_SIGNER, ROLE_COSIGNER]), 0);
    }

    /// `open` sets the flag and adds keyType 24 and the two operations to
    /// the operations, the wallet-only list and both principal-zero lists,
    /// once; it changes the definition's digest, and nothing else of it.
    #[test]
    fn open_only_adds() {
        let r = crate::approvals::opened(Rules::with_later_ops(NETWORK_ID_CHAIN_1), APPROVALS_CONTRACT);
        let base = Definition::of(&r);
        assert!(!base.wallet_delegates && !base.key_types.contains(&KEY_TYPE_DELEGATE));
        for op in OPS {
            assert!(!base.ops.iter().any(|(c, _)| *c == op) && !base.wallet_only_ops.contains(&op));
            assert!(!base.principal_zero_ops.contains(&op) && !base.principal_zero_only_ops.contains(&op));
        }
        let mut d = base.clone();
        open(&mut d);
        assert!(d.wallet_delegates && d.key_types.contains(&KEY_TYPE_DELEGATE));
        for op in OPS {
            assert!(d.ops.contains(&(op, 1)) && d.wallet_only_ops.contains(&op), "0x{op:04X}");
            assert!(d.principal_zero_ops.contains(&op) && d.principal_zero_only_ops.contains(&op), "0x{op:04X}");
        }
        let once = d.clone();
        open(&mut d);
        assert_eq!(d, once, "opening it twice changes nothing");
        let restored = Definition {
            wallet_delegates: false,
            key_types: base.key_types.clone(),
            ops: base.ops.clone(),
            wallet_only_ops: base.wallet_only_ops.clone(),
            principal_zero_ops: base.principal_zero_ops.clone(),
            principal_zero_only_ops: base.principal_zero_only_ops.clone(),
            ..d.clone()
        };
        assert_eq!(restored, base);
        assert_ne!(d.digest(), Definition { wallet_delegates: false, ..d.clone() }.digest());
        assert!(!Definition::later().wallet_delegates, "rule set L");
    }

    /// Step 1 takes the two operations from rule version 19, whether or not
    /// the gate is open, and refuses them below it even where a definition
    /// lists them.
    #[test]
    fn step_1() {
        for op in OPS {
            assert!(ops_open(&at(RULE_VERSION, APPROVALS_CONTRACT), op, 1), "0x{op:04X}");
            assert!(ops_open(&at(RULE_VERSION, [0; 20]), op, 1), "0x{op:04X}, the gate closed");
            assert!(!ops_open(&at(RULE_VERSION, APPROVALS_CONTRACT), op, 2), "0x{op:04X}, opVersion 2");
            assert!(!ops_open(&at(RULE_VERSION - 1, APPROVALS_CONTRACT), op, 1), "0x{op:04X}, rule version 18");
        }
        let r18 = crate::approvals::opened(Rules::with_later_ops(NETWORK_ID_CHAIN_1), APPROVALS_CONTRACT);
        assert!(OPS.iter().all(|op| !ops_open(&r18, *op, 1) && !r18.runs(*op, 1)));
    }

    /// Exceptions 1 and 2: the appointment takes keyType 3 alone as entry
    /// 0, and the renounce neither keyType 3 nor 24. Below rule version 19
    /// neither applies.
    #[test]
    fn exceptions_1_and_2() {
        let r = at(RULE_VERSION, APPROVALS_CONTRACT);
        let refused = Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
        for kt in [1, 2, 5, 6, KEY_TYPE_DELEGATE] {
            assert_eq!(check_exceptions(&header(kt), WALLET_DELEGATE_SET, &r), refused, "keyType {kt}");
        }
        assert_eq!(check_exceptions(&header(approvals::KEY_TYPE_CONTRACT), WALLET_DELEGATE_SET, &r), Ok(()));
        for kt in [approvals::KEY_TYPE_CONTRACT, KEY_TYPE_DELEGATE] {
            assert_eq!(check_exceptions(&header(kt), WALLET_DELEGATE_RENOUNCE, &r), refused, "keyType {kt}");
        }
        for kt in [1, 5, 6] {
            assert_eq!(check_exceptions(&header(kt), WALLET_DELEGATE_RENOUNCE, &r), Ok(()), "keyType {kt}");
        }
        let below = at(RULE_VERSION - 1, APPROVALS_CONTRACT);
        assert_eq!(check_exceptions(&header(1), WALLET_DELEGATE_SET, &below), Ok(()));
    }

    /// Step 6: the appointment names another than the wallet, the zero
    /// address among them; the renounce names a wallet.
    #[test]
    fn step_6() {
        let w = [0x4e; 20];
        let h = TxHeader { key_type: approvals::KEY_TYPE_CONTRACT, key_id: address_word(&w), ..TxHeader::default() };
        let field_1 = Err(Reject::field(codes::FIELD_RULE, 1, 0));
        assert_eq!(check_set(&WalletDelegateSet { delegate: w }, &h), field_1);
        assert_eq!(check_set(&WalletDelegateSet { delegate: [0x21; 20] }, &h), Ok(()));
        assert_eq!(check_set(&WalletDelegateSet { delegate: [0; 20] }, &h), Ok(()));
        assert_eq!(check_renounce(&WalletDelegateRenounce { wallet: [0; 20] }), field_1);
        assert_eq!(check_renounce(&WalletDelegateRenounce { wallet: w }), Ok(()));
    }

    /// A key wallet's rules name a key: members K, then W and X, which sign
    /// by approval, then H, a helper. A POLICY rule of W and X fails at its
    /// root, node 4; with K in it, below rule version 19, or for an
    /// identity, it stands. A helper meets no POLICY rule alone, but meets
    /// a RECOVERY rule.
    #[test]
    fn the_wallet_rules() {
        use crate::shared::{PolicyMember, PolicyNode, MEMBER_WALLET};
        let kinds = [MEMBER_WALLET, MEMBER_WALLET, MEMBER_WALLET, MEMBER_HELPER];
        let member = |(i, &kind): (usize, &u8)| PolicyMember { kind, id: address_word(&[i as u8 + 1; 20]) };
        let members: Vec<PolicyMember> = kinds.iter().enumerate().map(member).collect();
        let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
        let all = |inputs: Vec<u8>| PolicyNode::new(node::ALL, inputs, vec![]);
        let policy = |rules: Vec<(u8, Vec<PolicyNode>)>| Policy::from_rules(members.clone(), rules);
        let by_key = |i: usize| i == 0 || i == 3;
        let (r, r18) = (at(RULE_VERSION, APPROVALS_CONTRACT), at(RULE_VERSION - 1, APPROVALS_CONTRACT));
        let needs_key = |root: u32| -> Result<(), Reject> { Err(Reject::field(RULE_NEEDS_KEY, 3, root)) };
        let w_and_x = policy(vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(1), m(2), all(vec![0, 1])])]);
        assert_eq!(check_wallet_rules(&r, &ZERO32, &w_and_x, by_key), needs_key(4));
        assert_eq!(check_wallet_rules(&r18, &ZERO32, &w_and_x, by_key), Ok(()), "rule version 18");
        assert_eq!(check_wallet_rules(&r, &[0x2c; 32], &w_and_x, by_key), Ok(()), "an identity's");
        let w_and_k = policy(vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(1), m(0), all(vec![0, 1])])]);
        assert_eq!(check_wallet_rules(&r, &ZERO32, &w_and_k, by_key), Ok(()));
        let helper = policy(vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(3)])]);
        assert_eq!(check_wallet_rules(&r, &ZERO32, &helper, by_key), needs_key(2), "a helper alone");
        let recovery = (class::RECOVERY, vec![m(1), m(3), all(vec![0, 1])]);
        let w_and_h = policy(vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)]), recovery]);
        assert_eq!(check_wallet_rules(&r, &ZERO32, &w_and_h, by_key), Ok(()), "RECOVERY's helper");
    }
}
