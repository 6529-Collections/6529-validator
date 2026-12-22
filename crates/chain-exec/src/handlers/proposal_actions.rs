//! Shared account rule changes by proposal, and member approvals (P61,
//! "Shared account rule changes by proposal, and member approvals: rule
//! version 15", proposed), on the catalogue's N3.9 records: PROPOSAL_CREATE
//! at opVersion 2, PROPOSAL_APPROVE at opVersion 3 (a member approval) and
//! PROPOSAL_EXECUTE at opVersion 3, the schemaVersion 2 Proposal with its
//! `marks`, ProposalAction and ApprovalKeys; step 9's parts of a member
//! approval (one key, one member, and the safety approval); and opVersion
//! 1's approval and execution of a schemaVersion 2 record, its cancel,
//! PROPOSAL_END and PROPOSAL_PURGE.
//!
//! Every path here runs only under a rule set whose definition opens the
//! row (`Rules::proposal_actions`): step 1 refuses the forms elsewhere, and
//! no rule version before writes a schemaVersion 2 record.
//!
//! | Operation | Check, in order | On failure |
//! | --- | --- | --- |
//! | CREATE 2 | the account is a shared account with a policy, its record read strictly before its read is charged (`s_in_force`) | 0x1002, field 1 |
//! | CREATE 2, RECOVERY_START | the policy in force has a RECOVERY rule | 0x220D, field 3 |
//! | CREATE 2 | `tau < expiresAt`, `expiresAt - tau <= maxProposalMs` | 0x100E, 0x1006; field 2 |
//! | CREATE 2 | a TDH day is applied | 0x210A |
//! | CREATE 2, a rule change | the creator is a member | 0x220B |
//! | CREATE 2, a rule change | none of the creator's own open under this policy | 0x2207 |
//! | CREATE 2, the transfer | 1.12's checks 1 to 6, as opVersion 1's (`proposal::create`) | theirs |
//! | APPROVE 3, EXECUTE 3 | the proposal exists; is schemaVersion 2 | 0x1002, 0x2215; field 1 |
//! | APPROVE 3, EXECUTE 3, APPROVE 1, EXECUTE 1 | the proposal is OPEN, before `expiresMs`, its pair listed, a payment's action in force | 0x2208, field 1 |
//! | APPROVE 3, EXECUTE 3, APPROVE 1, EXECUTE 1 | S's record reads, strictly, before its read is charged (`s_in_force`) | 0x1002, no detail |
//! | APPROVE 3, EXECUTE 3, APPROVE 1, EXECUTE 1 | S's policy in force hashes to `policyHash` | 0x2208, field 1 |
//! | APPROVE 3 | `account`, the pair, `hashStruct(action)`, `expiresAt` equal the record's | 0x220C, fields 2, 3, 4, 5, 6 |
//! | APPROVE 3, a rule change | W is a member | 0x220C, header field 4 |
//! | APPROVE 3, CLOSE | a rule change, W its creator, no other bit set | 0x220C, field 7 |
//! | EXECUTE 3 | its pair is the body's | 0x2215, field 2 or 3 |
//! | EXECUTE 3, a policy | its step-6 rules that read a schedule value hold now | 0x2D09 |
//! | EXECUTE 1 | 1.12's checks 2 to 4: the REP reads, their day, their aliases, each charged as made | theirs |
//! | EXECUTE 3, EXECUTE 1 | each set bit's member record reads (the mark), in ascending member index | 0x1002, no detail |
//! | EXECUTE 3 | S's rule holds over the bits whose marks hold | 0x220D |
//! | EXECUTE 3 | the action's own checks | their codes, no detail |
//! | APPROVE 1 | each entry's wallet has no record; from rule version 17, a member's has no take-back entry | 0x220C, field 2 and the entry |
//! | APPROVE 1, EXECUTE 1 | a schemaVersion 1 record takes nothing from the row | 0x2208, field 1 |
//! | EXECUTE 1 | the record's pair is a rule change | 0x2215, field 1 |
//!
//! **Counts.** A rule-change proposal holds one count of its creating
//! member's, `(account, policyHash, creator)` with `creator` the member's
//! address word, and none of 1.12's three; a payment's holds 1.12's. A
//! member's count falls at execution, at a cancel (POLICY_CANCEL kind 3,
//! or its CLOSE), or when PROPOSAL_END finds the proposal OPEN.
//!
//! **Units.** A schemaVersion 2 proposal's units are its approvers (1.12's
//! ApprovalAt list) and its `marks` entries, each with its ApprovalKeys
//! record but a take-back entry (rule version 17) and a contract wallet's
//! (rule version 19), which have none.
//! PROPOSAL_END deletes one with none, with its ProposalAction, else
//! queues PROPOSAL_PURGE with `data` min(16, units); PURGE deletes the last
//! n, approvers from the end, then `marks` entries from the highest member
//! down, each with its ApprovalKeys.
//!
//! **Take-backs.** From rule version 17 a member's WITHDRAW leaves its
//! take-back entry in `marks`, mark 0 and no ApprovalKeys, approved or not,
//! and while it stands an opVersion 1 approval for that member is refused
//! (the draft rules, lines 24512-24518, :24777-24782, :24799-24806 in
//! draft A). Before 17 a WITHDRAW removes the entry.
//!
//! **Spec.** P61's section as of the reference, whose vectors
//! `tests/rv15_vectors.rs` replays (chain-tx's `proposal_actions`,
//! the fixture manifest).

use chain_state::keys::{self, family as fam, APPROVER_CLUSTER, APPROVER_PRINCIPAL};
use chain_state::queue::{self, Item};
use chain_state::records::{self, AccessError};
use chain_state::state::{StateView, StateWrite};
use chain_tx::approvals::KEY_TYPE_CONTRACT;
use chain_tx::codes::{self, Reject};
use chain_tx::cosign as cs;
use chain_tx::envelope::Admitted;
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::member_groups as mg;
use chain_tx::ops::{code, ProposalExecute, CANCEL_RECOVERY, CANCEL_WEAKENING};
use chain_tx::proposal_actions::{self as pa, Action, Pair, ProposalApprove3, ProposalCreate2, ProposalExecute3};
use chain_tx::rules::Rules;
use chain_tx::shared::{self, node, Context, Policy, PolicyNode};
use chain_tx::sig::Native;
use chain_tx::wallet_delegates::{BY_CONTRACT_WALLET, BY_DELEGATE, KEY_TYPE_DELEGATE};
use chain_tx::wallet_record;
use chain_tx::wallet_rules::{Bucket, Path, Verdict};

use super::proposal::{self as v1, PROPOSAL_PURGE, PURGE_CHUNK};
use super::{transfer::move_funds, Cx};
use crate::error::{ExecError, Fail};
use crate::policy::{self, due};
use crate::signer::Signer;
use crate::tdh;
use crate::typed::{
    self, AccountPolicy, ApprovalAt, ApprovalKeys, MemberMark, Meta, PendingPolicy, PendingTerm, Proposal, Proposal2,
    ProposalActionRecord, ProposalCount, StoredProposal, TdhDay, WeightSum,
};
use crate::wallet;
use crate::work;

/// The schemaVersion of the catalogue's N3.9 record.
pub const SCHEMA_2: u16 = 2;

/// 0x210A TDH_NOT_APPLIED.
use super::identity::TDH_NOT_APPLIED;

/// The non-members' party of `ProposalCount` (1.12).
const NON_MEMBERS: B32 = [0xff; 32];

// ------------------------------------------------------------ records

/// `Proposal[id]` as stored, at either schemaVersion; `None` when absent.
pub fn read<V: StateView + ?Sized>(view: &V, id: &B32) -> Result<Option<StoredProposal>, ExecError> {
    read_key(view, &keys::proposal(id))
}

/// The Proposal at state key `k`, at either schemaVersion; `None` when
/// absent.
pub fn read_key<V: StateView + ?Sized>(view: &V, k: &[u8]) -> Result<Option<StoredProposal>, ExecError> {
    let Some(bytes) = view.get(k).map_err(AccessError::State)? else { return Ok(None) };
    match records::schema_version_of(&bytes) {
        Some(1) => Ok(Some(StoredProposal::V1(typed::get::<Proposal, _>(view, k)?))),
        Some(SCHEMA_2) => {
            let (_, f) = records::decode_value_in(fam::PROPOSAL, &bytes).map_err(AccessError::Record)?;
            let p = Proposal2::from_fields(&f).ok_or(ExecError::Invariant("a Proposal that doesn't fit its form"))?;
            Ok(Some(StoredProposal::V2(p)))
        }
        _ => Err(ExecError::Invariant("a Proposal of a schemaVersion no rule writes")),
    }
}

/// Writes `Proposal[id]` at schemaVersion 2.
pub fn put(s: &mut dyn StateWrite, id: &B32, p: &Proposal2) -> Result<(), ExecError> {
    let v = records::encode_value_in(fam::PROPOSAL, SCHEMA_2, p.to_fields()).map_err(AccessError::Record)?;
    s.set(&keys::proposal(id), v).map_err(AccessError::State)?;
    Ok(())
}

/// Deletes the proposal and, for a policy pair, its ProposalAction.
fn delete(s: &mut dyn StateWrite, id: &B32, p: &Proposal2) -> Result<(), ExecError> {
    records::remove(s, &keys::proposal(id))?;
    if has_action_record(p.pair()) {
        records::remove(s, &keys::proposal_action(id))?;
    }
    Ok(())
}

/// Whether a pair's action is kept in ProposalAction: a policy's.
fn has_action_record(pair: Pair) -> bool {
    matches!(pair, pa::PAIR_POLICY_SET | pa::PAIR_RECOVERY_START)
}

/// The proposal's action: a policy's from ProposalAction, charged with a
/// `cx` as every policy read is, 12 RU a byte of its stored value; a
/// cancel's or a payment's from the record. A record that doesn't decode
/// is a broken invariant: CREATE wrote it.
fn action_of(s: &dyn StateWrite, cx: Option<&Cx<'_>>, id: &B32, p: &Proposal2) -> Result<Action, Fail> {
    let bytes = if has_action_record(p.pair()) {
        let k = keys::proposal_action(id);
        if let Some(cx) = cx {
            let stored = s.get(&k).map_err(AccessError::State)?.map_or(0, |v| v.len());
            cx.meter.add(work::policy_read(stored))?;
        }
        let rec = typed::get_present::<ProposalActionRecord, _>(s, &k, "a policy's proposal with no ProposalAction")?;
        rec.action
    } else {
        p.action.clone()
    };
    Action::decode(p.pair(), &bytes).ok_or(Fail::Stop(ExecError::Invariant("a proposal's action that doesn't decode")))
}

// ------------------------------------------------------------ marks

/// A member's wallet record in force at `t_ms`, as a mark check reads it
/// (P61 rule version 15, "The mark": "A member's record that can't be
/// read"): `None` with no AccountPolicy record at its address. A value that
/// can't be read or used as the wallet's rules refuses the transaction
/// 0x0219 WALLET_POLICY_UNREADABLE, no detail, at whatever rule set: one
/// longer than `WALLET_POLICY_VALUE_MAX_BYTES` (1.29's bound, 4,020 bytes),
/// never decoded; one that doesn't decode as `schemaVersion` 2; and one
/// whose `seq` is 2^64 - 1, which no change can follow (`wallet::refusal`).
/// At step 9 the refusal is inadmissible and free. A handler takes it as
/// its own failure, 0x1002, no detail, charged (`for_handler`): 0x0219 is
/// an admission code, and no handler fails with one. No read here stops
/// the chain.
///
/// A defence: no write at any rule version makes such a record.
/// `wallet::put` is the only writer of a wallet's record, its value at most
/// 2P + 520 bytes with each policy P at most `MAX_POLICY2_BYTES` (1,750, step
/// 6's `WalletPolicy::check`), so at most 4,020 bytes, and it encodes with
/// the schema this reads.
fn member_record<V: StateView + ?Sized>(
    view: &V,
    w: &[u8; 20],
    t_ms: u64,
) -> Result<Option<wallet::WalletRecord>, Fail> {
    Ok(member_read(view, w, t_ms)?.map(|(rec, _)| rec))
}

/// `member_record` with the value's length, from the one read of it.
fn member_read<V: StateView + ?Sized>(
    view: &V,
    w: &[u8; 20],
    t_ms: u64,
) -> Result<Option<(wallet::WalletRecord, usize)>, Fail> {
    let Some(bytes) = view.get(&wallet::key(w)).map_err(AccessError::State)? else { return Ok(None) };
    if wallet::refusal(&bytes).is_some() {
        return Err(Fail::Rule(wallet_record::unreadable()));
    }
    // `refusal` has taken the value as the wallet's record, `seq` below
    // 2^64 - 1, so neither the decode nor `settled` stops on it.
    Ok(Some((wallet::settled(wallet::decode(&bytes)?, t_ms)?, bytes.len())))
}

/// A member's record that can't be read, met by a handler: the operation
/// fails 0x1002, no detail, charged (1.9's handler rule), as a handler's
/// read of an account's record does under the strict reading
/// (`policy::in_force_for_handler`, `wallet::wallet_rule_met_for_handler`).
fn for_handler(f: Fail) -> Fail {
    for_handler_at(f, 0)
}

/// `for_handler` naming body field `field`, 0 for none.
fn for_handler_at(f: Fail, field: u32) -> Fail {
    match f {
        Fail::Rule(_) => Fail::field(codes::NOT_FOUND, field),
        stop => stop,
    }
}

/// S's AccountPolicy in force at `t_ms`, as every rule version 15 path reads
/// it: strictly, at whatever rule set, and before its read is charged (1.9,
/// "A principal's record that can't be read", from rule version 12). A value
/// that can't be S's record (longer than 4,022 bytes, or not decoding as
/// `schemaVersion` 1) is `Err(Fail::Rule)`, never a stop: a handler fails
/// 0x1002 (`for_handler_at`), and at step 9 the proposal takes nothing.
pub fn s_in_force<V: StateView + ?Sized>(view: &V, account: &B32, t_ms: u64) -> Result<Option<policy::InForce>, Fail> {
    policy::in_force_strict(view, true, account, t_ms)
}

/// `s_in_force` and, from the same read, the policy of a change that still
/// waits at `t_ms`, which condition 3 tests too (rule version 17,
/// `member_groups::always_two`). A record holds one change at most, a
/// policy change or a recovery.
fn s_in_force_waiting<V: StateView + ?Sized>(
    view: &V,
    account: &B32,
    t_ms: u64,
) -> Result<Option<(policy::InForce, Option<Policy>)>, Fail> {
    let Some(rec) = policy::record_strict(view, true, account)? else { return Ok(None) };
    let rec = policy::settled(rec, t_ms)?;
    Ok(Some((policy::InForce { policy: rec.policy, seq: rec.seq }, rec.pending.map(|p| p.policy))))
}

/// A member's mark at `t_ms`: 0 with no AccountPolicy record at its address,
/// else 1 plus the `seq` of its policy in force, a due change included. Its
/// record is read as `member_record` reads it.
pub fn mark_of<V: StateView + ?Sized>(view: &V, w: &[u8; 20], t_ms: u64) -> Result<u64, Fail> {
    mark_over(member_record(view, w, t_ms)?.as_ref())
}

/// The mark of a member whose record in force is `rec`: one whose `seq` can
/// take no mark, 2^64 - 1, refuses as a record that can't be read.
fn mark_over(rec: Option<&wallet::WalletRecord>) -> Result<u64, Fail> {
    match rec {
        None => Ok(0),
        Some(r) => r.seq.checked_add(1).ok_or(Fail::Rule(wallet_record::unreadable())),
    }
}

/// Member `i`'s `marks` entry, if any.
fn entry_of(p: &Proposal2, i: u8) -> Option<MemberMark> {
    p.marks.iter().copied().find(|m| pa::member_of(m.member) == i)
}

/// `marks` with member `i`'s entry rewritten to `mark`, or removed when it is
/// 0; strictly ascending by member index.
fn put_mark(p: &mut Proposal2, i: u8, mark: u64) {
    put_mark_as(p, i, mark, false);
}

/// `put_mark` for an approval that may be a phone alone's (rule version
/// 17, `member_groups`): its entry's member byte carries
/// `PHONE_ALONE_FLAG` when `phone`. An approval's writer of `marks`:
/// whatever entry member `i` had, a flagged one or a take-back's, is
/// replaced, and a mark of 0 writes none.
fn put_mark_as(p: &mut Proposal2, i: u8, mark: u64, phone: bool) {
    if mark == 0 {
        p.marks.retain(|m| pa::member_of(m.member) != i);
    } else {
        put_entry(p, MemberMark { member: if phone { i | pa::PHONE_ALONE_FLAG } else { i }, mark });
    }
}

/// `marks` with entry `e` in place of whatever entry its member had, a
/// flagged one or a take-back's, in ascending member index.
fn put_entry(p: &mut Proposal2, e: MemberMark) {
    let i = pa::member_of(e.member);
    p.marks.retain(|m| pa::member_of(m.member) != i);
    p.marks.push(e);
    p.marks.sort_by_key(|m| pa::member_of(m.member));
}

/// Member `i`'s take-back entry (rule version 17). Whatever entry it had,
/// a flagged one included, becomes `{i, 0}` with both flags clear. Entries
/// stay in ascending member index, so a second WITHDRAW leaves the one
/// entry (the draft rules, lines 24412-24418, :24677-24682).
fn put_take_back(p: &mut Proposal2, i: u8) {
    put_entry(p, MemberMark { member: i, mark: 0 });
}

/// Rule version 19: the `marks` entry of member `i`'s APPROVE when a
/// contract wallet signed it, from how its entry 0 signed (`Cx::signed`,
/// step 8's reads). By its delegate, keyType 24, the mark is the `seq` of
/// its WalletDelegate record. By its own approval, keyType 3, it is the
/// `number` of its EthApprovalProven record, with `BY_APPROVAL_FLAG`.
/// `None` for any other entry 0, and under an earlier rule set, where
/// `Cx::signed` is empty.
fn contract_entry_of(cx: &Cx<'_>, i: u8) -> Result<Option<MemberMark>, Fail> {
    let Some(e) = cx.signed.first() else { return Ok(None) };
    let member = match e.key_type {
        KEY_TYPE_DELEGATE => i,
        KEY_TYPE_CONTRACT => i | pa::BY_APPROVAL_FLAG,
        _ => return Ok(None),
    };
    if e.term == 0 {
        return Err(Fail::Stop(ExecError::Invariant("a contract wallet's approval with no mark")));
    }
    Ok(Some(MemberMark { member, mark: e.term }))
}

/// Rule version 19: member `i`'s entry when it is a contract wallet's.
/// That is an entry with a mark above 0 whose wallet has no AccountPolicy
/// record (`absent`), under a rule set that runs the delegates. Only such
/// a wallet's APPROVE writes one (`contract_entry_of`).
fn contract_entry(rules: &Rules, p: &Proposal2, absent: bool, i: u8) -> Option<MemberMark> {
    if !rules.wallet_delegates() || !absent {
        return None;
    }
    entry_of(p, i).filter(|m| m.mark != 0)
}

/// Rule version 19's check of a contract wallet's entry `m`, the wallet
/// `w`. It counts only while something signs for the wallet: the Ethereum
/// input not frozen and the gate open (`wallet_delegates::signers_wait`).
/// Then an entry with `BY_APPROVAL_FLAG` counts, whoever the wallet's
/// delegate is. A delegate's counts only while its term holds, the `seq` of
/// `WalletDelegate[w]` equal to its mark (`wallet_delegates::term_holds`).
fn contract_holds<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    w: &[u8; 20],
    m: MemberMark,
) -> Result<bool, ExecError> {
    let by_approval = m.member & pa::BY_APPROVAL_FLAG != 0;
    let term = by_approval || crate::wallet_delegates::term_holds(view, w, m.mark)?;
    Ok(term && !crate::wallet_delegates::signers_wait(rules))
}

/// The work of `contract_holds`' read for entry `m`: a delegate's entry
/// reads `WalletDelegate[w]` at the rule set's read price, and an entry
/// with `BY_APPROVAL_FLAG` reads nothing.
fn contract_read(rules: &Rules, m: MemberMark) -> u64 {
    if m.member & pa::BY_APPROVAL_FLAG != 0 {
        0
    } else {
        rules.prices().read()
    }
}

/// Whether member `i`'s take-back entry stands: its entry has mark 0,
/// which no approval writes. `/v1/describe` reads it as the handler does.
pub fn taken_back(p: &Proposal2, i: u8) -> bool {
    entry_of(p, i).is_some_and(|m| m.mark == 0)
}

/// Member `i` of S's policy: its address.
pub fn member_address(policy: &Policy, i: usize) -> Option<[u8; 20]> {
    policy.members.get(i).and_then(|m| word_address(&m.id))
}

/// The price of a member's wallet record read as `member_read` read it
/// (5.4): absent at the absent price, present at 12 RU a byte. Only a
/// record that has read as the member's is priced, at most
/// `WALLET_POLICY_VALUE_MAX_BYTES`, so never past 48,240: a longer one is
/// refused before (`counting_bits`, `step9_approve3`).
fn read_price(rules: &Rules, read: &Option<(wallet::WalletRecord, usize)>) -> u64 {
    match read {
        None => rules.prices().absent(),
        Some((_, n)) => work::policy_read(*n),
    }
}

/// Whether member `i`'s set bit counts at `t_ms`: its mark now equals the
/// one in `marks`, or 0 when it has none; a flagged entry (rule version
/// 17's phone-alone approval) also only while its wallet isn't locked. The
/// member's record is read as `member_record` reads it.
pub fn mark_holds<V: StateView + ?Sized>(
    view: &V,
    p: &Proposal2,
    w: &[u8; 20],
    i: u8,
    t_ms: u64,
) -> Result<bool, Fail> {
    holds_over(p, member_record(view, w, t_ms)?.as_ref(), i, t_ms)
}

/// Whether member `i`'s set bit counts at an execution at `t_ms` under
/// `rules`, its wallet `w`, as `counting_bits` decides it. That is
/// `mark_holds`, but from rule version 19 a contract wallet's entry is
/// checked by `contract_holds`. chain-api's reads show it.
pub fn bit_counts<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    p: &Proposal2,
    w: &[u8; 20],
    i: u8,
    t_ms: u64,
) -> Result<bool, Fail> {
    let rec = member_record(view, w, t_ms)?;
    match contract_entry(rules, p, rec.is_none(), i) {
        Some(m) => Ok(contract_holds(view, rules, w, m)?),
        None => holds_over(p, rec.as_ref(), i, t_ms),
    }
}

/// `mark_holds` over the member's record in force, `rec`, as read.
fn holds_over(p: &Proposal2, rec: Option<&wallet::WalletRecord>, i: u8, t_ms: u64) -> Result<bool, Fail> {
    let entry = entry_of(p, i);
    if mark_over(rec)? != entry.map_or(0, |m| m.mark) {
        return Ok(false);
    }
    if entry.is_some_and(|m| m.member & pa::PHONE_ALONE_FLAG != 0) {
        return Ok(!rec.is_some_and(|r| r.locked(t_ms)));
    }
    Ok(true)
}

/// The bits that still count at execution (the marks): each set bit whose
/// mark holds, in ascending member index, each record read charged as made
/// (`read_price`). A member's record is read strictly first
/// (`member_read`): one that can't be read, or is longer than 4,020 bytes,
/// fails the execution 0x1002, no detail, before its read is charged, and
/// nothing after it is read (1.9, as `policy::in_force_for_handler` comes
/// before a handler's policy read). The failure is charged as a handler's:
/// what was metered before, the earlier members' reads among it; the
/// proposal stays as it was. From rule version 19 a contract wallet's
/// entry is checked after its absent record's read by `contract_holds`,
/// a delegate's reading `WalletDelegate[w]` too: 2,400 and 3,700 RU. Both
/// are charged whether or not the wallet's approvals wait (the draft rules
/// lines 34474-34481). Each such entry of a bit that
/// counts is kept with its wallet, in member order, for the change a rule
/// change's execution writes (`execution_terms`).
fn counting_bits(s: &dyn StateWrite, cx: &Cx<'_>, p: &Proposal2, policy: &Policy) -> Result<Counted, Fail> {
    let t = cx.block.time_ms;
    let rules = &cx.params.rules;
    let mut counted = Counted { bits: 0, contract: Vec::new() };
    for i in 0..16u8 {
        if p.member_bits >> i & 1 == 0 {
            continue;
        }
        let Some(w) = member_address(policy, usize::from(i)) else { continue };
        let read = member_read(s, &w, t).map_err(for_handler)?;
        let rec = read.as_ref().map(|(rec, _)| rec);
        let holds = holds_over(p, rec, i, t).map_err(for_handler)?;
        cx.meter.add(read_price(rules, &read))?;
        let entry = contract_entry(rules, p, rec.is_none(), i);
        let holds = match entry {
            Some(m) => {
                cx.meter.add(contract_read(rules, m))?;
                contract_holds(s, rules, &w, m)?
            }
            None => holds,
        };
        if holds {
            counted.bits |= 1 << i;
            counted.contract.extend(entry.map(|m| (w, m)));
        }
    }
    Ok(counted)
}

/// What `counting_bits` found at an execution: the bits that count, and
/// each counted bit's entry that is a contract wallet's, with its wallet,
/// in member order (rule version 19).
struct Counted {
    bits: u16,
    contract: Vec<([u8; 20], MemberMark)>,
}

/// Rule version 19: the flags and terms of the change that a rule change's
/// execution writes when counted bits have a contract wallet's entries,
/// `contract` (`Counted`). It has BY_CONTRACT_WALLET. It has BY_DELEGATE
/// when a delegate's entry is among them, with one term for each such
/// entry, in member order: its wallet and its mark, the `seq` its delegate
/// approved under. An entry with BY_APPROVAL has no term. `None` with no
/// such entry, as under an earlier rule set, and the change is then
/// written as before (the draft rules lines 34618-34642 at
/// the reference).
pub fn execution_terms(contract: &[([u8; 20], MemberMark)]) -> Option<due::Terms> {
    if contract.is_empty() {
        return None;
    }
    let terms: Vec<PendingTerm> = contract
        .iter()
        .filter(|(_, m)| m.member & pa::BY_APPROVAL_FLAG == 0)
        .map(|&(wallet, m)| PendingTerm { wallet, seq: m.mark })
        .collect();
    let flags = BY_CONTRACT_WALLET | if terms.is_empty() { 0 } else { BY_DELEGATE };
    Some(due::Terms { flags, terms })
}

// ------------------------------------------------------------ taking

/// Whether a schemaVersion 2 proposal takes approvals and executions at
/// `t_ms` (N3.9): OPEN, before its `expiresMs`, its pair listed by the rule
/// version in force, a payment's action passing BALANCE_TRANSFER's step-6
/// rules in force, and S's policy in force hashing to its `policyHash`.
/// Returns S's policy in force when it does.
pub fn takes<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    p: &Proposal2,
    header: &TxHeader,
    t_ms: u64,
) -> Result<Option<policy::InForce>, ExecError> {
    if !open_now(rules, p, header, t_ms) {
        return Ok(None);
    }
    policy_matches(view, p, t_ms)
}

/// `takes` before its policy read: OPEN, before `expiresMs`, a listed pair,
/// and a payment's action in force.
pub fn open_now(rules: &Rules, p: &Proposal2, header: &TxHeader, t_ms: u64) -> bool {
    if p.status != Proposal::OPEN || t_ms >= p.expires_ms || pa::pair_name(p.pair()).is_none() {
        return false;
    }
    p.pair() != pa::PAIR_TRANSFER
        || Action::decode(pa::PAIR_TRANSFER, &p.action).is_some_and(|a| a.op().check(header, rules).is_ok())
}

/// `takes`' policy part: S's policy in force hashes to the proposal's
/// `policyHash`. S's record is read strictly (`s_in_force`): one that can't
/// be read matches nothing, so the proposal takes nothing.
fn policy_matches<V: StateView + ?Sized>(
    view: &V,
    p: &Proposal2,
    t_ms: u64,
) -> Result<Option<policy::InForce>, ExecError> {
    let pol = match s_in_force(view, &p.account, t_ms) {
        Ok(Some(pol)) => pol,
        Ok(None) | Err(Fail::Rule(_)) => return Ok(None),
        Err(Fail::Stop(e)) => return Err(e),
    };
    Ok((policy::hash(&pol)? == p.policy_hash).then_some(pol))
}

/// The handler's step 1 for APPROVE and EXECUTE at opVersion 3: the
/// proposal exists (0x1002), is schemaVersion 2 and not a NETWORK
/// proposal (0x2215, `not_network`) and takes them (0x2208), each naming
/// field 1; S's policy read charged once the proposal is open, before the
/// comparison, as 1.12's `takes`.
fn take(s: &dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<(Proposal2, policy::InForce), Fail> {
    let p = match read(s, id)? {
        None => return Err(Fail::field(codes::NOT_FOUND, 1)),
        Some(StoredProposal::V1(_)) => return Err(Fail::field(codes::APPROVAL_FORM, 1)),
        Some(StoredProposal::V2(p)) => p,
    };
    not_network(&p)?;
    let pol = charged_takes(s, cx, &p)?;
    Ok((p, pol))
}

/// From rule version 19 APPROVE and EXECUTE at opVersions 1 and 3 fail
/// 0x2215, field 1, on a NETWORK proposal, right after the check that it
/// exists: they read no policy for NETWORK, which has none. Its forms are
/// opVersion 2's (`network`).
fn not_network(p: &Proposal2) -> Result<(), Fail> {
    if p.account == super::network::account() {
        return Err(Fail::field(codes::APPROVAL_FORM, 1));
    }
    Ok(())
}

/// `takes` in a handler: the policy read charged only once the proposal is
/// open, as 1.12's `takes` charges it; 0x2208 naming field 1 otherwise. S's
/// record is read strictly first, uncharged: one that can't be read fails
/// the operation 0x1002, no field (1.9, as the line's `takes` reads it
/// through `policy::in_force_for_handler`).
fn charged_takes(s: &dyn StateWrite, cx: &Cx<'_>, p: &Proposal2) -> Result<policy::InForce, Fail> {
    let closed = || Fail::field(codes::PROPOSAL_CLOSED, 1);
    if !open_now(&cx.params.rules, p, cx.header, cx.block.time_ms) {
        return Err(closed());
    }
    s_in_force(s, &p.account, cx.block.time_ms).map_err(for_handler)?;
    cx.meter.add(v1::policy_read_of(s, &p.account)?)?;
    policy_matches(s, p, cx.block.time_ms)?.ok_or_else(closed)
}

/// The handler's step 2 for APPROVE at opVersion 3: the body's terms equal
/// the record's, else 0x220C naming the first that differs: `account`
/// (field 2), `opType` (3), `opVersion` (4), `hashStruct(action)` (5),
/// `expiresAt` (6).
pub fn terms(p: &Proposal2, o: &ProposalApprove3) -> Result<(), Reject> {
    let invalid = |f| Err(Reject::field(codes::PROPOSAL_APPROVAL_INVALID, f, 0));
    let (t, v) = o.action.pair();
    if o.account != p.account {
        return invalid(2);
    }
    if t != p.op_type {
        return invalid(3);
    }
    if v != p.op_version {
        return invalid(4);
    }
    if o.action.hash().ok() != Some(p.action_hash) {
        return invalid(5);
    }
    if o.expires_at != p.expires_ms {
        return invalid(6);
    }
    Ok(())
}

// ------------------------------------------------------------ counts

fn add_count(s: &mut dyn StateWrite, account: &B32, policy_hash: &B32, party: &B32, up: bool) -> Result<(), ExecError> {
    let k = keys::proposal_count(account, policy_hash, party);
    let n = typed::get::<ProposalCount, _>(&*s, &k)?.open;
    let open = if up { n.checked_add(1) } else { n.checked_sub(1) }
        .ok_or(ExecError::Invariant("a proposal count out of range"))?;
    typed::put(s, &k, &ProposalCount { open })
}

/// The open proposals counted at `(account, policyHash, party)`. chain-api's
/// `/v1/describe` reads it for a rule change's creator, as check 6 of
/// CREATE at opVersion 2 does.
pub fn count_of(s: &dyn StateWrite, account: &B32, policy_hash: &B32, party: &B32) -> Result<u8, ExecError> {
    Ok(typed::get::<ProposalCount, _>(s, &keys::proposal_count(account, policy_hash, party))?.open)
}

/// A schemaVersion 2 proposal's counts move by one: a rule change's
/// creating member's, `(account, policyHash, creator)`, when `account`; a
/// payment's as 1.12's, the account's and the non-members' under its policy
/// hash when `account`, and its non-member creator's across policies when
/// `creator`.
fn counts(s: &mut dyn StateWrite, p: &Proposal2, up: bool, account: bool, creator: bool) -> Result<(), ExecError> {
    if pa::is_rule_change(p.pair()) {
        if account {
            add_count(s, &p.account, &p.policy_hash, &p.creator, up)?;
        }
        return Ok(());
    }
    let nm = p.creator;
    if account {
        add_count(s, &p.account, &p.policy_hash, &ZERO32, up)?;
        if nm != ZERO32 {
            add_count(s, &p.account, &p.policy_hash, &NON_MEMBERS, up)?;
        }
    }
    if creator && nm != ZERO32 {
        add_count(s, &p.account, &ZERO32, &nm, up)?;
    }
    Ok(())
}

// ------------------------------------------------------------ who signs

/// The wallet that signs one of the row's forms: at principal zero itself,
/// at principal p as p's wallet.
fn signing_wallet(cx: &Cx<'_>, op: &'static str) -> Result<[u8; 20], Fail> {
    match cx.signer {
        Signer::Wallet { address } | Signer::PreIdentity { address } => Ok(*address),
        _ => Err(Fail::Stop(ExecError::Invariant(op))),
    }
}

/// The key addresses W's transaction signed with: entry 0's, as step 8
/// proved it (W itself for a wallet with no policy), then the co-signers'.
fn signing_keys(cx: &Cx<'_>, w: &[u8; 20]) -> Vec<[u8; 20]> {
    std::iter::once(cx.signer_key.unwrap_or(*w)).chain(cx.cosigners.iter().copied()).collect()
}

// ------------------------------------------------------------ CREATE 2

/// PROPOSAL_CREATE at opVersion 2. Its work as it goes (5.4): S's policy
/// read once found (12 RU a byte), and the hashing of the carried action
/// (2 RU a byte). The transfer pair takes 1.12's checks and counts.
pub fn create2(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProposalCreate2) -> Result<(), Fail> {
    let w = signing_wallet(cx, "a PROPOSAL_CREATE by other than a wallet")?;
    let tau = cx.block.time_ms;
    let pair = o.action.pair();
    cx.meter.add(pa::hashing(&o.action))?;
    // 1. A shared account with a policy, read before its AccountPolicy,
    // which is read strictly first, uncharged: one that can't be read fails
    // 0x1002 naming field 1 (1.9).
    if !v1::is_shared_account(&*s, &o.account)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let Some(pol) = s_in_force(&*s, &o.account, tau).map_err(|f| for_handler_at(f, 1))? else {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    };
    cx.meter.add(v1::policy_read_of(&*s, &o.account)?)?;
    // 2. For RECOVERY_START a RECOVERY rule (1.12's check 2 is dropped for
    // the rule changes); for the transfer 1.12's check 2.
    match pair {
        pa::PAIR_RECOVERY_START if policy::rule(&pol.policy, shared::class::RECOVERY).is_none() => {
            return Err(Fail::field(codes::RULE_NOT_MET, 3));
        }
        pa::PAIR_TRANSFER
            if !policy::is_proposal_rule(policy::rule(&pol.policy, shared::class::MONEY).unwrap_or(&[])) =>
        {
            return Err(Fail::field(codes::NOT_PROPOSAL_MODE, 1));
        }
        _ => {}
    }
    // 3.
    if o.expires_at <= tau {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 2));
    }
    if o.expires_at - tau > cx.params.max_proposal_ms {
        return Err(Fail::field(codes::LIMIT, 2));
    }
    // 4.
    let day = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
    if day == 0 {
        return Err(Fail::field(TDH_NOT_APPLIED, 0));
    }
    let td = typed::get_present::<TdhDay, _>(&*s, &keys::tdh_day(day), "an applied day with no TdhDay")?;
    let ph = policy::hash(&pol)?;
    let member = policy::member_index(&pol.policy, &w).is_some();
    let (creator, sums) = if pa::is_rule_change(pair) {
        // 5. Only membership makes a creator eligible: these rules hold no
        // weight node.
        if !member {
            return Err(Fail::field(codes::CREATOR_NOT_ELIGIBLE, 0));
        }
        // 6. The creator's own count.
        let word = address_word(&w);
        if count_of(&*s, &o.account, &ph, &word)? >= 1 {
            return Err(Fail::field(codes::TOO_MANY_PROPOSALS, 0));
        }
        (word, Vec::new())
    } else {
        // 1.12's checks 5 and 6, as opVersion 1 has them, for a payment.
        let nodes = policy::rule(&pol.policy, shared::class::MONEY).unwrap_or(&[]).to_vec();
        let p = cx.header.principal;
        check_creator(&*s, cx, &nodes, &w, &p, member, &o.account, &ph)?;
        (if member { ZERO32 } else { p }, vec![WeightSum::default(); policy::tdh_nodes(&nodes).len()])
    };
    let action_hash =
        o.action.hash().map_err(|_| ExecError::Invariant("a carried action step 6 passed that doesn't hash"))?;
    let ce =
        o.action.encode().map_err(|_| ExecError::Invariant("a carried action step 6 passed that doesn't encode"))?;
    let class = pa::record_class(pair).ok_or(ExecError::Invariant("a listed pair with no class"))?;
    let id = ids::object_id(cx.tx_id, 0, ids::kind::PROPOSAL);
    let proposal = Proposal2 {
        account: o.account,
        creator,
        rule_version: cx.params.version,
        op_type: pair.0,
        op_version: pair.1,
        action_hash,
        action: if has_action_record(pair) { Vec::new() } else { ce.clone() },
        class,
        policy_hash: ph,
        snapshot_day: day,
        snapshot_root: td.wallet_root,
        snapshot_total: td.total_tdh,
        snapshot_keys: 0,
        created_ms: tau,
        expires_ms: o.expires_at,
        queued_ms: 0,
        status: Proposal::OPEN,
        member_bits: 0,
        sums,
        approvals: 0,
        snapshot_active: 0,
        marks: Vec::new(),
    };
    put(s, &id, &proposal)?;
    if has_action_record(pair) {
        typed::put(s, &keys::proposal_action(&id), &ProposalActionRecord { action: ce })?;
    }
    counts(s, &proposal, true, true, true)?;
    let end = Item { kind: v1::PROPOSAL_END, due_time: o.expires_at, object_ref: id, data: vec![] };
    queue::add(s, queue::EXPIRY, tau, end)?;
    Ok(())
}

/// 1.12's checks 5 and 6 for a payment proposal's creator, as opVersion 1
/// runs them (`proposal::create`): a creator that is no member adds an
/// alias read for each `mergedFrom` entry of its principal for each REP
/// node of the rule, and holds weight a node counts (0x220B); then the
/// account's slots under the policy hash, the non-members' half, and a
/// non-member creator's one across policies (0x2207).
#[allow(clippy::too_many_arguments)]
fn check_creator(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    nodes: &[PolicyNode],
    w: &[u8; 20],
    p: &B32,
    member: bool,
    account: &B32,
    ph: &B32,
) -> Result<(), Fail> {
    if !member {
        let rep_nodes = nodes.iter().filter(|n| node::REP.contains(&n.op)).count() as u64;
        cx.meter.add(cx.params.prices().alias() * v1::aliases(s, p)? * rep_nodes)?;
        let t = tdh::leaf_now(s, cx.tdh, w)?.map(tdh::as_read).map_or(0, |l| l.identity_tdh);
        if !v1::eligible(s, nodes, p, t)? {
            return Err(Fail::field(codes::CREATOR_NOT_ELIGIBLE, 0));
        }
    }
    let cap = cx.params.max_open_proposals;
    let full = v1::open(s, account, ph, &ZERO32)? >= cap
        || !member && (v1::open(s, account, ph, &NON_MEMBERS)? >= cap / 2 || v1::open(s, account, &ZERO32, p)? >= 1);
    if full {
        return Err(Fail::field(codes::TOO_MANY_PROPOSALS, 0));
    }
    Ok(())
}

// ------------------------------------------------------------ APPROVE 3

/// PROPOSAL_APPROVE at opVersion 3, after step 9 (`step9_approve3`). Its
/// work as it goes: the APPROVE entry less its recovery and the hashing of
/// the carried action (5.4), S's policy read at step 1; a payment
/// approver's binding, leaf and Approval checks as 1.12's.
pub fn approve3(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProposalApprove3) -> Result<(), Fail> {
    approve3_with(s, cx, o, &Members17::default())
}

/// `approve3` with rule version 17's findings of step 9 (`Members17`): W's
/// phone-alone APPROVE flags W's entry and adds the amount to CoSpend[W];
/// each role-8 group, after W, in S's member order, approves as if its
/// wallet had sent its own approval: its bit, its mark from step 9's read
/// (flagged for a phone alone), ApprovalKeys of its keys and, on a payment,
/// its weight pair and the pair's reads (`member_groups::
/// group_payment_reads`), and its CoSpend for a phone alone. Each mark
/// goes through `put_mark_as`. A member's WITHDRAW, a phone alone's
/// included, leaves its take-back entry (`put_take_back`) from rule
/// version 17, whether or not it approved, reading no record for it.
pub fn approve3_with(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProposalApprove3, m: &Members17) -> Result<(), Fail> {
    if o.act != pa::ACT_APPROVE && !m.is_empty() {
        return Err(Fail::Stop(ExecError::Invariant("a group or a phone's CoSpend on an act other than APPROVE")));
    }
    let w = signing_wallet(cx, "a PROPOSAL_APPROVE by other than a wallet")?;
    let p_ = cx.params.rules.prices();
    cx.meter.add(p_.approval().saturating_sub(chain_tx::work::SECP256K1_SIG_WORK))?;
    cx.meter.add(pa::hashing(&o.action))?;
    let id = o.proposal_id;
    // 1.
    let (mut p, pol) = take(&*s, cx, &id)?;
    // 2.
    terms(&p, o).map_err(Fail::Rule)?;
    let i = policy::member_index(&pol.policy, &w).filter(|i| *i < 16).map(|i| i as u8);
    match o.act {
        pa::ACT_APPROVE => {
            if let Some(i) = i {
                p.member_bits |= 1 << i;
                let k = keys::approval_keys(&id, i);
                if let Some(e) = contract_entry_of(cx, i)? {
                    // Rule version 19: a contract wallet's entry, from step
                    // 8's reads, and no ApprovalKeys record.
                    put_entry(&mut p, e);
                    records::remove(s, &k)?;
                } else {
                    // The mark and the keys come from step 9's reads.
                    let mark = mark_of(&*s, &w, cx.block.time_ms).map_err(for_handler)?;
                    put_mark_as(&mut p, i, mark, m.phone.is_some());
                    if mark != 0 {
                        let mut ks = signing_keys(cx, &w);
                        ks.sort_unstable();
                        ks.dedup();
                        typed::put(s, &k, &ApprovalKeys { keys: ks })?;
                    } else {
                        records::remove(s, &k)?;
                    }
                }
            } else if pa::is_rule_change(p.pair()) {
                return Err(Fail::Rule(Reject::header(codes::PROPOSAL_APPROVAL_INVALID, 4)));
            }
            if p.pair() == pa::PAIR_TRANSFER {
                count_weight(s, cx, &id, &mut p, &pol.policy, &w)?;
            }
            approve_groups(s, cx, &id, &mut p, &pol.policy, m)?;
            if let Some(b) = m.phone {
                crate::cosign::write_co_spend(s, &[(w, b)])?;
            }
        }
        pa::ACT_WITHDRAW => {
            if let Some(i) = i {
                p.member_bits &= !(1 << i);
                if cx.params.rules.wallet_cosign_open() {
                    put_take_back(&mut p, i);
                } else {
                    put_mark(&mut p, i, 0);
                }
                records::remove(s, &keys::approval_keys(&id, i))?;
            }
        }
        pa::ACT_CLOSE => {
            let others = p.member_bits & !i.map_or(0, |i| 1u16 << i);
            if !pa::is_rule_change(p.pair()) || p.creator != address_word(&w) || others != 0 {
                return Err(Fail::field(codes::PROPOSAL_APPROVAL_INVALID, 7));
            }
            p.status = Proposal::CANCELLED;
            counts(s, &p, false, true, false)?;
        }
        _ => return Err(Fail::Stop(ExecError::Invariant("an approval's act step 6 refuses"))),
    }
    put(s, &id, &p)?;
    Ok(())
}

/// The role-8 groups' part of an APPROVE (`approve3_with`), each in S's
/// member order as step 9 left them: its bit, its mark (flagged for a
/// phone alone), its ApprovalKeys, on a payment the pair's reads and its
/// weight pair, and a phone's CoSpend. Step 9 and the handler's `take`
/// read the same S's record at the same time, so each group's wallet is
/// still the member step 9 found.
fn approve_groups(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    p: &mut Proposal2,
    policy: &Policy,
    m: &Members17,
) -> Result<(), Fail> {
    for g in &m.groups {
        if member_address(policy, usize::from(g.index)) != Some(g.wallet) {
            return Err(Fail::Stop(ExecError::Invariant("a group's wallet that is not the member step 9 found")));
        }
        p.member_bits |= 1 << g.index;
        put_mark_as(p, g.index, g.mark, g.phone.is_some());
        let mut ks = g.keys.clone();
        ks.sort_unstable();
        ks.dedup();
        typed::put(s, &keys::approval_keys(id, g.index), &ApprovalKeys { keys: ks })?;
        if p.pair() == pa::PAIR_TRANSFER {
            cx.meter.add(chain_tx::member_groups::group_payment_reads(cx.params.rules.prices()))?;
            count_weight(s, cx, id, p, policy, &g.wallet)?;
        }
        if let Some(b) = g.phone {
            crate::cosign::write_co_spend(s, &[(g.wallet, b)])?;
        }
    }
    Ok(())
}

/// 1.12's steps 3 to 5 for an approving wallet `w` of a payment proposal:
/// its binding, its snapshot-day cluster, the Approval pair and ApprovalAt,
/// and the TDH sums of the MONEY rule's TDH nodes. A wallet bound to
/// nothing adds nothing, with no error, as does a principal or cluster that
/// has counted already.
fn count_weight(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    p: &mut Proposal2,
    policy: &Policy,
    w: &[u8; 20],
) -> Result<(), Fail> {
    let nodes = policy::rule(policy, shared::class::MONEY).unwrap_or(&[]).to_vec();
    let tdh_nodes = policy::tdh_nodes(&nodes);
    let bk = keys::address_binding(w);
    if !records::exists(&*s, &bk)? {
        return Ok(());
    }
    let principal = typed::get::<typed::AddressBinding, _>(&*s, &bk)?.principal_id;
    let (cluster, t) = match cx.tdh.leaf_under(p.snapshot_day, &p.snapshot_root, w)?.map(tdh::as_read) {
        Some(l) => (l.cid, l.identity_tdh),
        None => (v1::lone_cluster(w), 0),
    };
    let k1 = keys::approval(id, APPROVER_PRINCIPAL, &principal);
    let k2 = keys::approval(id, APPROVER_CLUSTER, &cluster);
    if records::exists(&*s, &k1)? || records::exists(&*s, &k2)? {
        return Ok(());
    }
    records::write(s, &k1, vec![])?;
    records::write(s, &k2, vec![])?;
    typed::put(s, &keys::approval_at(id, p.approvals), &ApprovalAt { principal_id: principal, cluster })?;
    p.approvals = p.approvals.checked_add(1).ok_or(ExecError::Invariant("approvers past 2^32"))?;
    for (j, &ni) in tdh_nodes.iter().enumerate() {
        let sum = p.sums.get_mut(j).ok_or(ExecError::Invariant("a proposal's sums shorter than its TDH nodes"))?;
        let n = nodes.get(ni).ok_or(ExecError::Invariant("a TDH node past the rule"))?;
        let (total, count) = shared::tdh_add(n, (sum.sum, sum.count), t.into(), p.snapshot_total.into())
            .ok_or(ExecError::Invariant("a TDH node with no sums"))?;
        *sum = WeightSum { sum: total, count };
    }
    Ok(())
}

// ------------------------------------------------------------ step 9

/// What step 9 found for a member approval of W with a wallet policy
/// (`step9_approve3`): whether it is a safety approval, and the work of the
/// reads it made for the held keys and the safety check (5.4: the meter
/// charges the reads made; admission counts their worst,
/// `proposal_actions::HELD_KEYS_WORST`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Approve3Step {
    pub safety: bool,
    pub reads: u64,
}

/// Step 9's parts of a member approval by W with a wallet policy, after
/// W's own judgement (`wallet::judge`, which has refused a helper's entry
/// 0x0205 and signers that don't meet W's rule for the action's class,
/// 0x0212):
/// 1. One key, one member, while the proposal takes approvals, names the
///    body's `account`, and W is a member of S's policy. Rule 2 first, W's
///    keys in list order: a key that is another member's own address reads
///    that member's record, 0x0205 at its entry when the member is plain.
///    Then rule 3, the other members with their bit set and a marks entry
///    in ascending member index: each one's ApprovalKeys, read once, and
///    where they list one of W's keys its record, then its mark; after the
///    walk, 0x2217 KEY_IN_USE at the lowest entry among W's keys that a
///    member whose mark holds lists. A member's record these read that
///    can't be read, or is longer than 4,020 bytes, refuses 0x0219, no
///    detail, where it is met (`member_record`), before it is priced and
///    with nothing after it read. Otherwise the handler judges the
///    proposal, charged (0x2208, 0x220C).
/// 2. The safety approval: an APPROVE of S's cancel, while a change of its
///    kind waits in S's record, or of S's recovery, admitted by W's STOP or
///    RECOVERY rule, that passes the handler's steps 1 and 2 and adds W's
///    approval or makes it count again (W's bit unset, or its mark no
///    longer holding). Then its charge doesn't count against W's daily fee
///    allowance and may take W below everydayReserve (`safety_clears`).
///
/// `signers` are W's signing key addresses, entry 0's then the
/// co-signers', in list order. The reads, each at the rule set's prices:
/// the Proposal, S's AccountPolicy at 12 RU a byte, each other holding
/// member's ApprovalKeys once, and, at most once each and shared by rules
/// 2 and 3, the wallet record of each member one of W's keys meets: its
/// address (rule 2) or its ApprovalKeys (rule 3).
#[allow(clippy::too_many_arguments)]
pub fn step9_approve3<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    o: &ProposalApprove3,
    w: &[u8; 20],
    signers: &[[u8; 20]],
    verdict: &Verdict,
    t_ms: u64,
) -> Result<Approve3Step, Fail> {
    let own = OwnRules { approve: verdict.path == Path::Approve, phone: false };
    let me = Approver { wallet: w, record: None, signers, own: Some(own) };
    step9_approve3_with(view, rules, a, o, &me, &[], t_ms).map(|(step, _)| step)
}

/// The approving wallet W as step 9 holds it for a member approval
/// (`step9_approve3_with`): its address; its record in force, read at
/// step 8, when it has one; its signing key addresses, entry 0's then the
/// co-signers', in list order; and what W's own rules found
/// (`OwnRules`), `None` for a wallet with no record, whose approval takes
/// no part of rules 2 and 3.
#[derive(Clone, Copy, Debug)]
pub struct Approver<'a> {
    pub wallet: &'a [u8; 20],
    pub record: Option<&'a wallet::WalletRecord>,
    pub signers: &'a [[u8; 20]],
    pub own: Option<OwnRules>,
}

/// What W's own rules found of its member approval: `approve`, that its
/// signers met W's rule for the approved action's class (`Path::Approve`,
/// or co-signing's count of W by that class at a principal); `phone`,
/// that they met EVERYDAY and not MONEY, approving a payment of the
/// currency or taking back an approval of the payment pair (rule version
/// 17, `member_groups::phone_alone`, `phone_withdraw`), which W's own
/// check finds (`own_rules_of`): at principal zero, or at a principal p
/// off co-signing's path, W's keys alone in the list. On co-signing's
/// path, with a role-2 co-signer that is no key of W's or a role-8 entry,
/// a member approval is MONEY's and no phone alone approves
/// (`step9_cosigned`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnRules {
    pub approve: bool,
    pub phone: bool,
}

/// `OwnRules` from 1.29's check of W's own rules for a member approval
/// `o` by W with record `rec`.
pub fn own_rules_of(rules: &Rules, rec: &wallet::WalletRecord, o: &ProposalApprove3, v: &Verdict) -> OwnRules {
    let approve = v.path == Path::Approve;
    let phone =
        approve && (mg::phone_alone(&rec.policy, v.set, o, rules) || mg::phone_withdraw(&rec.policy, v.set, o, rules));
    OwnRules { approve, phone }
}

/// A role-8 group step 9 admitted (rule version 17, `member_groups`): its
/// wallet and that wallet's index in S's policy, its keys in list order,
/// its mark from step 9's read of its record, and, for a phone alone, its
/// CoSpend after the approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub wallet: [u8; 20],
    pub index: u8,
    pub keys: Vec<[u8; 20]>,
    pub mark: u64,
    pub phone: Option<Bucket>,
}

/// What step 9 found of rule version 17's parts of a member approval, for
/// its handler (`approve3_with`): the groups, in S's member order, and W's
/// CoSpend after a phone-alone APPROVE. Empty before rule version 17.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Members17 {
    pub groups: Vec<Group>,
    pub phone: Option<Bucket>,
}

impl Members17 {
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty() && self.phone.is_none()
    }

    /// The groups' key addresses, which step 9's envelope writes prove as a
    /// co-signer's are.
    pub fn keys(&self) -> impl Iterator<Item = &[u8; 20]> {
        self.groups.iter().flat_map(|g| g.keys.iter())
    }
}

/// A wallet a role-8 entry names, as step 9 reads it.
struct Named {
    index: u8,
    wallet: [u8; 20],
    record: wallet::WalletRecord,
    keys: Vec<[u8; 20]>,
    items: Vec<u32>,
    phone: bool,
}

/// `step9_approve3` with rule version 17's parts (P61, the section's "From
/// rule version 17", `member_groups`), `role8` the WALLET_COSIGNER entries'
/// wallets and key addresses as step 8 verified them, in list order. After
/// W's own check, in this order:
/// 1. Each role-8 entry in list order: its wallet a member of S's policy in
///    force and not W, else 0x010F naming the entry; its record read as a
///    mark check reads it (`member_read`), once for each wallet, else
///    0x0219, no detail, also over 4,020 bytes; a wallet policy in it, else
///    0x010F naming the entry; the key a WALLET member of it
///    (`member_groups::wallet_key`), else 0x0205 naming the entry.
/// 2. Each group, in S's member order: its wallet's rule for the approval's
///    class by the minimal-set rule, or a phone alone while its wallet isn't
///    locked (`member_groups::group_rule`), else 0x0212 naming the signature
///    list, no item.
/// 3. While the proposal takes approvals and names the body's `account`,
///    rules 2 and 3 for each approving member: W first when it is a member
///    held to its own wallet rules, then each group in S's member order,
///    each against the other members' held keys (`held_rules`). Each
///    ApprovalKeys and each member's record is read and priced at most
///    once in the whole step.
/// 4. Where W or a group approves as a phone alone, or W takes back so:
///    S's MONEY rule always needs two members, in the policy in force and
///    in a change that waits (`member_groups::always_two`), each
///    evaluation made 14 RU; then for each APPROVE so, W's first, the
///    amount within its CoSpend at its own `dailyLimit`
///    (`cosign::co_spend`). Else 0x0212 naming the signature list.
/// 5. W's safety approval, as `step9_approve3` has it.
///
/// S's record that can't be read takes no approvals here: no group is
/// checked or approves, a phone alone's approval fails 0x0212 naming the
/// signature list, and any other goes on to its handler, which fails
/// 0x1002, charged. With no record for S, a phone alone's approval fails
/// 0x0212 naming the signature list too, and a group 0x010F at its entry.
/// Reads beyond `step9_approve3`'s: each group's record,
/// each role-8 entry's Receivable check at the read price (a role-8
/// entry's price wherever it signs, the draft rules, lines 27358-27364 and :27389),
/// condition 3's evaluations at the subset rate
/// (:27369), and each phone's CoSpend.
pub fn step9_approve3_with<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    o: &ProposalApprove3,
    me: &Approver<'_>,
    role8: &[([u8; 20], [u8; 20])],
    t_ms: u64,
) -> Result<(Approve3Step, Members17), Fail> {
    let prices = rules.prices();
    let mut reads = prices.read();
    let mut out = Members17::default();
    let w = me.wallet;
    let siglist = || Fail::Rule(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    // Rule version 17: W's signers met its EVERYDAY rule and not its MONEY
    // rule (1.29's check, its phone path), approving or taking back.
    let w_phone = me.record.is_some() && me.own.is_some_and(|j| j.phone);
    let stored = match read(view, &o.proposal_id)? {
        Some(StoredProposal::V2(p)) => Some(p),
        _ => None,
    };
    if stored.is_none() && !w_phone && role8.is_empty() {
        return Ok((Approve3Step { safety: false, reads }, out));
    }
    // S's record strictly first (`s_in_force`): one that can't be read takes
    // no approvals here and its read is not priced; the handler then fails
    // 0x1002 (`charged_takes`). From rule version 17 no group is checked,
    // and a phone alone's approval fails here (condition 3). The change
    // that waits in it, if any, is condition 3's too.
    let s_now = match s_in_force_waiting(view, &o.account, t_ms) {
        Err(Fail::Rule(_)) if w_phone => return Err(siglist()),
        Err(Fail::Rule(_)) => return Ok((Approve3Step { safety: false, reads }, out)),
        Err(stop) => return Err(stop),
        Ok(s) => s,
    };
    let s_bytes = crate::tx::policy_read_bytes(view, &o.account)?;
    reads = reads.saturating_add(s_bytes.map_or(0, work::policy_read));
    let s_policy = s_now.as_ref().map(|(s, _)| &s.policy);
    let s_waiting = s_now.as_ref().and_then(|(_, p)| p.as_ref());
    let members: Vec<Option<[u8; 20]>> =
        s_policy.map_or_else(Vec::new, |pol| (0..pol.members.len()).map(|j| member_address(pol, j)).collect());
    let wi = s_policy.and_then(|pol| policy::member_index(pol, w)).filter(|i| *i < 16).map(|i| i as u8);
    // Each member's own wallet record is read at most once, shared by every
    // part here; W's own was read at step 8.
    let mut seen = vec![false; members.len()];
    if let (Some(i), Some(_)) = (wi, me.record) {
        if let Some(s) = seen.get_mut(usize::from(i)) {
            *s = true;
        }
    }
    // 1. Each role-8 entry, in list order.
    let at: Vec<u32> =
        a.tx.signatures
            .iter()
            .enumerate()
            .filter(|(_, s)| s.role == chain_tx::cosign::ROLE)
            .map(|(e, _)| u32::try_from(e).unwrap_or(u32::MAX).saturating_add(1))
            .collect();
    let mut named: Vec<Named> = Vec::new();
    for (&(gw, key), &item) in role8.iter().zip(&at) {
        let not_member = || Fail::Rule(Reject::signatures(codes::SIGNATURE_LIST, item));
        let j = s_policy.and_then(|pol| policy::member_index(pol, &gw)).filter(|j| *j < 16 && gw != *w);
        let j = j.ok_or_else(not_member)? as u8;
        let g = match named.iter().position(|g| g.index == j) {
            Some(g) => g,
            None => {
                let read = member_read(view, &gw, t_ms)?;
                reads = reads.saturating_add(price_once(&mut seen, usize::from(j), rules, &read));
                let (record, _) = read.ok_or_else(not_member)?;
                named.push(Named { index: j, wallet: gw, record, keys: Vec::new(), items: Vec::new(), phone: false });
                named.len() - 1
            }
        };
        let g = named.get_mut(g).ok_or(ExecError::Invariant("a group step 9 just named"))?;
        if !mg::wallet_key(&g.record.policy, &key) {
            return Err(Fail::Rule(Reject::signatures(codes::KEY_NOT_BOUND, item)));
        }
        g.keys.push(key);
        g.items.push(item);
    }
    // Each role-8 entry's Receivable check, 3,700: a role-8 entry's price
    // wherever it signs, never a co-signer's 7,400 (the draft rules, line 23982-
    // 23987, :26811-26812, :26875-26880, :27169, :27358-27364, :27389 at
    // the reference).
    reads = reads.saturating_add(prices.read().saturating_mul(role8.len() as u64));
    // 2. Each group's own rule, in S's member order.
    named.sort_by_key(|g| g.index);
    let class = pa::approval_class(&o.action, t_ms, &rules.currency_asset);
    for g in &mut named {
        let found = class.and_then(|c| mg::group_rule(&g.record.policy, g.record.locked(t_ms), c, &g.keys, o, rules));
        g.phone = found.ok_or_else(siglist)?;
    }
    // 3. Rules 2 and 3, while the proposal takes approvals.
    let takes_now = match &stored {
        Some(p) if p.account == o.account => takes(view, rules, p, &a.tx.header, t_ms)?,
        _ => None,
    };
    let mut held = vec![None; 16];
    let mut safety = false;
    if let (Some(p), Some(_)) = (&stored, &takes_now) {
        let first = chain_tx::envelope::first_cosigner_of(&a.tx);
        if let (Some(i), Some(j)) = (wi, me.own) {
            let items: Vec<u32> = (0..me.signers.len()).map(|e| shared::signer_item(e, first)).collect();
            let hd = Holder { p, members: &members, i, keys: me.signers, items: &items };
            reads = reads.saturating_add(held_rules(view, rules, &o.proposal_id, &hd, &mut seen, &mut held, t_ms)?);
            safety = safety_approval(view, o, p, w, i, j.approve, t_ms)?;
        }
        for g in &named {
            let hd = Holder { p, members: &members, i: g.index, keys: &g.keys, items: &g.items };
            reads = reads.saturating_add(held_rules(view, rules, &o.proposal_id, &hd, &mut seen, &mut held, t_ms)?);
        }
    }
    // 4. The phone-alone conditions 3 and 4. Condition 3 tests S's MONEY
    // rule in force and, while a change waits, the pending one's, each
    // member alone; it costs 14 RU an evaluation made, at most 32
    // (the draft rules, lines 24026-24027, :27072-27082, :27369 in
    // draft B), in the meter as the step reads; a refusal here is free.
    // With no record for S, no rule needs two: 0x0212.
    if w_phone || named.iter().any(|g| g.phone) {
        let (two, made) = s_policy.map_or((false, 0), |s| mg::always_two(s, s_waiting));
        reads = reads.saturating_add(prices.subset().saturating_mul(u64::from(made)));
        if !two {
            return Err(siglist());
        }
        let amount = match &o.action {
            Action::Transfer(t) => t.amount,
            _ => 0,
        };
        let mut co_spend = |who: &[u8; 20], rec: &wallet::WalletRecord| -> Result<Bucket, Fail> {
            reads = reads.saturating_add(prices.read());
            let now = crate::cosign::co_spend_in(view, who)?;
            cs::co_spend(rec.policy.daily_limit, now, t_ms, amount).ok_or_else(siglist)
        };
        if let (true, pa::ACT_APPROVE, Some(rec)) = (w_phone, o.act, me.record) {
            out.phone = Some(co_spend(w, rec)?);
        }
        for g in named.iter().filter(|g| g.phone) {
            let b = co_spend(&g.wallet, &g.record)?;
            out.groups.push(Group {
                wallet: g.wallet,
                index: g.index,
                keys: g.keys.clone(),
                mark: mark_over(Some(&g.record))?,
                phone: Some(b),
            });
        }
    }
    for g in named.iter().filter(|g| !g.phone) {
        let mark = mark_over(Some(&g.record))?;
        out.groups.push(Group { wallet: g.wallet, index: g.index, keys: g.keys.clone(), mark, phone: None });
    }
    out.groups.sort_by_key(|g| g.index);
    Ok((Approve3Step { safety, reads }, out))
}

/// Rule version 17's step 9 for a member approval at principal zero by a
/// wallet with no record, carrying role-8 groups: the groups' parts of
/// `step9_approve3_with`, with no part of W's own, whose approval keeps
/// rule version 15's checks. `None` for any other transaction.
pub fn step9_plain<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    role8: &[([u8; 20], [u8; 20])],
    t_ms: u64,
) -> Result<Option<(Approve3Step, Members17)>, Fail> {
    let chain_tx::ops::Op::ProposalApprove3(o) = &a.op else { return Ok(None) };
    if role8.is_empty() || a.tx.header.principal != ZERO32 {
        return Ok(None);
    }
    let no_address = || ExecError::Invariant("a member approval whose keyId is no address");
    let w = word_address(&a.tx.header.key_id).ok_or_else(no_address)?;
    let me = Approver { wallet: &w, record: None, signers: &[], own: None };
    step9_approve3_with(view, rules, a, o, &me, role8, t_ms).map(Some)
}

/// Step 9's parts of a member approval at a principal after co-signing's
/// check (`cosign::resolve`, P61 "Co-signing through a wallet's own
/// rules"), which counted the keyId's wallet W by its own rule for the
/// approved action's class: one key, one member, and the safety approval,
/// as `step9_approve3` holds them on W's own check, over the keys the
/// handler keeps for W (`keys`: entry 0's, then the co-signers', in list
/// order). No group and no phone alone at a principal. `None` for any
/// other transaction, and for a W with no record, whose approval takes no
/// part of rules 2 and 3. A safety approval clears W's own allowance
/// through `safety_clears`, as on W's own check, and nothing of P's.
pub fn step9_cosigned<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    w: Option<&([u8; 20], wallet::WalletRecord)>,
    keys: &[[u8; 20]],
    step: &mut crate::cosign::Step,
    t_ms: u64,
) -> Result<(), Fail> {
    let chain_tx::ops::Op::ProposalApprove3(o) = &a.op else { return Ok(()) };
    let Some((w, rec)) = w.filter(|(w, _)| *w == step.verdict.payer) else { return Ok(()) };
    let own = OwnRules { approve: true, phone: false };
    let me = Approver { wallet: w, record: Some(rec), signers: keys, own: Some(own) };
    let (held, _) = step9_approve3_with(view, rules, a, o, &me, &[], t_ms)?;
    step.reads = step.reads.saturating_add(held.reads);
    if let Some(counts) = step.payer_counts {
        // W's own allowance as W's own check carries it, cleared the one way.
        let mut v = Verdict { path: Path::Approve, set: 0, helpers: false, everyday_spend: None, counts };
        safety_clears(&mut v, &held);
        step.payer_counts = Some(v.counts);
    }
    Ok(())
}

/// One approving member's keys as rules 2 and 3 hold them (`held_rules`):
/// the proposal, S's members' addresses, the member's index, its keys in
/// list order and the item each names.
struct Holder<'a> {
    p: &'a Proposal2,
    members: &'a [Option<[u8; 20]>],
    i: u8,
    keys: &'a [[u8; 20]],
    items: &'a [u32],
}

/// The price of member `j`'s record read, the first time only
/// (`read_price`): each member's record is priced at most once in a step.
fn price_once(seen: &mut [bool], j: usize, rules: &Rules, read: &Option<(wallet::WalletRecord, usize)>) -> u64 {
    match seen.get_mut(j) {
        Some(s) if !*s => {
            *s = true;
            read_price(rules, read)
        }
        _ => 0,
    }
}

/// Rules 2 and 3 for one approving member `h.i` (`step9_approve3`, 1),
/// returning the work of the reads made. Rule 2 first, its keys in list
/// order: a key that is another member's own address reads that member's
/// record (0x0219, free, for one that can't be read), 0x0205 at its entry
/// when the member is plain. Then rule 3, the other members with their bit
/// set and a marks entry, in ascending member index: each one's
/// ApprovalKeys, read once in the step (`held`); where one of the keys is
/// in it, its record, to see whether its mark holds. After the walk,
/// 0x2217 names the lowest entry among the keys that a member whose mark
/// holds lists.
fn held_rules<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    id: &B32,
    h: &Holder<'_>,
    seen: &mut [bool],
    held: &mut [Option<Vec<[u8; 20]>>],
    t_ms: u64,
) -> Result<u64, Fail> {
    let mut reads = 0u64;
    let item = |e: usize| h.items.get(e).copied().unwrap_or(0);
    for (e, k) in h.keys.iter().enumerate() {
        if let Some(j) = h.members.iter().position(|m| *m == Some(*k)) {
            if j != usize::from(h.i) {
                let read = member_read(view, k, t_ms)?;
                reads = reads.saturating_add(price_once(seen, j, rules, &read));
                if read.is_none() {
                    return Err(Fail::Rule(Reject::signatures(codes::KEY_NOT_BOUND, item(e))));
                }
            }
        }
    }
    let mut held_at: Option<usize> = None;
    for m in &h.p.marks {
        let j = pa::member_of(m.member);
        if j >= 16 || j == h.i || h.p.member_bits >> j & 1 == 0 {
            continue;
        }
        let ju = usize::from(j);
        if held.get(ju).is_some_and(Option::is_none) {
            reads = reads.saturating_add(rules.prices().read());
            let ks = typed::get::<ApprovalKeys, _>(view, &keys::approval_keys(id, j))?.keys;
            if let Some(slot) = held.get_mut(ju) {
                *slot = Some(ks);
            }
        }
        let Some(Some(listed)) = held.get(ju) else { continue };
        let Some(e) = h.keys.iter().position(|k| listed.contains(k)) else { continue };
        let Some(mw) = h.members.get(ju).copied().flatten() else { continue };
        let read = member_read(view, &mw, t_ms)?;
        let holds = holds_over(h.p, read.as_ref().map(|(rec, _)| rec), j, t_ms)?;
        reads = reads.saturating_add(price_once(seen, ju, rules, &read));
        if holds {
            held_at = Some(held_at.map_or(e, |f| f.min(e)));
        }
    }
    if let Some(e) = held_at {
        return Err(Fail::Rule(Reject::signatures(codes::KEY_IN_USE, item(e))));
    }
    Ok(reads)
}

/// Whether a member approval that passed step 9's other parts is a safety
/// approval (`step9_approve3`, 2): the proposal takes approvals and names
/// W as member `i` (the caller has found both), W's own rule for the
/// action's class admitted it (`approve`, `OwnRules`), and the rest here.
fn safety_approval<V: StateView + ?Sized>(
    view: &V,
    o: &ProposalApprove3,
    p: &Proposal2,
    w: &[u8; 20],
    i: u8,
    approve: bool,
    t_ms: u64,
) -> Result<bool, Fail> {
    if o.act != pa::ACT_APPROVE || !approve {
        return Ok(false);
    }
    let kind = match &o.action {
        Action::PolicyCancel(c) => match c.kind {
            CANCEL_WEAKENING => Some(PendingPolicy::WEAKENING),
            CANCEL_RECOVERY => Some(PendingPolicy::RECOVERY),
            _ => return Ok(false),
        },
        Action::RecoveryStart(_) => None,
        _ => return Ok(false),
    };
    if terms(p, o).is_err() {
        return Ok(false);
    }
    // A cancel only while a change of its kind waits in S's record, as
    // POLICY_CANCEL's handler reads it: pending, of that kind, not yet due.
    if let Some(kind) = kind {
        let waits = policy::record_strict(view, true, &p.account)?
            .and_then(|r: AccountPolicy| r.pending)
            .is_some_and(|x| x.is(kind) && x.waits_at(t_ms));
        if !waits {
            return Ok(false);
        }
    }
    let counts_now = p.member_bits >> i & 1 == 1 && mark_holds(view, p, w, i, t_ms)?;
    Ok(!counts_now)
}

/// A safety approval's exemption on W's judgement: its charge doesn't
/// count against W's daily fee allowance, so the fee step neither counts it
/// nor holds W to everydayReserve (`fees::account_checks`).
pub fn safety_clears(verdict: &mut Verdict, step: &Approve3Step) {
    if step.safety {
        verdict.counts = false;
    }
}

// ------------------------------------------------------------ EXECUTE 3

/// PROPOSAL_EXECUTE at opVersion 3. Its work as it goes (5.4): S's policy
/// read at step 1; a policy's ProposalAction (12 RU a byte); each set
/// bit's mark check (its member's record read); the action's opWork when it
/// starts, failed or not, and what its handler meters.
pub fn execute3(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProposalExecute3) -> Result<(), Fail> {
    signing_wallet(cx, "a PROPOSAL_EXECUTE by other than a wallet")?;
    let id = o.proposal_id;
    // 1.
    let (mut p, pol) = take(&*s, cx, &id)?;
    if o.op_type != p.op_type {
        return Err(Fail::field(codes::APPROVAL_FORM, 2));
    }
    if o.op_version != p.op_version {
        return Err(Fail::field(codes::APPROVAL_FORM, 3));
    }
    // 2. A policy's limits that read schedule values, against those in
    // force (1.12's): at most maxSharedMembers members, and each rule's REP
    // nodes needing at most maxRepReads reads between them, so a bound
    // lowered while the proposal waits can't install a rule no execution
    // can meet. Else 0x2D09, no detail, the proposal left OPEN.
    let action = action_of(&*s, Some(cx), &id, &p)?;
    if let Some(new) = action.policy() {
        let max_reads = u64::from(cx.params.rules.max_rep_reads);
        let reads_over = new
            .rules()
            .iter()
            .any(|r| r.nodes.iter().map(shared::rep_need).fold(0u64, u64::saturating_add) > max_reads);
        if new.members.len() > cx.params.max_shared_members || reads_over {
            return Err(Fail::field(codes::ACTION_OUT_OF_BOUNDS, 0));
        }
    }
    // 3.
    let counted = counting_bits(&*s, cx, &p, &pol.policy)?;
    let bits = counted.bits;
    // 4.
    if p.pair() == pa::PAIR_TRANSFER {
        let nodes = policy::rule(&pol.policy, shared::class::MONEY).unwrap_or(&[]).to_vec();
        let weights = weights_with_no_rep(&p, &nodes)?;
        return run_payment(s, cx, &id, &mut p, &nodes, bits, weights, &action);
    }
    let class = pa::shared_rule_class(p.pair()).ok_or(ExecError::Invariant("a listed pair with no rule"))?;
    let nodes = policy::rule(&pol.policy, class).unwrap_or(&[]);
    let ctx = Context { now_ms: cx.block.time_ms, queued_ms: 0, weights: Vec::new() };
    if nodes.is_empty() || !shared::evaluate(nodes, bits, Some(&ctx)) {
        return Err(Fail::field(codes::RULE_NOT_MET, 0));
    }
    // 5. A change that waits carries the counted contract wallets' terms.
    run_rule_change(s, cx, &p.account, &action, execution_terms(&counted.contract).as_ref())?;
    // 6.
    p.status = Proposal::EXECUTED;
    counts(s, &p, false, true, true)?;
    put(s, &id, &p)?;
    Ok(())
}

/// The TDH nodes' verdicts of a payment's MONEY rule from the proposal's
/// sums, and every REP node false (no REP read).
fn weights_with_no_rep(p: &Proposal2, nodes: &[PolicyNode]) -> Result<Vec<(usize, bool)>, Fail> {
    let mut weights = tdh_weights(p, nodes)?;
    for (ni, _) in nodes.iter().enumerate().filter(|(_, n)| node::REP.contains(&n.op)) {
        weights.push((ni, false));
    }
    Ok(weights)
}

fn tdh_weights(p: &Proposal2, nodes: &[PolicyNode]) -> Result<Vec<(usize, bool)>, Fail> {
    let mut weights = Vec::new();
    for (j, ni) in policy::tdh_nodes(nodes).into_iter().enumerate() {
        let sum = *p.sums.get(j).ok_or(ExecError::Invariant("a proposal's sums shorter than its TDH nodes"))?;
        let n = nodes.get(ni).ok_or(ExecError::Invariant("a TDH node past the rule"))?;
        let holds = shared::tdh_holds(n, (sum.sum, sum.count), p.snapshot_total.into())
            .ok_or(ExecError::Invariant("a TDH node with no verdict"))?;
        weights.push((ni, holds));
    }
    Ok(weights)
}

/// A payment proposal's rule and action, as 1.12's execution: the rule
/// over the bits that count, DELAY and `queuedMs` as 1.12 has them, and the
/// transfer from the account, which bears no fee, its codes with no detail.
#[allow(clippy::too_many_arguments)]
fn run_payment(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    p: &mut Proposal2,
    nodes: &[PolicyNode],
    bits: u16,
    weights: Vec<(usize, bool)>,
    action: &Action,
) -> Result<(), Fail> {
    let Action::Transfer(t) = action else { return Err(Fail::Stop(ExecError::Invariant("a payment pair's action"))) };
    let ctx = Context { now_ms: cx.block.time_ms, queued_ms: p.queued_ms, weights };
    if shared::evaluate(nodes, bits, Some(&ctx)) {
        let transfer = work::base_op_work_in(code::BALANCE_TRANSFER, &cx.params.rules);
        cx.meter.add(transfer.ok_or(ExecError::Invariant("no transfer opWork"))?)?;
        move_funds(s, &p.account, t, cx).map_err(no_detail)?;
        p.status = Proposal::EXECUTED;
        counts(s, p, false, true, true)?;
        put(s, id, p)?;
        return Ok(());
    }
    if p.queued_ms == 0 && shared::evaluate_except_delay(nodes, bits, Some(&ctx)) {
        p.queued_ms = cx.block.time_ms;
        put(s, id, p)?;
        return Ok(());
    }
    Err(Fail::field(codes::RULE_NOT_MET, 0))
}

/// An action's code with no detail (N3.9, "the action when it runs").
fn no_detail(f: Fail) -> Fail {
    match f {
        Fail::Rule(r) => Fail::Rule(Reject::new(r.code)),
        stop => stop,
    }
}

/// A rule change runs through its own handler with S the principal, its
/// opWork added when it starts, its codes with no detail. A POLICY_SET or
/// RECOVERY_START that waits, given `terms` (rule version 19,
/// `execution_terms`), waits with bit 7 of its kind for its POLICY_DUE item
/// (`policy::due`).
fn run_rule_change(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    account: &B32,
    action: &Action,
    terms: Option<&due::Terms>,
) -> Result<(), Fail> {
    let base = work::base_op_work_in(action.pair().0, &cx.params.rules);
    cx.meter.add(base.ok_or(ExecError::Invariant("no action opWork"))?)?;
    let r = match action {
        Action::PolicySet(new) => super::policy::policy_set_with(s, cx, account, true, new, terms),
        Action::RecoveryStart(new) => super::policy::recovery_start_with(s, cx, account, true, new, terms),
        Action::PolicyCancel(c) => super::policy::cancel_change_for(s, cx, account, c.kind),
        Action::Transfer(_) => Err(Fail::Stop(ExecError::Invariant("a payment run as a rule change"))),
    };
    r.map_err(no_detail)
}

// ------------------------------------------------------------ opVersion 1

/// PROPOSAL_APPROVE at opVersion 1 of a schemaVersion 2 record (N3.9): the
/// bearer approvals over the pair's digest, a payment's 1.12's
/// `ApproveProposal`, a rule change's `Approve<X>` rebuilt from the record's
/// `actionHash`. As rule version 10 has it, an entry whose wallet holds a
/// record of its own fails 0x220C (field 2 and the entry); a member's sets
/// its bit with no `marks` entry; a payment's approver adds its weight.
/// From rule version 17 an entry whose wallet is member i while i's
/// take-back entry stands fails the same way, after that entry's price,
/// its record read included, and rule version 10's refusal, before its
/// bit: it reads nothing new (the draft rules in
/// draft A).
pub fn approve1(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, approvals: &[Vec<u8>]) -> Result<(), Fail> {
    let (mut p, pol) = take_v1(&*s, cx, id)?;
    let digest = match p.pair() {
        pa::PAIR_TRANSFER => {
            let Some(Action::Transfer(t)) = Action::decode(pa::PAIR_TRANSFER, &p.action) else {
                return Err(Fail::Stop(ExecError::Invariant("a payment proposal's action that doesn't decode")));
            };
            let terms = chain_tx::ops::ProposalCreate {
                account: p.account,
                expires_at: p.expires_ms,
                op_type: p.op_type,
                action: t,
            };
            shared::approve_digest(&cx.params.network_id, id, &terms)
        }
        pair => pa::bearer_digest(&cx.params.network_id, id, &p.account, pair, &p.action_hash, p.expires_ms)
            .ok_or(ExecError::Invariant("a rule change with no bearer digest"))?,
    };
    for (j, a) in approvals.iter().enumerate() {
        cx.meter.add(cx.params.prices().approval())?;
        let invalid = Fail::Rule(Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, j as u32 + 1));
        let w = match shared::approval_signers(&digest, core::slice::from_ref(a), &Native) {
            Ok(one) => one.first().copied().ok_or(ExecError::Invariant("an approval that recovers no wallet"))?,
            Err(_) => return Err(invalid),
        };
        // The one way to sign (rule version 18, whatever the gate): an
        // approval is a key's signature, so a wallet that signs by approval
        // fails it as an invalid approval, its position.
        if crate::approvals::key_refused(&*s, &cx.params.rules, &w)? {
            return Err(invalid);
        }
        cx.meter.add(chain_tx::proposals::entry_record_read(&cx.params.rules))?;
        if records::exists(&*s, &wallet::key(&w))? {
            return Err(invalid);
        }
        // From rule version 18 the approval proves w as a key signer: its
        // Receivable at version 1 where it has none, at the state price, so
        // it can never sign by approval after (`proposals::worst_approve`
        // counts the 90 bytes).
        if crate::approvals::one_way_runs(&cx.params.rules) {
            crate::champions::prove(s, &w)?;
        }
        if let Some(m) = policy::member_index(&pol.policy, &w).filter(|m| *m < 16) {
            if cx.params.rules.wallet_cosign_open() && taken_back(&p, m as u8) {
                return Err(invalid);
            }
            p.member_bits |= 1 << m;
        }
        if p.pair() == pa::PAIR_TRANSFER {
            count_weight(s, cx, id, &mut p, &pol.policy, &w)?;
        }
    }
    put(s, id, &p)?;
    Ok(())
}

/// The handler's step 1 for opVersion 1 of a schemaVersion 2 record: not a
/// NETWORK proposal (`not_network`), and it takes approvals and executions
/// as `take`'s.
fn take_v1(s: &dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<(Proposal2, policy::InForce), Fail> {
    let Some(StoredProposal::V2(p)) = read(s, id)? else {
        return Err(Fail::Stop(ExecError::Invariant("a schemaVersion 2 path for another record")));
    };
    not_network(&p)?;
    let pol = charged_takes(s, cx, &p)?;
    Ok((p, pol))
}

/// PROPOSAL_EXECUTE at opVersion 1 of a schemaVersion 2 record (N3.9): a
/// rule change fails 0x2215, field 1; a payment runs as 1.12's, with its
/// REP reads, and from rule version 15 the marks checked after check 4 (the
/// aliases) and before check 5 (the evaluation).
pub fn execute1(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProposalExecute) -> Result<(), Fail> {
    let id = o.proposal_id;
    let (mut p, pol) = take_v1(&*s, cx, &id)?;
    if pa::is_rule_change(p.pair()) {
        return Err(Fail::field(codes::APPROVAL_FORM, 1));
    }
    let nodes = policy::rule(&pol.policy, shared::class::MONEY).unwrap_or(&[]).to_vec();
    // 2, 3, 4: 1.12's REP reads, their day and their aliases.
    let rep = rep_checks(&*s, cx, &id, o, &nodes, p.approvals)?;
    // The marks.
    let bits = counting_bits(&*s, cx, &p, &pol.policy)?.bits;
    // 5.
    let mut weights = tdh_weights(&p, &nodes)?;
    weights.extend(rep);
    let action = action_of(&*s, Some(cx), &id, &p)?;
    run_payment(s, cx, &id, &mut p, &nodes, bits, weights, &action)
}

/// 1.12's checks 2 to 4 of PROPOSAL_EXECUTE at opVersion 1 and the REP
/// nodes' verdicts, as `proposal::execute` runs them: each read's price
/// before it is looked at, each naming a REP node of the rule and an
/// approver below `approvals` (0x1002, field 2 and the read); with a read,
/// the day's binding step and rating scan finished (0x2209); each read's
/// approver's aliases unless MERGING or MERGED; then each REP node's verdict
/// over its reads.
fn rep_checks(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    o: &ProposalExecute,
    nodes: &[PolicyNode],
    approvals: u32,
) -> Result<Vec<(usize, bool)>, Fail> {
    for (j, r) in o.rep_reads.iter().enumerate() {
        cx.meter.add(cx.params.prices().rep_read())?;
        let one = ProposalExecute { proposal_id: *id, rep_reads: vec![*r] };
        if one.check_reads(nodes, approvals).is_err() {
            return Err(Fail::Rule(Reject::field(codes::NOT_FOUND, 2, j as u32 + 1)));
        }
    }
    if !o.rep_reads.is_empty() {
        let day = typed::get::<Meta, _>(s, &keys::meta())?.tdh_cycle_current;
        let bound = typed::get::<typed::BindingScan, _>(s, &keys::binding_scan())?.finished_day;
        let scanned = typed::get::<typed::RatingScan, _>(s, &keys::rating_scan())?.finished_day;
        if bound != day || scanned != day {
            return Err(Fail::field(codes::REP_NOT_SETTLED, 0));
        }
    }
    const NO_APPROVAL_AT: &str = "an approver below the count with no ApprovalAt";
    for r in &o.rep_reads {
        let at = typed::get_present::<ApprovalAt, _>(s, &keys::approval_at(id, r.approver), NO_APPROVAL_AT)?;
        if !v1::merged_away(s, &at.principal_id)? {
            cx.meter.add(cx.params.prices().alias() * v1::aliases(s, &at.principal_id)?)?;
        }
    }
    let mut weights = Vec::new();
    for (ni, n) in nodes.iter().enumerate().filter(|(_, n)| node::REP.contains(&n.op)) {
        let category = match n.args() {
            Some(shared::Args::RepSum { category, .. }) | Some(shared::Args::RepCount { category, .. }) => category,
            _ => return Err(Fail::Stop(ExecError::Invariant("a REP node with no category"))),
        };
        let mut totals = Vec::new();
        for r in o.rep_reads.iter().filter(|r| usize::from(r.node) == ni) {
            let at = typed::get_present::<ApprovalAt, _>(s, &keys::approval_at(id, r.approver), NO_APPROVAL_AT)?;
            totals.push(v1::rep_total(s, &at.principal_id, &category)?);
        }
        let holds = shared::rep_holds(n, &totals).ok_or(ExecError::Invariant("a REP node with no verdict"))?;
        weights.push((ni, holds));
    }
    Ok(weights)
}

// ------------------------------------------------------------ cancel, END, PURGE

/// POLICY_CANCEL kind 3 of a schemaVersion 2 proposal of `account`: it is
/// cancelled, and a rule change's creating member's count, or a payment's
/// account's and non-members' counts, fall; a payment's non-member
/// creator's waits for its PROPOSAL_END.
pub fn cancel(s: &mut dyn StateWrite, account: &B32, id: &B32, mut p: Proposal2) -> Result<(), Fail> {
    if p.account != *account {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    if p.status != Proposal::OPEN {
        return Err(Fail::field(codes::PROPOSAL_CLOSED, 2));
    }
    p.status = Proposal::CANCELLED;
    counts(s, &p, false, true, false)?;
    put(s, id, &p)?;
    Ok(())
}

/// A schemaVersion 2 proposal's units: its approvers and its `marks`
/// entries, each with its ApprovalKeys; a take-back entry, which has none,
/// is one unit too.
fn units(p: &Proposal2) -> u32 {
    p.approvals.saturating_add(p.marks.len() as u32)
}

fn purge_item(id: &B32, due: u64, units: u32) -> Item {
    let n = units.min(PURGE_CHUNK) as u8;
    Item { kind: PROPOSAL_PURGE, due_time: due, object_ref: *id, data: vec![n] }
}

/// PROPOSAL_END of a schemaVersion 2 proposal at `now`: an OPEN or CANCELLED
/// one ends, an OPEN one's counts falling (a payment's non-member creator's
/// at a CANCELLED one's END too, as 1.12); then one with no units is
/// deleted with its ProposalAction, else PROPOSAL_PURGE is queued.
pub fn end(s: &mut dyn StateWrite, it: &Item, now: u64, mut p: Proposal2) -> Result<(), ExecError> {
    if matches!(p.status, Proposal::OPEN | Proposal::CANCELLED) {
        counts(s, &p, false, p.status == Proposal::OPEN, true)?;
        p.status = Proposal::ENDED;
    }
    let u = units(&p);
    if u == 0 {
        return delete(s, &it.object_ref, &p);
    }
    put(s, &it.object_ref, &p)?;
    queue::add(s, queue::EXPIRY, now, purge_item(&it.object_ref, it.due_time, u))?;
    Ok(())
}

/// PROPOSAL_PURGE of a schemaVersion 2 proposal at `now`: the last n units,
/// approvers from the end of the list, then `marks` entries from the
/// highest member down, each with its ApprovalKeys, which a take-back
/// entry doesn't have; then it queues itself again while units remain, and
/// deletes the proposal and its ProposalAction once none do.
pub fn purge(s: &mut dyn StateWrite, it: &Item, now: u64, mut p: Proposal2) -> Result<(), ExecError> {
    let id = it.object_ref;
    let n = u32::from(*it.data.first().ok_or(ExecError::Invariant("a purge with no count"))?);
    if it.data.len() != 1 || n != units(&p).min(PURGE_CHUNK) {
        return Err(ExecError::Invariant("a purge whose count is not min(16, units)"));
    }
    for _ in 0..n {
        if p.approvals > 0 {
            let i = p.approvals - 1;
            let ak = keys::approval_at(&id, i);
            let at = typed::get_present::<ApprovalAt, _>(&*s, &ak, "an approver below the count with no ApprovalAt")?;
            records::remove(s, &keys::approval(&id, APPROVER_PRINCIPAL, &at.principal_id))?;
            records::remove(s, &keys::approval(&id, APPROVER_CLUSTER, &at.cluster))?;
            records::remove(s, &ak)?;
            p.approvals = i;
        } else {
            let m = p.marks.pop().ok_or(ExecError::Invariant("a purge past its units"))?;
            records::remove(s, &keys::approval_keys(&id, pa::member_of(m.member)))?;
        }
    }
    let left = units(&p);
    if left == 0 {
        return delete(s, &id, &p);
    }
    put(s, &id, &p)?;
    queue::add(s, queue::EXPIRY, now, purge_item(&id, it.due_time, left))?;
    Ok(())
}

/// Step 9's gate (1.5's exception, item 5, beside held transfers' 0x290E):
/// under a rule set that registers proposalFormsFromRuleVersion, a
/// PROPOSAL_APPROVE or PROPOSAL_EXECUTE at opVersion 1 whose header
/// `ruleVersion` is below it fails 0x2215 APPROVAL_FORM naming header field
/// 1, free. It reads no state. A rule set that doesn't register the key
/// holds it at 0 and gates nothing.
pub fn gate(rules: &Rules, a: &Admitted) -> Result<(), Fail> {
    let opv1 = matches!(a.op, chain_tx::ops::Op::ProposalApprove(_) | chain_tx::ops::Op::ProposalExecute(_));
    let from = rules.proposal_forms_from_rule_version;
    if opv1 && from != 0 && a.tx.header.rule_version < from {
        return Err(Fail::Rule(Reject::header(codes::APPROVAL_FORM, 1)));
    }
    Ok(())
}

/// Whether a rule set gives proposals made under rule version 10 no more
/// approvals or executions: from the row that opens proposal actions,
/// schemaVersion 1 records are closed (N3.9).
pub fn closes_schema_1(rules: &Rules) -> bool {
    rules.proposal_actions()
}
