//! A contract wallet's delegate (P61 "A contract wallet's delegate: rule
//! version 19", proposed): the parts that read and write state. chain-tx's
//! `wallet_delegates` has the rest, and its gate.
//!
//! - **The record** (`record`): `WalletDelegate[w]`, family 0x012A, the
//!   delegate, when it was set and `seq`. It is keyed by the wallet alone,
//!   so a join, an exit, a removal and a merge leave it as it is.
//! - **Who signs for w** (`wallet_delegate`): the record's delegate while
//!   the Ethereum input is not frozen, the record exists and its delegate
//!   is not zero; else none. The gate is not read here: while it is
//!   closed step 5 refuses keyType 24 first, and the records stand.
//! - **The one writer** (`write_record`): every write sets the delegate,
//!   the block's time, and `seq` one above the record's, 1 for a first
//!   record. The record is never deleted, so `seq` only rises.
//! - **Step 8** reads the record in its second pass, beside rule version
//!   18's approvals (`approvals::step8`), and takes each delegate's key
//!   address by key in the one-way pass (`approvals::signing_sides`). The
//!   key addresses go on to step 9's signer rule and the envelope, which
//!   writes each delegate's Receivable (`keys`, `tx::envelope_writes_in`).
//! - **The two handlers** (`set`, `renounce`): WALLET_DELEGATE_SET writes
//!   the record with its `delegate` for the wallet that signs it by
//!   approval, and WALLET_DELEGATE_RENOUNCE writes the zero address for the
//!   wallet whose delegate signs it. Each failure pays its fee, and the
//!   envelope's effects stand: the nonce, and the appointment's approval
//!   used.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::approvals::ListEntry;
use chain_tx::envelope::{list_addresses, Admitted, WalletPolicy};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::wallet_delegates::{self as wd, WalletDelegateRenounce, WalletDelegateSet, KEY_TYPE_DELEGATE};

use crate::error::{ExecError, Fail};
use crate::handlers::Cx;
use crate::signer::Signer;
use crate::typed::{self, EthApprovalProven, WalletDelegate};

/// Each keyType-24 entry's list index, counted from 0, and its key address
/// d, in list order, as step 8's first pass recovered them. They come from
/// `listed`, the first pass's entries that a block's execution hands on
/// (`tx::admit_listed`). Where a caller hands on none, a test's or a
/// tool's, they are found again with `Native`, as the envelope's use of
/// the approvals finds its addresses (`approvals::use_records`). Empty for
/// a list with no keyType-24 entry. A list whose key addresses can't be
/// found again, or whose entries are not the transaction's, stops the
/// block: admission found them.
pub fn keys(a: &Admitted, listed: &[ListEntry]) -> Result<Vec<(usize, [u8; 20])>, ExecError> {
    if !wd::holds_delegate(&a.tx.signatures) {
        return Ok(Vec::new());
    }
    let lost = || ExecError::Invariant("a delegate's key address step 8 can't hand on");
    let found = || list_addresses(a, WalletPolicy::Present, &Native);
    let entries = if listed.is_empty() { found().map_err(|_| lost())? } else { listed.to_vec() };
    let sigs = &a.tx.signatures;
    if entries.len() != sigs.len() {
        return Err(lost());
    }
    let mut out = Vec::new();
    for (i, (e, s)) in entries.iter().zip(sigs).enumerate() {
        match (s.key_type, e.key) {
            (KEY_TYPE_DELEGATE, Some(d)) if e.key_type == KEY_TYPE_DELEGATE => out.push((i, d)),
            (KEY_TYPE_DELEGATE, _) | (_, Some(_)) => return Err(lost()),
            _ => {}
        }
    }
    Ok(out)
}

/// `WalletDelegate[w]`, `None` when there is none.
pub fn record<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<Option<WalletDelegate>, ExecError> {
    let k = keys::wallet_delegate(w);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<WalletDelegate, _>(view, &k)?))
}

/// `wallet_delegate(w)`: `WalletDelegate[w].delegate` when
/// `ethInputFrozen` is 0, the record exists and its delegate is not zero;
/// else `None`. Frozen, it reads nothing.
pub fn wallet_delegate<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    w: &[u8; 20],
) -> Result<Option<[u8; 20]>, ExecError> {
    if rules.eth_input_frozen != 0 {
        return Ok(None);
    }
    Ok(record(view, w)?.map(|r| r.delegate).filter(|d| *d != [0; 20]))
}

/// Writes `WalletDelegate[w]` with `delegate`, the zero address for an
/// end, at block time `now_ms`: `seq` one above the record's, 1 for a
/// first record. Returns the record written.
pub fn write_record(
    s: &mut dyn StateWrite,
    w: &[u8; 20],
    delegate: [u8; 20],
    now_ms: u64,
) -> Result<WalletDelegate, ExecError> {
    let seq = match record(&*s, w)? {
        Some(r) => r.seq.checked_add(1).ok_or(ExecError::Invariant("WalletDelegate's seq at its most"))?,
        None => 1,
    };
    let r = WalletDelegate { delegate, set_at_ms: now_ms, seq };
    typed::put(s, &keys::wallet_delegate(w), &r)?;
    Ok(r)
}

/// The signing wallet of either operation, `keyId`'s address: principal
/// zero always (1.3, row 2), so its address account's.
fn signing_wallet(cx: &Cx<'_>) -> Result<[u8; 20], Fail> {
    match *cx.signer {
        Signer::PreIdentity { address } => Ok(address),
        _ => Err(Fail::Stop(ExecError::Invariant("a delegate's operation with a principal past step 5"))),
    }
}

/// WALLET_DELEGATE_SET's handler, for the wallet w that signs it by
/// approval. The zero address while w has no delegate, no record or one
/// whose delegate is zero, fails 0x211B NO_DELEGATE, field 1, and writes
/// nothing. Otherwise the record is written with `delegate` at the
/// block's time (`write_record`): an appointment, a replacement, or with
/// the zero address an end. Its opWork, the record's read among it, was
/// added when the handler started.
pub fn set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &WalletDelegateSet) -> Result<(), Fail> {
    let w = signing_wallet(cx)?;
    if o.delegate == [0; 20] && record(&*s, &w)?.is_none_or(|r| r.delegate == [0; 20]) {
        return Err(Fail::field(wd::NO_DELEGATE, 1));
    }
    write_record(s, &w, o.delegate, cx.block.time_ms)?;
    Ok(())
}

/// WALLET_DELEGATE_RENOUNCE's handler: `WalletDelegate[wallet]` exists and
/// its delegate is the signing wallet, else 0x211A NOT_DELEGATE, field 1.
/// It reads the record itself, whatever `ethInputFrozen` and the gate, so
/// a delegate can always step down. The record is written with the zero
/// address at the block's time.
pub fn renounce(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &WalletDelegateRenounce) -> Result<(), Fail> {
    let signer = signing_wallet(cx)?;
    if record(&*s, &o.wallet)?.is_none_or(|r| r.delegate != signer) {
        return Err(Fail::field(wd::NOT_DELEGATE, 1));
    }
    write_record(s, &o.wallet, [0; 20], cx.block.time_ms)?;
    Ok(())
}

/// How one entry of a transaction's list signed, as admission found it
/// (rule version 19). It holds the entry's role and key type, its address
/// from step 8's first pass, and its term. The address is the wallet w
/// for a keyType-3 or keyType-24 entry, and the key's own for any other.
/// A keyType-24 entry's term is the `seq` of `WalletDelegate[w]`, the
/// delegate's term. A keyType-3 entry's is the `number` of the
/// EthApprovalProven record its approval was proven by, an Ethereum block.
/// Both are as step 8 read them, and both are 1 or more. Any other
/// entry's term is 0, which no record has. A control change's flags and
/// term numbers (1.40), a waiting policy change's flags and terms (1.9)
/// and a member approval's mark come from these.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Signed {
    pub role: u8,
    pub key_type: u8,
    pub wallet: [u8; 20],
    pub term: u64,
}

/// Each entry of `a`'s list as it signed (`Signed`), in list order. It is
/// empty unless `rules` runs the delegates and the list holds a keyType-3
/// or keyType-24 entry, so a list of keys alone carries nothing. The
/// addresses are `listed`'s, the first pass's that a block's execution
/// hands on. Where a caller hands on none, they are found again with
/// `Native`, as `keys` finds them. The terms are read before the envelope
/// uses the approvals' records (`approvals::use_records`), at the state
/// step 8 read them at. Those reads are step 8's, priced in the entry's
/// sigWork, and are not charged again. A keyType-24 entry with no record,
/// or a keyType-3 entry whose approval has none, stops the block: step 8
/// found each.
pub fn signed<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    listed: &[ListEntry],
) -> Result<Vec<Signed>, ExecError> {
    let sigs = &a.tx.signatures;
    if !rules.wallet_delegates() || !sigs.iter().any(|s| wd::contract_key_type(s.key_type)) {
        return Ok(Vec::new());
    }
    let lost = || ExecError::Invariant("a list's entries step 8 can't hand on");
    let entries = if listed.is_empty() {
        list_addresses(a, WalletPolicy::Present, &Native).map_err(|_| lost())?
    } else {
        listed.to_vec()
    };
    if entries.len() != sigs.len() {
        return Err(lost());
    }
    let change = chain_tx::approvals::used(&a.tx_id, &entries).first().map(|(_, _, c)| *c);
    let mut out = Vec::with_capacity(entries.len());
    for e in &entries {
        let term = match (e.key_type, change) {
            (KEY_TYPE_DELEGATE, _) => {
                record(view, &e.address)?.ok_or(ExecError::Invariant("a delegate's entry with no record"))?.seq
            }
            (chain_tx::approvals::KEY_TYPE_CONTRACT, Some(c)) => {
                let k = keys::eth_approval_proven(&e.address, &c);
                typed::get_present::<EthApprovalProven, _>(view, &k, "an approval's entry with no record")?.number
            }
            _ => 0,
        };
        out.push(Signed { role: e.role, key_type: e.key_type, wallet: e.address, term });
    }
    Ok(out)
}

/// Whether the term `seq` of `w`'s delegate still runs: `WalletDelegate[w]`
/// exists and its `seq` is `seq`. Every write of the record starts a term:
/// a replacement, an end, a renounce, and the same delegate named again.
/// So a change or an approval that a delegate signed in term `seq` holds
/// only while this is true. One read of the record, which the caller
/// prices.
pub fn term_holds<V: StateView + ?Sized>(view: &V, w: &[u8; 20], seq: u64) -> Result<bool, ExecError> {
    Ok(record(view, w)?.is_some_and(|r| r.seq == seq))
}

/// Whether nothing signs for a contract wallet under `rules`: the Ethereum
/// input frozen, or the gate closed (approvalsContract zero). It reads
/// nothing: both are the rule set's. A change that a contract wallet's
/// approval or delegate signed and that comes due then lapses, reason 12
/// (`control::lapse::SIGNERS_WAIT`), and such a wallet's approval at a
/// proposal waits.
pub fn signers_wait(rules: &Rules) -> bool {
    rules.eth_input_frozen != 0 || !chain_tx::approvals::gate_open(rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;
    use chain_tx::ids::NETWORK_ID_CHAIN_1;

    const W: [u8; 20] = [0x4e; 20];
    const D: [u8; 20] = [0x21; 20];
    const E: [u8; 20] = [0x2d; 20];

    /// A first write is seq 1, each later one more; an end writes the zero
    /// address and keeps the record, so `seq` goes on; frozen, nothing
    /// signs for w, and the record counts again after.
    #[test]
    fn the_record_and_who_signs() {
        let mut s = State::new();
        let mut r = Rules::v1(NETWORK_ID_CHAIN_1);
        assert_eq!((record(&s, &W).unwrap(), wallet_delegate(&s, &r, &W).unwrap()), (None, None));
        let first = write_record(&mut s, &W, D, 5).unwrap();
        assert_eq!(first, WalletDelegate { delegate: D, set_at_ms: 5, seq: 1 });
        assert_eq!(wallet_delegate(&s, &r, &W).unwrap(), Some(D));
        write_record(&mut s, &W, E, 6).unwrap();
        assert_eq!(wallet_delegate(&s, &r, &W).unwrap(), Some(E));
        let end = write_record(&mut s, &W, [0; 20], 7).unwrap();
        assert_eq!(end, WalletDelegate { delegate: [0; 20], set_at_ms: 7, seq: 3 });
        assert_eq!(record(&s, &W).unwrap(), Some(end), "never deleted");
        assert_eq!(wallet_delegate(&s, &r, &W).unwrap(), None, "the zero address is no delegate");
        write_record(&mut s, &W, D, 8).unwrap();
        r.eth_input_frozen = 1;
        assert_eq!(wallet_delegate(&s, &r, &W).unwrap(), None, "frozen");
        r.eth_input_frozen = 0;
        assert_eq!(wallet_delegate(&s, &r, &W).unwrap(), Some(D));
        assert_eq!(record(&s, &W).unwrap().map(|x| x.seq), Some(4));
        assert_eq!(record(&s, &D).unwrap(), None, "keyed by the wallet");
    }

    /// A term holds while the record's `seq` is its number: the next write
    /// ends it, the same delegate named again among them, and a wallet
    /// with no record holds none.
    #[test]
    fn a_term_holds_until_the_next_write() {
        let mut s = State::new();
        assert!(!term_holds(&s, &W, 0).unwrap(), "no record");
        write_record(&mut s, &W, D, 5).unwrap();
        assert!(term_holds(&s, &W, 1).unwrap());
        assert!(!term_holds(&s, &W, 0).unwrap());
        write_record(&mut s, &W, D, 6).unwrap();
        assert!(!term_holds(&s, &W, 1).unwrap(), "the same delegate again");
        assert!(term_holds(&s, &W, 2).unwrap());
        assert!(!term_holds(&s, &D, 2).unwrap(), "keyed by the wallet");
    }

    /// Nothing signs for a contract wallet while the Ethereum input is
    /// frozen or the gate is closed.
    #[test]
    fn signers_wait_while_frozen_or_closed() {
        let mut r = Rules::v1(NETWORK_ID_CHAIN_1);
        r.approvals_contract = [0x5a; 20];
        assert!(!signers_wait(&r));
        r.eth_input_frozen = 1;
        assert!(signers_wait(&r), "frozen");
        r.eth_input_frozen = 0;
        r.approvals_contract = [0; 20];
        assert!(signers_wait(&r), "the gate closed");
    }
}
