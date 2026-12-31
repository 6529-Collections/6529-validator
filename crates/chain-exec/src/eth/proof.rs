//! 0x0D02 EXTERNAL_INPUT_SUBMIT and 0x0D01 EXTERNAL_CHECKPOINT_SUBMIT's
//! handlers (P61 "Reading Ethereum by proof: rule version 13"): their
//! checks in order, against the state at the transaction's place in the
//! block, and their effects. The verifier and the leaf parser are
//! chain-tx's (`eth_proof`), the same code a node builds proofs with.
//!
//! **Every record ends.** Each new record has `expiresMs`, the block's
//! time plus `ethProofKeepMs`, and an ETH_PROOF_END item due then, `data`
//! its stateKey. Before its `expiresMs` a second proof of the same step or
//! fact writes nothing, queues nothing and succeeds; from its `expiresMs`
//! on, a new proof replaces it with a new `expiresMs` and an item of its
//! own (`write_fact`). An EthLeaf started again before its `expiresMs`
//! keeps it and queues nothing.
//!
//! **Work.** Each operation's whole opWork comes from its body alone and
//! is added when the handler starts, before check 1 ("When it is
//! charged"): 0x0D02 2,000 a node and 12 a byte of `nodes`, 0x0D01 12 a
//! byte of `header` and `child`, beside the start charged before the
//! handler (`work::eth`). So a failure at any handler check pays all of it.

use chain_state::keys;
use chain_state::queue::{self, Item, ETH_PROOF_END};
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes::{self, Reject};
use chain_tx::eth_ops::{via, ExternalCheckpointSubmit, ExternalInputSubmit};
use chain_tx::eth_proof::{self as ep, part, trie, PartDone, Walk};
use chain_tx::hash::{keccak256, B32, ZERO32};
use chain_tx::work::eth as w;

use crate::error::{ExecError, Fail};
use crate::handlers::Cx;
use crate::signer::Signer;
use crate::typed::{self, EthAccount, EthHeader, EthLeaf, EthLog, EthSlot, EthStep, Record, SOURCE_PROVEN};

/// EIP-2935's history contract (P27 3.4): slot `n mod 8,191` holds the hash
/// of block n for the 8,191 blocks below the block whose state is read.
pub const HISTORY_CONTRACT: [u8; 20] = [
    0x00, 0x00, 0xF9, 0x08, 0x27, 0xF1, 0xC5, 0x3a, 0x10, 0xcb, 0x7A, 0x02, 0x33, 0x5B, 0x17, 0x53, 0x20, 0x00, 0x29,
    0x35,
];

/// The blocks EIP-2935 serves below a header.
pub const HISTORY_WINDOW: u64 = 8_191;

fn fail(code: u16, field: u32, item: u32) -> Fail {
    Fail::Rule(Reject::field(code, field, item))
}

/// A record of reading by proof, with its own `expiresMs`.
pub trait Expiring: Record + Default {
    fn expires_ms(&self) -> u64;
    fn set_expires_ms(&mut self, at: u64);
}

macro_rules! expiring {
    ($($t:ty),*) => {$(
        impl Expiring for $t {
            fn expires_ms(&self) -> u64 {
                self.expires_ms
            }
            fn set_expires_ms(&mut self, at: u64) {
                self.expires_ms = at;
            }
        }
    )*};
}
expiring!(EthStep, EthAccount, EthSlot, EthLog, EthLeaf);

/// Queues ETH_PROOF_END for the record at `key`, due at `due`.
fn queue_end(s: &mut dyn StateWrite, now: u64, key: &[u8], due: u64) -> Result<(), Fail> {
    queue::add(
        s,
        queue::EXPIRY,
        now,
        Item { kind: ETH_PROOF_END, due_time: due, object_ref: ZERO32, data: key.to_vec() },
    )?;
    Ok(())
}

/// The block's time plus `ethProofKeepMs`.
fn expiry(now: u64, keep: u64) -> Result<u64, Fail> {
    now.checked_add(keep).ok_or(Fail::Stop(ExecError::Invariant("a record's expiresMs past 2^64 - 1")))
}

/// The replacement rule: writes `rec` at `key` with a new `expiresMs` and
/// its ETH_PROOF_END, unless a record there is not yet past its
/// `expiresMs`. Whether it wrote.
fn write_fact<R: Expiring>(s: &mut dyn StateWrite, now: u64, keep: u64, key: &[u8], mut rec: R) -> Result<bool, Fail> {
    if records::exists(&*s, key)? && now < typed::get::<R, _>(&*s, key)?.expires_ms() {
        return Ok(false);
    }
    let at = expiry(now, keep)?;
    rec.set_expires_ms(at);
    typed::put(s, key, &rec)?;
    queue_end(s, now, key, at)?;
    Ok(true)
}

/// The signing wallet's address: an EthLeaf's prover. Both operations are
/// wallet-only, so no session key reaches here.
fn prover(cx: &Cx<'_>) -> Result<[u8; 20], Fail> {
    match cx.signer {
        Signer::PreIdentity { address } | Signer::Wallet { address } | Signer::Member { address } => Ok(*address),
        Signer::SessionKey { .. } => Err(Fail::Stop(ExecError::Invariant("a session key on a wallet-only operation"))),
        // Step 5 holds a group's epoch key (key type 4) to KEY_EPOCH_COMMIT
        // and KEY_EPOCH_PROPOSAL (P61 "Private groups").
        Signer::EpochKey { .. } => {
            Err(Fail::Stop(ExecError::Invariant("a group's epoch key on a wallet-only operation")))
        }
    }
}

/// What one 0x0D02 step did, for the tests and the node's pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stepped {
    /// The step ended at a hash: the EthStep's key, and whether it wrote.
    Continue { key: Vec<u8>, wrote: bool },
    /// The walk reached its fact: the record's key, and whether it wrote.
    Fact { key: Vec<u8>, wrote: bool },
    /// A FIRST or MIDDLE part kept its leaf.
    Part { key: Vec<u8> },
}

/// 0x0D02 EXTERNAL_INPUT_SUBMIT's handler: checks 1 to 6 in order, then
/// the effects.
pub fn input(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ExternalInputSubmit) -> Result<(), Fail> {
    input_stepped(s, cx, o).map(|_| ())
}

/// `input`, saying what it did.
pub fn input_stepped(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ExternalInputSubmit) -> Result<Stepped, Fail> {
    let r = &cx.params.rules;
    let now = cx.block.time_ms;
    let later = o.later_part();
    // The whole opWork, from the body alone, when the handler starts: its
    // start is charged before the handler, and its nodes now, before check
    // 1, so a failure at any check pays all of it (Q7).
    cx.meter.add(w::input_nodes(o.nodes.len() as u64, o.node_bytes()))?;
    // 1. The input not frozen.
    if r.eth_input_frozen != 0 {
        return Err(Fail::Rule(Reject::new(codes::INPUT_FROZEN)));
    }
    // 2. The header held, of a known format; not for a later part.
    let header = match later {
        true => None,
        false => {
            let hk = keys::eth_header(o.number);
            if !records::exists(&*s, &hk)? {
                return Err(fail(codes::STALE_REFERENCE, 2, 0));
            }
            let h = typed::get::<EthHeader, _>(&*s, &hk)?;
            if h.timestamp >= r.eth_known_until {
                return Err(fail(codes::ETH_FORMAT_UNKNOWN, 2, 0));
            }
            Some(h)
        }
    };
    // 3. STORAGE: the account's fact, of an account that exists.
    let account = match o.trie {
        trie::STORAGE => {
            let a = typed::get::<EthAccount, _>(&*s, &keys::eth_account(o.number, &o.account))?;
            if a.exists != 1 {
                return Err(fail(codes::NOT_FOUND, 3, 0));
            }
            Some(a)
        }
        _ => None,
    };
    let path = o.path().ok_or(Fail::Stop(ExecError::Invariant("a receipt index step 6 let past 65,535")))?;
    let root = match (o.trie, &header, &account) {
        (trie::STATE, Some(h), _) => h.state_root,
        (trie::STORAGE, _, Some(a)) => a.storage_root,
        (_, Some(h), _) => h.receipts_root,
        _ => ZERO32,
    };
    // 4. The start: the root, or the EthStep `skip` nibbles in; not for a
    // later part.
    let skip = usize::from(o.skip);
    let start = match (later, skip) {
        (true, _) => ZERO32,
        (false, 0) => root,
        (false, _) => {
            let k = keys::eth_step(&ep::step_key(&root, o.skip, &path[..skip.min(path.len())]));
            if !records::exists(&*s, &k)? {
                return Err(fail(codes::NOT_FOUND, 5, 0));
            }
            typed::get::<EthStep, _>(&*s, &k)?.node_hash
        }
    };
    let keep = r.eth_proof_keep_ms;
    // 6. RECEIPT_LEAF: the parser, by the part's `last`.
    if o.trie == trie::RECEIPT_LEAF {
        return leaf_part(s, cx, o, &path, start, now, keep);
    }
    // 5. The verifier.
    let walk = match o.nodes.is_empty() {
        true if root == ep::empty_trie() => Walk::Absent { consumed: 0 },
        true => return Err(fail(codes::INVALID_PROOF, 6, 0)),
        false => ep::verify(&start, &path, skip, &o.nodes, skip == 0).map_err(|e| Fail::Rule(e.reject()))?,
    };
    let last_item = o.nodes.len() as u32;
    let value_bad = || fail(codes::INVALID_PROOF, 6, last_item);
    // Rule version 18's check 7 needs the account the walk reached: a step
    // with a line that ends at a hash proves nothing about it (P61 "0x0D02
    // with line": a CONTINUE step with a line, 0x1102, field 8).
    if o.line > 0 && matches!(walk, Walk::Continue { .. }) {
        return Err(fail(codes::INVALID_PROOF, 8, 0));
    }
    if let Walk::Continue { consumed, hash } = walk {
        let key = keys::eth_step(&ep::step_key(&root, consumed as u8, &path[..consumed]));
        let wrote = write_fact(s, now, keep, &key, EthStep { node_hash: hash, expires_ms: 0 })?;
        return Ok(Stepped::Continue { key, wrote });
    }
    let (key, wrote) = match o.trie {
        trie::STATE => {
            let rec = match walk {
                Walk::Present(v) => {
                    let a = ep::value_state(&v).map_err(|_| value_bad())?;
                    EthAccount {
                        exists: 1,
                        nonce: a.nonce,
                        balance: a.balance,
                        storage_root: a.storage_root,
                        code_hash: a.code_hash,
                        expires_ms: 0,
                    }
                }
                _ => EthAccount::default(),
            };
            // Rule version 18's check 7 with `line` above 0, A the account
            // the walk reached, whether or not the step writes its record;
            // its reads priced as they are made (P61 "Listed contracts").
            let code = (rec.exists == 1).then_some(rec.code_hash);
            let read = r.prices().read();
            let mut charge = || cx.meter.add(read);
            let line = match o.line {
                0 => None,
                i => Some(crate::eth::lines::prove_check(
                    &*s,
                    r,
                    i,
                    &o.account,
                    o.number,
                    code.as_ref(),
                    now,
                    &mut charge,
                )?),
            };
            let key = keys::eth_account(o.number, &o.account);
            let wrote = write_fact(s, now, keep, &key, rec)?;
            if let Some(l) = line {
                crate::eth::lines::prove_effects(s, r, o.line, l, o.number, code.as_ref(), now, &mut charge)?;
            }
            (key, wrote)
        }
        trie::STORAGE => {
            let word = match walk {
                Walk::Present(v) => ep::value_storage(&v).map_err(|_| value_bad())?,
                _ => ZERO32,
            };
            let key = keys::eth_slot(o.number, &o.account, &o.key);
            let wrote = write_fact(s, now, keep, &key, EthSlot { proven: 1, word, expires_ms: 0 })?;
            (key, wrote)
        }
        _ => {
            let Walk::Present(v) = walk else {
                return Err(fail(codes::NOT_FOUND, 4, 0));
            };
            let receipt = ep::value_receipt(&v).map_err(|_| value_bad())?;
            let Some(lg) = receipt.logs.get(usize::from(o.log_pos)) else {
                return Err(fail(codes::NOT_FOUND, 7, 0));
            };
            let tx = o.tx_index().ok_or(Fail::Stop(ExecError::Invariant("a receipt index past 65,535")))?;
            let key = keys::eth_log(o.number, tx, o.log_pos);
            let rec = EthLog { status: receipt.status, log_hash: lg.hash(), expires_ms: 0 };
            let wrote = write_fact(s, now, keep, &key, rec)?;
            (key, wrote)
        }
    };
    Ok(Stepped::Fact { key, wrote })
}

/// Check 6 and the effects of a RECEIPT_LEAF part: the prover's EthLeaf
/// for the receipt and log, by the part's `last`.
fn leaf_part(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &ExternalInputSubmit,
    path: &[u8],
    leaf_hash: B32,
    now: u64,
    keep: u64,
) -> Result<Stepped, Fail> {
    let prover = prover(cx)?;
    let tx = o.tx_index().ok_or(Fail::Stop(ExecError::Invariant("a receipt index past 65,535")))?;
    let key = keys::eth_leaf(&prover, o.number, tx, o.log_pos);
    let held = match records::exists(&*s, &key)? {
        true => Some(typed::get::<EthLeaf, _>(&*s, &key)?),
        false => None,
    };
    let part_bytes = o.nodes.first().ok_or(Fail::Stop(ExecError::Invariant("a part step 6 let through empty")))?;
    if o.last == part::FIRST {
        let rest = path.get(usize::from(o.skip)..).unwrap_or(&[]);
        let PartDone::Part(st) = ep::parse_part(part::FIRST, part_bytes, None, Some((rest, leaf_hash)), o.log_pos)?
        else {
            return Err(Fail::Stop(ExecError::Invariant("a FIRST part that ended its leaf")));
        };
        // A FIRST part before the record's expiresMs starts it again: it
        // keeps its expiresMs and queues nothing.
        let (at, new) = match held {
            Some(old) if now < old.expires_ms => (old.expires_ms, false),
            _ => (expiry(now, keep)?, true),
        };
        typed::put(s, &key, &EthLeaf::of(&st, at))?;
        if new {
            queue_end(s, now, &key, at)?;
        }
        return Ok(Stepped::Part { key });
    }
    let Some(old) = held else {
        return Err(fail(codes::INVALID_PROOF, 9, 0));
    };
    match ep::parse_part(o.last, part_bytes, Some(&old.state()), None, o.log_pos)? {
        PartDone::Part(st) => {
            typed::put(s, &key, &EthLeaf::of(&st, old.expires_ms))?;
            Ok(Stepped::Part { key })
        }
        PartDone::Log { status, log_hash } => {
            let lk = keys::eth_log(o.number, tx, o.log_pos);
            let wrote = write_fact(s, now, keep, &lk, EthLog { status, log_hash, expires_ms: 0 })?;
            records::remove(s, &key)?;
            Ok(Stepped::Fact { key: lk, wrote })
        }
    }
}

/// 0x0D01 EXTERNAL_CHECKPOINT_SUBMIT's handler: checks 1 to 4 in order,
/// then the header held as `source` 2 with its ETH_PROOF_END.
pub fn checkpoint(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ExternalCheckpointSubmit) -> Result<(), Fail> {
    let r = &cx.params.rules;
    let now = cx.block.time_ms;
    cx.meter.add(w::checkpoint_bytes((o.header.len() + o.child.len()) as u64))?;
    let f = ep::header_fields(&o.header, r.eth_header_items())
        .map_err(|_| Fail::Stop(ExecError::Invariant("a header step 6 let through unread")))?;
    let m = f.number;
    // 1. Not frozen; a known format.
    if r.eth_input_frozen != 0 {
        return Err(Fail::Rule(Reject::new(codes::INPUT_FROZEN)));
    }
    if f.timestamp >= r.eth_known_until {
        return Err(fail(codes::ETH_FORMAT_UNKNOWN, 1, 0));
    }
    // 2. Not held already, past its keep time or not.
    let key = keys::eth_header(m);
    if records::exists(&*s, &key)? {
        return Err(fail(codes::ALREADY_EXISTS, 1, 0));
    }
    let hash = keccak256(&o.header);
    match o.via {
        // 3. CHILD: the next block, held, names this one as its parent.
        via::CHILD => {
            let c = ep::header_fields(&o.child, r.eth_header_items())
                .map_err(|_| Fail::Stop(ExecError::Invariant("a child step 6 let through unread")))?;
            if Some(c.number) != m.checked_add(1) {
                return Err(fail(codes::INVALID_PROOF, 3, 0));
            }
            let ck = keys::eth_header(c.number);
            if !records::exists(&*s, &ck)? {
                return Err(fail(codes::STALE_REFERENCE, 3, 0));
            }
            if typed::get::<EthHeader, _>(&*s, &ck)?.hash != keccak256(&o.child) || c.parent_hash != hash {
                return Err(fail(codes::INVALID_PROOF, 3, 0));
            }
        }
        // 4. HISTORY: m within the anchor's 8,191 blocks, and EIP-2935's
        // slot there holding this header's hash.
        _ => {
            let a = o.anchor;
            if !(m < a && a - m <= HISTORY_WINDOW) {
                return Err(fail(codes::STALE_REFERENCE, 4, 0));
            }
            let mut slot = ZERO32;
            slot[24..].copy_from_slice(&(m % HISTORY_WINDOW).to_be_bytes());
            let sk = keys::eth_slot(a, &HISTORY_CONTRACT, &slot);
            if !records::exists(&*s, &sk)? {
                return Err(fail(codes::NOT_FOUND, 4, 0));
            }
            if typed::get::<EthSlot, _>(&*s, &sk)?.word != hash {
                return Err(fail(codes::INVALID_PROOF, 1, 0));
            }
        }
    }
    let rec = EthHeader {
        hash,
        state_root: f.state_root,
        receipts_root: f.receipts_root,
        timestamp: f.timestamp,
        source: SOURCE_PROVEN,
        added_ms: now,
        next: 0,
    };
    typed::put(s, &key, &rec)?;
    queue_end(s, now, &key, expiry(now, r.eth_proof_keep_ms)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_history_contract() {
        assert_eq!(chain_tx::hash::hex(&HISTORY_CONTRACT), "0x0000f90827f1c53a10cb7a02335b175320002935");
    }
}
