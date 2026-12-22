//! ETH_PROOF_END (queue item 0x0F80 on queue 1; P61 "Reading Ethereum by
//! proof: rule version 13"): deletes a record of reading by proof once its
//! keep time has run. `objectRef` zero, `data` the record's stateKey,
//! whose first two bytes are its family. Nobody signs it, and it pays no
//! fee.
//!
//! **Cases,** tested in this order; an item runs exactly one:
//! 1. the record `data` names is absent: the item ends;
//! 2. the record is an EthHeader of `source` 1, a committed head: the item
//!    ends (a committed head ends by its own keep time, and one can take
//!    the place of a header 0x0D01 recorded);
//! 3. the record's expiry is at or before the block's time: the record is
//!    deleted. The expiry is its `expiresMs`, or, for an EthHeader of
//!    `source` 2, its `addedMs + ethProofKeepMs` at the value in force;
//! 4. the expiry is later and the record is an EthHeader of `source` 2: the
//!    item adds itself again, due at that expiry (a release raised
//!    `ethProofKeepMs`);
//! 5. the expiry is later and the record is any other: the item ends; the
//!    record is a new one under the same key, with an item of its own.
//!
//! **Its price** (5.4, from the system budget): 8,700, its record and
//! 5,000 of compute; 16,100 in case 4, which reads Queue and QueueBucket
//! to add itself. The queue judges whether an item fits before it runs
//! (4.4), from the item alone: an item that names an EthHeader is judged at
//! 16,100, the most it can cost, and any other at 8,700; each is charged
//! what its case costs (F10's notes, Q3).

use chain_state::keys::{family, family_of};
use chain_state::queue::{self, Item, ETH_PROOF_END};
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::hash::ZERO32;
use chain_tx::rules::Rules;
use chain_tx::work::eth as w;

use crate::error::ExecError;
use crate::typed::{self, EthAccount, EthHeader, EthLeaf, EthLog, EthSlot, EthStep, SOURCE_HEAD};

/// The case an item ran, 1 to 5.
pub type Case = u8;

/// Runs one ETH_PROOF_END at block time `now` under `rules`.
pub fn run(s: &mut dyn StateWrite, it: &Item, now: u64, rules: &Rules) -> Result<Case, ExecError> {
    let key = it.data.as_slice();
    if !records::exists(&*s, key)? {
        return Ok(1);
    }
    let fam = family_of(key).ok_or(ExecError::Invariant("an ETH_PROOF_END whose data is no key"))?;
    let (expiry, header) = match fam {
        family::ETH_HEADER => {
            let h = typed::get::<EthHeader, _>(&*s, key)?;
            if h.source == SOURCE_HEAD {
                return Ok(2);
            }
            (h.added_ms.saturating_add(rules.eth_proof_keep_ms), true)
        }
        family::ETH_STEP => (typed::get::<EthStep, _>(&*s, key)?.expires_ms, false),
        family::ETH_ACCOUNT => (typed::get::<EthAccount, _>(&*s, key)?.expires_ms, false),
        family::ETH_SLOT => (typed::get::<EthSlot, _>(&*s, key)?.expires_ms, false),
        family::ETH_LOG => (typed::get::<EthLog, _>(&*s, key)?.expires_ms, false),
        family::ETH_LEAF => (typed::get::<EthLeaf, _>(&*s, key)?.expires_ms, false),
        _ => return Err(ExecError::Invariant("an ETH_PROOF_END naming another family")),
    };
    if expiry <= now {
        records::remove(s, key)?;
        return Ok(3);
    }
    if header {
        let again = Item { kind: ETH_PROOF_END, due_time: expiry, object_ref: ZERO32, data: key.to_vec() };
        queue::add(s, queue::EXPIRY, now, again)?;
        return Ok(4);
    }
    Ok(5)
}

/// What an item is judged at before it runs: 16,100 when it names an
/// EthHeader, which alone can take case 4, else 8,700.
pub fn fit_cost(it: &Item) -> u64 {
    match family_of(&it.data) {
        Some(family::ETH_HEADER) => w::PROOF_END_AGAIN,
        _ => w::PROOF_END,
    }
}

/// What a case costs: 16,100 for case 4, else 8,700.
pub fn case_cost(case: Case) -> u64 {
    match case {
        4 => w::PROOF_END_AGAIN,
        _ => w::PROOF_END,
    }
}
