//! A poll's ballots and its close (P61 1.16, POLL_BALLOT_SET and "The
//! close"; catalogue C.4).
//!
//! A selection is a bit set over the options: bit o set chooses option o.
//! It fits a poll when no bit is at or above `optionCount` and at most
//! `maxChoices` bits are set. A ballot moves the tallies from its stored
//! selection to its new one.
//!
//! **The close**, the OCCURRENCE item (0x0F37) on queue 1, `objectRef` the
//! poll and `data` its close time as a uint64: when the poll exists, is
//! OPEN and its `closeTime` is the item's data, the wave's `PollCount`
//! falls by one, the poll becomes CLOSED, and `Result[(q, closeTime)]` =
//! (0, DECIDED, 0, no winners, the outcome hash, h, FINAL, 0, NATIVE).
//! Otherwise it does nothing. Ballots stop at `closeTime`, so a close that
//! runs late finds the tallies as they were. It costs 14,800 RU from the
//! system budget whatever it finds (5.4).
//!
//! ```text
//! outcomeHash = H("6529.PollOutcome.v1", bytes32 pollId, bytes32 optionsHash, uint32 ballots,
//!                 bytes32 keccak256(CE list<uint32> tallies))
//! ```

use chain_state::keys;
use chain_state::queue::Item;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::hash::{Abi, B32};
use chain_tx::schema::{ce_hash, Ty, Value};

use super::{NATIVE, RESULT_DECIDED, STAGE_FINAL};
use crate::error::ExecError;
use crate::typed::{self, Poll, PollCount, ResultRecord};

/// `Poll.status` (1.16).
pub mod poll_status {
    pub const OPEN: u8 = 1;
    pub const CLOSED: u8 = 2;
}

/// The queue item kind of a poll's close (P40's OCCURRENCE, used in rule
/// version 7 for a poll's close only).
pub const OCCURRENCE: u16 = 0x0F37;

/// The bytes of the Result a poll's close writes, which POLL_CREATE
/// prepays as new state (1.16): its key and value at no winners.
pub const RESULT_BYTES: u64 = 169;

/// The OCCURRENCE item that closes poll `q` at `close_time`.
pub fn occurrence(q: &B32, close_time: u64) -> Item {
    Item { kind: OCCURRENCE, due_time: close_time, object_ref: *q, data: close_time.to_be_bytes().to_vec() }
}

/// Whether `selection` fits a poll of `option_count` options and at most
/// `max_choices` choices.
pub fn selection_fits(selection: u32, option_count: u8, max_choices: u8) -> bool {
    let above = u32::from(option_count) < 32 && selection >> option_count != 0;
    !above && selection.count_ones() <= u32::from(max_choices)
}

/// Moves the tallies from selection `old` to `new`: each option of `old`
/// falls by one, each of `new` rises by one.
pub fn move_tallies(tallies: &mut [u32], old: u32, new: u32) -> Result<(), ExecError> {
    for (o, t) in tallies.iter_mut().enumerate() {
        let (was, now) = ((old >> o) & 1, (new >> o) & 1);
        *t = t
            .checked_sub(was)
            .and_then(|t| t.checked_add(now))
            .ok_or(ExecError::Invariant("a poll tally out of its range"))?;
    }
    Ok(())
}

/// The poll's outcome hash over its options, ballots and tallies.
pub fn outcome_hash(q: &B32, options_hash: &B32, ballots: u32, tallies: &[u32]) -> Result<B32, ExecError> {
    let list = Value::List(tallies.iter().map(|t| Value::Uint(u128::from(*t))).collect());
    let tallies_hash = ce_hash(&Ty::List(Box::new(Ty::Uint(32)), 32), &list)
        .map_err(|_| ExecError::Invariant("a poll's tallies that do not encode"))?;
    Ok(Abi::tagged("6529.PollOutcome.v1")
        .bytes32(q)
        .bytes32(options_hash)
        .uint(u128::from(ballots))
        .bytes32(&tallies_hash)
        .hash())
}

/// Runs a poll's close item at `height`. Returns whether it closed the
/// poll.
pub fn close(s: &mut dyn StateWrite, it: &Item, height: u64) -> Result<bool, ExecError> {
    let q = it.object_ref;
    let qk = keys::poll(&q);
    if !records::exists(&*s, &qk)? {
        return Ok(false);
    }
    let data: [u8; 8] = it.data.as_slice().try_into().map_err(|_| ExecError::Invariant("an OCCURRENCE item's data"))?;
    let at = u64::from_be_bytes(data);
    let mut poll: Poll = typed::get(&*s, &qk)?;
    if poll.status != poll_status::OPEN || poll.close_time != at {
        return Ok(false);
    }
    let ck = keys::poll_count(&poll.wave_id);
    let mut count: PollCount = typed::get(&*s, &ck)?;
    count.open = count.open.checked_sub(1).ok_or(ExecError::Invariant("an open poll its wave does not count"))?;
    typed::put(s, &ck, &count)?;
    poll.status = poll_status::CLOSED;
    typed::put(s, &qk, &poll)?;
    let r = ResultRecord {
        occurrence: 0,
        status: RESULT_DECIDED,
        pause_id: 0,
        winners: Vec::new(),
        outcome_hash: outcome_hash(&q, &poll.options_hash, poll.ballots, &poll.tallies)?,
        settled_height: height,
        stage: STAGE_FINAL,
        next: 0,
        origin: NATIVE,
    };
    typed::put(s, &keys::result(&q, at), &r)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_selection_fits_its_options_and_choices() {
        assert!(selection_fits(0b101, 3, 2));
        assert!(!selection_fits(0b111, 3, 2), "three bits");
        assert!(!selection_fits(0b1000, 3, 3), "a bit past the options");
        assert!(selection_fits(u32::MAX, 32, 32));
        assert!(!selection_fits(u32::MAX, 32, 31));
    }

    #[test]
    fn tallies_move_from_the_old_selection() {
        let mut t = vec![0, 0, 0];
        move_tallies(&mut t, 0, 0b101).unwrap();
        assert_eq!(t, [1, 0, 1]);
        move_tallies(&mut t, 0b101, 0b010).unwrap();
        assert_eq!(t, [0, 1, 0]);
        assert!(move_tallies(&mut t, 0b001, 0).is_err(), "no tally below 0");
    }

    #[test]
    fn the_reference_poll_outcome() {
        // vectors-decisions.json `polls`: two ballots of two clusters
        // ended at [0, 1, 0]; one cluster's, replaced. The poll id and
        // options hash are the reference's `_id` labels.
        let id = |l: &str| chain_tx::hash::keccak256(format!("rv7 decisions {l}").as_bytes());
        let q = chain_tx::ids::object_id(&id("tx poll"), 0, 0x060B);
        assert_eq!(chain_tx::hash::hex(&q), "0x9180d9bc598f6e6363964baea5c2128da72f59d389f98084a802690750da2fa5");
        let h = outcome_hash(&q, &id("options"), 1, &[0, 1, 0]).unwrap();
        assert_eq!(chain_tx::hash::hex(&h), "0xb99d788270ebb1e13e60f37643a4dd924d5a8420ea597cd42609d25b1821aef9");
    }
}
