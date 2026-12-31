//! Decision evidence for collective mints. A decision made before
//! the mark existed has no proof it was never on the Main Stage.

use super::{NATIVE, RESULT_DECIDED, STAGE_FINAL};
use crate::error::Fail;
use crate::typed::{self, Decision, Entry, ResultRecord};
use chain_state::{keys, records::AccessError, state::StateView};
use chain_tx::hash::{B32, ZERO32};

/// Missing or unreadable records cannot confer authority. A missing
/// witness is different: execution must stop until the key is proved.
fn read<R: typed::Record>(s: &dyn StateView, key: &[u8]) -> Result<Option<R>, Fail> {
    let value = s.get(key).map_err(AccessError::State)?;
    Ok(value.as_deref().and_then(|bytes| typed::from_value(bytes).ok()))
}

/// Only an ordinary native decision whose history is known can issue
/// into a class under another party's control.
pub fn marked(s: &dyn StateView, decision: &B32) -> Result<bool, Fail> {
    let d = read::<Decision>(s, &keys::decision(decision))?;
    Ok(d.is_none_or(|d| d.origin != NATIVE || d.designation != 0 || d.ever_main_stage != Some(false)))
}

/// The settled winners bind the rank and support. The entry binds the
/// decision and exact act. Later moderation cannot change a final result.
pub fn result_yes(
    s: &dyn StateView,
    decision: &B32,
    time: u64,
    entry: &B32,
    act: &B32,
    rank: u16,
    min_score: i64,
) -> Result<bool, Fail> {
    if !(1..=16).contains(&rank) || min_score < 1 || *act == ZERO32 {
        return Ok(false);
    }
    let Some(result) = read::<ResultRecord>(s, &keys::result(decision, time))? else {
        return Ok(false);
    };
    if result.status != RESULT_DECIDED || result.settled_height == 0 || result.stage != STAGE_FINAL {
        return Ok(false);
    }
    if !result.winners.iter().any(|winner| {
        winner.entry_id == *entry
            && (1..=rank).contains(&u16::from(winner.rank))
            && winner.score >= i128::from(min_score)
    }) {
        return Ok(false);
    }
    let e = read::<Entry>(s, &keys::entry(entry))?;
    Ok(e.is_some_and(|e| e.origin == NATIVE && e.decision_id == *decision && e.act_hash == Some(*act)))
}
