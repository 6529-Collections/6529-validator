//! RANDAO records (CHAIN-SPEC §4.5, hook 15), under registrationRoot.
//!
//! The anchor writes `RandaoState = (the anchor's mix, 0, 0, the anchor's
//! mix)` and `RandaoMix[0]`. At the end of each block, with `e` its epoch
//! and `m` its mix after its reveal:
//!
//! ```text
//! Emin = epochAt(t - randaoKeepMs) + 1, or 0 when that time is before the activation
//! delete RandaoMix[E] for E from oldestEpoch to min(Emin, lastEpoch + 1) - 1
//! RandaoMix[E] = mix (the stored one) for E from max(lastEpoch + 1, Emin) to e - 1
//! RandaoMix[e] = m
//! RandaoState = (m, e, max(oldestEpoch, Emin), genesisMix)
//! ```
//!
//! So every epoch from `oldestEpoch` to `lastEpoch` has one record, and a
//! block after a long gap writes and deletes only what the window needs.
//! `genesisMix` is the anchor's mix and no block changes it: epochs 0 and
//! 1, which have no epoch two before them, draw their committees and
//! proposers from it (8.2).

use chain_tx::hash::B32;
use chain_tx::schema::Value;

use crate::keys::{self, family};
use crate::records::{exists, field, read, uint, write, AccessError, RecordError};
use crate::state::{StateView, StateWrite};

/// The stored state: the latest mix, the last epoch with a block, the
/// oldest epoch with a record, and the anchor's mix.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RandaoState {
    pub mix: B32,
    pub last_epoch: u64,
    pub oldest_epoch: u64,
    pub genesis_mix: B32,
}

fn to_u64(v: u128) -> Result<u64, AccessError> {
    u64::try_from(v).map_err(|_| AccessError::Record(RecordError::Schema("over 64 bits".into())))
}

pub fn state<S: StateView + ?Sized>(s: &S) -> Result<RandaoState, AccessError> {
    let id = family::RANDAO_STATE;
    let f = read(s, &keys::randao_state())?;
    Ok(RandaoState {
        mix: field(id, &f, "mix")?.as_b32().ok_or(AccessError::Invariant("mix not 32 bytes"))?,
        last_epoch: to_u64(uint(id, &f, "lastEpoch")?)?,
        oldest_epoch: to_u64(uint(id, &f, "oldestEpoch")?)?,
        genesis_mix: field(id, &f, "genesisMix")?.as_b32().ok_or(AccessError::Invariant("genesisMix not 32 bytes"))?,
    })
}

fn set_state<S: StateWrite + ?Sized>(s: &mut S, r: RandaoState) -> Result<(), AccessError> {
    let v = vec![
        Value::Bytes(r.mix.to_vec()),
        Value::Uint(r.last_epoch.into()),
        Value::Uint(r.oldest_epoch.into()),
        Value::Bytes(r.genesis_mix.to_vec()),
    ];
    write(s, &keys::randao_state(), v)
}

fn set_mix<S: StateWrite + ?Sized>(s: &mut S, epoch: u64, mix: &B32) -> Result<(), AccessError> {
    write(s, &keys::randao_mix(epoch), vec![Value::Bytes(mix.to_vec())])
}

/// The mix recorded for an epoch, if the window still holds it.
pub fn mix_of<S: StateView + ?Sized>(s: &S, epoch: u64) -> Result<Option<B32>, AccessError> {
    if !exists(s, &keys::randao_mix(epoch))? {
        return Ok(None);
    }
    let f = read(s, &keys::randao_mix(epoch))?;
    Ok(Some(field(family::RANDAO_MIX, &f, "mix")?.as_b32().ok_or(AccessError::Invariant("mix not 32 bytes"))?))
}

/// `Emin` for a block at time `t`: `epochAt(t - keep_ms) + 1`, with
/// `epoch_at` the slot clock's epoch of a time (P61 §3.4), or 0 when `t -
/// keep_ms` is before the activation `activation_ms`.
pub fn emin(t: u64, keep_ms: u64, activation_ms: u64, epoch_at: impl Fn(u64) -> u64) -> u64 {
    match t.checked_sub(keep_ms) {
        Some(x) if x >= activation_ms => epoch_at(x) + 1,
        _ => 0,
    }
}

/// The anchor's records.
pub fn anchor<S: StateWrite + ?Sized>(s: &mut S, mix: &B32) -> Result<(), AccessError> {
    set_state(s, RandaoState { mix: *mix, last_epoch: 0, oldest_epoch: 0, genesis_mix: *mix })?;
    set_mix(s, 0, mix)
}

/// The end of a block of epoch `epoch` whose mix after its reveal is `mix`,
/// with `emin` from `emin`. Refused when the epoch is before the last
/// block's or the window starts past it.
pub fn block_end<S: StateWrite + ?Sized>(s: &mut S, epoch: u64, mix: &B32, emin: u64) -> Result<(), AccessError> {
    let st = state(s)?;
    if epoch < st.last_epoch || emin > epoch {
        return Err(AccessError::Invariant("a block's epoch before the last, or a window past it"));
    }
    for e in st.oldest_epoch..emin.min(st.last_epoch + 1) {
        s.delete(&keys::randao_mix(e))?;
    }
    for e in (st.last_epoch + 1).max(emin)..epoch {
        set_mix(s, e, &st.mix)?;
    }
    set_mix(s, epoch, mix)?;
    set_state(s, RandaoState { mix: *mix, last_epoch: epoch, oldest_epoch: st.oldest_epoch.max(emin), ..st })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::State;

    #[test]
    fn mixes_and_guards() {
        let mut s = State::new();
        anchor(&mut s, &[1; 32]).unwrap();
        assert_eq!(mix_of(&s, 0), Ok(Some([1; 32])));
        block_end(&mut s, 3, &[2; 32], 0).unwrap();
        // Epochs 1 and 2 had no block and inherit the mix before them.
        assert_eq!(
            (mix_of(&s, 1), mix_of(&s, 2), mix_of(&s, 3)),
            (Ok(Some([1; 32])), Ok(Some([1; 32])), Ok(Some([2; 32])))
        );
        assert_eq!(mix_of(&s, 4), Ok(None));
        // A window that starts at 2 drops epochs 0 and 1.
        block_end(&mut s, 5, &[3; 32], 2).unwrap();
        assert_eq!((mix_of(&s, 1), mix_of(&s, 2)), (Ok(None), Ok(Some([1; 32]))));
        // genesisMix is the anchor's, whatever the blocks after it.
        assert_eq!(
            state(&s).unwrap(),
            RandaoState { mix: [3; 32], last_epoch: 5, oldest_epoch: 2, genesis_mix: [1; 32] }
        );
        assert!(block_end(&mut s, 4, &[4; 32], 2).is_err(), "an earlier epoch");
        assert!(block_end(&mut s, 6, &[4; 32], 7).is_err(), "a window past the block");
    }

    #[test]
    fn the_window_start() {
        // 30-second slots, 8 an epoch, from an activation at time 1000.
        let at = |t: u64| (t - 1000) / 30_000 / 8;
        assert_eq!(emin(1000 + 50, 100, 1000, at), 0, "the window reaches before the activation");
        assert_eq!(emin(1000 + 100, 100, 1000, at), 1);
        assert_eq!(emin(1000 + 100 + 240_000, 100, 1000, at), 2);
        assert_eq!(emin(50, 100, 1000, at), 0);
    }
}
