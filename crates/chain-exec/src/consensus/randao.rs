//! RANDAO (CHAIN-SPEC 2.3, 2.8, 4.5, 8.2, hook 15): the
//! proposer's reveal, the running mix, and the RandaoState and RandaoMix
//! records.
//!
//! ```text
//! randaoDigest(e) = H("6529.ChainRandao.v1", bytes32 NETWORK_ID, uint64 e)
//! anchor:  mix = H("6529.ChainRandaoAnchor.v1", bytes32 NETWORK_ID, bytes32 genesisFilesRoot)
//! a block: mix = H("6529.ChainRandaoMix.v1", bytes32 m, bytes32 keccak256(randaoReveal))
//! ```
//!
//! `m` is the running mix of the parent's post-state. A block's reveal is
//! checked in 2.8's validity step 2, after slot processing
//! (`check_header`), which gives the mix after it, the BlockContext's
//! `randaoMix`; its records are written at the block's end (`block_end`,
//! 4.5), after the fee market. Execution never draws from its own block's
//! mix.

use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{keccak256, Abi, B32};

use super::{committees, Bls, Counted, Cx8, RosterEntry};
use crate::error::ExecError;

fn gap() -> ExecError {
    ExecError::Invariant("a slot past the rule schedule")
}

/// `randaoDigest(e)`: what the proposer's validator key signs, under the
/// signature DST (1.2), as its reveal for epoch e.
pub fn digest(network_id: &B32, epoch: u64) -> B32 {
    Abi::tagged("6529.ChainRandao.v1").bytes32(network_id).uint(epoch.into()).hash()
}

/// The anchor's mix, bound to every genesis file (2.3, 2.7).
pub fn anchor_mix(network_id: &B32, genesis_files_root: &B32) -> B32 {
    Abi::tagged("6529.ChainRandaoAnchor.v1").bytes32(network_id).bytes32(genesis_files_root).hash()
}

/// The running mix after a reveal: a hash chain, so a proposer with two
/// slots in an epoch adds two inputs and cancels nothing.
pub fn next_mix(m: &B32, reveal: &[u8; 96]) -> B32 {
    Abi::tagged("6529.ChainRandaoMix.v1").bytes32(m).bytes32(&keccak256(reveal)).hash()
}

/// Whether `reveal` decodes and verifies under `pubkey` over
/// `randaoDigest(epoch)`: one key's signature, the counted key sum of that
/// key alone.
pub fn verify_reveal(bls: &dyn Bls, network_id: &B32, epoch: u64, pubkey: &[u8; 48], reveal: &[u8; 96]) -> bool {
    bls.verify_counted(&digest(network_id, epoch), &[(pubkey, 1)], reveal) == Counted::Verifies
}

/// Why a block's header fails section 8's part of 2.8 step 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// Field 6 is not the slot's proposer, nor from rule version 4 its
    /// backup: 0x2C0B NOT_PROPOSER, header field 6 (8.2).
    NotProposer,
    /// The reveal, field 7, does not decode or verify under the key field
    /// 6 names over its epoch's digest: 0x2C0C RANDAO_REVEAL, header field
    /// 7 (8.2, vector `proposerCheck`).
    Reveal,
}

/// A block's rank (8.2, 8.8): 0 when field 6 names the slot's proposer.
pub const RANK_PROPOSER: u8 = 0;
/// A block's rank when field 6 names the slot's backup (from rule version
/// 4): fork choice boosts it only from `backupDelayMs - blockSendMs`, and
/// a proposer's block of its slot takes the boost from it.
pub const RANK_BACKUP: u8 = 1;

impl Invalid {
    /// The refusal a code names, where the spec gives one.
    pub fn reject(self) -> Option<Reject> {
        match self {
            Invalid::NotProposer => Some(Reject::header(codes::NOT_PROPOSER, 6)),
            Invalid::Reveal => Some(Reject::header(codes::RANDAO_REVEAL, 7)),
        }
    }
}

/// A header that passed: the block's maker, the roster entry field 6
/// names, the slot's proposer or from rule version 4 its backup; its rank
/// (`RANK_PROPOSER` or `RANK_BACKUP`); and the mix after its reveal, the
/// BlockContext's `randaoMix`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proposed {
    pub proposer: RosterEntry,
    pub rank: u8,
    pub mix: B32,
}

/// The roster entry header field 6, `key_id`, names among slot `slot`'s
/// makers, with its rank: the slot's proposer, rank 0, or from rule version
/// 4 its backup, rank 1 (8.2, the reference's `maker_index`); `None` for
/// any other key.
pub fn maker<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    slot: u64,
    key_id: &B32,
) -> Result<Option<(RosterEntry, u8)>, ExecError> {
    let (proposer, backup) = committees::makers(view, cx, slot)?;
    Ok(if proposer.key_id == *key_id {
        Some((proposer, RANK_PROPOSER))
    } else {
        backup.filter(|b| b.key_id == *key_id).map(|b| (b, RANK_BACKUP))
    })
}

/// Section 8's part of 2.8 step 2, after slot processing, on the state it
/// left: header field 6, `proposer_key_id`, is the slot's proposer, or from
/// rule version 4 while the slot has one its backup (8.2), and the reveal
/// verifies under the key field 6 names over `randaoDigest(epoch(slot))`.
/// Returns that maker, its rank and the mix after the reveal. The frame
/// checks field 14, the proposal's signature, under the same key.
pub fn check_header<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    proposer_key_id: &B32,
    reveal: &[u8; 96],
) -> Result<Result<Proposed, Invalid>, ExecError> {
    let Some((proposer, rank)) = maker(view, cx, cx.slot, proposer_key_id)? else {
        return Ok(Err(Invalid::NotProposer));
    };
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
    let epoch = cx.sched.epoch(cx.slot).ok_or_else(gap)?;
    if !verify_reveal(cx.bls, &rules.network_id, epoch, &proposer.pubkey, reveal) {
        return Ok(Err(Invalid::Reveal));
    }
    let m = chain_state::randao::state(view)?.mix;
    Ok(Ok(Proposed { proposer, rank, mix: next_mix(&m, reveal) }))
}

/// 4.5 at the end of the block at `cx.slot`, with `mix` the mix after its
/// reveal and `t` its time: with `Emin = epochAt(t - randaoKeepMs) + 1`, or
/// 0 when that time is before the activation, the records below `Emin`
/// go, each epoch from the last block's to the block's without a record
/// takes the stored mix, the block's epoch takes `mix`, and RandaoState
/// becomes `(mix, e, max(oldestEpoch, Emin))`. A block after a long gap
/// writes only the epochs inside the window.
pub fn block_end(s: &mut dyn StateWrite, cx: &Cx8<'_>, mix: &B32) -> Result<(), ExecError> {
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
    let e = cx.sched.epoch(cx.slot).ok_or_else(gap)?;
    let t = cx.sched.slot_start_ms(cx.slot).ok_or_else(gap)?;
    let activation = cx.sched.entries().first().ok_or_else(gap)?.activation_time_ms;
    // Every time at or after the activation has a slot and an epoch.
    let epoch_at = |x: u64| cx.sched.slot_at_ms(x).and_then(|s| cx.sched.epoch(s)).unwrap_or(0);
    let emin = chain_state::randao::emin(t, rules.randao_keep_ms, activation, epoch_at);
    Ok(chain_state::randao::block_end(s, e, mix, emin)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::fixture::{mark, roster, sched, state, Marked, NID};
    use crate::settle::EveryHolder;
    use crate::typed::{self, RandaoMix, RandaoState};
    use chain_state::{keys, records};

    fn with<T>(slot: u64, f: impl FnOnce(&Cx8<'_>) -> T) -> T {
        let (sc, r) = (sched(2), roster());
        f(&Cx8 {
            slot,
            parent_slot: 0,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        })
    }

    #[test]
    fn the_header_names_the_proposer_and_its_reveal_gives_the_mix() {
        // 2.8 step 2 at slot 3 (epoch 1): field 6 the slot's proposer,
        // then its reveal over randaoDigest(1); the mix after it chains
        // from the running mix.
        let s = state();
        with(3, |cx| {
            let p = committees::proposer(&s, cx, 3).unwrap();
            let good = mark(&digest(&NID, 1), 1);
            let got = check_header(&s, cx, &p.key_id, &good).unwrap().unwrap();
            assert_eq!(got, Proposed { proposer: p, rank: RANK_PROPOSER, mix: next_mix(&[9; 32], &good) });
            // The mix chains from the parent's running mix, whatever the
            // draw read.
            let mut moved = s.copy_full();
            let st = RandaoState { mix: [0x21; 32], last_epoch: 0, oldest_epoch: 0, genesis_mix: [9; 32] };
            typed::put(&mut moved, &keys::randao_state(), &st).unwrap();
            let got = check_header(&moved, cx, &p.key_id, &good).unwrap().unwrap();
            assert_eq!(got, Proposed { proposer: p, rank: RANK_PROPOSER, mix: next_mix(&[0x21; 32], &good) });
            // Another key in field 6, whatever its reveal.
            let mut other = p.key_id;
            other[0] ^= 1;
            assert_eq!(check_header(&s, cx, &other, &[0; 96]).unwrap(), Err(Invalid::NotProposer));
            assert_eq!(Invalid::NotProposer.reject(), Some(Reject::header(codes::NOT_PROPOSER, 6)));
            // A reveal for epoch 2, and one that does not decode.
            let next = mark(&digest(&NID, 2), 1);
            assert_eq!(check_header(&s, cx, &p.key_id, &next).unwrap(), Err(Invalid::Reveal));
            let mut bad = good;
            bad[95] = 0xFF;
            assert_eq!(check_header(&s, cx, &p.key_id, &bad).unwrap(), Err(Invalid::Reveal));
        });
        // The mix chains: a second reveal adds to the first, so two
        // reveals of one key never cancel.
        let a = next_mix(&[9; 32], &[1; 96]);
        assert_ne!(next_mix(&a, &[1; 96]), [9; 32]);
        assert_ne!(next_mix(&[9; 32], &[1; 96]), next_mix(&[9; 32], &[2; 96]));
    }

    /// Rule versions 1 to 3 on 30-second slots, eight to an epoch, from
    /// slots 0, 8 and 16, then rule version 4 from slot `v4_at` with
    /// backupDelayMs 15,000.
    fn sched_v4(v4_at: u64) -> chain_tx::schedule::Schedule {
        use chain_tx::schedule::{Entry, Schedule};
        let r = chain_tx::rules::Rules::v1(NID);
        let ms = |s: u64| s * 30_000;
        Schedule::new(
            vec![
                Entry::new(1, r.params(), 0, 0),
                Entry::new(2, vec![], 8, ms(8)),
                Entry::new(3, vec![(0x040C, vec![0, 0]), (0x090C, vec![0, 1])], 16, ms(16)),
                Entry::new(4, vec![(0x0105, 15_000u32.to_be_bytes().to_vec())], v4_at, ms(v4_at)),
            ],
            NID,
        )
    }

    #[test]
    fn the_header_may_name_the_backup_from_rule_version_4() {
        // 2.8 step 2 at slot 25, epoch 3's second slot. With rule version 4
        // from slot 24, field 6 may name the slot's backup, rank 1, or its
        // proposer, rank 0; any other key is 0x2C0B. With rule version 4
        // only from slot 64, slot 25 is rule version 3's: the same draw's
        // backup key is 0x2C0B. Must fail: the backup accepted under rule
        // version 3, or a rank that doesn't follow the key.
        let (s, r) = (state(), roster());
        let (on, off) = (sched_v4(24), sched_v4(64));
        let cx = |sc| Cx8 {
            slot: 25,
            parent_slot: 24,
            parent_root: [0; 32],
            sched: sc,
            names: &EveryHolder,
            bls: &Marked,
            rosters: &r,
        };
        let (cx_on, cx_off) = (cx(&on), cx(&off));
        let good = mark(&digest(&NID, 3), 1);
        let (p, b) = committees::makers(&s, &cx_on, 25).unwrap();
        let b = b.expect("slot 25's backup under rule version 4");
        assert_ne!(p.account, b.account);
        let got = check_header(&s, &cx_on, &b.key_id, &good).unwrap().unwrap();
        assert_eq!((got.proposer, got.rank), (b, RANK_BACKUP));
        let got = check_header(&s, &cx_on, &p.key_id, &good).unwrap().unwrap();
        assert_eq!((got.proposer, got.rank), (p, RANK_PROPOSER));
        assert_eq!(maker(&s, &cx_on, 25, &b.key_id).unwrap(), Some((b, RANK_BACKUP)));
        let third = r.0.iter().find(|x| x.key_id != p.key_id && x.key_id != b.key_id).unwrap();
        assert_eq!(check_header(&s, &cx_on, &third.key_id, &good).unwrap(), Err(Invalid::NotProposer));
        // The backup's reveal is checked as the proposer's is.
        let late = mark(&digest(&NID, 4), 1);
        assert_eq!(check_header(&s, &cx_on, &b.key_id, &late).unwrap(), Err(Invalid::Reveal));
        // Under rule version 3: the same proposer, no backup.
        assert_eq!(committees::makers(&s, &cx_off, 25).unwrap(), (p, None));
        assert_eq!(check_header(&s, &cx_off, &b.key_id, &good).unwrap(), Err(Invalid::NotProposer));
        assert_eq!(check_header(&s, &cx_off, &p.key_id, &good).unwrap().unwrap().rank, RANK_PROPOSER);
        // An epoch's first slot has no backup: at slot 24 the backup of 25
        // is 0x2C0B whoever it is, unless it is 24's proposer.
        let first = Cx8 { slot: 24, parent_slot: 23, ..cx(&on) };
        let (p24, b24) = committees::makers(&s, &first, 24).unwrap();
        assert_eq!(b24, None);
        if p24.key_id != b.key_id {
            assert_eq!(check_header(&s, &first, &b.key_id, &good).unwrap(), Err(Invalid::NotProposer));
        }
    }

    #[test]
    fn the_records_follow_the_blocks_epochs() {
        // 4.5 on the logs' clock (two slots an epoch): a block at slot 7
        // (epoch 3) after the anchor's epoch 0 gives epochs 1 and 2 the
        // stored mix and epoch 3 its own; within randaoKeepMs (seven days)
        // nothing goes.
        let mut s = state();
        with(7, |cx| block_end(&mut s, cx, &[0x33; 32])).unwrap();
        let mix = |s: &chain_state::State, e: u64| typed::get::<RandaoMix, _>(s, &keys::randao_mix(e)).unwrap().mix;
        assert_eq!((mix(&s, 0), mix(&s, 1), mix(&s, 2), mix(&s, 3)), ([9; 32], [9; 32], [9; 32], [0x33; 32]));
        let st = typed::get::<RandaoState, _>(&s, &keys::randao_state()).unwrap();
        assert_eq!(st, RandaoState { mix: [0x33; 32], last_epoch: 3, oldest_epoch: 0, genesis_mix: [9; 32] });
        // At slot 39 (epoch 19), a week before is slot 11's time, epoch 5:
        // the window starts at epoch 6. Epochs 0 to 3 go, 4 and 5 are never
        // written, and 6 to 18 take the stored mix.
        with(39, |cx| block_end(&mut s, cx, &[0x44; 32])).unwrap();
        let st = typed::get::<RandaoState, _>(&s, &keys::randao_state()).unwrap();
        assert_eq!(st, RandaoState { mix: [0x44; 32], last_epoch: 19, oldest_epoch: 6, genesis_mix: [9; 32] });
        for e in 0..6 {
            assert!(!records::exists(&s, &keys::randao_mix(e)).unwrap(), "epoch {e}");
        }
        assert_eq!((mix(&s, 6), mix(&s, 18), mix(&s, 19)), ([0x33; 32], [0x33; 32], [0x44; 32]));
    }
}
