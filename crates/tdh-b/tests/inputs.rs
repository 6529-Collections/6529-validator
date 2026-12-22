//! Input validity beyond the vectors: zero-edition copies in sink stacks
//! and the edition floor threshold (P26 §5.2), transfers stamped after `T`
//! and header order (§4.2), raw-log selection and positions (§3.1), logs
//! marked `removed` (§3.1), positions on decoded inputs and across raw and
//! decoded inputs (§3.1, before §6.1's filter), mints (§3.4),
//! sinks never consolidated (§6.1), the balance and raw bound (§8.7), the
//! registry constraints (§10), and since D136 delegation events' times:
//! none stamped after `T` (§4.2), a raw log's from its block's header, and
//! the four-wallet gate through `compute_cycle` (§6.2, §6.3).
//!
//! Where these go beyond the vectors, the Python reference's
//! `run_vectors.py`, run as a black box on the same inputs written as
//! vectors, agrees, except where a test says otherwise.

use std::collections::BTreeMap;

use tdh_b::decode::{DelegationEvent, DelegationKind, RawLog, Transfer, TOPIC_REGISTER, TOPIC_TRANSFER_SINGLE};
use tdh_b::primitives::{Address, B256, DEAD};
use tdh_b::registry::RegistryError;
use tdh_b::tdh::{compute_cycle, CycleInput, CycleResult, InputInvalid, LogField, RangeLimit, TransactionField};
use tdh_b::{Registry, U256};

const B: u64 = 26_165_481;
const T: u64 = 1_791_676_799;
const DAY: u64 = 86_400;

fn wallet(b: u8) -> Address {
    Address([b; 20])
}

/// A Memes transfer in its own block, stamped `ts`.
fn meme(block: u64, ts: u64, id: u64, from: Address, to: Address, amount: u64) -> Transfer {
    Transfer {
        block,
        tx_index: 0,
        log_index: 0,
        batch_pos: 0,
        timestamp: ts,
        tx_hash: [0x11; 32],
        contract: Registry::tdh_v1_4().memes,
        token_id: U256::from_u64(id),
        from,
        to,
        amount,
    }
}

fn run(transfers: Vec<Transfer>) -> Result<CycleResult, InputInvalid> {
    let input = CycleInput { cutoff_block: B, cutoff_timestamp: T, transfers, ..CycleInput::default() };
    compute_cycle(&input, &Registry::tdh_v1_4())
}

// P26 §5.2: a Meme with E = 0 has no rate, and a copy of it in any stack,
// a sink's included, makes the input invalid.

/// FirstGM (Meme 8, adj -2588) with one copy minted: E = max(1 - 2588, 0) = 0.
/// The holder burns it to DEAD, a credit-only sink, so only DEAD's stack
/// holds the copy.
#[test]
fn zero_edition_copy_in_a_sink_stack_is_invalid() {
    let a = wallet(0xa1);
    let mint = meme(1001, T - 10 * DAY, 8, Address::ZERO, a, 1);
    let burn = meme(1002, T - 5 * DAY, 8, a, DEAD, 1);
    assert_eq!(run(vec![mint, burn]), Err(InputInvalid::ZeroEditionHeld { meme_id: U256::from_u64(8) }));
}

/// A Meme created by a zero-amount mint (E = 0) that DEAD sends to ZERO:
/// neither is debited, ZERO is credited, and nobody else ever holds it.
#[test]
fn zero_edition_copy_moved_between_sinks_is_invalid() {
    let a = wallet(0xa1);
    let keep = meme(1000, T - 10 * DAY, 1, Address::ZERO, a, 1);
    let create = meme(1001, T - 3 * DAY, 2, Address::ZERO, a, 0);
    let sink_to_sink = meme(1002, T - 2 * DAY, 2, DEAD, Address::ZERO, 1);
    assert_eq!(
        run(vec![keep.clone(), create.clone(), sink_to_sink]),
        Err(InputInvalid::ZeroEditionHeld { meme_id: U256::from_u64(2) })
    );
    // without the copy the cycle has a result: Meme 2 is eligible with E = 0
    let res = run(vec![keep, create]).expect("a result");
    assert_eq!(res.editions[&U256::from_u64(2)], 0);
}

/// The FirstGM burn transaction is not credited to ZERO (P26 §3.4), so after
/// it no stack holds the E = 0 copy: an emptied stack is not a holder.
#[test]
fn zero_edition_copy_burned_uncredited_is_valid() {
    let reg = Registry::tdh_v1_4();
    let a = wallet(0xa1);
    let mint = meme(1001, T - 10 * DAY, 8, Address::ZERO, a, 1);
    let mut burn = meme(1002, T - 5 * DAY, 8, a, Address::ZERO, 1);
    burn.tx_hash = reg.firstgm_burn_tx;
    let res = run(vec![mint, burn]).expect("no copy is held");
    let key = (reg.memes, U256::from_u64(8));
    assert_eq!(res.editions[&U256::from_u64(8)], 0);
    assert_eq!(res.rates[&key], None);
    assert!(res.wallets.is_empty() && res.identities.is_empty());
}

/// P26 §5.2: the floor applies only while `minted + adj` is below the
/// registry's `edition_floor_threshold`, and FirstGM's adjustment counts.
#[test]
fn edition_floor_threshold_is_the_registry_value_on_minted_plus_adj() {
    let edition = |id: u64, minted: u64, reg: &Registry| {
        let input = CycleInput {
            cutoff_block: B,
            cutoff_timestamp: T,
            transfers: vec![meme(1001, T - 10 * DAY, id, Address::ZERO, wallet(0xa1), minted)],
            claim_max: BTreeMap::from([(U256::from_u64(id), 333)]),
            ..CycleInput::default()
        };
        compute_cycle(&input, reg).expect("a result").editions[&U256::from_u64(id)]
    };
    let mut reg = Registry::tdh_v1_4();
    assert_eq!(edition(1, 299, &reg), 310);
    assert_eq!(edition(1, 300, &reg), 300);
    // FirstGM: 2,887 minted is 299 after the adjustment, 2,888 is 300
    assert_eq!(edition(8, 2887, &reg), 310);
    assert_eq!(edition(8, 2888, &reg), 300);
    // a registry value, not a constant
    reg.edition_floor_threshold = 301;
    assert_eq!(edition(1, 300, &reg), 310);
    reg.edition_floor_threshold = 0;
    assert_eq!(edition(1, 299, &reg), 299);
}

// P26 §4.2: no block <= B is stamped after T = ts(B).

#[test]
fn transfer_stamped_after_t_is_invalid() {
    let a = wallet(0xa1);
    let mint = meme(1001, T - 10 * DAY, 1, Address::ZERO, a, 1);
    let late = meme(B, T + 1, 1, a, wallet(0xb2), 1);
    assert_eq!(run(vec![mint.clone(), late]), Err(InputInvalid::TimestampAfterCutoff { block: B }));
    // a token that is not eligible (minted under a day before T) is checked too
    let young = meme(B - 1, T + 60, 5, Address::ZERO, a, 1);
    assert_eq!(run(vec![mint, young]), Err(InputInvalid::TimestampAfterCutoff { block: B - 1 }));
}

#[test]
fn transfer_stamped_at_t_is_a_zero_day_copy() {
    let (a, b) = (wallet(0xa1), wallet(0xb2));
    let mint = meme(1001, T - 10 * DAY, 1, Address::ZERO, a, 2);
    let at_t = meme(B, T, 1, a, b, 1);
    let res = run(vec![mint, at_t]).expect("T itself is not after T");
    let held = &res.wallets[&b].tokens[&(Registry::tdh_v1_4().memes, U256::from_u64(1))];
    assert_eq!((held.balance, held.raw), (1, 0));
}

#[test]
fn transfers_after_b_are_not_selected() {
    let a = wallet(0xa1);
    let mint = meme(1001, T - 10 * DAY, 1, Address::ZERO, a, 1);
    let after = meme(B + 1, T + 12, 1, a, wallet(0xb2), 1);
    let res = run(vec![mint.clone(), after]).expect("block B + 1 is not an input");
    assert_eq!(res, run(vec![mint]).unwrap());
}

// P26 §3.1: raw logs carry eth_getLogs positions, where logIndex is
// block-wide: one (block, logIndex) is one log, and txIndex follows log order.

fn single(block: u64, tx_index: u64, log_index: u64, to: u8, id: u64) -> RawLog {
    let word = |a: Address| a.to_word();
    let mut data = U256::from_u64(id).to_be_bytes().to_vec();
    data.extend_from_slice(&U256::from_u64(1).to_be_bytes());
    RawLog {
        address: Registry::tdh_v1_4().memes,
        topics: vec![TOPIC_TRANSFER_SINGLE, word(wallet(0xc3)), word(Address::ZERO), word(wallet(to))],
        data,
        block,
        tx_index,
        log_index,
        tx_hash: [tx_index as u8 + 1; 32],
        removed: false,
    }
}

/// An `ApprovalForAll` from The Memes: selected, then ignored.
fn ignored(block: u64, tx_index: u64, log_index: u64) -> RawLog {
    let topic0: B256 = tdh_b::primitives::keccak256(b"ApprovalForAll(address,address,bool)");
    RawLog {
        address: Registry::tdh_v1_4().memes,
        topics: vec![topic0, wallet(0xa1).to_word(), wallet(0xb2).to_word()],
        data: U256::ONE.to_be_bytes().to_vec(),
        block,
        tx_index,
        log_index,
        tx_hash: [tx_index as u8 + 1; 32],
        removed: false,
    }
}

fn timestamps() -> BTreeMap<u64, u64> {
    (1000..=1003).map(|b| (b, T - (1100 - b) * DAY)).chain([(B, T), (B + 1, T + 12)]).collect()
}

fn add(logs: &[RawLog]) -> Result<CycleInput, InputInvalid> {
    let mut input = CycleInput { cutoff_block: B, cutoff_timestamp: T, ..CycleInput::default() };
    input.add_logs(logs, &timestamps(), &Registry::tdh_v1_4())?;
    Ok(input)
}

/// The finding: two logs at one (block, logIndex) with different txIndex
/// decode to distinct canonical keys, so nothing else catches them.
#[test]
fn same_log_index_with_another_tx_index_is_invalid() {
    let logs = [single(1001, 0, 0, 0xa1, 1), single(1001, 1, 0, 0xb2, 1)];
    assert_eq!(add(&logs), Err(InputInvalid::InconsistentLogPosition { block: 1001, log_index: 0, tx_index: 1 }));
    let reversed = [logs[1].clone(), logs[0].clone()];
    assert_eq!(add(&reversed), Err(InputInvalid::InconsistentLogPosition { block: 1001, log_index: 0, tx_index: 0 }));
}

#[test]
fn tx_index_out_of_log_order_is_invalid() {
    // logIndex 0 in tx 1, logIndex 1 in tx 0: in either arrival order
    let logs = [single(1001, 1, 0, 0xa1, 1), single(1001, 0, 1, 0xb2, 1)];
    assert_eq!(add(&logs), Err(InputInvalid::InconsistentLogPosition { block: 1001, log_index: 1, tx_index: 0 }));
    let reversed = [logs[1].clone(), logs[0].clone()];
    assert_eq!(add(&reversed), Err(InputInvalid::InconsistentLogPosition { block: 1001, log_index: 0, tx_index: 1 }));
    // an ignored log takes part: its position is a log's position
    let with_ignored = [single(1001, 2, 5, 0xa1, 1), ignored(1001, 1, 7)];
    assert_eq!(
        add(&with_ignored),
        Err(InputInvalid::InconsistentLogPosition { block: 1001, log_index: 7, tx_index: 1 })
    );
}

#[test]
fn a_log_given_twice_is_invalid() {
    let log = single(1001, 0, 3, 0xa1, 1);
    assert_eq!(add(&[log.clone(), log]), Err(InputInvalid::DuplicateLog { block: 1001, log_index: 3 }));
    // an ignored log too, which yields no transfer for the duplicate-key rule
    let ap = ignored(1002, 4, 9);
    assert_eq!(add(&[ap.clone(), ap]), Err(InputInvalid::DuplicateLog { block: 1002, log_index: 9 }));
}

#[test]
fn positions_are_checked_across_calls() {
    let reg = Registry::tdh_v1_4();
    let mut input = add(&[single(1001, 0, 0, 0xa1, 1)]).unwrap();
    let again = input.add_logs(&[single(1001, 1, 0, 0xb2, 1)], &timestamps(), &reg);
    assert_eq!(again, Err(InputInvalid::InconsistentLogPosition { block: 1001, log_index: 0, tx_index: 1 }));
}

#[test]
fn consistent_positions_are_accepted() {
    let logs = [
        single(1000, 0, 0, 0xa1, 1),
        single(1001, 0, 0, 0xa1, 1),
        ignored(1001, 0, 1),
        single(1001, 0, 2, 0xb2, 1),
        single(1001, 3, 4, 0xb2, 1),
        single(1001, 3, 9, 0xb2, 1),
        // after B: not selected, so not checked against block B's logs
        single(B + 1, 0, 0, 0xb2, 1),
        single(B + 1, 1, 0, 0xb2, 1),
    ];
    let input = add(&logs).expect("consistent positions");
    assert_eq!(input.transfers.len(), 5);
    assert_eq!(input.log_positions.len(), 6);
    assert_eq!(input.ignored_logs, BTreeMap::from([((1001, 1), 0)]));
    assert_eq!(input.headers.keys().copied().collect::<Vec<_>>(), vec![1000, 1001]);
    assert!(compute_cycle(&input, &Registry::tdh_v1_4()).is_ok());
}

/// A log of another contract, the Manifold claim contract included, is not
/// an input (P26 §2, §3.1): not decoded, not position-checked, and its block
/// needs no timestamp.
#[test]
fn logs_of_other_contracts_are_not_inputs() {
    let reg = Registry::tdh_v1_4();
    for address in [reg.manifold_lazy_claim, Address([0x4d; 20])] {
        let foreign = |block, tx_index, log_index| RawLog { address, ..ignored(block, tx_index, log_index) };
        // at a source log's position, twice, and in a block without a timestamp
        let logs = [single(1001, 0, 0, 0xa1, 1), foreign(1001, 0, 0), foreign(1001, 0, 0), foreign(1050, 0, 0)];
        let input = add(&logs).expect("not inputs");
        assert_eq!((input.log_positions.len(), input.ignored_logs.len(), input.transfers.len()), (1, 0, 1));
        assert_eq!(input.headers.keys().copied().collect::<Vec<_>>(), vec![1001]);
        assert!(compute_cycle(&input, &reg).is_ok());
    }
}

/// P26 §3.1 (difftest finding E9): a log that `eth_getLogs` marks `removed`
/// left the canonical chain in a reorg, so it is not an input. Like a log
/// after `B`, it is neither decoded nor checked: not at a canonical log's
/// position, not given twice, not out of `txIndex` order, not malformed, not
/// in a block without a timestamp, and its block's header is not in the
/// header order. Each group below, not marked removed, makes the input
/// invalid.
#[test]
fn removed_logs_are_not_inputs() {
    let reg = Registry::tdh_v1_4();
    let removed = |log: RawLog| RawLog { removed: true, ..log };
    let canonical = vec![single(1000, 0, 0, 0xa1, 1), ignored(1001, 0, 1), single(1001, 1, 2, 0xb2, 1)];
    let mut malformed = single(1050, 0, 0, 0xb2, 2);
    malformed.data.truncate(32);
    let groups: Vec<Vec<RawLog>> = vec![
        // at a canonical log's position, with its txIndex and with another
        vec![single(1000, 0, 0, 0xb2, 1)],
        vec![single(1001, 3, 1, 0xb2, 1)],
        // given twice
        vec![ignored(1002, 0, 0), ignored(1002, 0, 0)],
        // txIndex falls as logIndex rises, against a canonical log
        vec![single(1001, 5, 0, 0xb2, 1)],
        // malformed, in a block with no header timestamp
        vec![malformed],
        // a delegation log in block B - 1, which has no timestamp here
        vec![delegation(B - 1, 0, 0, wallet(0xa1), wallet(0xb2))],
    ];
    let reorged: Vec<RawLog> = groups.iter().flatten().cloned().map(removed).collect();
    let want = add(&canonical).expect("canonical logs");
    assert_eq!(add(&[canonical.clone(), reorged.clone()].concat()), Ok(want.clone()));
    assert_eq!(add(&[reorged.clone(), canonical.clone()].concat()), Ok(want.clone()));
    let mut later = want.clone();
    later.add_logs(&reorged, &timestamps(), &reg).expect("not inputs, in a later call too");
    assert_eq!(later, want);
    assert!(compute_cycle(&want, &reg).is_ok());
    for group in &groups {
        let cycle = add(&[canonical.clone(), group.clone()].concat()).and_then(|input| compute_cycle(&input, &reg));
        assert!(cycle.is_err(), "{group:?}");
    }
    // the header of a removed log's block is not read: here block 1500
    // would be stamped before block 1000
    let ts = BTreeMap::from([(1000, T - 100 * DAY), (1500, T - 101 * DAY)]);
    let cycle = |logs: &[RawLog]| {
        let mut input = CycleInput { cutoff_block: B, cutoff_timestamp: T, ..CycleInput::default() };
        input.add_logs(logs, &ts, &reg)?;
        compute_cycle(&input, &reg)
    };
    let mint = single(1000, 0, 0, 0xa1, 1);
    assert!(cycle(&[mint.clone(), removed(ignored(1500, 0, 0))]).is_ok());
    assert_eq!(cycle(&[mint, ignored(1500, 0, 0)]), Err(InputInvalid::HeaderOrder { block: 1500 }));
    // a decoded item at a removed log's position is the only log there
    let mut input = add(&[canonical.clone(), vec![removed(ignored(1003, 0, 0))]].concat()).unwrap();
    input.delegation_events.push(event(1003, 0, 0, wallet(0xa1), wallet(0xb2), Address([0xc0; 20])));
    assert!(compute_cycle(&input, &reg).is_ok());
}

/// P26 §4.2: the headers of the blocks whose logs are decoded, with the
/// cutoff block's, strictly increase with the block number. Only the
/// timestamps used count.
#[test]
fn decoded_blocks_have_increasing_headers() {
    let reg = Registry::tdh_v1_4();
    let cycle = |logs: &[RawLog], ts: &BTreeMap<u64, u64>| {
        let mut input = CycleInput { cutoff_block: B, cutoff_timestamp: T, ..CycleInput::default() };
        input.add_logs(logs, ts, &reg)?;
        compute_cycle(&input, &reg)
    };
    let mint = single(1000, 0, 0, 0xa1, 1);
    let ts = |pairs: &[(u64, u64)]| pairs.iter().copied().collect::<BTreeMap<u64, u64>>();
    let t1000 = T - 100 * DAY;
    // an ignored log's block counts: stamped before block 1000
    let got = cycle(&[mint.clone(), ignored(1001, 0, 0)], &ts(&[(1000, t1000), (1001, t1000 - 12)]));
    assert_eq!(got, Err(InputInvalid::HeaderOrder { block: 1001 }));
    // one timestamp shared by two blocks
    let got = cycle(&[mint.clone(), ignored(1001, 0, 0)], &ts(&[(1000, t1000), (1001, t1000)]));
    assert_eq!(got, Err(InputInvalid::HeaderOrder { block: 1001 }));
    // across a gap: block 1000 is stamped after block 1500
    let got = cycle(&[mint.clone(), ignored(1500, 0, 0)], &ts(&[(1000, t1000), (1500, t1000 - 1)]));
    assert_eq!(got, Err(InputInvalid::HeaderOrder { block: 1500 }));
    // a timestamp no log uses is not read
    assert!(cycle(std::slice::from_ref(&mint), &ts(&[(900, T), (1000, t1000), (B + 1, 0)])).is_ok());
    // a block below B at T, or B itself at another time: the cutoff block's
    // header (B, T) is in the set (vectors 61 and 62; the Python reference
    // accepted both until the reference, difftest finding F2)
    let got = cycle(&[mint.clone(), ignored(B - 1, 0, 0)], &ts(&[(1000, t1000), (B - 1, T)]));
    assert_eq!(got, Err(InputInvalid::HeaderOrder { block: B }));
    let got = cycle(&[mint.clone(), ignored(B, 0, 0)], &ts(&[(1000, t1000), (B, T - 5)]));
    assert_eq!(got, Err(InputInvalid::HeaderOrder { block: B }));
    // Check the time of a delegation even when no transfer uses it.
    let deleg = delegation(B - 1, 0, 0, wallet(0xa1), wallet(0xb2));
    let got = cycle(&[mint.clone(), deleg], &ts(&[(1000, t1000), (B - 1, T + 12)]));
    assert_eq!(got, Err(InputInvalid::HeaderOrder { block: B }));
    // B at T, and one block given the same timestamp in two calls
    assert!(cycle(&[mint.clone(), ignored(B, 0, 0)], &ts(&[(1000, t1000), (B, T)])).is_ok());
    let mut input = CycleInput { cutoff_block: B, cutoff_timestamp: T, ..CycleInput::default() };
    input.add_logs(std::slice::from_ref(&mint), &ts(&[(1000, t1000)]), &reg).unwrap();
    input.add_logs(&[ignored(1000, 0, 1)], &ts(&[(1000, t1000)]), &reg).unwrap();
    let again = input.add_logs(&[ignored(1000, 0, 2)], &ts(&[(1000, t1000 + 1)]), &reg);
    assert_eq!(again, Err(InputInvalid::HeaderOrder { block: 1000 }));
}

/// Decoded transfers carry their own timestamps, which are not headers the
/// node read: the vectors give them placeholder blocks whose timestamps need
/// not increase, and their blocks do not join the header set (P26 §4.2, the
/// vector format). Only "stamped after `T`" (§4.2) and one timestamp per
/// transaction (§3.2) apply, as in the Python reference. That holds beside
/// raw logs too, even in a raw log's block: a decoded transfer there, in
/// another transaction, may carry another timestamp than the block's header.
/// The reader checks header order independently. It does not impose
/// additional ordering on timestamps of already decoded transfers.
#[test]
fn decoded_transfer_timestamps_are_not_header_checked() {
    let reg = Registry::tdh_v1_4();
    let (a, c) = (wallet(0xa1), wallet(0xc3));
    let mint = meme(1001, T - 100 * DAY, 1, Address::ZERO, a, 1);
    assert!(run(vec![meme(1000, T - 50 * DAY, 2, Address::ZERO, c, 1), mint.clone()]).is_ok());
    assert!(run(vec![mint.clone(), meme(B - 1, T, 2, Address::ZERO, c, 1)]).is_ok());
    assert!(run(vec![mint, meme(B, T - 12, 2, Address::ZERO, c, 1)]).is_ok());
    // beside raw logs: in a raw log's block (1001 is stamped T - 99 days),
    // and in block B, whose raw log is at T
    let decoded = |x: Transfer| {
        let mut input = add(&[single(1001, 0, 0, 0xa1, 1), ignored(B, 0, 0)])?;
        input.transfers.push(x);
        compute_cycle(&input, &reg)
    };
    let at = |block, tx_index, log_index, ts| Transfer {
        tx_index,
        log_index,
        tx_hash: [0x55; 32],
        ..meme(block, ts, 2, Address::ZERO, c, 1)
    };
    assert!(decoded(at(1001, 1, 1, T - 99 * DAY - 5)).is_ok());
    assert!(decoded(at(B, 1, 1, T - 12)).is_ok());
    assert!(decoded(at(B - 1, 0, 0, T)).is_ok());
    // in the raw log's transaction, §3.2's one timestamp per transaction applies
    let same_tx = Transfer { tx_hash: [1; 32], ..at(1001, 0, 1, T - 99 * DAY - 5) };
    assert_eq!(
        decoded(same_tx),
        Err(InputInvalid::InconsistentTransaction { block: 1001, tx_index: 0, field: TransactionField::Timestamp })
    );
}

/// A delegation event, kept or not.
fn event(block: u64, tx_index: u64, log_index: u64, w1: Address, w2: Address, collection: Address) -> DelegationEvent {
    DelegationEvent {
        block,
        tx_index,
        log_index,
        kind: DelegationKind::Register,
        w1,
        w2,
        collection,
        use_case: U256::from_u64(999),
        timestamp: None,
    }
}

/// A `RegisterDelegation` log with use case 5, which §6.1 does not keep.
fn delegation(block: u64, tx_index: u64, log_index: u64, w1: Address, w2: Address) -> RawLog {
    let mut data = U256::from_u64(5).to_be_bytes().to_vec();
    data.extend_from_slice(&U256::ONE.to_be_bytes());
    data.extend_from_slice(&U256::ZERO.to_be_bytes());
    RawLog {
        address: Registry::tdh_v1_4().delegation,
        topics: vec![TOPIC_REGISTER, w1.to_word(), Registry::tdh_v1_4().memes.to_word(), w2.to_word()],
        data,
        block,
        tx_index,
        log_index,
        tx_hash: [tx_index as u8 + 1; 32],
        removed: false,
    }
}

/// P26 §3.1 on decoded inputs: the transfers of one log share its
/// `(block, txIndex, logIndex)`; items of different logs never share a
/// `(block, logIndex)`; `txIndex` never falls as `logIndex` rises. All
/// delegation events count, kept or not; inputs after `B` are not checked.
#[test]
fn decoded_positions() {
    let reg = Registry::tdh_v1_4();
    let (a, b, c) = (wallet(0xa1), wallet(0xb2), wallet(0xc3));
    let other = Address([0xc0; 20]); // a collection §6.1 does not keep
    let mint = meme(1001, T - 100 * DAY, 1, Address::ZERO, a, 1);
    let at = |block, tx_index, log_index, batch_pos| Transfer {
        tx_index,
        log_index,
        batch_pos,
        tx_hash: [tx_index as u8 + 7; 32],
        ..meme(block, T - 50 * DAY, 2, Address::ZERO, c, 1)
    };
    let cycle = |transfers: Vec<Transfer>, events: Vec<DelegationEvent>| {
        let input = CycleInput {
            cutoff_block: B,
            cutoff_timestamp: T,
            transfers,
            delegation_events: events,
            ..CycleInput::default()
        };
        compute_cycle(&input, &reg)
    };
    // one log's batch elements share its contract, from and to (P26 §3.1
    // since the reference, vectors 85-87): another contract, sender or
    // recipient among them is no one log's
    let mut grad = at(2000, 0, 0, 1);
    grad.contract = reg.gradients;
    let got = cycle(vec![mint.clone(), at(2000, 0, 0, 0), grad], vec![]);
    assert_eq!(got, Err(InputInvalid::OneLogDiffers { block: 2000, log_index: 0, field: LogField::Contract }));
    let to_b = Transfer { to: b, ..at(2000, 0, 0, 3) };
    let got = cycle(vec![mint.clone(), at(2000, 0, 0, 0), to_b.clone()], vec![]);
    assert_eq!(got, Err(InputInvalid::OneLogDiffers { block: 2000, log_index: 0, field: LogField::Recipient }));
    let from_a = Transfer { from: a, token_id: U256::ONE, ..at(2000, 0, 0, 1) };
    let got = cycle(vec![mint.clone(), at(2000, 0, 0, 0), from_a], vec![]);
    assert_eq!(got, Err(InputInvalid::OneLogDiffers { block: 2000, log_index: 0, field: LogField::Sender }));
    // ... in any order of the input: each is compared with the position's
    // first transfer in canonical order
    let got = cycle(vec![to_b, mint.clone(), at(2000, 0, 0, 0)], vec![]);
    assert_eq!(got, Err(InputInvalid::OneLogDiffers { block: 2000, log_index: 0, field: LogField::Recipient }));
    // that is the whole rule: the number of a position's transfers and their
    // batchPos values are not checked beyond being distinct, so batchPos
    // 0, 5 and 9 of one log, with other tokens, and an ERC-721 transfer
    // with a batchPos, are inputs
    let batch = [at(2000, 0, 0, 0), Transfer { token_id: U256::from_u64(3), ..at(2000, 0, 0, 5) }, at(2000, 0, 0, 9)];
    let mut transfers = vec![mint.clone()];
    transfers.extend(batch);
    assert!(cycle(transfers, vec![]).is_ok());
    let gradient = Transfer { contract: reg.gradients, token_id: U256::from_u64(7), ..at(2000, 0, 1, 4) };
    assert!(cycle(vec![mint.clone(), gradient], vec![]).is_ok());
    // a transfer and an event at one position
    let got = cycle(vec![mint.clone()], vec![event(1001, 0, 0, a, b, other)]);
    assert_eq!(got, Err(InputInvalid::DuplicateLog { block: 1001, log_index: 0 }));
    // one (block, logIndex), two txIndex: transfers, or events not kept
    let got = cycle(vec![mint.clone(), at(2000, 0, 0, 0), at(2000, 1, 0, 0)], vec![]);
    assert_eq!(got, Err(InputInvalid::InconsistentLogPosition { block: 2000, log_index: 0, tx_index: 1 }));
    let got = cycle(vec![mint.clone()], vec![event(1200, 0, 0, a, b, other), event(1200, 1, 0, b, a, other)]);
    assert_eq!(got, Err(InputInvalid::InconsistentLogPosition { block: 1200, log_index: 0, tx_index: 1 }));
    // txIndex out of logIndex order across a transfer and an event
    let got = cycle(vec![mint.clone(), at(2000, 1, 0, 0)], vec![event(2000, 0, 1, a, b, other)]);
    assert_eq!(got, Err(InputInvalid::InconsistentLogPosition { block: 2000, log_index: 1, tx_index: 0 }));
    // events naming a sink, never kept, are checked all the same
    let got =
        cycle(vec![mint.clone()], vec![event(1200, 0, 0, a, DEAD, reg.memes), event(1200, 0, 0, DEAD, a, reg.memes)]);
    assert_eq!(got, Err(InputInvalid::DuplicateDelegationEvent { position: (1200, 0, 0) }));
    // after B: neither read nor checked
    let late = Transfer { timestamp: T + 12, ..at(B + 1, 1, 0, 0) };
    let ok = cycle(
        vec![mint.clone(), late.clone(), late, at(B + 1, 0, 1, 0)],
        vec![event(B + 1, 0, 0, a, b, reg.memes), event(B + 1, 0, 0, a, b, reg.memes)],
    );
    assert_eq!(ok, cycle(vec![mint.clone()], vec![]));
    // P26 §3.1 since the reference: a log is given raw or decoded, never
    // both. A decoded transfer at an ignored raw log's position (vector 63;
    // the Python reference accepted this mix of raw and decoded inputs until
    // the reference, difftest finding F3)
    let mut input = CycleInput { cutoff_block: B, cutoff_timestamp: T, ..CycleInput::default() };
    input.add_logs(&[ignored(1002, 0, 0)], &timestamps(), &reg).unwrap();
    assert_eq!(input.log_items, BTreeMap::from([((1002, 0), 0)]));
    input.transfers = vec![mint.clone(), Transfer { timestamp: T - 98 * DAY, ..at(1002, 0, 0, 0) }];
    assert_eq!(compute_cycle(&input, &reg), Err(InputInvalid::RawAndDecoded { block: 1002, log_index: 0 }));
    // ... or a delegation event there, kept or not, or one with another txIndex
    for e in [event(1002, 0, 0, a, b, other), event(1002, 0, 0, a, b, reg.memes), event(1002, 3, 0, a, b, other)] {
        let mut with_event = input.clone();
        with_event.transfers = vec![mint.clone()];
        with_event.delegation_events = vec![e];
        assert_eq!(compute_cycle(&with_event, &reg), Err(InputInvalid::RawAndDecoded { block: 1002, log_index: 0 }));
    }
    // a decoded transfer at a raw transfer log's position, with the log's
    // txIndex and another batchPos, which would read as one more element of
    // its batch (vector 72; round 3 recorded this as open and accepted it).
    // With the same batchPos it is a duplicate key.
    let mut input = CycleInput { cutoff_block: B, cutoff_timestamp: T, ..CycleInput::default() };
    input.add_logs(&[single(1002, 0, 0, 0xa1, 1)], &timestamps(), &reg).unwrap();
    assert_eq!(input.log_items, BTreeMap::from([((1002, 0), 1)]));
    let same_log =
        |batch_pos| Transfer { timestamp: timestamps()[&1002], tx_hash: [1; 32], ..at(1002, 0, 0, batch_pos) };
    let raw_only = input.transfers.clone();
    assert!(compute_cycle(&input, &reg).is_ok());
    input.transfers.push(same_log(1));
    assert_eq!(compute_cycle(&input, &reg), Err(InputInvalid::RawAndDecoded { block: 1002, log_index: 0 }));
    input.transfers = [raw_only.clone(), vec![same_log(0)]].concat();
    assert_eq!(compute_cycle(&input, &reg), Err(InputInvalid::DuplicateTransfer { key: (1002, 0, 0, 0) }));
    // a raw log after B is no input, so a decoded item there is the only
    // log at its position, and is not read either
    let mut input = CycleInput { cutoff_block: B, cutoff_timestamp: T, ..CycleInput::default() };
    input.add_logs(&[single(1002, 0, 0, 0xa1, 1), single(B + 1, 0, 0, 0xa1, 1)], &timestamps(), &reg).unwrap();
    assert_eq!(input.log_items.len(), 1);
    input.transfers.push(Transfer { timestamp: T + 12, tx_hash: [1; 32], ..at(B + 1, 0, 0, 1) });
    assert!(compute_cycle(&input, &reg).is_ok());
}

/// P26 §3.4: a mint is from `ZERO` to anyone but `ZERO`. A transfer from
/// `ZERO` to `DEAD` is a mint (and a burn); `ZERO` to `ZERO` is not.
#[test]
fn mints_are_from_zero_to_another_address() {
    let a = wallet(0xa1);
    let memes = Registry::tdh_v1_4().memes;
    let mint = meme(1001, T - 100 * DAY, 1, Address::ZERO, a, 1);
    let to_dead = meme(1002, T - 100 * DAY, 1, Address::ZERO, DEAD, 2);
    let res = run(vec![mint.clone(), to_dead]).unwrap();
    assert_eq!(res.editions[&U256::ONE], 3);
    // ZERO to ZERO: no minted count, no first mint, no eligibility
    let zero = meme(1002, T - 100 * DAY, 2, Address::ZERO, Address::ZERO, 5);
    let res = run(vec![mint, zero]).unwrap();
    assert_eq!(res.editions.get(&U256::from_u64(2)), None);
    assert!(!res.first_mints.contains_key(&(memes, U256::from_u64(2))));
}

/// P26 §6.1: an event naming a sink, the registry's sinks included, is not
/// kept, so a sink stays its own identity and the totals without sinks omit
/// its copies.
#[test]
fn a_sink_is_never_consolidated() {
    let a = wallet(0xa1);
    let s = Address([0x5e; 20]);
    let mut reg = Registry::tdh_v1_4();
    reg.sinks = vec![Address::ZERO, DEAD, s];
    reg.sinks.sort();
    let transfers = vec![meme(1001, T - 100 * DAY, 1, Address::ZERO, a, 2), meme(1002, T - 50 * DAY, 1, a, s, 1)];
    let pair = |x, y| vec![event(1100, 0, 0, x, y, reg.memes), event(1101, 0, 0, y, x, reg.memes)];
    for sink in [Address::ZERO, DEAD, s] {
        let input = CycleInput {
            cutoff_block: B,
            cutoff_timestamp: T,
            transfers: transfers.clone(),
            delegation_events: pair(a, sink),
            ..CycleInput::default()
        };
        let res = compute_cycle(&input, &reg).unwrap();
        assert!(res.pairs.is_empty() && res.clusters.is_empty(), "{sink}");
        assert_eq!((res.totals.final_tdh, res.totals.final_excluding_sinks), (150, 100), "{sink}");
        assert!(pair(a, sink).iter().all(|e| !e.is_kept(&reg)));
    }
    // a wallet that is a sink only in another registry is consolidated
    let input = CycleInput {
        cutoff_block: B,
        cutoff_timestamp: T,
        transfers,
        delegation_events: pair(a, s),
        ..CycleInput::default()
    };
    let res = compute_cycle(&input, &Registry::tdh_v1_4()).unwrap();
    let mut both = vec![a, s];
    both.sort();
    assert_eq!(res.clusters, vec![both]);
}

/// P26 §8.7: every balance and raw of a wallet or identity record, per token
/// and in total, is below `2^64`.
#[test]
fn balance_and_raw_are_below_2_64() {
    let (a, b, c) = (wallet(0xa1), wallet(0xb2), wallet(0xc3));
    let half = 1u64 << 63;
    let recent = T - 3_600;
    let mint1 = meme(1001, T - 100 * DAY, 1, Address::ZERO, a, 1);
    let mint2 = meme(1002, T - 100 * DAY, 2, Address::ZERO, c, 1);
    let balance = Err(InputInvalid::OutOfRange(RangeLimit::Balance));
    // a record's total over two tokens, each below 2^64
    let two_tokens =
        vec![mint1.clone(), mint2.clone(), meme(2000, recent, 1, DEAD, a, half), meme(2001, recent, 2, DEAD, a, half)];
    assert_eq!(run(two_tokens), balance);
    // an identity's token, from two wallets each below 2^64
    let pair =
        vec![event(1100, 0, 0, a, b, Registry::tdh_v1_4().memes), event(1101, 0, 0, b, a, Registry::tdh_v1_4().memes)];
    let identity = |to_b: u64| {
        let input = CycleInput {
            cutoff_block: B,
            cutoff_timestamp: T,
            transfers: vec![
                mint1.clone(),
                meme(2000, recent, 1, DEAD, a, half - 1),
                meme(2001, recent, 1, DEAD, b, to_b),
            ],
            delegation_events: pair.clone(),
            ..CycleInput::default()
        };
        compute_cycle(&input, &Registry::tdh_v1_4())
    };
    assert_eq!(identity(half), balance);
    let res = identity(half - 1).expect("2^64 - 1 is in range");
    let both = res.identities.values().find(|r| r.wallets.len() == 2).unwrap();
    assert_eq!(both.balance, u128::from(u64::MAX));
    // raw where the rate is 0: a NextGen token with H = 0, 2^64 - 1 copies
    // two days old
    let reg = Registry::tdh_v1_4();
    let id = U256::from_u64(10_000_000_000);
    let nextgen = |block, ts, from, to, amount| Transfer {
        contract: reg.nextgen,
        token_id: id,
        ..meme(block, ts, 0, from, to, amount)
    };
    let rate_zero =
        vec![nextgen(1001, T - 100 * DAY, Address::ZERO, c, 1), nextgen(2000, T - 2 * DAY, DEAD, a, u64::MAX)];
    assert_eq!(run(rate_zero), Err(InputInvalid::OutOfRange(RangeLimit::Raw)));
    let one_day = vec![nextgen(1001, T - 100 * DAY, Address::ZERO, c, 1), nextgen(2000, T - DAY, DEAD, a, u64::MAX)];
    let res = run(one_day).expect("raw 2^64 - 1");
    assert_eq!((res.wallets[&a].raw, res.wallets[&a].base), (u128::from(u64::MAX), 0));
}

/// P26 §10's registry constraints, each on its own.
#[test]
fn registry_constraints() {
    let mint = meme(1001, T - 100 * DAY, 1, Address::ZERO, wallet(0xa1), 1);
    let cycle = |reg: &Registry| {
        let input =
            CycleInput { cutoff_block: B, cutoff_timestamp: T, transfers: vec![mint.clone()], ..CycleInput::default() };
        compute_cycle(&input, reg)
    };
    let with = |f: &dyn Fn(&mut Registry)| {
        let mut reg = Registry::tdh_v1_4();
        f(&mut reg);
        reg
    };
    let ids = |v: &[u64]| v.iter().map(|&x| U256::from_u64(x)).collect::<Vec<_>>();
    let cases: [(Registry, RegistryError); 13] = [
        (with(&|r| r.season_starts = ids(&[2, 5])), RegistryError::SeasonStarts),
        (with(&|r| r.season_starts = ids(&[1, 5, 5])), RegistryError::SeasonStarts),
        (with(&|r| r.genesis_ids = ids(&[2, 1, 3])), RegistryError::ListOrder),
        (with(&|r| r.sinks = vec![DEAD, Address::ZERO]), RegistryError::ListOrder),
        (with(&|r| r.sinks = vec![DEAD]), RegistryError::SinksWithoutZero),
        (with(&|r| r.day_s = 0), RegistryError::NotPositive),
        (with(&|r| r.nextgen_collection_divisor = 0), RegistryError::NotPositive),
        (with(&|r| r.additional_set_ratio = 10_000), RegistryError::AdditionalSetRatio),
        (with(&|r| r.consolidation_max_wallets = 1), RegistryError::ConsolidationMaxWallets),
        (with(&|r| r.consolidation_collections.reverse()), RegistryError::ListOrder),
        (with(&|r| r.consolidation_ungated_max_wallets = 1), RegistryError::ConsolidationUngatedMaxWallets),
        (with(&|r| r.consolidation_ungated_max_wallets = 0), RegistryError::ConsolidationUngatedMaxWallets),
        (with(&|r| r.consolidation_max_wallets = 0), RegistryError::ConsolidationMaxWallets),
    ];
    for (reg, e) in cases {
        assert_eq!(reg.validate(), Err(e));
        assert_eq!(cycle(&reg), Err(InputInvalid::Registry(e)));
    }
    // ZERO alone is a valid sink list
    assert!(cycle(&with(&|r| r.sinks = vec![Address::ZERO])).is_ok());
    // the ungated maximum at or above the maximum (no wallet gated), both at
    // 2, and any activation time are valid (P26 §10)
    assert!(cycle(&with(&|r| r.consolidation_ungated_max_wallets = 9)).is_ok());
    assert!(cycle(&with(&|r| {
        r.consolidation_max_wallets = 2;
        r.consolidation_ungated_max_wallets = 2;
    }))
    .is_ok());
    assert!(cycle(&with(&|r| r.consolidation_gate_activation_s = 0)).is_ok());
    assert!(cycle(&with(&|r| r.consolidation_gate_activation_s = u64::MAX)).is_ok());
}

/// A registration at `ts`: a decoded consolidation event under `tdh-v1.4`.
fn timed(block: u64, w1: Address, w2: Address, ts: Option<u64>) -> DelegationEvent {
    DelegationEvent { timestamp: ts, ..event(block, 0, 0, w1, w2, Registry::tdh_v1_4().memes) }
}

/// A `RegisterDelegation` log for The Memes with use case 999: a kept
/// registration whose time is its block's header timestamp.
fn registration_log(block: u64, w1: Address, w2: Address) -> RawLog {
    let mut log = delegation(block, 0, 0, w1, w2);
    log.data[..32].copy_from_slice(&U256::from_u64(999).to_be_bytes());
    log
}

/// P26 §4.2 since D136 (vector 100): a decoded delegation event in a block
/// `<= B` stamped after `T` makes the input invalid, kept or not; at `T`, or
/// in block `B` before `T`, or after `B`, or without a time, it does not.
/// No other order of its timestamp is checked: not against the transfers of
/// its block, nor against other events'.
#[test]
fn delegation_event_stamped_after_t() {
    let reg = Registry::tdh_v1_4();
    let (a, b) = (wallet(0xa1), wallet(0xb2));
    let other = Address([0xc0; 20]); // a collection §6.1 does not keep
    let cycle = |events: Vec<DelegationEvent>| {
        let input =
            CycleInput { cutoff_block: B, cutoff_timestamp: T, delegation_events: events, ..CycleInput::default() };
        compute_cycle(&input, &reg)
    };
    let late = |block, collection| DelegationEvent { timestamp: Some(T + 1), ..event(block, 0, 0, a, b, collection) };
    assert_eq!(cycle(vec![late(B - 21, reg.memes)]), Err(InputInvalid::EventAfterCutoff { block: B - 21 }));
    assert_eq!(cycle(vec![late(B, other)]), Err(InputInvalid::EventAfterCutoff { block: B }));
    let sink = DelegationEvent { timestamp: Some(u64::MAX), ..event(1200, 0, 0, a, DEAD, reg.memes) };
    assert_eq!(cycle(vec![sink]), Err(InputInvalid::EventAfterCutoff { block: 1200 }));
    // at T, below B; before T in block B; after B at any time; no time
    assert!(cycle(vec![timed(B - 1, a, b, Some(T)), timed(B - 1, b, a, Some(T)).with_log(1)]).is_ok());
    assert!(cycle(vec![timed(B, a, b, Some(T - 100))]).is_ok());
    assert!(cycle(vec![timed(B + 1, a, b, Some(T + 12)), timed(B + 1, a, b, Some(u64::MAX)).with_log(1)]).is_ok());
    assert!(cycle(vec![timed(B, a, b, None)]).is_ok());
    // decoded times that fall as the block rises: not checked
    assert!(cycle(vec![timed(1000, a, b, Some(T - 10)), timed(1001, b, a, Some(5))]).is_ok());
}

trait WithLog {
    fn with_log(self, log_index: u64) -> Self;
}

impl WithLog for DelegationEvent {
    fn with_log(self, log_index: u64) -> DelegationEvent {
        DelegationEvent { log_index, ..self }
    }
}

/// The six links of `w[0..4]`, registered both ways in blocks from `first`,
/// each direction at `time(i, j)`; `i` registers towards `j` first.
fn mesh(w: [Address; 4], first: u64, time: impl Fn(usize, usize) -> Option<u64>) -> Vec<DelegationEvent> {
    let mut out = Vec::new();
    let mut block = first;
    for i in 0..4 {
        for j in i + 1..4 {
            out.push(timed(block, w[i], w[j], time(i, j)));
            out.push(timed(block + 1, w[j], w[i], time(j, i)));
            block += 2;
        }
    }
    out
}

/// P26 §6.3's gate through `compute_cycle` under `tdh-v1.4` (activation
/// 1,792,022,400): a cycle after activation groups four wallets whose six
/// links were registered both ways at or after it, and refuses a fourth
/// when one registration is a second early; a cycle before activation never
/// groups four (§6.3: one rule serves every cycle).
#[test]
fn the_gate_through_compute_cycle() {
    let reg = Registry::tdh_v1_4();
    let act = reg.consolidation_gate_activation_s;
    let (b2, t2) = (26_215_721, 1_792_281_599); // the 2026-10-18 cutoff
    let w = [wallet(0x11), wallet(0x22), wallet(0x33), wallet(0x44)];
    let cycle = |events: Vec<DelegationEvent>, cutoff: (u64, u64)| {
        let input = CycleInput {
            cutoff_block: cutoff.0,
            cutoff_timestamp: cutoff.1,
            delegation_events: events,
            ..CycleInput::default()
        };
        compute_cycle(&input, &reg).expect("a result")
    };
    let sizes = |res: &CycleResult| {
        let mut s: Vec<usize> = res.clusters.iter().map(Vec::len).collect();
        s.sort();
        s
    };
    let fresh = cycle(mesh(w, 26_200_000, |_, _| Some(act)), (b2, t2));
    assert_eq!(res_clusters(&fresh), vec![sorted(&w)]);
    assert!(fresh.pairs.values().all(|r| r.confirmed && r.t1 == Some(act) && r.t2 == Some(act)));
    // two registrations a second early, 0 -> 1 and 3 -> 2: every wallet has
    // a link that is not fresh, so no member is m; (2,3) seeds, (1,3) adds 1,
    // and the older wallet 0 is left out
    let early = |i, j| Some(if (i, j) == (0, 1) || (i, j) == (3, 2) { act - 1 } else { act });
    let early = cycle(mesh(w, 26_200_000, early), (b2, t2));
    assert_eq!(sizes(&early), vec![1, 3]);
    assert!(early.clusters.contains(&vec![w[0]]));
    // ... but with only 0 - 1 early, both ways, 2 and 3 are fresh with all
    // three others: either is m
    let m = cycle(
        mesh(w, 26_200_000, |i, j| Some(if (i, j) == (0, 1) || (i, j) == (1, 0) { act - 1 } else { act })),
        (b2, t2),
    );
    assert_eq!(sizes(&m), vec![4]);
    // the same mesh before activation, on the 2026-10-11 cycle: three
    let before = cycle(mesh(w, 26_000_000, |_, _| Some(T - 100)), (B, T));
    assert_eq!(sizes(&before), vec![1, 3]);
}

fn sorted(w: &[Address]) -> Vec<Address> {
    let mut w = w.to_vec();
    w.sort();
    w
}

fn res_clusters(res: &CycleResult) -> Vec<Vec<Address>> {
    res.clusters.clone()
}

/// A raw delegation log's event takes its block's header timestamp (P26
/// §6.1): the time §6.3 compares with the activation, and one the header
/// order bounds by `T`.
#[test]
fn raw_registration_takes_its_header_time() {
    let reg = Registry::tdh_v1_4();
    let (a, b) = (wallet(0xa1), wallet(0xb2));
    let mut input = CycleInput { cutoff_block: B, cutoff_timestamp: T, ..CycleInput::default() };
    let logs = [registration_log(1001, a, b), registration_log(1002, b, a)];
    let ts: BTreeMap<u64, u64> = [(1001, T - 50), (1002, T - 30)].into_iter().collect();
    input.add_logs(&logs, &ts, &reg).unwrap();
    assert_eq!(
        input.delegation_events.iter().map(|e| e.timestamp).collect::<Vec<_>>(),
        vec![Some(T - 50), Some(T - 30)]
    );
    let res = compute_cycle(&input, &reg).unwrap();
    let row = res.pairs.values().next().unwrap();
    assert_eq!((row.w1, row.w2, row.confirmed, row.t1, row.t2), (a, b, true, Some(T - 50), Some(T - 30)));
}
