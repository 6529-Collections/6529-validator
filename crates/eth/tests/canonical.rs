//! The canonical input's commitments and decoding: P28 §5.4's logsRoot
//! against values computed with the network's P28 Python helpers, and
//! decoding into tdh-core's types. The cycle input itself, whose cutoff and
//! floors only the crate can make, is tested in `src/canonical.rs`.

use eth::canonical::{decode_logs, log_leaf, logs_root};
use eth::store::IngestedLog;
use eth::Error;
use ethverify::{Address, Bytes, B256, U256};
use tdh_core::registry::Registry;

fn b(s: &str) -> B256 {
    s.parse().unwrap()
}

/// The synthetic logs of the reference script: block 26,165,000 + i, block
/// hash bytes i + 1, txIndex i, logIndex 3i, emitter 0x33.., the first
/// i mod 3 of the topics [0xc3.., i..], data bytes 0..7i.
fn synthetic(i: u8) -> IngestedLog {
    let topics = [B256::repeat_byte(0xc3), B256::repeat_byte(i)];
    IngestedLog {
        block_number: 26_165_000 + u64::from(i),
        block_hash: B256::repeat_byte(i + 1),
        block_timestamp: 0,
        tx_index: u64::from(i),
        tx_hash: B256::ZERO,
        log_index: 3 * u64::from(i),
        address: Address::repeat_byte(0x33),
        topics: topics[..usize::from(i % 3)].to_vec(),
        data: Bytes::from((0..7 * i).collect::<Vec<u8>>()),
    }
}

/// Computed with `crates/chain-tx/vectors/p40/encoding-vectors.py` of the network (its
/// `H`, `keccak256` and `lt_root`): P28 §5.4's log leaf and
/// `ROOT("6529.EthLogsRoot.v1", leaves)` for n = 0..5 of these logs.
#[test]
fn logs_root_matches_p28s_python_helpers() {
    assert_eq!(
        B256::from(log_leaf(&synthetic(0)).unwrap()),
        b("0xb9288251e4730f2cad2839fb5b3326269b9b2c25d8f9bcb36c5f69361aa7c4b4")
    );
    let expected = [
        "0x420e1538e782db31b745ca9fa9350cd11dc2b8372c9280cd06e66363ecbd03bf",
        "0x60034f9d4c489645fdfcd7fd33222bbecd58e82616e3de2655c0d0eca9caac68",
        "0x54479395227973567a1f7b9b5b1d8c361462e84f0f6ac33dddf02f0435875fcb",
        "0xde98846105fcb4db4b74d61b6077d28a742db5eac7fca4b1141797758fab946a",
        "0xeac6434268098396c0b97643b37edaee58a4e30db05a6e05209df22a1899db39",
        "0x6322251adc6ecea836755b152b1246b34a2bf5457da4b27530b4670230ba4b3c",
    ];
    let logs: Vec<IngestedLog> = (0..5).map(synthetic).collect();
    for (n, want) in expected.iter().enumerate() {
        let c = logs_root(&logs[..n]).unwrap();
        assert_eq!((c.root, c.count), (b(want), n as u32), "n = {n}");
    }
    // Any change to a log changes the root: its position, topics or data.
    let base = logs_root(&logs).unwrap().root;
    let mut moved = logs.clone();
    moved[2].log_index += 1;
    assert_ne!(logs_root(&moved).unwrap().root, base);
    let mut data = logs.clone();
    data[4].data = Bytes::from(vec![1]);
    assert_ne!(logs_root(&data).unwrap().root, base);
}

const MEMES: &str = "0x33fd426905f149f8376e227d0c9d3340aad17af1";
const DELEGATION: &str = "0x2202cb9c00487e7e8ef21e6d8e914b32e709f43d";
const SINGLE: &str = "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62";
const REGISTER: &str = "0xcf23f2b40be0e08bb0a6b6d6bef575e6441f3137f93730338475a86920fd2217";

fn word_addr(a: u8) -> B256 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&[a; 20]);
    B256::from(w)
}

fn word(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes()
}

/// A TransferSingle of Meme `id` from `from` to `to`.
fn single(block: u64, log_index: u64, ts: u64, id: u64, amount: u64, from: B256, to: u8) -> IngestedLog {
    IngestedLog {
        block_number: block,
        block_hash: B256::repeat_byte(block as u8),
        block_timestamp: ts,
        tx_index: log_index,
        tx_hash: B256::repeat_byte(0xaa),
        log_index,
        address: MEMES.parse().unwrap(),
        topics: vec![b(SINGLE), word_addr(0xee), from, word_addr(to)],
        data: Bytes::from([word(id), word(amount)].concat()),
    }
}

const T_N: u64 = 1_791_676_800;

/// B_N, stamped T: the cutoff of the cycle the history belongs to.
const CUTOFF: (u64, u64) = (1_000, T_N - 1);

fn history() -> Vec<IngestedLog> {
    let zero = B256::ZERO;
    vec![
        // Meme 1: 320 minted long ago; Meme 2: 100 minted, read for its floor.
        single(10, 0, T_N - 10 * 86_400, 1, 320, zero, 1),
        single(10, 1, T_N - 10 * 86_400, 2, 100, zero, 2),
        // A delegation registration (consolidation use case 999).
        IngestedLog {
            block_number: 11,
            block_hash: B256::repeat_byte(11),
            block_timestamp: T_N - 9 * 86_400,
            tx_index: 0,
            tx_hash: B256::repeat_byte(0xbb),
            log_index: 0,
            address: DELEGATION.parse().unwrap(),
            topics: vec![b(REGISTER), word_addr(1), b(&format!("0x{}{}", "00".repeat(12), &MEMES[2..])), word_addr(2)],
            data: Bytes::from([word(999), word(1), word(0)].concat()),
        },
        // An ApprovalForAll: kept in the commitments, ignored by the rule.
        IngestedLog {
            block_number: 12,
            block_hash: B256::repeat_byte(12),
            block_timestamp: T_N - 8 * 86_400,
            tx_index: 0,
            tx_hash: B256::repeat_byte(0xcc),
            log_index: 4,
            address: MEMES.parse().unwrap(),
            topics: vec![
                b("0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31"),
                word_addr(1),
                word_addr(9),
            ],
            data: Bytes::from(word(1).to_vec()),
        },
        // Meme 3, first minted during the cycle.
        single(900, 2, T_N - 3_600, 3, 5, zero, 3),
    ]
}

#[test]
fn logs_decode_into_tdh_core_types() {
    let d = decode_logs(&history(), CUTOFF, &Registry::v1_0()).unwrap();
    assert_eq!(d.transfers.len(), 3);
    assert_eq!(d.delegation_events.len(), 1);
    assert_eq!(d.ignored, 1);
    let t = &d.transfers[0];
    assert_eq!((t.block, t.tx_index, t.log_index, t.batch_pos, t.amount), (10, 0, 0, 0, 320));
    assert_eq!(t.timestamp, T_N - 10 * 86_400);
    assert_eq!(t.tx_hash, [0xaa; 32]);
    assert_eq!(d.delegation_events[0].use_case, tdh_core::bignum::U256::from_u128(999));
    // D136 (P26 §6.2): a registration's time is its
    // block's header timestamp, which the fourth wallet's gate reads.
    assert_eq!(d.delegation_events[0].timestamp, Some(T_N - 9 * 86_400));
}

/// D136 (P26 §6.2, §6.3): every log carries its block's header timestamp,
/// so a delegation event reaches tdh-core stamped; one registered exactly
/// at the gate's activation, 2026-10-15 00:00:00 UTC, keeps that time.
#[test]
fn delegation_events_carry_their_blocks_timestamp() {
    let activation = Registry::v1_0().consolidation_gate_activation_s;
    assert_eq!(activation, 1_792_022_400);
    let delta = activation - (T_N - 9 * 86_400);
    let mut logs = history();
    for l in &mut logs {
        l.block_timestamp += delta;
    }
    let d = decode_logs(&logs, (CUTOFF.0, CUTOFF.1 + delta), &Registry::v1_0()).unwrap();
    assert_eq!(d.delegation_events[0].timestamp, Some(activation));
}

#[test]
fn a_malformed_log_makes_the_input_invalid() {
    let mut logs = history();
    // TransferSingle data of 63 bytes (P26 §3.2).
    logs[0].data = Bytes::from(vec![0u8; 63]);
    assert!(matches!(decode_logs(&logs, CUTOFF, &Registry::v1_0()), Err(Error::InputInvalid(_))));
    // An address topic with a non-zero high byte.
    let mut logs = history();
    logs[1].topics[2].0[0] = 1;
    assert!(matches!(decode_logs(&logs, CUTOFF, &Registry::v1_0()), Err(Error::InputInvalid(_))));
}

/// P26 §3.1 and §4.2 (the reference, vectors 52, 53 and 55; draft A,
/// vectors 61 and 62) on the logs given, ignored ones included: each
/// `(block, logIndex)` once, `txIndex` never decreasing as `logIndex`
/// increases within a block, and header timestamps strictly increasing with
/// the block number, one per block, through the cutoff block B stamped T.
#[test]
fn log_positions_order_and_header_timestamps_are_input_rules() {
    let reg = Registry::v1_0();
    let invalid = |logs: &[IngestedLog]| matches!(decode_logs(logs, CUTOFF, &reg), Err(Error::InputInvalid(_)));
    assert!(!invalid(&history()));
    // The ignored ApprovalForAll given twice.
    let mut logs = history();
    logs.insert(4, logs[3].clone());
    assert!(invalid(&logs));
    // Block 10: logIndex 0 in transaction 1, logIndex 1 in transaction 0.
    let mut logs = history();
    (logs[0].tx_index, logs[1].tx_index) = (1, 0);
    assert!(invalid(&logs));
    // Block 12 stamped as block 11.
    let mut logs = history();
    logs[3].block_timestamp = logs[2].block_timestamp;
    assert!(invalid(&logs));
    // Two timestamps for block 10.
    let mut logs = history();
    logs[1].block_timestamp += 1;
    assert!(invalid(&logs));
    // The ignored ApprovalForAll of block 12 stamped T, as B is (vector 61).
    let mut logs = history();
    logs[3].block_timestamp = CUTOFF.1;
    assert!(invalid(&logs));
    // A log of block B stamped other than T (vector 62), then stamped T.
    let mut logs = history();
    logs.push(single(CUTOFF.0, 0, CUTOFF.1 - 1, 4, 1, B256::ZERO, 4));
    assert!(invalid(&logs));
    logs.last_mut().unwrap().block_timestamp = CUTOFF.1;
    assert!(!invalid(&logs));
    // A log after B is not the caller's to give.
    let mut logs = history();
    logs.push(single(CUTOFF.0 + 1, 0, CUTOFF.1 + 12, 4, 1, B256::ZERO, 4));
    assert!(matches!(decode_logs(&logs, CUTOFF, &reg), Err(Error::Config(_))));
}

/// P26 §3.1 (the reference, vectors 63 and 64): the positions of the
/// ignored logs are returned with the decoded items, so tdh-core checks a
/// transfer given at one, or out of order with one, in the cycle input too.
#[test]
fn ignored_logs_keep_their_positions() {
    let d = decode_logs(&history(), CUTOFF, &Registry::v1_0()).unwrap();
    assert_eq!(d.ignored_logs.into_iter().collect::<Vec<_>>(), vec![((12, 4), 0)]);
}
