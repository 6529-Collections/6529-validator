//! Structural checks for the irreversible charged part of one attempt.
//! The rows are synthetic and exercise only byte growth and overlay behavior.
//! No row is decoded as an action or submitted to the network.
use chain_exec::{
    meter::{Meter, Metered},
    work,
};
use chain_state::{
    state::{StateView, StateWrite},
    Overlay, State,
};

// (synthetic tag, key length, full value length including four-byte prefix)
type Row = (u8, usize, usize);

const NONCE: Row = (1, 70, 12);
const DAILY_FEE: Row = (2, 75, 20);
const DAILY_AMOUNT: Row = (3, 42, 20);
const FIRST: Row = (4, 35, 119);
const SECOND: Row = (5, 35, 119);
const EFFECT: [Row; 10] = [
    (10, 67, 20),
    (11, 43, 44),
    (12, 67, 20),
    (13, 35, 12),
    (14, 66, 78),
    (15, 44, 36),
    (16, 34, 82),
    (17, 45, 36),
    (18, 35, 36),
    (19, 34, 36),
];
const BYTE: u64 = 50;
const FIXED: u64 = 1_234;

fn key((tag, n, _): Row) -> Vec<u8> {
    let mut bytes = vec![tag; n];
    bytes[0] = 0xff;
    bytes
}

fn put(s: &mut dyn StateWrite, row: Row, marker: u8) {
    let k = key(row);
    let mut value = vec![0; row.2];
    value[..2].copy_from_slice(&k[..2]);
    value[3] = 1;
    value[row.2 - 1] = marker;
    s.set(&k, value).unwrap();
}

#[test]
fn first_charge_grows_both_daily_rows_and_each_followup_grows_one_terminal() {
    let initial = State::new();
    let mut day = Overlay::new(&initial);
    {
        let mut first = Overlay::new(&day);
        put(&mut first, DAILY_FEE, 1);
        put(&mut first, DAILY_AMOUNT, 0);
        put(&mut first, FIRST, 1);
        assert_eq!(work::new_state_bytes(&day, first.diff()).unwrap(), 503);
        let diff = first.into_diff();
        day.absorb(diff);
    }
    let mut later = Overlay::new(&day);
    let meter = Meter::new(BYTE * 218, 0, BYTE);
    {
        let mut counted = Metered::new(&mut later, &day, &meter);
        put(&mut counted, DAILY_FEE, 2);
        assert_eq!(meter.handler_bytes(), 0);
        put(&mut counted, DAILY_AMOUNT, 1);
        assert_eq!(meter.handler_bytes(), 0);
        put(&mut counted, SECOND, 2);
        put(&mut counted, SECOND, 3);
    }
    assert_eq!(work::new_state_bytes(&day, later.diff()).unwrap(), 218);
    assert_eq!(meter.handler_bytes(), 218);
    assert_eq!(meter.ru_used(), BYTE * 218);
    assert!(!meter.out_of_work());
    assert_eq!(day.get(&key(SECOND)).unwrap(), None);
    assert_eq!(later.get(&key(FIRST)).unwrap(), day.get(&key(FIRST)).unwrap());
    let diff = later.into_diff();
    day.absorb(diff);
    assert_eq!(work::new_state_bytes(&initial, day.diff()).unwrap(), 503 + 218);
    let mut persisted = State::new();
    persisted.apply(&day.into_diff()).unwrap();
    for (row, last) in [(FIRST, 1), (SECOND, 3), (DAILY_FEE, 2), (DAILY_AMOUNT, 1)] {
        assert_eq!(persisted.get(&key(row)).unwrap().unwrap().last(), Some(&last));
    }
}

#[test]
fn a_discarded_child_leaves_the_nonce_and_mandatory_ledger_bytes_once() {
    for warm in [false, true] {
        let empty = State::new();
        let mut before = Overlay::new(&empty);
        if warm {
            put(&mut before, DAILY_FEE, 1);
            put(&mut before, DAILY_AMOUNT, 0);
            put(&mut before, FIRST, 1);
        }
        let mut attempt = Overlay::new(&before);
        put(&mut attempt, NONCE, 1);
        put(&mut attempt, DAILY_FEE, 2);
        if !warm {
            put(&mut attempt, DAILY_AMOUNT, 0);
        }
        put(&mut attempt, SECOND, 1);
        let mandatory = if warm { 364 } else { 649 };
        assert_eq!(work::new_state_bytes(&before, attempt.diff()).unwrap(), mandatory);
        let full = FIXED + BYTE * (mandatory + 1_510);
        for shortage in [0, 1] {
            let meter = Meter::new(full - shortage, 0, BYTE);
            meter.envelope(mandatory).unwrap();
            meter.add(FIXED).unwrap();
            let mut child = Overlay::new(&attempt);
            {
                let mut counted = Metered::new(&mut child, &attempt, &meter);
                for row in EFFECT {
                    put(&mut counted, row, 1);
                }
            }
            assert_eq!(work::new_state_bytes(&attempt, child.diff()).unwrap(), 1_510);
            assert_eq!(meter.handler_bytes(), 1_510);
            assert_eq!(meter.envelope_bytes(), mandatory);
            assert_eq!(meter.ru_used(), full);
            assert_eq!(meter.out_of_work(), shortage == 1);
            if shortage == 0 {
                let mut applied = Overlay::new(&before);
                applied.absorb(attempt.diff().clone());
                applied.absorb(child.into_diff());
                assert_eq!(work::new_state_bytes(&before, applied.diff()).unwrap(), mandatory + 1_510);
            } else {
                drop(child);
            }
            assert_eq!(work::new_state_bytes(&before, attempt.diff()).unwrap(), mandatory);
            assert!(attempt.get(&key(SECOND)).unwrap().is_some());
            for row in EFFECT {
                assert_eq!(attempt.get(&key(row)).unwrap(), None);
            }
        }
    }
}

#[test]
fn shrinking_an_unrelated_row_cannot_clear_prior_exhaustion() {
    let mut before = State::new();
    put(&mut before, FIRST, 1);
    let mut after = Overlay::new(&before);
    let meter = Meter::new(BYTE * (146 + 218) - 1, 0, BYTE);
    meter.envelope(146).unwrap();
    {
        let mut counted = Metered::new(&mut after, &before, &meter);
        counted.delete(&key(FIRST)).unwrap();
        put(&mut counted, SECOND, 2);
    }
    assert_eq!(work::new_state_bytes(&before, after.diff()).unwrap(), 218);
    assert_eq!(meter.handler_bytes(), 218);
    assert_eq!(meter.ru_used(), BYTE * (146 + 218));
    assert!(meter.out_of_work());
    // The final diff can shrink, but the attempt already crossed its limit.
    Metered::new(&mut after, &before, &meter).delete(&key(SECOND)).unwrap();
    assert_eq!(work::new_state_bytes(&before, after.diff()).unwrap(), 0);
    assert_eq!(meter.handler_bytes(), 0);
    assert_eq!(meter.ru_used(), BYTE * 146);
    assert!(meter.out_of_work());
}

#[test]
fn existing_numbers_balances_and_latest_markers_remove_only_their_own_growth() {
    for mask in 0_u8..32 {
        let empty = State::new();
        let mut before = Overlay::new(&empty);
        let mut expected = 2_159;
        for (flag, rows, size) in [
            (1, &[NONCE][..], 146),
            (2, &[DAILY_FEE, DAILY_AMOUNT][..], 285),
            (4, &EFFECT[0..1], 151),
            (8, &EFFECT[1..4], 413),
            (16, &EFFECT[6..7], 180),
        ] {
            if mask & flag != 0 {
                for row in rows {
                    put(&mut before, *row, 1);
                }
                expected -= size;
            }
        }
        let mut after = Overlay::new(&before);
        let meter = Meter::new(BYTE * expected, 0, BYTE);
        {
            let mut counted = Metered::new(&mut after, &before, &meter);
            for row in [NONCE, DAILY_FEE, DAILY_AMOUNT, SECOND].iter().copied().chain(EFFECT) {
                put(&mut counted, row, 2);
            }
        }
        assert_eq!(work::new_state_bytes(&before, after.diff()).unwrap(), expected, "mask {mask}");
        assert_eq!(meter.handler_bytes(), expected, "mask {mask}");
        assert!(!meter.out_of_work(), "mask {mask}");
    }
}
