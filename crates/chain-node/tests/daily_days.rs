//! OwnDays (engine::daily::days): this node's own TDH days on disk, the
//! engine's Daily. A day is given out only once its file is whole and its
//! lists give its item's roots.

use std::path::PathBuf;

use chain_exec::tdh;
use chain_node::engine::daily::days::{
    decode, encode, BridgeError, ChainDay, ComputedInput, OwnDays, KEEP_DAYS, OLD_RULE,
};
use chain_node::engine::daily::Daily;
use chain_tx::testing::Wallet;
use commit::tdh::{build_export, rule_id, CycleHeader, Sinks};
use tdh_core::consolidation::{DelegationEvent, EventKind};
use tdh_core::registry::{Registry, ALL_COLLECTIONS};
use tdh_core::snapshot::{compute, CycleInput, CycleOutput};
use tdh_core::types::Address;

const GENESIS: u32 = 20_771;

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("c1-own-days").join(name);
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn w(i: u32) -> [u8; 20] {
    Wallet::from_seed(format!("c1-days-{i}").as_bytes()).address()
}

/// Day `day` computed the daily path's way from a TDH vector's cycle, with
/// one more event in its own window, the cutoff moved one day a day.
fn computed(day: u32) -> (CycleHeader, CycleOutput, Registry, Vec<DelegationEvent>, u64) {
    computed_under(day, tdh_core::RULE_VERSION)
}

/// [`computed`] under TDH rule version `version`: tdh-v1.4, or the identity
/// switch's tdh-v1.5 (P26 §6.0), which only the header's rule id tells
/// apart here.
fn computed_under(day: u32, version: &str) -> (CycleHeader, CycleOutput, Registry, Vec<DelegationEvent>, u64) {
    let path = format!("{}/../../vectors/tdh/23-identity-sums.json", env!("CARGO_MANIFEST_DIR"));
    let (reg, mut input): (Registry, CycleInput) =
        tdh_core::vectors::load_cycle(std::path::Path::new(&path)).expect("format").expect("cycle");
    for e in &mut input.delegation_events {
        e.timestamp.get_or_insert(0);
    }
    // One day's blocks a day; a day before the genesis day too.
    let shift = u64::from(day + 1 - GENESIS) * 7_200;
    input.cutoff_block += shift;
    input.cutoff_timestamp += shift * 12;
    let prev_cutoff = input.cutoff_block - 7_200;
    input.delegation_events.push(DelegationEvent {
        position: (prev_cutoff + 1, 0, 0),
        kind: EventKind::Register,
        w1: Address(w(day)),
        w2: Address(w(day + 1)),
        collection: ALL_COLLECTIONS,
        use_case: reg.consolidation_use_case,
        timestamp: Some(input.cutoff_timestamp - 60),
    });
    let out = compute(&input, &reg).expect("tdh-core");
    let export = build_export(&out, &reg, Sinks::Kept).expect("export");
    let rule = rule_id(version, &reg.registry_hash());
    let header = CycleHeader::new(day, rule, (input.cutoff_block, [3; 32], input.cutoff_timestamp), &export).unwrap();
    (header, out, reg, input.delegation_events, prev_cutoff)
}

fn hand_over(days: &OwnDays, day: u32) -> Result<std::sync::Arc<chain_node::engine::daily::OwnDay>, BridgeError> {
    let (header, output, registry, events, prev_cutoff) = computed(day);
    days.computed(&ComputedInput {
        header: &header,
        output: &output,
        registry: &registry,
        sinks: Sinks::Kept,
        events: &events,
        prev_cutoff,
    })
}

/// The genesis day's change list is empty; the next day's comes from the
/// genesis day's own wallet list; both survive a restart.
#[test]
fn days_are_written_whole_and_read_back_after_a_restart() {
    let d = dir("restart");
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    let first = hand_over(&days, GENESIS).unwrap();
    assert!(first.lists.changes.is_empty());
    assert_eq!(first.lists.actors.len(), 1, "the day's own event");
    let second = hand_over(&days, GENESIS + 1).unwrap();
    let acted: Vec<[u8; 20]> = second.lists.actors.iter().map(|a| a.wallet).collect();
    assert_eq!(second.lists.changes, tdh::changes(&first.lists.leaves, &second.lists.leaves, &acted));
    drop(days);
    let again = OwnDays::open(d, GENESIS).unwrap();
    assert_eq!(again.day(GENESIS).as_deref(), Some(&*first));
    assert_eq!(again.day(GENESIS + 1).as_deref(), Some(&*second));
    assert_eq!(again.day(GENESIS + 2), None);
}

/// A day before the genesis day is never applied; a day whose day before
/// this node doesn't hold can't make its change list.
#[test]
fn before_genesis_and_a_missing_day_before() {
    let days = OwnDays::open(dir("missing"), GENESIS).unwrap();
    assert!(matches!(hand_over(&days, GENESIS - 1), Err(BridgeError::BeforeGenesis)));
    assert!(matches!(hand_over(&days, GENESIS + 1), Err(BridgeError::NoPrevDay(d)) if d == GENESIS));
    assert_eq!(days.day(GENESIS + 1), None);
}

/// A damaged file is never given out, and is reported: a flipped byte
/// fails the hash; a file whose hash holds but whose lists don't give the
/// item's roots fails too.
#[test]
fn a_damaged_file_gives_no_day() {
    let d = dir("damaged");
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    let own = hand_over(&days, GENESIS).unwrap();
    drop(days);
    let path = d.join(format!("{GENESIS}.bin"));
    let good = std::fs::read(&path).unwrap();
    assert_eq!(decode(&good).as_ref(), Some(&*own));
    let mut flipped = good.clone();
    flipped[100] ^= 1;
    std::fs::write(&path, &flipped).unwrap();
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    assert_eq!(days.day(GENESIS), None);
    assert_eq!(days.damaged(), vec![GENESIS]);
    // Lists unlike the item's roots, with a hash that holds.
    let mut other = (*own).clone();
    other.lists.actors.clear();
    let bytes = encode(&other);
    assert_eq!(decode(&bytes), None);
    // A handed-over day replaces the damaged file.
    let again = hand_over(&days, GENESIS).unwrap();
    assert_eq!(*again, *own);
    assert!(days.damaged().is_empty(), "the new file ends the report");
    assert_eq!(OwnDays::open(d, GENESIS).unwrap().day(GENESIS).as_deref(), Some(&*own));
}

/// A crash mid-write leaves a temporary file and the old day; open removes
/// the temporary file, and the day still reads.
#[test]
fn a_crash_mid_write_leaves_the_old_day() {
    let d = dir("crash");
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    let own = hand_over(&days, GENESIS).unwrap();
    drop(days);
    let tmp = d.join(format!("{GENESIS}.bin.tmp-1-1"));
    std::fs::write(&tmp, b"part of a day").unwrap();
    let days = OwnDays::open(d, GENESIS).unwrap();
    assert!(!tmp.exists());
    assert_eq!(days.day(GENESIS).as_deref(), Some(&*own));
}

/// Day N's change list when this node didn't compute day N - 1: day N - 1's
/// wallet list comes from the engine's applied lists (here a block's, as
/// another node computed it), and the day is the same as a node's that
/// computed both.
#[test]
fn a_day_whose_day_before_came_from_a_block() {
    let both = OwnDays::open(dir("prev-both"), GENESIS).unwrap();
    let first = hand_over(&both, GENESIS).unwrap();
    let second = hand_over(&both, GENESIS + 1).unwrap();
    let only = OwnDays::open(dir("prev-engine"), GENESIS).unwrap();
    assert!(matches!(hand_over(&only, GENESIS + 1), Err(BridgeError::NoPrevDay(d)) if d == GENESIS));
    let applied = std::sync::Arc::new(first.lists.leaves.clone());
    only.set_prev_lists(move |d| (d == GENESIS).then(|| applied.clone()));
    let got = hand_over(&only, GENESIS + 1).unwrap();
    assert_eq!(*got, *second, "the same day as a node's that computed both days");
}

/// The missing day: without the applied day, the latest due day when this
/// node doesn't hold it, from the genesis day on; with it, the lowest day
/// above it that isn't held.
#[test]
fn the_missing_day() {
    const DAY_MS: u64 = 86_400_000;
    let after = 2 * 3_600_000 + 1_800_000;
    let days = OwnDays::open(dir("missing-day"), GENESIS).unwrap();
    let start = u64::from(GENESIS) * DAY_MS;
    assert_eq!(days.missing_day(start + after - 1, after), None, "the genesis day isn't due yet");
    assert_eq!(days.missing_day(start + after, after), Some(GENESIS));
    assert_eq!(days.missing_day(start - DAY_MS + after, after), None, "before the genesis day");
    hand_over(&days, GENESIS).unwrap();
    assert_eq!(days.missing_day(start + after, after), None);
    assert_eq!(days.missing_day(start + DAY_MS + after, after), Some(GENESIS + 1));
    // With the applied day known: the lowest day above it that isn't held,
    // the one the chain's next TDH block waits on, not only the latest.
    hand_over(&days, GENESIS + 1).unwrap();
    hand_over(&days, GENESIS + 2).unwrap();
    let later = dir("missing-day-applied");
    let gap = OwnDays::open(later.clone(), GENESIS).unwrap();
    for day in [GENESIS, GENESIS + 2] {
        gap.put((*days.day(day).unwrap()).clone()).unwrap();
    }
    gap.set_applied(|| Some(GENESIS));
    assert_eq!(gap.missing_day(start + 2 * DAY_MS + after, after), Some(GENESIS + 1));
    gap.set_applied(|| None);
    assert_eq!(gap.missing_day(start + 2 * DAY_MS + after, after), Some(GENESIS + 1), "from the genesis day");
}

/// The missing day starts above the applied day, never at it (a day the
/// chain applied from a block or fetched lists needs no file here), and it
/// is the lowest such day, not the highest: the chain's next TDH block waits
/// on it.
#[test]
fn the_missing_day_is_the_lowest_above_the_applied_one() {
    const DAY_MS: u64 = 86_400_000;
    let after = 2 * 3_600_000 + 1_800_000;
    let days = OwnDays::open(dir("missing-lowest"), GENESIS).unwrap();
    let now = u64::from(GENESIS + 3) * DAY_MS + after;
    days.set_applied(|| Some(GENESIS));
    // Nothing held: the applied day itself isn't reported, its next one is.
    assert_eq!(days.missing_day(now, after), Some(GENESIS + 1));
    // Days 1 to 3 above it missing: the lowest of them.
    let held = OwnDays::open(dir("missing-lowest-held"), GENESIS).unwrap();
    for day in GENESIS..=GENESIS + 3 {
        hand_over(&held, day).unwrap();
    }
    let gaps = OwnDays::open(dir("missing-lowest-gaps"), GENESIS).unwrap();
    gaps.put((*held.day(GENESIS + 3).unwrap()).clone()).unwrap();
    gaps.set_applied(|| Some(GENESIS));
    assert_eq!(gaps.missing_day(now, after), Some(GENESIS + 1), "the lowest, not the highest");
    gaps.put((*held.day(GENESIS + 1).unwrap()).clone()).unwrap();
    assert_eq!(gaps.missing_day(now, after), Some(GENESIS + 2));
    gaps.put((*held.day(GENESIS + 2).unwrap()).clone()).unwrap();
    assert_eq!(gaps.missing_day(now, after), None, "every day above the applied one held");
}

/// The applied - 1 margin: the applied day and the day before it stay, so
/// a reorg across the block that applied it, which takes the head back to
/// applied - 1, finds applied - 1's list for the applied day's change list
/// again. Days below both bounds go.
#[test]
fn the_day_before_the_applied_one_stays() {
    let d = dir("margin");
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    let last = GENESIS + KEEP_DAYS + 6;
    for day in GENESIS..=last {
        hand_over(&days, day).unwrap();
    }
    let applied = GENESIS + 4;
    days.set_applied(move || Some(applied));
    hand_over(&days, last + 1).unwrap();
    assert!(d.join(format!("{applied}.bin")).exists());
    assert!(d.join(format!("{}.bin", applied - 1)).exists(), "the day before the applied one stays");
    assert!(!d.join(format!("{}.bin", applied - 2)).exists(), "below both bounds: removed");
}

/// With the chain applying each day as it comes, days more than KEEP_DAYS
/// below the newest are removed; until the applied day is known, none is.
#[test]
fn old_days_are_removed() {
    let d = dir("prune");
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    for day in GENESIS..=GENESIS + KEEP_DAYS + 2 {
        hand_over(&days, day).unwrap();
    }
    let newest = GENESIS + KEEP_DAYS + 2;
    for day in GENESIS..=newest {
        assert!(d.join(format!("{day}.bin")).exists(), "{day} kept: the applied day isn't known");
    }
    days.set_applied(move || Some(newest));
    hand_over(&days, newest + 1).unwrap();
    for day in GENESIS..newest + 1 - KEEP_DAYS {
        assert!(!d.join(format!("{day}.bin")).exists(), "{day} removed");
    }
    for day in newest + 1 - KEEP_DAYS..=newest + 1 {
        assert!(d.join(format!("{day}.bin")).exists(), "{day} kept");
    }
}

/// A halt of 10 days and more: the chain's applied day stays put while the
/// daily path computes on, and every day above it is kept, so the chain
/// catches up from this node's own days, after a restart too. Once it has,
/// the days below it go.
#[test]
fn a_long_halt_keeps_every_day_the_chain_has_still_to_apply() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let d = dir("halt");
    let applied = std::sync::Arc::new(AtomicU32::new(GENESIS));
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    let a = applied.clone();
    days.set_applied(move || Some(a.load(Ordering::SeqCst)));
    let last = GENESIS + KEEP_DAYS + 4;
    for day in GENESIS..=last {
        hand_over(&days, day).unwrap();
    }
    for day in GENESIS..=last {
        assert!(d.join(format!("{day}.bin")).exists(), "{day} kept through the halt");
    }
    // The chain catches up, a restart between: each day is read back.
    drop(days);
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    let a = applied.clone();
    days.set_applied(move || Some(a.load(Ordering::SeqCst)));
    for day in GENESIS + 1..=last {
        assert!(days.day(day).is_some(), "{day} there to apply");
        applied.store(day, Ordering::SeqCst);
    }
    hand_over(&days, last + 1).unwrap();
    let floor = last + 1 - KEEP_DAYS;
    assert!(!d.join(format!("{}.bin", floor - 1)).exists(), "below both bounds: removed");
    assert!(d.join(format!("{floor}.bin")).exists());
    assert!(d.join(format!("{last}.bin")).exists(), "the applied day stays, for the next change list");
}

/// `days`' own `derive_pending` of day `day`'s computed input.
fn try_pend(days: &OwnDays, day: u32) -> Result<Option<chain_node::engine::daily::OwnDay>, BridgeError> {
    let (header, output, registry, events, prev_cutoff) = computed(day);
    days.derive_pending(&ComputedInput {
        header: &header,
        output: &output,
        registry: &registry,
        sinks: Sinks::Kept,
        events: &events,
        prev_cutoff,
    })
}

fn pend(days: &OwnDays, day: u32) -> Option<chain_node::engine::daily::OwnDay> {
    try_pend(days, day).unwrap()
}

/// A day whose day before this node doesn't hold yet, as a new validator
/// computes its first days, is kept pending: on disk, given out to no one.
/// Once the day before is at hand (here the engine's applied lists of it),
/// finish_pending makes its change list and writes it: the same day as a
/// node's that computed both, and the engine is woken for it. Before, the
/// day was let go for good.
#[test]
fn a_day_without_its_day_before_is_kept_pending_then_finished() {
    let both = OwnDays::open(dir("pending-both"), GENESIS).unwrap();
    let first = hand_over(&both, GENESIS).unwrap();
    let second = hand_over(&both, GENESIS + 1).unwrap();
    let d = dir("pending-only");
    let only = OwnDays::open(d.clone(), GENESIS).unwrap();
    let woken = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let w = woken.clone();
    only.set_on_written(move |day| w.lock().unwrap().push(day));
    assert!(matches!(hand_over(&only, GENESIS + 1), Err(BridgeError::NoPrevDay(d)) if d == GENESIS));
    let kept = pend(&only, GENESIS + 1).expect("not held");
    assert!(kept.lists.changes.is_empty(), "its change list to come");
    only.put_pending(&kept).unwrap();
    assert_eq!(only.pending(), vec![GENESIS + 1]);
    assert_eq!(only.day(GENESIS + 1), None, "a pending day is given out to no one");
    assert_eq!(only.finish_pending(), Default::default(), "the day before isn't here yet");
    assert_eq!(only.pending(), vec![GENESIS + 1]);
    let applied = std::sync::Arc::new(first.lists.leaves.clone());
    only.set_prev_lists(move |d| (d == GENESIS).then(|| applied.clone()));
    let done = only.finish_pending();
    assert_eq!(done.written, vec![GENESIS + 1]);
    assert_eq!(only.day(GENESIS + 1).as_deref(), Some(&*second), "the day a node that computed both has");
    assert!(only.pending().is_empty());
    assert!(!d.join(format!("{}.pending", GENESIS + 1)).exists(), "its pending file goes");
    assert_eq!(*woken.lock().unwrap(), vec![GENESIS + 1], "the engine is woken for it");
    assert!(pend(&only, GENESIS + 1).is_none(), "held now: nothing to keep pending");
}

/// Pending days finish in order, each from the one before once it is
/// written: this node's own genesis day lets two pending days follow. They
/// survive a restart while pending. The genesis day itself is never kept
/// pending.
#[test]
fn pending_days_finish_in_order_and_survive_a_restart() {
    let both = OwnDays::open(dir("chain-both"), GENESIS).unwrap();
    let want: Vec<_> = (0..3).map(|i| hand_over(&both, GENESIS + i).unwrap()).collect();
    let d = dir("chain-only");
    let only = OwnDays::open(d.clone(), GENESIS).unwrap();
    for day in [GENESIS + 2, GENESIS + 1] {
        let kept = pend(&only, day).unwrap();
        only.put_pending(&kept).unwrap();
    }
    assert!(matches!(try_pend(&only, GENESIS), Err(BridgeError::BeforeGenesis)), "the genesis day needs none");
    drop(only);
    let only = OwnDays::open(d, GENESIS).unwrap();
    assert_eq!(only.pending(), vec![GENESIS + 1, GENESIS + 2], "kept across a restart");
    assert_eq!(only.finish_pending(), Default::default());
    hand_over(&only, GENESIS).unwrap();
    assert_eq!(only.finish_pending().written, vec![GENESIS + 1, GENESIS + 2]);
    for (i, w) in want.iter().enumerate() {
        assert_eq!(only.day(GENESIS + i as u32).as_deref(), Some(&**w));
    }
}

/// A pending day the chain has applied past never finishes: it goes with
/// the files below the floor.
#[test]
fn a_pending_day_below_the_floor_goes() {
    let d = dir("pending-floor");
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    let kept = pend(&days, GENESIS + 1).unwrap();
    days.put_pending(&kept).unwrap();
    days.set_applied(|| Some(GENESIS + 20));
    let day = |n: u32| chain_node::engine::daily::OwnDay {
        item: chain_exec::daily::TdhDailyApply { cycle_day: n, ..Default::default() },
        lists: tdh::Lists::default(),
    };
    days.put(day(GENESIS + 30)).unwrap();
    assert!(days.pending().is_empty());
    assert!(!d.join(format!("{}.pending", GENESIS + 1)).exists());
}

/// A pending day that can't finish (nobody holds its day before) holds up
/// no later one: a pending day whose day before the chain has applied
/// finishes past it. A pending day below the day before the chain's
/// applied one goes, as day files do: the chain needs it no more.
#[test]
fn a_stuck_pending_day_holds_up_no_later_one() {
    let both = OwnDays::open(dir("stuck-both"), GENESIS).unwrap();
    let want: Vec<_> = (0..4).map(|i| hand_over(&both, GENESIS + i).unwrap()).collect();
    let only = OwnDays::open(dir("stuck-only"), GENESIS).unwrap();
    for day in [GENESIS + 1, GENESIS + 3] {
        let kept = pend(&only, day).unwrap();
        only.put_pending(&kept).unwrap();
    }
    // The chain gives day GENESIS + 2's lists, none of GENESIS's.
    let applied = std::sync::Arc::new(want[2].lists.leaves.clone());
    only.set_prev_lists(move |d| (d == GENESIS + 2).then(|| applied.clone()));
    let done = only.finish_pending();
    assert_eq!(done.written, vec![GENESIS + 3], "past the stuck one");
    assert_eq!(only.day(GENESIS + 3).as_deref(), Some(&*want[3]));
    assert_eq!(only.pending(), vec![GENESIS + 1]);
    only.set_applied(|| Some(GENESIS + 2));
    assert!(only.finish_pending().dropped.is_empty(), "the day before the applied one stays, as files do");
    only.set_applied(|| Some(GENESIS + 3));
    let done = only.finish_pending();
    assert_eq!(done.dropped.len(), 1);
    assert_eq!(done.dropped[0].0, GENESIS + 1);
    assert!(only.pending().is_empty(), "the chain applied past it");
}

/// A halted engine holds finish_pending up no longer than its read budget:
/// past FINISH_READS_MS no more of the engine's reads are made, however
/// many pending days wait on them.
#[test]
fn a_halted_engine_holds_finishing_up_for_its_budget_at_most() {
    use chain_node::engine::daily::days::FINISH_READS_MS;
    let d = dir("pending-halted");
    let only = OwnDays::open(d, GENESIS).unwrap();
    for day in [GENESIS + 1, GENESIS + 3, GENESIS + 5] {
        let kept = pend(&only, day).unwrap();
        only.put_pending(&kept).unwrap();
    }
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let a = asked.clone();
    only.set_prev_lists(move |_| {
        a.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(FINISH_READS_MS + 100));
        None
    });
    let t = std::time::Instant::now();
    assert!(only.finish_pending().written.is_empty());
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1, "one read, then none past the budget");
    assert!(t.elapsed() < std::time::Duration::from_millis(2 * FINISH_READS_MS));
}

fn work_out_again(
    days: &OwnDays,
    day: u32,
) -> Result<Option<std::sync::Arc<chain_node::engine::daily::OwnDay>>, BridgeError> {
    let (header, output, registry, events, prev_cutoff) = computed(day);
    days.computed_again(&ComputedInput {
        header: &header,
        output: &output,
        registry: &registry,
        sinks: Sinks::Kept,
        events: &events,
        prev_cutoff,
    })
}

/// A day worked out again (the backfill): its file byte for byte the one
/// the daily path's hand-over writes, marked apart by `again/<day>.again` (so a
/// release that reads only `<day>.bin` reads it as any other day), the mark
/// kept across a restart and removed with the file. A day held already is
/// kept as it is, unmarked.
#[test]
fn a_day_worked_out_again_is_the_hand_overs_file_marked_apart() {
    let (a, b) = (dir("again-a"), dir("again-b"));
    let handed = OwnDays::open(a.clone(), GENESIS).unwrap();
    let again = OwnDays::open(b.clone(), GENESIS).unwrap();
    for day in [GENESIS, GENESIS + 1] {
        hand_over(&handed, day).unwrap();
        work_out_again(&again, day).unwrap();
        let (x, y) = (
            std::fs::read(a.join(format!("{day}.bin"))).unwrap(),
            std::fs::read(b.join(format!("{day}.bin"))).unwrap(),
        );
        assert_eq!(x, y, "{day}: byte for byte the hand-over's");
        assert!(mark(&b, day) && !mark(&a, day));
        assert!(again.again(day) && !handed.again(day));
    }
    drop(again);
    let reopened = OwnDays::open(b.clone(), GENESIS).unwrap();
    assert!(reopened.again(GENESIS) && reopened.again(GENESIS + 1), "the mark survives a restart");
    assert!(
        decode(&std::fs::read(b.join(format!("{GENESIS}.bin"))).unwrap()).is_some(),
        "the format every release reads"
    );
    // Held already: kept as it is, unmarked.
    assert!(work_out_again(&handed, GENESIS).unwrap().is_none(), "nothing written");
    assert!(!handed.again(GENESIS));
    // Removed with its file below the floor.
    for day in GENESIS + 2..=GENESIS + KEEP_DAYS + 3 {
        work_out_again(&reopened, day).unwrap();
    }
    let newest = GENESIS + KEEP_DAYS + 3;
    reopened.set_applied(move || Some(newest));
    work_out_again(&reopened, newest + 1).unwrap();
    assert!(!mark(&b, GENESIS) && !reopened.again(GENESIS), "gone with its file");
}

/// Whether day `day` is marked as worked out again under `d`.
fn mark(d: &std::path::Path, day: u32) -> bool {
    d.join("again").join(format!("{day}.again")).exists()
}

/// What a release before rc.21 reads of the days' folder: its files, by
/// name and bytes, never a folder inside it.
fn older_release_view(d: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(d)
        .unwrap()
        .flatten()
        .filter(|e| e.file_type().unwrap().is_file())
        .map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap()))
        .collect();
    v.sort();
    v
}

/// Before the switch slot, a day worked out again goes to `again/`, where
/// no release before rc.21 looks: what such a release reads of the folder
/// is unchanged, so going back to one is safe. This node reads the day,
/// holds it and doesn't want it again, across a restart too. At the switch
/// slot it moves into place byte for byte, later days are written in place,
/// and the marks stay.
#[test]
fn before_the_switch_a_day_worked_out_again_is_kept_apart() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let d = dir("switch");
    let reached = Arc::new(AtomicBool::new(false));
    let open = || {
        let days = OwnDays::open(d.clone(), GENESIS).unwrap();
        let r = reached.clone();
        days.set_switch(move || r.load(Ordering::SeqCst));
        days
    };
    let days = open();
    hand_over(&days, GENESIS).unwrap();
    let before = older_release_view(&d);
    let own = work_out_again(&days, GENESIS + 1).unwrap().expect("written");
    let apart = d.join("again").join(format!("{}.bin", GENESIS + 1));
    assert!(apart.exists() && !d.join(format!("{}.bin", GENESIS + 1)).exists());
    assert_eq!(older_release_view(&d), before, "what an older release reads is unchanged");
    assert_eq!(days.day(GENESIS + 1).map(|x| x.item), Some(own.item), "this node reads it");
    assert!(days.wanted(GENESIS + 1, 8).is_empty(), "and holds it");

    drop(days);
    let days = open();
    assert_eq!(days.day(GENESIS + 1).map(|x| x.item), Some(own.item), "after a restart too");
    assert!(days.again(GENESIS + 1) && days.wanted(GENESIS + 1, 8).is_empty());
    assert_eq!(older_release_view(&d), before);

    let bytes = std::fs::read(&apart).unwrap();
    reached.store(true, Ordering::SeqCst);
    assert_eq!(days.wanted(GENESIS + 2, 8), vec![GENESIS + 2]);
    assert_eq!(std::fs::read(d.join(format!("{}.bin", GENESIS + 1))).unwrap(), bytes, "in place, byte for byte");
    assert!(!apart.exists());
    work_out_again(&days, GENESIS + 2).unwrap().expect("written");
    assert!(d.join(format!("{}.bin", GENESIS + 2)).exists(), "in place from the switch on");
    drop(days);
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    assert!(days.again(GENESIS + 1) && days.again(GENESIS + 2) && !days.again(GENESIS));
    assert_eq!(days.day(GENESIS + 1).map(|x| x.item), Some(own.item));
}

fn verify_again(days: &OwnDays, day: u32) -> Result<Option<bool>, BridgeError> {
    let (header, output, registry, events, prev_cutoff) = computed(day);
    days.verified_again(&ComputedInput {
        header: &header,
        output: &output,
        registry: &registry,
        sinks: Sinks::Kept,
        events: &events,
        prev_cutoff,
    })
}

/// This node's own days, as it handed them over when they came, are each
/// checked once against the same day worked out again. The same: marked,
/// never asked again. Unlike (an older release's day, here with another
/// header): replaced and marked as worked out again; until the switch the
/// new day lives apart and is read first, the older file left as an older
/// release reads it, across a restart too; at the switch it moves over.
#[test]
fn an_own_day_is_checked_once_and_replaced_when_unlike_the_day_worked_out_again() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    let d = dir("verify");
    let reached = Arc::new(AtomicBool::new(false));
    let open = || {
        let days = OwnDays::open(d.clone(), GENESIS).unwrap();
        let r = reached.clone();
        days.set_switch(move || r.load(Ordering::SeqCst));
        days
    };
    // An older release's folder: two days handed over, no again/.
    {
        let older = OwnDays::open(d.clone(), GENESIS).unwrap();
        hand_over(&older, GENESIS).unwrap();
        hand_over(&older, GENESIS + 1).unwrap();
    }
    std::fs::remove_dir_all(d.join("again")).unwrap();
    let days = open();
    assert!(!days.proposable(GENESIS) && !days.proposable(GENESIS + 1), "an older release's days, unchecked");
    hand_over(&days, GENESIS + 2).unwrap();
    assert_eq!(days.to_verify(GENESIS + 2, 8), vec![GENESIS, GENESIS + 1], "this release's own day needs no check");
    assert_eq!(verify_again(&days, GENESIS).unwrap(), Some(false), "the same");
    assert_eq!(days.to_verify(GENESIS + 1, 8), vec![GENESIS + 1], "never asked again");
    assert!(!days.again(GENESIS) && days.proposable(GENESIS), "checked: carried again");

    let mut wrong = (*days.day(GENESIS + 1).unwrap()).clone();
    wrong.item.total_tdh += 1;
    days.put(wrong.clone()).unwrap();
    let before = older_release_view(&d);
    assert_eq!(verify_again(&days, GENESIS + 1).unwrap(), Some(true), "replaced");
    assert_eq!(older_release_view(&d), before, "the older file stays until the switch");
    let right = days.day(GENESIS + 1).unwrap();
    assert!(right.item != wrong.item && days.again(GENESIS + 1));
    assert!(days.to_verify(GENESIS + 1, 8).is_empty());
    assert_eq!(verify_again(&days, GENESIS + 3).unwrap(), None, "a day not held");

    drop(days);
    let days = open();
    assert_eq!(days.day(GENESIS + 1).map(|x| x.item), Some(right.item), "read apart first after a restart");
    reached.store(true, Ordering::SeqCst);
    days.wanted(GENESIS + 1, 8);
    let placed = decode(&std::fs::read(d.join(format!("{}.bin", GENESIS + 1))).unwrap()).unwrap();
    assert_eq!(placed.item, right.item, "moved over the older file at the switch");
    drop(days);
    assert_eq!(open().day(GENESIS + 1).map(|x| x.item), Some(right.item));
}

/// The first open by rc.21 moves the pending days an older release left
/// (derived with no check that the day had its B_(N-1)) into the folder
/// apart, deleting nothing, and the backfill wants them. Later opens keep
/// the pending days this release writes.
#[test]
fn the_first_open_moves_an_older_releases_pending_days_aside() {
    let scratch = OwnDays::open(dir("old-pending-src"), GENESIS).unwrap();
    let p = pend(&scratch, GENESIS + 2).expect("derived without its change list");
    let d = dir("old-pending");
    std::fs::create_dir_all(&d).unwrap();
    let name = format!("{}.pending", GENESIS + 2);
    std::fs::write(d.join(&name), encode(&p)).unwrap();
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    assert!(days.pending().is_empty() && !d.join(&name).exists());
    let aside = d.join("again").join("pending-before-rc21").join(&name);
    assert_eq!(std::fs::read(aside).unwrap(), encode(&p), "moved, not deleted");
    assert_eq!(days.wanted(GENESIS + 2, 8), vec![GENESIS, GENESIS + 1, GENESIS + 2]);
    days.put_pending(&p).unwrap();
    drop(days);
    let days = OwnDays::open(d, GENESIS).unwrap();
    assert_eq!(days.pending(), vec![GENESIS + 2], "this release's own pending days stay");
}

/// The days the backfill works out again: above the chain's applied one
/// (the genesis day while none is), through the newest asked, held neither
/// whole nor pending, in order, at most as many as asked.
#[test]
fn the_wanted_days_are_those_neither_held_nor_pending() {
    let d = dir("wanted");
    let days = OwnDays::open(d, GENESIS).unwrap();
    assert_eq!(days.wanted(GENESIS + 3, 10), vec![GENESIS, GENESIS + 1, GENESIS + 2, GENESIS + 3]);
    hand_over(&days, GENESIS).unwrap();
    let p = pend(&days, GENESIS + 2).expect("derived without its change list");
    days.put_pending(&p).unwrap();
    assert_eq!(days.wanted(GENESIS + 3, 10), vec![GENESIS + 1, GENESIS + 3]);
    assert_eq!(days.wanted(GENESIS + 3, 1), vec![GENESIS + 1]);
    days.set_applied(move || Some(GENESIS + 2));
    assert_eq!(days.wanted(GENESIS + 3, 10), vec![GENESIS + 3], "the applied day and below never");
}

/// This node's own blocks carry a day worked out again until the blocks of
/// two other validators' keys have differed from it with none matching, and
/// again once another's matches; any other day always. This computer's own
/// keys count neither way, one key twice counts once, and all of it is kept
/// across a restart.
#[test]
fn a_day_worked_out_again_goes_in_no_own_block_after_two_keys_differ_until_a_match() {
    let d = dir("proposable");
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    days.set_own(|k| *k == [0x01; 32]);
    hand_over(&days, GENESIS).unwrap();
    work_out_again(&days, GENESIS + 1).unwrap();
    work_out_again(&days, GENESIS + 2).unwrap();
    assert!(days.proposable(GENESIS) && days.proposable(GENESIS + 1), "nothing compared yet");
    days.compared(GENESIS, false, &[0xA1; 32]);
    days.compared(GENESIS, false, &[0xA2; 32]);
    assert!(days.proposable(GENESIS), "the daily path's own day is this node's");
    days.compared(GENESIS + 1, false, &[0xA1; 32]);
    days.compared(GENESIS + 1, false, &[0xA1; 32]);
    days.compared(GENESIS + 1, false, &[0x01; 32]);
    assert!(days.proposable(GENESIS + 1), "one other key, twice, and an own one");
    days.compared(GENESIS + 1, false, &[0xA2; 32]);
    assert!(!days.proposable(GENESIS + 1), "two other keys differed, none matched");
    days.compared(GENESIS + 2, false, &[0xA1; 32]);
    days.compared(GENESIS + 2, false, &[0xA2; 32]);
    days.compared(GENESIS + 2, true, &[0x01; 32]);
    assert!(!days.proposable(GENESIS + 2), "an own key's match proves nothing");

    // A restart keeps it, and a later match from another key lifts it.
    drop(days);
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    assert!(!days.proposable(GENESIS + 1) && !days.proposable(GENESIS + 2), "kept across a restart");
    days.compared(GENESIS + 1, true, &[0xA3; 32]);
    assert!(days.proposable(GENESIS + 1), "a later match lifts it");
    drop(days);
    let days = OwnDays::open(d, GENESIS).unwrap();
    assert!(days.proposable(GENESIS + 1) && !days.proposable(GENESIS + 2), "the match kept too");
}

/// API mode's token rows (`OwnDays::keep_tokens`): none on a validator;
/// with it on, each day derived after keeps its export's token leaves,
/// read back only under the day's tokenRoot and tokenCount.
#[test]
fn token_rows_are_kept_only_in_api_mode_and_read_under_the_days_root() {
    use chain_node::engine::daily::days::{token_root, TOKENS_DIR};
    let d = dir("tokens");
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    let first = hand_over(&days, GENESIS).unwrap();
    assert!(!d.join(TOKENS_DIR).exists(), "a validator keeps no token rows");
    assert_eq!(days.tokens(GENESIS, &first.item.token_root, first.item.token_count), None);
    days.keep_tokens();
    let second = hand_over(&days, GENESIS + 1).unwrap();
    let rows = days.tokens(GENESIS + 1, &second.item.token_root, second.item.token_count).expect("token rows");
    assert!(!rows.is_empty());
    assert_eq!(rows.len() as u32, second.item.token_count);
    assert_eq!(token_root(&rows), second.item.token_root);
    let key = |r: &chain_node::engine::daily::days::TokenRow| (r.cid, r.contract, r.token_id);
    assert!(rows.windows(2).all(|p| key(&p[0]) < key(&p[1])), "in the token list's order");
    assert_eq!(days.tokens(GENESIS + 1, &[9; 32], second.item.token_count), None, "under another root, none");
    drop(days);
    let again = OwnDays::open(d, GENESIS).unwrap();
    assert_eq!(
        again.tokens(GENESIS + 1, &second.item.token_root, second.item.token_count),
        Some(rows),
        "after a restart"
    );
}

// ---- 0.28.0: days computed under another rule than the identity switch's

/// The rule id of TDH rule version `version` under the vector's registry.
fn rule_of(version: &str) -> [u8; 32] {
    rule_id(version, &computed(GENESIS).2.registry_hash())
}

/// Day `day` computed under rule version `version`, given to `f` as the
/// daily path hands it over.
fn with_input<T>(day: u32, version: &str, f: impl FnOnce(&ComputedInput<'_>) -> T) -> T {
    let (header, output, registry, events, prev_cutoff) = computed_under(day, version);
    f(&ComputedInput {
        header: &header,
        output: &output,
        registry: &registry,
        sinks: Sinks::Kept,
        events: &events,
        prev_cutoff,
    })
}

const V15: &str = tdh_core::consolidation::RULE_VERSION_1_5;

/// A file set aside under `name` in `d`'s [`OLD_RULE`] folder.
fn kept(d: &std::path::Path, name: &str) -> PathBuf {
    d.join(OLD_RULE).join(name)
}

/// A node that ran a release with no identity switch through day C computed
/// C and C + 1 under tdh-v1.4. Started under the switch (tdh-v1.5 from C),
/// both are set aside, kept byte for byte in `old-rule/`, and never
/// given out; the days before C stand. The backfill then wants them; the
/// daily path's new computation of C, handed over, and the backfill's of
/// C + 1 are served. A second start sets nothing more aside.
#[test]
fn a_day_under_the_old_rule_from_the_switch_on_is_set_aside_and_worked_out_again() {
    let d = dir("old-rule");
    let c = GENESIS + 2;
    let (v14, v15) = (rule_of(tdh_core::RULE_VERSION), rule_of(V15));
    assert_ne!(v14, v15);
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    let first = hand_over(&days, GENESIS).unwrap();
    let before = hand_over(&days, c - 1).unwrap();
    let old_c = hand_over(&days, c).unwrap();
    hand_over(&days, c + 1).unwrap();
    assert_eq!(old_c.item.tdh_rule_id, v14);
    let old_bytes = std::fs::read(d.join(format!("{c}.bin"))).unwrap();
    drop(days);

    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    assert_eq!(days.set_rule_from(c, v15), vec![c, c + 1]);
    assert_eq!(days.day(c), None, "never given out");
    assert_eq!(days.day(c + 1), None);
    assert!(!d.join(format!("{c}.bin")).exists());
    assert_eq!(std::fs::read(kept(&d, &format!("{c}.own"))).unwrap(), old_bytes, "kept as it was");
    assert_eq!(days.day(GENESIS).as_deref(), Some(&*first), "a day before C stands");
    assert_eq!(days.day(c - 1).as_deref(), Some(&*before));
    assert_eq!(days.wanted(c + 1, 8), vec![c, c + 1], "the backfill wants them again");
    assert!(days.set_aside_for_rule(c) && days.set_aside_for_rule(c + 1), "the attester signs no second root");
    assert!(!days.set_aside_for_rule(c - 1));

    // The daily path computes C again under the switch and hands it over;
    // the backfill works C + 1 out again.
    let new_c = with_input(c, V15, |i| days.computed(i)).unwrap();
    assert_eq!(new_c.item.tdh_rule_id, v15);
    assert_ne!(new_c.item, old_c.item);
    assert_eq!(days.day(c).as_deref(), Some(&*new_c));
    let new_c1 = with_input(c + 1, V15, |i| days.computed_again(i)).unwrap().expect("written");
    assert_eq!(days.day(c + 1).as_deref(), Some(&*new_c1));
    assert!(days.wanted(c + 1, 8).is_empty());
    drop(days);

    // A second start: nothing more; the old copies stay, and the days are
    // still the ones set aside.
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    assert!(days.set_rule_from(c, v15).is_empty());
    assert!(days.set_aside_for_rule(c) && !days.set_aside_for_rule(c - 1));
    assert_eq!(days.day(c).as_deref(), Some(&*new_c));
    assert_eq!(days.day(c + 1).as_deref(), Some(&*new_c1));
    assert_eq!(std::fs::read(kept(&d, &format!("{c}.own"))).unwrap(), old_bytes);
    assert!(kept(&d, &format!("{}.own", c + 1)).exists());
}

/// A day from C on already under the switch's rule stands, as does a day
/// before C under tdh-v1.4; a node whose schedule has no switch sets
/// nothing aside and serves its days as before.
#[test]
fn a_day_under_the_rule_in_force_and_a_node_with_no_switch_are_untouched() {
    let d = dir("rule-in-force");
    let c = GENESIS + 1;
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    let first = hand_over(&days, GENESIS).unwrap();
    let right = with_input(c, V15, |i| days.computed(i)).unwrap();
    drop(days);
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    assert!(days.set_rule_from(c, rule_of(V15)).is_empty());
    assert_eq!(days.day(c).as_deref(), Some(&*right));
    assert_eq!(days.day(GENESIS).as_deref(), Some(&*first));

    let e = dir("no-switch");
    let days = OwnDays::open(e.clone(), GENESIS).unwrap();
    hand_over(&days, GENESIS).unwrap();
    let old = hand_over(&days, GENESIS + 1).unwrap();
    drop(days);
    let days = OwnDays::open(e.clone(), GENESIS).unwrap();
    assert_eq!(days.day(GENESIS + 1).as_deref(), Some(&*old));
    let aside = e.join(OLD_RULE).exists();
    assert!(!aside);
}

/// A pending day under the old rule is set aside too, and pending no more.
/// A file under the old rule that shows up after the start is never given
/// out and is set aside on its read. The chain's day stands whatever rule
/// it carries, across a restart.
#[test]
fn a_pending_day_a_late_file_and_the_chains_day() {
    let d = dir("old-rule-late");
    let c = GENESIS + 1;
    let v15 = rule_of(V15);
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    hand_over(&days, GENESIS).unwrap();
    let old = hand_over(&days, c).unwrap();
    let bytes = std::fs::read(d.join(format!("{c}.bin"))).unwrap();
    let pending = pend(&days, c + 2).expect("derived");
    days.put_pending(&pending).unwrap();
    drop(days);

    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    assert_eq!(days.pending(), vec![c + 2]);
    assert_eq!(days.set_rule_from(c, v15), vec![c, c + 2]);
    assert!(days.pending().is_empty());
    assert!(kept(&d, &format!("{}.pending", c + 2)).exists());

    std::fs::write(d.join(format!("{c}.bin")), &bytes).unwrap();
    assert_eq!(days.day(c), None, "a late file under the old rule isn't given out");
    assert!(!d.join(format!("{c}.bin")).exists(), "and is set aside on its read");
    assert_eq!(std::fs::read(kept(&d, &format!("{c}.own"))).unwrap(), bytes);
    assert!(!kept(&d, &format!("{c}.own.1")).exists(), "the same bytes are kept once");

    // The chain applied that day as it is: it stands.
    assert_eq!(days.take_chain_day(&old.item, &old.lists).unwrap(), ChainDay::Written);
    assert_eq!(days.day(c).as_deref(), Some(&*old));
    drop(days);
    let days = OwnDays::open(d, GENESIS).unwrap();
    assert!(days.set_rule_from(c, v15).is_empty());
    assert_eq!(days.day(c).as_deref(), Some(&*old));
}

/// A day set aside again with other bytes (an older release run again
/// since computed it anew under the old rule) never takes the place of the
/// copy kept first: it is kept beside it as `<day>.own.1`. The same bytes
/// again (a start after a crash) are kept once.
#[test]
fn a_copy_kept_with_other_bytes_keeps_its_place() {
    let d = dir("old-rule-clash");
    let c = GENESIS + 1;
    let v15 = rule_of(V15);
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    hand_over(&days, GENESIS).unwrap();
    hand_over(&days, c).unwrap();
    let first = std::fs::read(d.join(format!("{c}.bin"))).unwrap();
    drop(days);
    assert_eq!(OwnDays::open(d.clone(), GENESIS).unwrap().set_rule_from(c, v15), vec![c]);

    std::fs::write(d.join(format!("{c}.bin")), &first).unwrap();
    assert_eq!(OwnDays::open(d.clone(), GENESIS).unwrap().set_rule_from(c, v15), vec![c]);
    assert_eq!(std::fs::read(kept(&d, &format!("{c}.own"))).unwrap(), first);
    assert!(!kept(&d, &format!("{c}.own.1")).exists(), "the same bytes are kept once");

    let mut other = first.clone();
    let last = other.len() - 1;
    other[last] ^= 1;
    std::fs::write(d.join(format!("{c}.bin")), &other).unwrap();
    assert_eq!(OwnDays::open(d.clone(), GENESIS).unwrap().set_rule_from(c, v15), vec![c]);
    assert_eq!(std::fs::read(kept(&d, &format!("{c}.own"))).unwrap(), first, "the first copy keeps its place");
    assert_eq!(std::fs::read(kept(&d, &format!("{c}.own.1"))).unwrap(), other);
    assert!(!d.join(format!("{c}.bin")).exists());
}

/// A file under the old rule that can't be set aside (here the folder it
/// goes to is read-only) keeps its day out: never given out, not wanted
/// as held, and never written over: the day computed again is refused
/// while the file stays. Once the move can be made, the feed's retry makes
/// it, and the day computed again is written and served.
#[cfg(unix)]
#[test]
fn a_file_that_cant_be_set_aside_is_never_given_out_nor_written_over() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("old-rule-stuck");
    let c = GENESIS + 1;
    let v15 = rule_of(V15);
    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    hand_over(&days, GENESIS).unwrap();
    hand_over(&days, c).unwrap();
    let old = std::fs::read(d.join(format!("{c}.bin"))).unwrap();
    drop(days);
    let folder = d.join(OLD_RULE);
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::write(folder.join("probe"), b"").is_ok() {
        // Run as root: a read-only folder takes writes; nothing to show.
        let _ = std::fs::remove_file(folder.join("probe"));
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    let days = OwnDays::open(d.clone(), GENESIS).unwrap();
    assert!(days.set_rule_from(c, v15).is_empty(), "nothing could be moved");
    assert_eq!(days.old_rule_waiting(), vec![c]);
    assert_eq!(days.day(c), None, "never given out");
    assert_eq!(days.wanted(c, 8), vec![c], "not held");
    assert!(with_input(c, V15, |i| days.computed(i)).is_err(), "never written over");
    assert_eq!(std::fs::read(d.join(format!("{c}.bin"))).unwrap(), old);
    assert!(days.retry_old_rule().is_empty());

    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(days.retry_old_rule(), vec![c]);
    assert!(days.old_rule_waiting().is_empty());
    assert_eq!(std::fs::read(kept(&d, &format!("{c}.own"))).unwrap(), old);
    let new_c = with_input(c, V15, |i| days.computed(i)).unwrap();
    assert_eq!(new_c.item.tdh_rule_id, v15);
    assert_eq!(days.day(c).as_deref(), Some(&*new_c));
}

/// The two live schedules, the first tdh-v1.5 day taken from the identity
/// switch's sources (`membership::Days::v15_from`), the identities file's
/// tdhDay 20782 in both. GO (C 20783): 20783 and 20784, computed by 0.27.x
/// under tdh-v1.4, are set aside and computed again. The Friday fallback
/// (C 20784): 20783 groups by the events up to its own cutoff as on 0.27.x
/// and stands; 20784 is set aside and computed again. 20782 is never
/// touched.
#[test]
fn go_and_the_friday_fallback_set_aside_the_days_from_c() {
    use chain_node::membership::{Days, Keeper, Switch};
    let v15 = rule_of(V15);
    for (c, name) in [(20_783, "go"), (20_784, "fallback")] {
        let d = dir(&format!("old-rule-{name}"));
        let switch = Days::new(Some(Switch { day_c: c, tdh_day: 20_782, freeze_block: 1 }), Keeper::new(dir(name)));
        let from = switch.v15_from().expect("a switch");
        assert_eq!(from, c, "{name}: the new grouping starts at C");
        let days = OwnDays::open(d.clone(), 20_782).unwrap();
        let older: Vec<_> = (20_782..=20_784).map(|day| hand_over(&days, day).unwrap()).collect();
        drop(days);

        let days = OwnDays::open(d.clone(), 20_782).unwrap();
        let aside = days.set_rule_from(from, v15);
        assert_eq!(aside, (c..=20_784).collect::<Vec<_>>(), "{name}");
        assert_eq!(days.day(20_782).as_deref(), Some(&*older[0]), "{name}: 20782 stands");
        if c == 20_784 {
            assert_eq!(days.day(20_783).as_deref(), Some(&*older[1]), "fallback: 20783 under tdh-v1.4 stands");
        }
        for day in c..=20_784 {
            assert_eq!(days.day(day), None, "{name}: {day} set aside");
            let new = with_input(day, V15, |i| days.computed(i)).unwrap();
            assert_eq!(new.item.tdh_rule_id, v15);
            assert_eq!(days.day(day).as_deref(), Some(&*new), "{name}: {day} computed again");
        }
    }
}

#[test]
fn details_follow_exported_wallets_and_only_the_matching_applied_day() {
    let days = OwnDays::open(dir("details"), GENESIS).unwrap();
    hand_over(&days, GENESIS).unwrap();
    let (_, out, reg, _, _) = computed(GENESIS);
    let ex = build_export(&out, &reg, Sinks::Kept).unwrap();
    assert!(days.details(GENESIS, &ex.wallet_root, &ex.token_root).is_none());
    days.keep_tokens();
    let day = GENESIS + 1;
    hand_over(&days, day).unwrap();
    let (_, out, reg, _, _) = computed(day);
    let ex = build_export(&out, &reg, Sinks::Kept).unwrap();
    assert!(days.details(day, &[0; 32], &ex.token_root).is_none());
    assert!(days.details(day, &ex.wallet_root, &[0; 32]).is_none());
    let details = days.details(day, &ex.wallet_root, &ex.token_root).unwrap();
    assert!(ex.wallet_leaves.iter().any(|l| l.wallet_count > 1));
    for leaf in &ex.wallet_leaves {
        let key = out.clusters.identity_key(&leaf.wallet);
        for (f, r) in [
            (details.wallet(&leaf.wallet.0).unwrap(), &out.wallets[&leaf.wallet]),
            (details.cluster(&leaf.cid).unwrap(), &out.identities[&key]),
        ] {
            assert_eq!(f.wallets, r.wallets);
            assert_eq!((f.balance, f.raw, f.base, f.final_tdh), (r.balance, r.raw, r.base, r.final_tdh));
            assert_eq!((f.boost.beta(), f.rate_e4), (r.beta, r.rate_e4));
            assert_eq!(f.tokens.len(), r.tokens.len());
            assert_eq!(f.season_ids.len() as u128, f.boost.complete_seasons);
            assert_eq!(f.max_edition, out.eligibility.h);
            let mut rate = 0;
            let mut total = 0;
            for t in &f.tokens {
                let k = (t.collection, t.id);
                assert_eq!(t.contract, reg.address_of(k.0));
                assert_ne!(t.denominator, 0);
                assert_eq!(t.rate_cents, out.eligibility.rates[&k]);
                assert_eq!(u128::from(t.raw), r.tokens[&k].raw);
                assert_eq!(u128::from(t.base), r.tokens[&k].base);
                assert_eq!(u128::from(t.final_tdh), r.token_finals[&k]);
                rate += t.rate_cents * u128::from(t.positive_copies) * f.beta;
                total += u128::from(t.final_tdh);
            }
            assert_eq!((total, rate), (r.final_tdh, r.rate_e4));
        }
    }
    hand_over(&days, day + 1).unwrap();
    assert!(days.details(day, &ex.wallet_root, &ex.token_root).is_some());
    hand_over(&days, day + 2).unwrap();
    assert!(days.details(day, &ex.wallet_root, &ex.token_root).is_none());
}
