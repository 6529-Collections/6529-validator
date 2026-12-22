//! Fork choice at its size: 13,796 keys and 3,000 blocks above `finalized`,
//! a day's stall (2,880 slots) and a little more, then finality's return.
//! Ignored by default; run it in release:
//!
//! ```text
//! cargo test --release -p chain-node --test forkchoice_size -- --ignored --nocapture
//! ```
//!
//! Every slot has a block on the head, a sibling block every 50 slots, and
//! the slot's committee (one key in eight) voting for the head as network
//! pieces of 64 keys. After the stall, each block justifies the epoch before
//! its own and finalizes the one before that: the first of them prunes the
//! stall's blocks and runs bestJustified over them, since the old justified
//! is off the new finalized's chain. It prints the time each kind of event
//! takes.

use chain_node::sm::forkchoice::{
    step, ChainCheckpoint, ChainVote, Effect, Event, FixedClock, Head, NewBlock, Options, Roster, Store, Values, Vote,
};
use std::time::{Duration, Instant};

const KEYS: u64 = 13_796;
const BLOCKS: u64 = 3_000;
const AFTER: u64 = 100;
const SPE: u64 = 8;

fn root(n: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&n.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes());
    b[24..].copy_from_slice(&n.to_be_bytes());
    b
}

fn key(i: u64) -> [u8; 32] {
    let mut b = root(i);
    b[8] = 0xAA;
    b
}

#[derive(Default)]
struct Timer {
    n: u64,
    total: Duration,
    worst: Duration,
}

impl Timer {
    fn time<T>(&mut self, f: impl FnOnce() -> T) -> T {
        let t = Instant::now();
        let out = f();
        let d = t.elapsed();
        self.n += 1;
        self.total += d;
        self.worst = self.worst.max(d);
        out
    }

    fn line(&self, what: &str) -> String {
        let mean = if self.n == 0 { Duration::ZERO } else { self.total / self.n as u32 };
        format!("{what}: {} events, {:?} in all, {:?} mean, {:?} worst", self.n, self.total, mean, self.worst)
    }
}

struct Run {
    clock: FixedClock,
    store: Option<Store>,
    roster: Roster,
    head: [u8; 32],
    /// The head after each slot's blocks: the chain's block at that slot.
    slot_root: Vec<[u8; 32]>,
    ticks: Timer,
    votes: Timer,
    rosters: Timer,
}

impl Run {
    fn step(&mut self, e: Event, timer: Option<&mut Timer>) -> Vec<Effect> {
        let s = self.store.take().unwrap();
        let (s, fx) = match timer {
            Some(t) => t.time(|| step(s, e, &self.clock)),
            None => step(s, e, &self.clock),
        };
        self.store = Some(s);
        assert!(!fx.iter().any(|x| matches!(x, Effect::Illegal { .. })), "{fx:?}");
        for x in &fx {
            if let Effect::NeedWeights { checkpoint } = x {
                let w = Event::Weights { checkpoint: *checkpoint, roster: self.roster.clone() };
                let s = self.store.take().unwrap();
                let (s, _) = self.rosters.time(|| step(s, w, &self.clock));
                self.store = Some(s);
            }
        }
        fx
    }

    fn tick(&mut self, slot: u64) {
        let mut t = std::mem::take(&mut self.ticks);
        self.step(Event::Tick { time_ms: slot * 30_000 + 400 }, Some(&mut t));
        self.ticks = t;
    }

    fn note_head(&mut self) {
        let Head::Block(h) = self.store.as_ref().unwrap().head() else { panic!("no head") };
        self.head = h;
        self.slot_root.push(h);
    }

    /// The votes of the slot before `slot`, now that it has passed.
    fn votes(&mut self, slot: u64) {
        let vslot = slot - 1;
        let e = vslot / SPE;
        let target = ChainCheckpoint { epoch: e, root: self.slot_root[(e * SPE) as usize] };
        let committee: Vec<[u8; 32]> = (0..KEYS).filter(|i| i % SPE == vslot % SPE).map(key).collect();
        let mut t = std::mem::take(&mut self.votes);
        for piece in committee.chunks(64) {
            let v = Vote {
                vote: ChainVote { slot: vslot, head: self.slot_root[vslot as usize], target, ..ChainVote::default() },
                keys: piece.to_vec(),
            };
            let fx = self.step(Event::Vote(v), Some(&mut t));
            assert!(matches!(fx[0], Effect::Vote(_)), "{fx:?}");
        }
        self.votes = t;
    }

    fn checkpoint(&self, e: u64) -> ChainCheckpoint {
        ChainCheckpoint { epoch: e, root: self.slot_root[(e * SPE) as usize] }
    }
}

#[test]
#[ignore]
fn thirteen_thousand_keys_and_three_thousand_blocks() {
    let clock = FixedClock {
        genesis_ms: 0,
        slot_ms: 30_000,
        slots_per_epoch: SPE,
        values: Values {
            vote_deadline_ms: 17_000,
            proposer_boost_window_bps: 10_000,
            proposer_boost_pct: 40,
            restart_age_bound_ms: None,
            backup_delay_ms: 0,
            block_send_ms: 0,
        },
    };
    let slice = |i: u64| 1_000 + (i * 7_919) % 50_000;
    let roster = Roster {
        w: (0..KEYS).map(slice).sum(),
        slots_per_epoch: SPE,
        slices: (0..KEYS).map(|i| (key(i), slice(i))).collect(),
    };
    let anchor = root(1_000_000);
    let (s, _) = Store::new(anchor, 0, Options::default(), &clock).unwrap();
    let mut run = Run {
        clock,
        store: Some(s),
        roster,
        head: anchor,
        slot_root: vec![anchor],
        ticks: Timer::default(),
        votes: Timer::default(),
        rosters: Timer::default(),
    };
    run.step(
        Event::Weights { checkpoint: ChainCheckpoint { epoch: 0, root: anchor }, roster: run.roster.clone() },
        None,
    );
    let mut blocks = Timer::default();
    let started = Instant::now();
    for slot in 1..=BLOCKS {
        run.tick(slot);
        let b = NewBlock {
            root: root(slot),
            slot,
            parent: run.head,
            arrival_ms: slot * 30_000 + 400,
            ..NewBlock::default()
        };
        run.step(Event::Block(Box::new(b)), Some(&mut blocks));
        if slot % 50 == 0 {
            let sib = NewBlock {
                root: root(slot + 10_000_000),
                slot,
                parent: run.head,
                arrival_ms: slot * 30_000 + 900,
                ..NewBlock::default()
            };
            run.step(Event::Block(Box::new(sib)), Some(&mut blocks));
        }
        run.note_head();
        run.votes(slot);
    }
    let stall = started.elapsed();
    let held = run.store.as_ref().unwrap().blocks().count();
    assert_eq!(held as u64, 1 + BLOCKS + BLOCKS / 50);
    // Finality returns.
    let (mut ends, mut moving) = (Timer::default(), Timer::default());
    for slot in BLOCKS + 1..=BLOCKS + AFTER {
        run.tick(slot);
        let e = slot / SPE;
        let (j, f) = (run.checkpoint(e - 1), run.checkpoint(e - 2));
        let b = NewBlock {
            root: root(slot),
            slot,
            parent: run.head,
            arrival_ms: slot * 30_000 + 400,
            justified: j,
            finalized: f,
            unrealized_justified: j,
            unrealized_finalized: f,
            ..NewBlock::default()
        };
        let fx = run.step(Event::Block(Box::new(b)), Some(if slot == BLOCKS + 1 { &mut ends } else { &mut moving }));
        if slot == BLOCKS + 1 {
            let pruned = fx.iter().find_map(|x| match x {
                Effect::Pruned { roots } => Some(roots.len()),
                _ => None,
            });
            println!("the block that ends the stall pruned {pruned:?} blocks");
        }
        run.note_head();
        run.votes(slot);
    }
    let s = run.store.as_ref().unwrap();
    assert_eq!(s.finalized(), run.checkpoint((BLOCKS + AFTER) / SPE - 2));
    println!(
        "{KEYS} keys, {held} blocks held at the stall's end, {} latest votes; the stall took {stall:?}",
        s.latest().len()
    );
    println!("{}", run.ticks.line("ticks"));
    println!("{}", blocks.line("blocks in the stall"));
    println!("{}", run.votes.line("network vote pieces of 64 keys"));
    println!("{}", ends.line("the block that finalizes past the stall: the prune and bestJustified"));
    println!("{}", moving.line("blocks after it, justified and finalized moving each epoch"));
    println!("{}", run.rosters.line("a roster for a new justified, every latest vote weighed again"));
}
