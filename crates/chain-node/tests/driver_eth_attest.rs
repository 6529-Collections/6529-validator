//! The Ethereum head attester on the driver (`driver::eth_attest`) under a
//! rule set with listed contracts (rule version 18's maxEthLines), before a
//! row of the table registers them: the duty's schedule is chain-block's
//! test chain's with each rule set replaced by `Rules::eth_lines_preview`
//! (`Schedule::map_rule_sets`), and the anchor's state holds the Ethereum
//! input's records, as their openings write them, and a live line. The
//! engine runs the test chain's own schedule; no block is built.
//!
//! - the duty signs the head its rules give with each own key of the
//!   round's roster and gossips each message, the events root that of the
//!   live line's logs, not NO_EVENTS;
//! - a line record on the head that doesn't decode leaves the lines unread,
//!   and the duty signs nothing: it holds the head, and reads no logs.

mod driver_common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chain_block::testing::{genesis, sched, sign, Keyed, N0, SLOT_MS, T0};
use chain_exec::consensus::RosterEntry;
use chain_exec::daily::TdhDailyApply;
use chain_exec::typed;
use chain_node::driver::chain::Gossip;
use chain_node::driver::duties::{Duties, EthAttestSign, KeySigner, Shared, SignRefused, Signature, Signer};
use chain_node::driver::eth_attest::{EthAttestMsg, EthAttester, EthReading, Finalized, SIGN_EVERY_MS};
use chain_node::driver::inbox::{Caps, Peer, SyncAnswer};
use chain_node::driver::ports::{Cx, Follow, NetPort, SyncPort};
use chain_node::driver::run::Pass;
use chain_node::driver::{Core, Open, Ports, ScheduleClock};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::sm::forkchoice::ChainVote;
use chain_state::state::{StateView, StateWrite};
use chain_tx::eth_input::{no_events, EthHead};
use chain_tx::eth_lines::{events_of, root_of, EthLineRole, EventKind, ListedLine, Log};
use chain_tx::hash::B32;
use chain_tx::rules::{EthStart, Rules};
use driver_common::{Logged, SetTime};

type Eng = Engine<Logged, Peer>;

/// The Ethereum input's start head, at the genesis day's start.
const START: EthStart = EthStart { number: 1_024, hash: [5; 32], timestamp: T0 / 1_000 };

/// The live line's contract.
const LISTED: [u8; 20] = [6; 20];

/// No TDH day computed: no block is built.
struct NoDays;

impl Daily for NoDays {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        None
    }
}

/// A roster key that signs Ethereum heads alone, with the stand-in BLS over
/// the claim's attestRoot; nothing here checks the signature.
struct EthKey(RosterEntry);

fn eth_only() -> SignRefused {
    SignRefused("this key signs Ethereum heads alone".into())
}

impl KeySigner for EthKey {
    fn key_id(&self) -> B32 {
        self.0.key_id
    }
    fn sign_randao(&self, _: u64) -> Result<Signature, SignRefused> {
        Err(eth_only())
    }
    fn sign_proposal(&self, _: u64, _: &B32) -> Result<Signature, SignRefused> {
        Err(eth_only())
    }
    fn sign_vote(&self, _: &ChainVote) -> Result<Signature, SignRefused> {
        Err(eth_only())
    }
    fn sign_eth_head(&self, a: &EthAttestSign) -> Result<Signature, SignRefused> {
        Ok(sign(&a.attest_root, &[(&self.0.pubkey, 1)]))
    }
}

/// Following throughout, as sync says once the node is at the network's
/// head.
struct Follows;

impl SyncPort<Eng> for Follows {
    fn want(&mut self, _: B32, _: Option<Peer>) {}
    fn want_lists(&mut self, _: u32, _: TdhDailyApply, _: u64) {}
    fn answers(&mut self, cx: &mut Cx<'_, Eng>, _: Vec<(Peer, SyncAnswer)>) {
        cx.set_following(Follow::Following);
    }
}

/// The network as the duty sees it: the Ethereum head attestations it
/// gossips.
#[derive(Clone, Default)]
struct Net(Arc<Mutex<Vec<Vec<u8>>>>);

impl NetPort for Net {
    fn verdict(&mut self, _: u64, _: Gossip) {}
    fn penalize(&mut self, _: &Peer, _: &str) {}
    fn refetch(&mut self, _: (B32, B32), _: Vec<B32>) {}
    fn publish_pool(&mut self, _: Vec<Vec<u8>>) {}
    fn publish_eth_attest(&mut self, bytes: Vec<u8>) {
        self.0.lock().unwrap().push(bytes);
    }
}

/// Ethereum as the script has it: final up to block 1,100, head 1,056
/// held, and the listed contract's logs; whether the head and any logs
/// were asked for.
struct Script {
    chain_id: u64,
    head: EthHead,
    logs: Vec<Log>,
    asked_head: AtomicBool,
    asked_logs: AtomicBool,
}

impl EthReading for Script {
    fn finalized(&self) -> Option<Finalized> {
        Some(Finalized { chain_id: self.chain_id, class: 2, number: 1_100 })
    }
    fn head(&self, number: u64) -> Option<EthHead> {
        if number != self.head.number {
            return None;
        }
        self.asked_head.store(true, Ordering::SeqCst);
        Some(self.head)
    }
    fn logs(&self, from: u64, to: u64, accounts: &[[u8; 20]]) -> Option<Vec<Log>> {
        self.asked_logs.store(true, Ordering::SeqCst);
        Some(
            self.logs
                .iter()
                .filter(|l| (from..=to).contains(&l.block_number) && accounts.contains(&l.account))
                .cloned()
                .collect(),
        )
    }
}

struct Rig {
    core: Core<Eng>,
    time: Arc<SetTime>,
    now: u64,
    gossip: Arc<Mutex<Vec<Vec<u8>>>>,
    script: Arc<Script>,
    /// The own keys, the genesis roster's, in order.
    keys: Vec<B32>,
}

impl Rig {
    /// One pass, SIGN_EVERY_MS on, so the duty's signing step runs in it,
    /// then a pause for the reading's own thread.
    fn step(&mut self) {
        self.now += SIGN_EVERY_MS;
        self.time.set(self.now);
        self.core.pass();
        std::thread::sleep(Duration::from_millis(10));
    }

    /// The messages gossiped, decoded.
    fn sent(&self) -> Vec<EthAttestMsg> {
        self.gossip.lock().unwrap().iter().map(|b| EthAttestMsg::decode(b).expect("decodes")).collect()
    }
}

/// The driver on the test chain's engine, the anchor's state given the
/// Ethereum input and line 1, live from block 1,025, and, where `cut`, line
/// 2's record cut short; the Ethereum head attester the only duty, under
/// `Rules::eth_lines_preview`, signing with each genesis roster key; the
/// clock a slot into the genesis day, trusted.
fn rig(cut: bool) -> Rig {
    let s = sched(vec![]);
    let duty = s.clone().map_rule_sets(|r| Rules::eth_lines_preview(r.network_id, START));
    let rules = duty.rules_at(0).unwrap().clone();
    assert!(rules.eth_lines() && !s.rules_at(0).unwrap().eth_input(), "the duty's rules alone have the input");
    let mut anchor = genesis(&s);
    assert_eq!(anchor.roster.day, N0);
    assert!(anchor.state.get(&chain_state::keys::roster(N0)).unwrap().is_some(), "the genesis day's Roster record");
    chain_exec::eth::head::open(&mut anchor.state, &rules).unwrap();
    chain_exec::eth::lines::open(&mut anchor.state, &rules).unwrap();
    let line = typed::EthLine {
        account: LISTED,
        role: EthLineRole::CONSUMPTION_REGISTER,
        state: 2,
        from_block: 1_025,
        ..typed::EthLine::default()
    };
    typed::put(&mut anchor.state, &chain_state::keys::eth_line(1), &line).unwrap();
    if cut {
        let key = chain_state::keys::eth_line(2);
        typed::put(&mut anchor.state, &key, &typed::EthLine { account: [7; 20], ..line }).unwrap();
        let whole = anchor.state.get(&key).unwrap().unwrap();
        anchor.state.set(&key, whole[..whole.len() - 1].to_vec()).unwrap();
    }
    let engine = Engine::from_anchor(Logged::new(), &anchor, s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap();
    let entries = &anchor.roster.entries;
    assert!(!entries.is_empty());
    let signers = entries.iter().map(|e| Box::new(EthKey(*e)) as Box<dyn KeySigner>).collect::<Vec<_>>();
    let log = |b: u64| Log {
        account: LISTED,
        block_number: b,
        log_index: 0,
        topics: vec![EventKind::Consumed.topic0()],
        data: vec![0; 128],
    };
    let head = EthHead {
        number: 1_056,
        hash: [0x56; 32],
        state_root: [1; 32],
        receipts_root: [2; 32],
        timestamp: START.timestamp + 600,
    };
    let script = Arc::new(Script {
        chain_id: rules.eth_chain_id,
        head,
        logs: vec![log(1_030), log(1_050)],
        asked_head: AtomicBool::new(false),
        asked_logs: AtomicBool::new(false),
    });
    let mut duties: Duties<Eng> = Duties::new(Shared { signer: Signer::new(signers), ..Shared::default() });
    duties.eth_attester = Some(Box::new(EthAttester::new(Arc::new(duty), script.clone())));
    let net = Net::default();
    let ports = Ports {
        duties: Some(Box::new(duties)),
        sync: Some(Box::new(Follows)),
        net: Some(Box::new(net.clone())),
        ..Ports::default()
    };
    let now = T0 + SLOT_MS;
    assert!(
        now >= head.timestamp * 1_000 + u64::from(rules.eth_min_age_ms) && head.timestamp < rules.eth_known_until,
        "the head is old enough, and known, from the first pass"
    );
    let time = SetTime::at(now, true);
    let clock = ScheduleClock::new(Arc::new(s)).expect("the test chain's schedule checks");
    let core = Core::new(engine, anchor.root, Open::default(), clock, time.clone(), ports, Caps::default());
    core.inboxes().floor_loaded();
    let mut keys: Vec<B32> = entries.iter().map(|e| e.key_id).collect();
    keys.sort_unstable();
    Rig { core, time, now, gossip: net.0, script, keys }
}

/// Under maxEthLines the duty signs the head its rules give with each own
/// key of Roster(N0), the claim's events root that of the live line's logs,
/// never NO_EVENTS. With line 2's record cut short on the head the lines
/// don't read, and the duty signs nothing: at the same times, it holds the
/// head and reads no logs (`NotDue::LinesUnread`).
#[test]
fn the_duty_signs_the_lines_events_and_nothing_once_they_dont_read() {
    let mut r = rig(false);
    let end = Instant::now() + Duration::from_secs(10);
    while r.gossip.lock().unwrap().is_empty() {
        assert!(Instant::now() < end, "nothing signed within 10 s");
        r.step();
    }
    let lines = [ListedLine {
        line: 1,
        account: LISTED,
        role: EthLineRole::CONSUMPTION_REGISTER,
        from_block: 1_025,
        end_block: 0,
    }];
    let want = root_of(&events_of(&r.script.logs, &lines, START.number, 1_056));
    assert_ne!(want, no_events());
    let sent = r.sent();
    let mut keys: Vec<B32> = sent.iter().map(|m| m.key_id).collect();
    keys.sort_unstable();
    assert_eq!(keys, r.keys, "each own key once");
    for m in &sent {
        assert_eq!((m.claim.head, m.claim.round, m.claim.events_root), (r.script.head, N0, want));
    }
    assert!(r.script.asked_logs.load(Ordering::SeqCst));

    let mut r = rig(true);
    let end = Instant::now() + Duration::from_secs(10);
    while !r.script.asked_head.load(Ordering::SeqCst) {
        assert!(Instant::now() < end, "head 1,056 not read within 10 s");
        r.step();
    }
    // A second of passes more, each with a signing step, the head held.
    for _ in 0..100 {
        r.step();
    }
    assert!(r.gossip.lock().unwrap().is_empty(), "a key signed with its lines unread");
    assert!(!r.script.asked_logs.load(Ordering::SeqCst), "logs read with the lines unread");
}
