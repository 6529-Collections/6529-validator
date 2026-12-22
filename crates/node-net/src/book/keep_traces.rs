//! Keep-two's traces, `crates/node-net/vectors/keep_two.json`: a home's
//! rack machine ([`Links`] with its [`Keep`]) run through scripted steps,
//! each step's event, what came of it and the state after, as the Rust
//! gives them, for the Lean lane's address book version 4. The test here
//! checks the file is what the scripts give and replays it; one written
//! by the Lean lane replays the same way.
//!
//! The machine itself, stated exactly as a transition table (state,
//! limits and timers, random choices, the order of lists and outputs,
//! and each event): `keep_two_table.md`, beside this file.
//!
//! The form, `6529-keep-two-traces/1`:
//! - `constants`: the limits the traces were written with; a file with
//!   others is refused.
//! - each trace: `relays`, how many the release lists, named 1 on in the
//!   order of their peer IDs (so a set's first, the book's relay link, is
//!   its lowest number), and in that order the release's list; `start`,
//!   the start's relays; `started`, the driver's start; `times`, the
//!   [`Keeping`]; `initial`, the state; `steps`.
//! - each step: `event`, one of `Look {up, rand, mono, carries}`,
//!   `Answered {rack, ask, answer, mono}`, `AskTimeout {rack, ask, mono}`
//!   (no answer within [`KEEP_ASK_WITHIN`]: Refused), and
//!   `RackRule {running, racks, opened, mono}` (the chain's roles:
//!   whether it runs, the racks, and when each relay's chain gossip
//!   stream opened); `events`, the book's; `acts`, the driver's;
//!   `state`, after the step. `state` may be left out of a step, or
//!   `initial` of a trace: then only the events and acts are checked.

use super::*;
use p2p::Keypair;
use serde_json::{json, Value};

/// The file's form.
const FORMAT: &str = "6529-keep-two-traces/1";

/// The Lean lane's vectors of the address book: a file of version 4
/// carries keep-two's traces as `keep_two`, in this form.
const LEAN_VERSION: u64 = 4;

/// Where the traces are: `crates/node-net/vectors/keep_two.json`.
fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors").join("keep_two.json")
}

/// The limits, as the file names them.
fn constants() -> Value {
    json!({
        "PLAN_RELAYS": PLAN_RELAYS,
        "KEPT_RACKS": KEPT_RACKS,
        "DRAW_AT_MOST_EVERY": DRAW_AT_MOST_EVERY,
        "FULL_DRAWS_AN_HOUR": FULL_DRAWS_AN_HOUR,
        "LEFT_OUT_FOR": LEFT_OUT_FOR,
        "RACK_WITHIN": RACK_WITHIN,
        "KEEP_ASK_WITHIN": KEEP_ASK_WITHIN.as_secs(),
    })
}

/// A trace's `n` relays, numbered 1 on in the order of their peer IDs.
fn relays(n: u64) -> Vec<PeerId> {
    let mut v: Vec<PeerId> = (1..=n)
        .map(|i| Keypair::ed25519_from_bytes([u8::try_from(i).expect("at most 255 relays"); 32]).unwrap())
        .map(|k| k.public().to_peer_id())
        .collect();
    v.sort();
    v
}

/// The chain's roles a `RackRule` step gives.
struct Roles {
    running: bool,
    racks: BTreeSet<PeerId>,
    opened: BTreeMap<PeerId, u64>,
}

impl ChainRoles for Roles {
    fn running(&self) -> bool {
        self.running
    }
    fn is_rack(&self, peer: &PeerId) -> bool {
        self.racks.contains(peer)
    }
    fn opened(&self, peer: &PeerId) -> Option<u64> {
        self.opened.get(peer).copied()
    }
}

/// A relay's number.
fn num(relays: &[PeerId], p: &PeerId) -> u64 {
    relays.iter().position(|r| r == p).expect("one of the trace's relays") as u64 + 1
}

/// Numbers, lowest first.
fn nums<'a>(relays: &[PeerId], ps: impl IntoIterator<Item = &'a PeerId>) -> Vec<u64> {
    let mut v: Vec<u64> = ps.into_iter().map(|p| num(relays, p)).collect();
    v.sort();
    v
}

/// One step's event, applied to `l`.
fn apply(relays: &[PeerId], l: &mut Links, event: &Value) -> (Vec<Event>, Vec<Act>) {
    let u = |v: &Value| v.as_u64().unwrap_or_else(|| panic!("a number: {v}"));
    let r = |v: &Value| *relays.get((u(v) as usize).wrapping_sub(1)).unwrap_or_else(|| panic!("a relay: {v}"));
    let rs = |v: &Value| -> BTreeSet<PeerId> { v.as_array().expect("relays").iter().map(r).collect() };
    let b = |v: &Value| v.as_bool().unwrap_or_else(|| panic!("true or false: {v}"));
    if let Some(e) = event.get("Look") {
        l.look(&rs(&e["up"]), u(&e["rand"]), u(&e["mono"]), b(&e["carries"]))
    } else if let Some(e) = event.get("Answered") {
        let answer = match e["answer"].as_str() {
            Some("Kept") => KeepAnswer::Kept,
            Some("Full") => KeepAnswer::Full,
            Some("Refused") => KeepAnswer::Refused,
            Some("Unsupported") => KeepAnswer::Unsupported,
            _ => panic!("an answer: {e}"),
        };
        l.answered_ask(r(&e["rack"]), u(&e["ask"]), answer, u(&e["mono"]))
    } else if let Some(e) = event.get("AskTimeout") {
        l.answered_ask(r(&e["rack"]), u(&e["ask"]), KeepAnswer::Refused, u(&e["mono"]))
    } else if let Some(e) = event.get("RackRule") {
        let opened = e["opened"].as_array().expect("opened").iter().map(|p| (r(&p[0]), u(&p[1]))).collect();
        let roles = Roles { running: b(&e["running"]), racks: rs(&e["racks"]), opened };
        l.rack_rule(&roles, u(&e["mono"]))
    } else {
        panic!("no such event: {event}")
    }
}

/// The book's events and the driver's acts of a step.
fn outputs(relays: &[PeerId], events: &[Event], acts: &[Act]) -> (Value, Value) {
    let n = |p: &PeerId| num(relays, p);
    let events: Vec<Value> = events
        .iter()
        .map(|e| match e {
            Event::Connected { peer, link } => {
                json!({ "Connected": { "peer": n(&peer.0), "link": format!("{link:?}") } })
            }
            Event::Disconnected { peer } => json!({ "Disconnected": { "peer": n(&peer.0) } }),
            e => panic!("not of a home's racks: {e:?}"),
        })
        .collect();
    let acts: Vec<Value> = acts
        .iter()
        .map(|a| match a {
            Act::AddRelay(r) => json!({ "AddRelay": n(r) }),
            Act::ReleaseRelay(r) => json!({ "ReleaseRelay": n(r) }),
            Act::AskKeep(r, ask) => json!({ "AskKeep": { "rack": n(r), "ask": ask } }),
            Act::KeptRacks(s) => json!({ "KeptRacks": nums(relays, s) }),
            a => panic!("not of a home's racks: {a:?}"),
        })
        .collect();
    (json!(events), json!(acts))
}

/// The machine's state.
fn state(relays: &[PeerId], l: &Links) -> Value {
    let k = l.home.as_ref().expect("a home");
    let n = |p: &PeerId| num(relays, p);
    let pair = |o: Option<(PeerId, u64)>| o.map(|(r, t)| json!([n(&r), t]));
    let pairs = |v: &[(PeerId, u64)]| v.iter().map(|(r, t)| json!([n(r), t])).collect::<Vec<_>>();
    let places: Vec<Value> = k
        .places
        .iter()
        .map(|p| {
            json!({
                "kept": pair(p.kept),
                "asking": pair(p.asking),
                "drawn": pair(p.drawn),
                "held": p.held.map(|r| n(&r)),
                "draw_at": p.draw_at,
                "after_full": p.after_full,
                "empty_since": p.empty_since,
            })
        })
        .collect();
    json!({
        "plan": pairs(&k.plan),
        "places": places,
        "first_done": k.first_done,
        "last_draw": k.last_draw,
        "full_draws": k.full_draws,
        "left_out": pairs(&k.left_out),
        "no_rack": pairs(&k.no_rack),
        "book_link": k.book_link.map(|r| n(&r)),
        "reported": nums(relays, &k.reported),
        "next_ask": k.next_ask,
    })
}

/// Replays one trace against the Rust; returns its steps.
fn replay(trace: &Value) -> usize {
    let id = trace["id"].as_str().unwrap_or("?");
    let u = |k: &str| trace[k].as_u64().unwrap_or_else(|| panic!("{id}: {k}"));
    let relays = relays(u("relays"));
    let start: Vec<PeerId> = trace["start"]
        .as_array()
        .unwrap_or_else(|| panic!("{id}: start"))
        .iter()
        .map(|v| relays[v.as_u64().expect("a relay") as usize - 1])
        .collect();
    let t = &trace["times"];
    let time = |k: &str| t[k].as_u64().unwrap_or_else(|| panic!("{id}: times.{k}"));
    let times = Keeping { first: time("first"), lost: time("lost"), every: time("every") };
    let mut l = Links::home(&relays, &start, u("started"), times);
    if let Some(s) = trace.get("initial") {
        assert_eq!(&state(&relays, &l), s, "{id}: the initial state");
    }
    let steps = trace["steps"].as_array().unwrap_or_else(|| panic!("{id}: steps"));
    for (i, step) in steps.iter().enumerate() {
        let (events, acts) = apply(&relays, &mut l, &step["event"]);
        let (events, acts) = outputs(&relays, &events, &acts);
        assert_eq!(events, step["events"], "{id}, step {i} ({}): the book's events", step["event"]);
        assert_eq!(acts, step["acts"], "{id}, step {i} ({}): the acts", step["event"]);
        if let Some(s) = step.get("state") {
            assert_eq!(&state(&relays, &l), s, "{id}, step {i} ({}): the state after", step["event"]);
        }
    }
    steps.len()
}

/// Replays every trace of `traces`, written with `constants`; returns the
/// steps.
fn replay_all(constants_on_file: &Value, traces: &Value) -> usize {
    assert_eq!(constants_on_file, &constants(), "traces written for other limits");
    let traces = traces.as_array().expect("traces");
    assert!(!traces.is_empty(), "no trace");
    traces.iter().map(replay).sum()
}

/// A trace being written: the machine, run step by step.
struct Trace {
    id: &'static str,
    covers: &'static str,
    relays: Vec<PeerId>,
    start: Vec<u64>,
    links: Links,
    initial: Value,
    steps: Vec<Value>,
}

/// In production's times.
const TIMES: Keeping = Keeping { first: 600, lost: 300, every: address_book::DAY };

impl Trace {
    fn new(id: &'static str, covers: &'static str, n: u64, start: &[u64]) -> Self {
        let relays = relays(n);
        let s: Vec<PeerId> = start.iter().map(|i| relays[*i as usize - 1]).collect();
        let links = Links::home(&relays, &s, 0, TIMES);
        let initial = state(&relays, &links);
        Trace { id, covers, relays, start: start.to_vec(), links, initial, steps: Vec::new() }
    }

    /// One step: the event applied, recorded; the acts.
    fn step(&mut self, event: Value) -> Value {
        let (events, acts) = apply(&self.relays, &mut self.links, &event);
        let (events, acts) = outputs(&self.relays, &events, &acts);
        let state = state(&self.relays, &self.links);
        self.steps.push(json!({ "event": event, "events": events, "acts": acts.clone(), "state": state }));
        acts
    }

    fn look(&mut self, up: &[u64], rand: u64, mono: u64, carries: bool) -> Value {
        let mut up = up.to_vec();
        up.sort();
        self.step(json!({ "Look": { "up": up, "rand": rand, "mono": mono, "carries": carries } }))
    }

    /// `rack`'s answer to its ask now.
    fn answer(&mut self, rack: u64, answer: &str, mono: u64) -> Value {
        let ask = self.ask_of(rack).expect("asked");
        self.answer_ask(rack, ask, answer, mono)
    }

    fn answer_ask(&mut self, rack: u64, ask: u64, answer: &str, mono: u64) -> Value {
        self.step(json!({ "Answered": { "rack": rack, "ask": ask, "answer": answer, "mono": mono } }))
    }

    fn timeout(&mut self, rack: u64, ask: u64, mono: u64) -> Value {
        self.step(json!({ "AskTimeout": { "rack": rack, "ask": ask, "mono": mono } }))
    }

    fn rule(&mut self, racks: &[u64], opened: &[(u64, u64)], mono: u64) -> Value {
        let opened: Vec<Value> = opened.iter().map(|(r, t)| json!([r, t])).collect();
        self.step(json!({ "RackRule": { "running": true, "racks": racks, "opened": opened, "mono": mono } }))
    }

    /// The ask now of `rack`.
    fn ask_of(&self, rack: u64) -> Option<u64> {
        let r = self.relays[rack as usize - 1];
        self.links.home.as_ref()?.places.iter().find_map(|p| p.asking.filter(|(a, _)| *a == r)).map(|(_, n)| n)
    }

    fn kept(&self) -> Vec<u64> {
        nums(&self.relays, &self.links.kept_racks())
    }

    fn plan(&self) -> Vec<u64> {
        self.links.plan().iter().map(|p| num(&self.relays, p)).collect()
    }

    fn done(self) -> Value {
        json!({
            "id": self.id,
            "covers": self.covers,
            "relays": self.relays.len(),
            "start": self.start,
            "started": 0,
            "times": { "first": TIMES.first, "lost": TIMES.lost, "every": TIMES.every },
            "initial": self.initial,
            "steps": self.steps,
        })
    }
}

fn of(acts: &Value, kind: &str) -> Vec<u64> {
    acts.as_array().expect("acts").iter().filter_map(|a| a[kind].as_u64()).collect()
}

fn added(acts: &Value) -> Vec<u64> {
    of(acts, "AddRelay")
}

fn released(acts: &Value) -> Vec<u64> {
    of(acts, "ReleaseRelay")
}

fn asked(acts: &Value) -> Vec<u64> {
    acts.as_array().expect("acts").iter().filter_map(|a| a["AskKeep"]["rack"].as_u64()).collect()
}

fn none(acts: &Value) -> bool {
    acts.as_array().expect("acts").is_empty()
}

/// Two of three start relays asked at ten minutes, both answering Kept.
fn two_kept(t: &mut Trace, at: [u64; 2]) -> (u64, u64) {
    let all: Vec<u64> = t.start.clone();
    let acts = t.look(&all, 0, 600, true);
    let [a, b] = asked(&acts)[..] else { panic!("{acts}") };
    t.answer(a, "Kept", at[0]);
    t.answer(b, "Kept", at[1]);
    (a, b)
}

fn lost_rack() -> Value {
    let mut t = Trace::new(
        "lost-rack-redraw",
        "A kept rack lost while Tor carries: its place drawn again at once, the drawn rack asked once up and kept; \
         the lost rack, back, let go then. The other lost while Tor doesn't carry: nothing drawn until it does, \
         then at once, never a relay lost within the hour; an Unsupported answer kept as Kept is.",
        6,
        &[1, 2, 3],
    );
    let (a, b) = two_kept(&mut t, [601, 602]);
    let acts = t.look(&[b], 5, 700, true);
    let [c] = added(&acts)[..] else { panic!("{acts}") };
    assert!(![a, b].contains(&c));
    assert_eq!(asked(&t.look(&[b, c], 0, 710, true)), vec![c]);
    assert!(none(&t.look(&[a, b, c], 0, 720, true)), "a back: its place asking c");
    assert_eq!(released(&t.answer(c, "Kept", 721)), vec![a]);
    assert!(added(&t.look(&[c], 0, 800, false)).is_empty(), "Tor not carrying");
    let acts = t.look(&[c], 2, 900, true);
    let [d] = added(&acts)[..] else { panic!("{acts}") };
    assert!(![a, b, c].contains(&d));
    assert_eq!(asked(&t.look(&[c, d], 0, 910, true)), vec![d]);
    assert_eq!(released(&t.answer(d, "Unsupported", 911)), vec![b]);
    let mut both = vec![c, d];
    both.sort();
    assert_eq!(t.kept(), both);
    t.done()
}

fn outage() -> Value {
    let mut t = Trace::new(
        "outage-old-racks-kept",
        "Both racks lost while Tor doesn't carry. Once it carries, place 0 drawn and kept first: nothing let go \
         while place 1 is empty, and place 1's old rack, back, asked again; once kept, the other old rack goes.",
        6,
        &[1, 2, 3],
    );
    let (a, b) = two_kept(&mut t, [601, 602]);
    assert!(added(&t.look(&[], 0, 700, false)).is_empty());
    assert!(added(&t.look(&[], 0, 760, false)).is_empty());
    let acts = t.look(&[], 3, 800, true);
    let [c] = added(&acts)[..] else { panic!("{acts}") };
    assert_eq!(asked(&t.look(&[c], 0, 810, true)), vec![c]);
    assert!(released(&t.answer(c, "Kept", 811)).is_empty(), "place 1 empty: nothing let go");
    assert!(t.plan().contains(&a) && t.plan().contains(&b));
    assert_eq!(asked(&t.look(&[b, c], 0, 820, true)), vec![b], "place 1's old rack asked again");
    assert_eq!(released(&t.answer(b, "Kept", 821)), vec![a]);
    t.done()
}

fn daily() -> Value {
    let day = address_book::DAY;
    let mut t = Trace::new(
        "daily-redraw-one-place-at-a-time",
        "A day after place 0's rack was kept one more drawn for it, both kept meanwhile; place 1's day comes \
         with the plan full (two kept, one drawn): no draw. The drawn rack never up in 5 minutes: let go, another \
         drawn, asked, kept, the old one let go; then place 1's.",
        6,
        &[1, 2, 3],
    );
    let (a, b) = two_kept(&mut t, [601, 602]);
    assert!(none(&t.look(&[a, b], 0, 600 + day, true)));
    let acts = t.look(&[a, b], 3, 601 + day, true);
    let [n] = added(&acts)[..] else { panic!("{acts}") };
    assert_eq!(t.kept().len(), 2);
    assert!(added(&t.look(&[a, b], 0, 661 + day, true)).is_empty(), "one place at a time");
    let acts = t.look(&[a, b], 4, 901 + day, true);
    assert_eq!(released(&acts), vec![n], "never up");
    let [m] = added(&acts)[..] else { panic!("{acts}") };
    assert_eq!(asked(&t.look(&[a, b, m], 0, 911 + day, true)), vec![m]);
    assert_eq!(released(&t.answer(m, "Kept", 912 + day)), vec![a]);
    let acts = t.look(&[b, m], 5, 972 + day, true);
    let [p] = added(&acts)[..] else { panic!("{acts}") };
    assert_eq!(asked(&t.look(&[b, m, p], 0, 980 + day, true)), vec![p]);
    assert_eq!(released(&t.answer(p, "Kept", 981 + day)), vec![b]);
    t.done()
}

fn full_and_refused() -> Value {
    let mut t = Trace::new(
        "full-and-refused",
        "Place 0's rack answers Full: held, one more drawn at once; that one gives no answer in 30 s (Refused) and \
         is let go, the place holding the Full one; the next draw a minute after the last, Refused too; the third \
         answers Kept and the Full one is let go.",
        12,
        &[1, 2, 3],
    );
    let acts = t.look(&[1, 2, 3], 0, 600, true);
    let [a, b] = asked(&acts)[..] else { panic!("{acts}") };
    t.answer(b, "Kept", 601);
    assert!(none(&t.answer(a, "Full", 602)), "held");
    let acts = t.look(&[a, b], 1, 602, true);
    let [n] = added(&acts)[..] else { panic!("{acts}") };
    assert_eq!(asked(&t.look(&[a, b, n], 0, 610, true)), vec![n]);
    let ask = t.ask_of(n).unwrap();
    assert_eq!(released(&t.timeout(n, ask, 640)), vec![n]);
    assert!(added(&t.look(&[a, b], 2, 661, true)).is_empty(), "a minute after the last draw");
    let acts = t.look(&[a, b], 2, 662, true);
    let [m] = added(&acts)[..] else { panic!("{acts}") };
    assert_eq!(asked(&t.look(&[a, b, m], 0, 670, true)), vec![m]);
    assert_eq!(released(&t.answer(m, "Refused", 671)), vec![m]);
    let acts = t.look(&[a, b], 3, 722, true);
    let [p] = added(&acts)[..] else { panic!("{acts}") };
    assert_eq!(asked(&t.look(&[a, b, p], 0, 730, true)), vec![p]);
    assert_eq!(released(&t.answer(p, "Kept", 731)), vec![a]);
    t.done()
}

fn full_cap() -> Value {
    let mut t = Trace::new(
        "full-cap-six-an-hour",
        "Every rack asked for place 0 answers Full: 6 draws in its place, a minute apart at least, then none until \
         the first is an hour old; the other place's rack never drawn.",
        12,
        &[1, 2, 3],
    );
    let acts = t.look(&[1, 2, 3], 0, 600, true);
    let [a, b] = asked(&acts)[..] else { panic!("{acts}") };
    t.answer(b, "Kept", 601);
    t.answer(a, "Full", 602);
    let mut draws = Vec::new();
    let mut now = 602;
    while draws.len() < FULL_DRAWS_AN_HOUR {
        let up = t.plan();
        let acts = t.look(&up, draws.len() as u64, now, true);
        if !added(&acts).is_empty() {
            draws.push(now);
        }
        for r in asked(&acts) {
            t.answer(r, "Full", now);
        }
        now += 60;
    }
    let first = draws[0];
    for at in [now, 2000, first + LEFT_OUT_FOR - 1] {
        let up = t.plan();
        let acts = t.look(&up, 9, at, true);
        assert!(added(&acts).is_empty(), "capped at {at}");
        for r in asked(&acts) {
            t.answer(r, "Full", at);
        }
    }
    let up = t.plan();
    let acts = t.look(&up, 9, first + LEFT_OUT_FOR, true);
    assert_eq!(added(&acts).len(), 1, "the first an hour old");
    assert!(!added(&acts).contains(&b));
    t.done()
}

fn no_rack_guard() -> Value {
    let mut t = Trace::new(
        "no-rack-guard",
        "The chain runs and one relay of four is a rack, kept in place 1. Place 0's rack, no rack 30 s after its \
         chain gossip stream opened (29 s: it stays), is let go and one more drawn; again; then every relay but \
         this one and the rack was let go by the rule within the hour, and this one stays. An hour on, the rule \
         lets it go.",
        4,
        &[1, 2, 3],
    );
    let all = [1, 2, 3, 4];
    let acts = t.look(&all, 0, 600, true);
    let [a, b] = asked(&acts)[..] else { panic!("{acts}") };
    t.answer(a, "Kept", 600);
    t.answer(b, "Kept", 600);
    let opened = |plan: &[u64], at: u64| plan.iter().map(|r| (*r, at)).collect::<Vec<_>>();
    assert!(none(&t.rule(&[b], &opened(&t.plan(), 600), 600 + RACK_WITHIN - 1)), "29 s");
    let mut at = 600;
    let mut dropped = Vec::new();
    loop {
        let here = *t.kept().iter().find(|r| **r != b).expect("a kept beside b");
        let acts = t.rule(&[b], &opened(&t.plan(), at), at + RACK_WITHIN);
        if released(&acts).is_empty() {
            break;
        }
        dropped.push(here);
        at += RACK_WITHIN + DRAW_AT_MOST_EVERY;
        let acts = t.look(&t.plan(), 1, at, true);
        let [n] = added(&acts)[..] else { panic!("{acts}") };
        at += 10;
        assert_eq!(asked(&t.look(&t.plan(), 0, at, true)), vec![n]);
        t.answer(n, "Kept", at);
        assert!(dropped.len() < 4, "{dropped:?}");
    }
    assert_eq!(dropped.len(), 2, "every relay but the rack and the last let go: {dropped:?}");
    let last = *t.kept().iter().find(|r| **r != b).unwrap();
    let acts = t.rule(&[b], &opened(&t.plan(), at), 600 + RACK_WITHIN + LEFT_OUT_FOR);
    assert_eq!(released(&acts), vec![last], "an hour on");
    t.done()
}

fn older_ask() -> Value {
    let mut t = Trace::new(
        "older-ask-dropped",
        "A start relay asked, lost before it answers and asked again once back: the first ask's time running out, \
         and its late answer, change nothing; the second ask's answer is taken.",
        6,
        &[1, 2, 3],
    );
    let acts = t.look(&[1, 2, 3], 0, 600, true);
    let [a, b] = asked(&acts)[..] else { panic!("{acts}") };
    let first = t.ask_of(a).unwrap();
    t.answer(b, "Kept", 601);
    t.look(&[b], 0, 610, false);
    assert_eq!(asked(&t.look(&[a, b], 0, 620, false)), vec![a]);
    let second = t.ask_of(a).unwrap();
    assert_ne!(first, second);
    assert!(none(&t.timeout(a, first, 630)));
    assert!(none(&t.answer_ask(a, first, "Kept", 631)));
    assert!(added(&t.look(&[a, b], 0, 700, true)).is_empty(), "still asking a");
    t.answer_ask(a, second, "Kept", 701);
    assert_eq!(t.kept().len(), 2);
    t.done()
}

fn start_few_up() -> Value {
    let mut t = Trace::new(
        "start-few-up",
        "No start relay up for 5 minutes: one more drawn for place 0, the oldest start relay let go (a full \
         plan); up before ten minutes, not asked until then. At ten minutes it is asked, the one start relay up \
         asked for place 1, and the one never up let go and left out.",
        6,
        &[1, 2, 3],
    );
    assert!(none(&t.look(&[], 0, 299, true)));
    let acts = t.look(&[], 0, 300, true);
    let [n] = added(&acts)[..] else { panic!("{acts}") };
    assert_eq!(released(&acts), vec![1]);
    assert!(none(&t.look(&[2, n], 0, 400, true)), "up, asked only at ten minutes");
    let acts = t.look(&[2, n], 0, 600, true);
    assert_eq!(asked(&acts), vec![n, 2]);
    assert_eq!(released(&acts), vec![3]);
    t.answer(n, "Kept", 601);
    t.answer(2, "Kept", 602);
    assert_eq!(t.kept().len(), 2);
    t.done()
}

/// The file the traces give.
fn file() -> Value {
    json!({
        "format": FORMAT,
        "machine": "keep_two",
        "about": "A home's racks kept (node-net src/book.rs, Links and Keep), written by \
                  book::keep_traces for the Lean lane's address book version 4.",
        "constants": constants(),
        "traces": [
            lost_rack(),
            outage(),
            daily(),
            full_and_refused(),
            full_cap(),
            no_rack_guard(),
            older_ask(),
            start_few_up(),
        ],
    })
}

/// The file's text: each step on a line of its own.
fn text(file: &Value) -> String {
    let mut s = String::from("{\n");
    for k in ["format", "machine", "about", "constants"] {
        s += &format!("{}:{},\n", json!(k), file[k]);
    }
    s += "\"traces\":[\n";
    let traces = file["traces"].as_array().unwrap();
    for (i, t) in traces.iter().enumerate() {
        s += "{";
        for k in ["id", "covers", "relays", "start", "started", "times", "initial"] {
            s += &format!("{}:{},\n", json!(k), t[k]);
        }
        s += "\"steps\":[\n";
        let steps = t["steps"].as_array().unwrap();
        for (j, step) in steps.iter().enumerate() {
            // The event first, then what came of it.
            s += &format!(
                "{{\"event\":{},\"events\":{},\"acts\":{},\"state\":{}}}",
                step["event"], step["events"], step["acts"], step["state"]
            );
            s += if j + 1 < steps.len() { ",\n" } else { "\n" };
        }
        s += if i + 1 < traces.len() { "]},\n" } else { "]}\n" };
    }
    s += "]}\n";
    s
}

/// The file is what the traces give, and replays against the Rust.
#[test]
fn the_keep_two_traces_are_the_file() {
    let path = path();
    let on_file: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e}; write it with: cargo test -p node-net --lib -- --ignored write_keep_two_traces",
            path.display()
        )
    }))
    .unwrap();
    assert_eq!(on_file["format"], FORMAT);
    assert!(replay_all(&on_file["constants"], &on_file["traces"]) > 0);
    let now = file();
    assert_eq!(serde_json::from_str::<Value>(&text(&now)).unwrap(), now, "the text holds the traces");
    assert!(on_file == now, "the traces changed: write the file again (write_keep_two_traces)");
}

/// Writes `crates/node-net/vectors/keep_two.json`. Run by hand.
#[test]
#[ignore = "writes crates/node-net/vectors/keep_two.json; run by hand"]
fn write_keep_two_traces() {
    let path = path();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text(&file())).unwrap();
}

/// The Lean lane's address book version 4 against the Rust: every file
/// of `vectors/sm/address_book` of version 4 carries keep-two's traces as
/// `keep_two`, with `keep_two_constants`, in this module's form, each
/// replayed against [`Links`]. Skips while there is none.
#[test]
fn address_book_version_4_vectors_replay() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm/address_book");
    let mut files = 0;
    for f in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
        let p = f.path();
        if p.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let file: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        if file["version"].as_u64() != Some(LEAN_VERSION) {
            continue;
        }
        assert!(file.get("keep_two").is_some(), "{}: version {LEAN_VERSION} with no keep_two traces", p.display());
        let steps = replay_all(&file["keep_two_constants"], &file["keep_two"]);
        eprintln!("{}: the Rust agrees with its {steps} keep-two steps", p.display());
        files += 1;
    }
    if files == 0 {
        eprintln!("{}: no file of version {LEAN_VERSION} yet; skipped", dir.display());
    }
}
