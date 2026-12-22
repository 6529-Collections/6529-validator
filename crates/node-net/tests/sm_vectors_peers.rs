//! The vectors of node-net's machines of peers (the common format
//! `6529-sm-vectors/1`): `onion_health`, `redial`, `mesh_alert`,
//! `home_hosts`, `own_record` and `address_book`, and the check of a
//! received peer record
//! (`peer_record`, cases of kind `verify`: `records::verify`). Every
//! file under `vectors/sm/<machine>` runs: `step` of each case must give
//! exactly what it expects. A file names the machine's version, and one
//! for another version, or with none, is refused. Each machine must have
//! at least one case: a missing or empty folder fails, as the join and
//! connect runners do. `write_samples` (by hand) writes samples taken from
//! the machines for the vectors' authors: every variant's encoding as the
//! Rust gives it.

use std::path::{Path, PathBuf};

use node_net::records::{self, PeerRecord, RecordState, Roles, Unsigned};
use node_net::sm::{address_book, home_hosts, mesh_alert, onion_health, own_record, redial};
use p2p::sm::peer_table::{FailKind, Outcome};
use p2p::tor::OnionState;
use p2p::{Keypair, Multiaddr, PeerId};
use serde_json::{json, Value};

const S: u64 = 1000;
const ONION: &str = "/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid:6529";

/// One recorded step: the configuration (or null), the state before, the
/// event, the time, and what came of it.
type Case = (Value, Value, Value, Value, Value);

fn onion_samples() -> Vec<Case> {
    use onion_health::{step, Action, Event, OnionHealth, Outcome as Done, Slot};
    let mut out = Vec::new();
    // A rack's service, then a home's (version 3's home rules).
    for home in [false, true] {
        let mut s = OnionHealth::started(0, home);
        let mut now = 0;
        let mut queue: Vec<Event> = Vec::new();
        for i in 0..240u64 {
            let (arti, ready) = match i {
                0..=20 => (OnionState::Bootstrapping, true),
                21..=120 => (OnionState::Running, true),
                121..=160 => (OnionState::Broken, false),
                _ => (OnionState::Running, true),
            };
            // Started down until Tor's first READY (version 3: launched
            // then), closed at the end.
            let slot = match i {
                0..=4 => Slot::Waiting,
                239 => Slot::Closed,
                _ => Slot::Running,
            };
            let ready = ready && i >= 3;
            queue.push(Event::Tick {
                arti,
                problem: None,
                tor_ready: ready,
                slot,
                // A new proxy replaced the Tor client for two looks.
                on_current_client: !(60..62).contains(&i),
                outbound_ok: (i / 30) % 2 == 0,
                upload_failing: (10..25).contains(&i),
            });
            if i == 200 {
                queue.push(Event::Woke { gap: 40 * 60 * S });
            }
            while let Some(e) = queue.pop() {
                let before = s.clone();
                let (after, fx) = step(s, e.clone(), now);
                out.push((Value::Null, json!(before), json!(e), json!(now), json!({ "state": after, "effects": fx })));
                for f in &fx {
                    match f {
                        onion_health::Effect::Probe => {
                            let r =
                                if (i / 7) % 2 == 0 { Err("tor operation timed out".to_string()) } else { Ok(4000) };
                            queue.push(Event::Probed(r));
                        }
                        onion_health::Effect::Act(a) => {
                            let outcome = if *a == Action::RestartTor { Done::RestartedNotRebuilt } else { Done::Ok };
                            queue.push(Event::Done { action: *a, outcome, words: "done".into() });
                        }
                        _ => {}
                    }
                }
                s = after;
            }
            now += 30 * S;
        }
    }
    out
}

fn redial_samples() -> Vec<Case> {
    use redial::{step, Cfg, Event, Plan};
    let peers: Vec<PeerId> = (0..3).map(|_| PeerId::random()).collect();
    let addr = |p: &PeerId| -> Multiaddr { ONION.parse::<Multiaddr>().unwrap().with_p2p(*p).unwrap() };
    let mut out = Vec::new();
    for tor in [true, false] {
        let cfg = Cfg::new(tor, false, 7);
        let mut s = Plan::default();
        let mut now = 0;
        let feed = |s: &mut Plan, e: Event, now: u64, out: &mut Vec<Case>| -> Vec<redial::Effect> {
            let before = s.clone();
            let (after, fx) = step(&cfg, std::mem::take(s), e.clone(), now);
            out.push((json!(cfg), json!(before), json!(e), json!(now), json!({ "state": after, "effects": fx })));
            *s = after;
            fx
        };
        for p in &peers {
            feed(&mut s, Event::Add { addr: addr(p) }, now, &mut out);
        }
        let outcomes = [
            Some(Outcome::Failed(FailKind::NotFound)),
            Some(Outcome::ClosedBeforeIdentify),
            Some(Outcome::Failed(FailKind::Timeout)),
            Some(Outcome::OtherNetwork),
            Some(Outcome::Identified),
            None,
        ];
        let mut k = 0;
        for i in 0..120u64 {
            let up = if (60..80).contains(&i) { vec![peers[0]] } else { vec![] };
            let tick = Event::Tick {
                up: up.into_iter().collect(),
                tor_ready: i % 17 != 0,
                proven: i % 17 != 0 && i % 5 != 0,
                tor_generation: i / 50,
            };
            let fx = feed(&mut s, tick, now, &mut out);
            for f in fx {
                if let redial::Effect::Dial { peer, dial, .. } = f {
                    let outcome = outcomes[k % outcomes.len()];
                    k += 1;
                    feed(&mut s, Event::Result { peer, dial, outcome }, now + S / 2, &mut out);
                }
            }
            if i == 30 {
                feed(&mut s, Event::Broken { peer: peers[1], addrs: vec![addr(&peers[1])] }, now, &mut out);
            }
            if i == 90 {
                feed(&mut s, Event::Wake { gap: 20 * 60 * S }, now, &mut out);
            }
            if i == 100 {
                feed(&mut s, Event::DropAddr { addr: addr(&peers[2]) }, now, &mut out);
            }
            now += 5 * S;
        }
    }
    out
}

fn mesh_samples() -> Vec<Case> {
    use mesh_alert::{step, MeshAlert, Tick};
    use node_net::network::VoteSent;
    let mut out = Vec::new();
    let mut s = MeshAlert::default();
    for i in 0..80u64 {
        let t = Tick {
            peers: if i < 70 { 3 } else { 0 },
            votes_peers: usize::from(i % 30 == 29),
            last_vote: if i > 40 { Some(VoteSent::Sent) } else { None },
        };
        let now = i * 30 * S;
        let (after, fx) = step(s, t, now);
        out.push((Value::Null, json!(s), json!(t), json!(now), json!({ "state": after, "effects": fx })));
        s = after;
    }
    out
}

/// A walk through every state and event of the onion host's machine: the
/// node's start, Snowflake on and off (with a way that flaps), the setting
/// off and on, a failed start, a host that ended by itself, and events out
/// of turn.
fn home_samples() -> Vec<Case> {
    use home_hosts::{step, Cfg, Event, Look, OnionHost};
    let cfg = Cfg::default();
    let look = |wanted, over_snowflake, tor_ready| Event::Look(Look { wanted, over_snowflake, tor_ready });
    let script: Vec<(Event, u64)> = vec![
        (look(false, false, false), 0),
        (look(true, false, false), 5 * S),
        (look(true, false, true), 6 * S),
        (Event::Started { ok: true }, 7 * S),
        (look(true, false, true), 10 * S),
        (Event::Started { ok: true }, 11 * S),
        (look(true, true, true), 15 * S),
        (look(true, true, true), 16 * S),
        (Event::Stopped, 17 * S),
        (look(true, true, true), 20 * S),
        (look(true, false, true), 25 * S),
        (look(true, true, true), 85 * S),
        (look(true, false, false), 90 * S),
        (look(true, false, true), 95 * S),
        (look(true, false, true), 214 * S),
        (look(true, false, true), 215 * S),
        (Event::Started { ok: false }, 216 * S),
        (look(true, false, true), 220 * S),
        (look(true, false, true), 340 * S),
        (Event::Started { ok: true }, 341 * S),
        (Event::Stopped, 400 * S),
        (look(false, false, true), 405 * S),
        (look(true, false, true), 410 * S),
        (Event::Stopped, 411 * S),
        (Event::Started { ok: true }, 412 * S),
        (look(false, false, true), 415 * S),
        (Event::Started { ok: false }, 416 * S),
        (Event::Stopped, 420 * S),
        (look(true, true, true), 425 * S),
        (look(false, true, true), 430 * S),
        (look(true, true, false), 435 * S),
        // Out of turn while held, then while off.
        (Event::Started { ok: true }, 436 * S),
        (Event::Stopped, 437 * S),
        (look(false, false, true), 438 * S),
        (Event::Started { ok: false }, 439 * S),
        (Event::Stopped, 440 * S),
    ];
    let mut out = Vec::new();
    let mut s = OnionHost::default();
    for (e, now) in script {
        let (after, fx) = step(&cfg, s, e, now);
        out.push((json!(cfg), json!(s), json!(e), json!(now), json!({ "state": after, "effects": fx })));
        s = after;
    }
    out
}

/// A walk through every state and event of the own record's machine at
/// home and on a relay: the first record once the service is up, full at
/// the cap and open again, down and up, a withdrawal whose save fails, a
/// look while signing that asks for another record, the same record made
/// again an hour before it expires, the next window, a relay's public
/// address, starts with the same identity and a new one (one while
/// signing), and saves out of turn. Each case's result names the record
/// handed out (`given`).
fn own_samples() -> Vec<Case> {
    use own_record::{step, Cfg, Event, Look, OwnRecord, Reach};
    const T: u64 = 1_794_000_000;
    let cfg = Cfg::default();
    let up = || Reach::Up { addr: ONION.into() };
    let home = |reach, inbound| Event::Look(Look { reach, public: None, inbound, cap: 40 });
    let relay =
        |reach| Event::Look(Look { reach, public: Some("/ip4/198.51.100.7/tcp/4001".into()), inbound: 0, cap: 64 });
    let saved = |ok| Event::Saved { ok };
    let restarted = |last_seq, same_identity| Event::Restarted { last_seq, same_identity };
    let script: Vec<(Event, u64)> = vec![
        (restarted(T + 3, false), T),
        (home(Reach::Unknown, 0), T),
        (home(Reach::Down, 0), T + 30),
        (saved(true), T + 31),
        (home(up(), 0), T + 60),
        (home(up(), 1), T + 61),
        (saved(true), T + 62),
        (home(up(), 2), T + 90),
        (home(up(), 40), T + 120),
        (saved(true), T + 121),
        (home(up(), 39), T + 150),
        (saved(true), T + 151),
        // Down, and the save fails: nothing is handed out.
        (home(Reach::Down, 0), T + 180),
        (saved(false), T + 181),
        (home(Reach::Down, 0), T + 210),
        (saved(true), T + 211),
        (home(Reach::Down, 0), T + 240),
        (home(Reach::Unknown, 0), T + 270),
        (home(up(), 0), T + 900),
        (saved(true), T + 901),
        // Full asked, then down while it is signed: the full record is
        // saved but not handed out.
        (home(up(), 40), T + 930),
        (home(Reach::Down, 0), T + 931),
        (saved(true), T + 932),
        (home(Reach::Down, 0), T + 960),
        (saved(true), T + 961),
        (home(up(), 0), T + 990),
        (saved(true), T + 991),
        // The record made at T + 990 expires at T + 21600: made again from
        // an hour before, not a second sooner.
        (home(up(), 0), T + 4 * 3600),
        (home(up(), 0), T + 17_999),
        (home(up(), 0), T + 18_000),
        (saved(true), T + 18_001),
        (saved(true), T + 18_002),
        (saved(false), T + 18_003),
        // Starts: the same identity keeps the record, given again at the
        // first look; a start while signing burns the number; a new
        // identity starts with none.
        (restarted(0, true), T + 18_100),
        (home(up(), 0), T + 18_130),
        (home(up(), 40), T + 18_160),
        (restarted(T + 18_000, true), T + 18_161),
        (home(up(), 40), T + 18_190),
        (saved(true), T + 18_191),
        (restarted(0, false), T + 18_200),
        (home(Reach::Down, 0), T + 18_230),
        (home(up(), 0), T + 18_260),
        (saved(true), T + 18_261),
    ];
    let mut out = Vec::new();
    let mut s = OwnRecord::default();
    for (e, now) in script {
        let (after, fx) = step(&cfg, s.clone(), e.clone(), now);
        let given = own_record::given(&after).cloned();
        out.push((
            json!(cfg),
            json!(s),
            json!(e),
            json!(now),
            json!({ "state": after, "effects": fx, "given": given }),
        ));
        s = after;
    }
    let script: Vec<(Event, u64)> = vec![
        (restarted(0, false), T),
        (relay(up()), T),
        (saved(true), T),
        (relay(Reach::Down), T + 30),
        (saved(true), T + 30),
        (relay(Reach::Unknown), T + 60),
        (relay(up()), T + 90),
        (saved(true), T + 90),
    ];
    let mut s = OwnRecord::default();
    for (e, now) in script {
        let (after, fx) = step(&cfg, s.clone(), e.clone(), now);
        let given = own_record::given(&after).cloned();
        out.push((
            json!(cfg),
            json!(s),
            json!(e),
            json!(now),
            json!({ "state": after, "effects": fx, "given": given }),
        ));
        s = after;
    }
    // An unreachable record is made again from an hour before it expires,
    // as any record is, and not a second sooner (the record made at T + 30
    // expires at T + 21000).
    let script: Vec<(Event, u64)> = vec![
        (restarted(0, false), T),
        (home(up(), 0), T),
        (saved(true), T),
        (home(Reach::Down, 0), T + 30),
        (saved(true), T + 30),
        (home(Reach::Down, 0), T + 3600),
        (home(Reach::Down, 0), T + 17_399),
        (home(Reach::Down, 0), T + 17_400),
        (saved(true), T + 17_401),
    ];
    let mut s = OwnRecord::default();
    for (e, now) in script {
        let (after, fx) = step(&cfg, s.clone(), e.clone(), now);
        let given = own_record::given(&after).cloned();
        out.push((
            json!(cfg),
            json!(s),
            json!(e),
            json!(now),
            json!({ "state": after, "effects": fx, "given": given }),
        ));
        s = after;
    }
    out
}

/// Protocol time of the record cases: on the grid, plus 7 minutes.
const RECORD_NOW: u64 = 1_794_000_000 + 420;
/// The network of the record cases.
const RECORD_NID: [u8; 32] = [0x30; 32];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// What `records::verify` gives, as JSON.
fn verdict(r: Result<PeerRecord, records::Refusal>) -> Value {
    match r {
        Ok(r) => json!({ "ok": {
            "peer_id": r.peer_id().map(|p| p.to_base58()),
            "state": r.state,
            "roles": r.roles,
            "seq": r.seq,
            "expires": r.expires,
            "addrs": r.addrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
        }}),
        Err(why) => json!({ "refused": why }),
    }
}

/// One case of `verify`: a record, the time, the record held for its peer
/// (its seq and bytes), and what came of it.
fn verify_case(bytes: &[u8], held: Option<(u64, &[u8])>) -> Value {
    verify_case_at(bytes, held, RECORD_NOW)
}

/// [`verify_case`] at protocol time `now`.
fn verify_case_at(bytes: &[u8], held: Option<(u64, &[u8])>, now: u64) -> Value {
    let expect = verdict(records::verify(bytes, &RECORD_NID, now, held));
    json!({
        "kind": "verify",
        "record": hex(bytes),
        "network_id": hex(&RECORD_NID),
        "now": now,
        "held": held.map(|(seq, b)| json!({ "seq": seq, "record": hex(b) })),
        "expect": expect,
    })
}

/// A record of every kind `verify` takes, and one breaking each of its
/// rules, from fixed keys (Ed25519 signatures don't vary).
fn record_samples() -> Vec<Value> {
    let key = |seed: u8| Keypair::ed25519_from_bytes([seed; 32]).unwrap();
    let grid = records::on_grid(RECORD_NOW);
    let good = grid + records::MAX_AHEAD - records::GRID;
    let home = |seq: u64, expires: u64, addrs: &[&str]| Unsigned {
        network_id: RECORD_NID,
        state: RecordState::Open,
        roles: Roles::default(),
        seq,
        expires,
        addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
    };
    let relay = |addrs: &[&str]| Unsigned { roles: Roles { relay: true, archive: false }, ..home(grid, good, addrs) };
    let sign = |u: &Unsigned, seed: u8| PeerRecord::sign(u, &key(seed)).unwrap().1;
    let mut out = Vec::new();
    let ok_home = sign(&home(grid, good, &[ONION]), 1);
    out.push(verify_case(&ok_home, None));
    out.push(verify_case(&sign(&relay(&[ONION, "/ip4/198.51.100.7/tcp/4001"]), 2), None));
    out.push(verify_case(&sign(&relay(&["/ip6/2001:db8::7/udp/4001/quic-v1"]), 2), None));
    let archive = Unsigned { roles: Roles { relay: true, archive: true }, state: RecordState::Full, ..relay(&[ONION]) };
    out.push(verify_case(&sign(&archive, 3), None));
    let gone = Unsigned { state: RecordState::Unreachable, ..home(grid + 1, good, &[ONION]) };
    out.push(verify_case(&sign(&gone, 1), None));
    // Altered under the signature, and signed by another key.
    for i in [40, 69, 72, 80, ok_home.len() - 1] {
        let mut bad = ok_home.clone();
        bad[i] ^= 1;
        out.push(verify_case(&bad, None));
    }
    let mut swapped = PeerRecord::decode(&sign(&home(grid, good, &[ONION]), 4)).unwrap();
    swapped.key = PeerRecord::decode(&ok_home).unwrap().key;
    out.push(verify_case(&swapped.encode().unwrap(), None));
    // A key that is no Ed25519 point.
    let mut off_curve = PeerRecord::decode(&ok_home).unwrap();
    off_curve.key = (0u8..=255)
        .map(|b| [b; 32])
        .find(|k| p2p::identity::ed25519::PublicKey::try_from_bytes(k).is_err())
        .expect("a 32-byte string off the curve");
    out.push(verify_case(&off_curve.encode().unwrap(), None));
    // Another chain's.
    out.push(verify_case(&sign(&Unsigned { network_id: [0x31; 32], ..home(grid, good, &[ONION]) }, 1), None));
    // A home's with an IP address or two addresses; a relay's with an
    // address no record holds, or two of one kind.
    for a in
        [&["/ip4/203.0.113.9/tcp/4001"][..], &["/ip4/192.168.1.20/tcp/4001"], &[ONION, "/ip4/203.0.113.9/tcp/4001"]]
    {
        out.push(verify_case(&sign(&home(grid, good, a), 1), None));
    }
    let with_p2p = format!("/ip4/198.51.100.7/tcp/4001/p2p/{}", key(2).public().to_peer_id());
    for a in [
        &["/ip4/10.0.0.5/tcp/4001"][..],
        &["/ip4/127.0.0.1/tcp/4001"],
        &["/ip4/100.64.1.1/tcp/4001"],
        &["/ip6/fd00::1/tcp/4001"],
        &["/ip6/::ffff:192.168.1.1/tcp/4001"],
        &["/ip4/198.51.100.7/udp/4001"],
        &["/dns4/validator.example/tcp/4001"],
        &[with_p2p.as_str()],
        &["/ip4/198.51.100.7/tcp/4001", "/ip4/203.0.113.9/tcp/4001"],
        &[ONION, "/onion3/abcdefgh234567abcdefgh234567abcdefgh234567abcdefgh234567:6529"],
    ] {
        out.push(verify_case(&sign(&relay(a), 2), None));
    }
    // Expiry off the grid, too far ahead, past.
    out.push(verify_case(&sign(&home(grid, good + 1, &[ONION]), 1), None));
    out.push(verify_case(
        &sign(&home(grid, records::on_grid(RECORD_NOW + records::MAX_AHEAD) + 600, &[ONION]), 1),
        None,
    ));
    out.push(verify_case(&sign(&home(grid, grid, &[ONION]), 1), None));
    // At its expiry it has expired; a second before, it hasn't. At the
    // edge of 6 hours ahead it is taken.
    out.push(verify_case_at(&sign(&home(grid, good, &[ONION]), 1), None, good));
    out.push(verify_case_at(&sign(&home(grid, good, &[ONION]), 1), None, good - 1));
    out.push(verify_case_at(&sign(&home(grid, good, &[ONION]), 1), None, good - records::MAX_AHEAD));
    out.push(verify_case_at(&sign(&home(grid, good, &[ONION]), 1), None, good - records::MAX_AHEAD - 1));
    // Against the record held: older, the same, the same seq with other
    // bytes, newer.
    let newer = sign(&home(grid + 1, good, &[ONION]), 1);
    let other = sign(&Unsigned { state: RecordState::Full, ..home(grid + 1, good, &[ONION]) }, 1);
    out.push(verify_case(&ok_home, Some((grid + 1, &newer))));
    out.push(verify_case(&newer, Some((grid + 1, &newer))));
    out.push(verify_case(&other, Some((grid + 1, &newer))));
    out.push(verify_case(&newer, Some((grid, &ok_home))));
    // Not a record: empty, cut short, a byte too many, another version,
    // an unknown state or role, no address.
    let mut v2 = ok_home.clone();
    v2[3] = 2;
    let mut state = ok_home.clone();
    state[68] = 4;
    let mut role = ok_home.clone();
    role[69] = 4;
    let mut none = ok_home.clone();
    none[86] = 0;
    for junk in
        [vec![], ok_home[..ok_home.len() - 1].to_vec(), [ok_home.clone(), vec![0]].concat(), v2, state, role, none]
    {
        out.push(verify_case(&junk, None));
    }
    // A relay's NAT64 local-use or IPv4-translated address: a network's
    // own, never public (added after the cases above, so their numbers
    // stay).
    for a in ["/ip6/64:ff9b:1::c633:6407/tcp/4001", "/ip6/::ffff:0:c633:6407/tcp/4001"] {
        out.push(verify_case(&sign(&relay(&[a]), 2), None));
    }
    // A private address and an expiry off the grid: the addresses are
    // checked first, so a check of the grid before them shows here.
    out.push(verify_case(&sign(&Unsigned { expires: good + 1, ..relay(&["/ip4/10.0.0.5/tcp/4001"]) }, 2), None));
    // The third review's IPv6 ranges (verify/47 to verify/51, added last so
    // the ids before them stay): 6to4 judged by the IPv4 address inside, a
    // private one and a public one; benchmarking, discard-only and Teredo
    // refused.
    for a in [
        "/ip6/2002:c0a8:101::1/tcp/4001",
        "/ip6/2002:c633:6407::1/tcp/4001",
        "/ip6/2001:2::7/tcp/4001",
        "/ip6/100::7/tcp/4001",
        "/ip6/2001:0:c633:6407::1/tcp/4001",
    ] {
        out.push(verify_case(&sign(&relay(&[a]), 2), None));
    }
    out
}

/// The asker of every `address_book` case's `answer`: the peer of the
/// Ed25519 key of 32 bytes of 0xAA, in no book.
fn book_asker() -> address_book::Peer {
    address_book::Peer(Keypair::ed25519_from_bytes([0xAA; 32]).unwrap().public().to_peer_id())
}

/// What an `address_book` case expects: the state and effects, then the
/// two queries on the new state: `answer_sample` to [`book_asker`] (a
/// home), and `fallback_sample` of 3 with `rand = now`, plain and with the
/// preference.
fn book_expect(
    cfg: &address_book::Cfg,
    to: &address_book::Book,
    fx: &[address_book::Effect],
    now: address_book::Now,
) -> Value {
    use address_book::{answer_sample, fallback_sample, Asker};
    let none = std::collections::BTreeSet::new();
    let answer: Vec<_> =
        answer_sample(cfg, to, &book_asker(), Asker::Home, now, &none).into_iter().map(|r| r.peer).collect();
    json!({
        "state": to,
        "effects": fx,
        "answer": answer,
        "fallback": fallback_sample(cfg, to, 3, now, now.mono, &none, false),
        "fallback_preferred": fallback_sample(cfg, to, 3, now, now.mono, &none, true),
    })
}

/// Three walks through the address book as decided on 10 November: a home
/// (Teller, the coin flip, relay-sourced, answering with its own record
/// only), a relay (first-hand only, the coin flip), and a small home whose
/// entries build up the checks the fallback needs. Each step's dials are
/// answered at once: reached, except peers whose number is a multiple of 5
/// (`Other`), of 7 (`OnionNotFound`) and of 11 (`TorNotReady`), and every
/// dial fails (`Other`) from 30 days on.
fn book_samples() -> Vec<Case> {
    use address_book::{step, Book, Cfg, Effect, Event, Fail, Link, Now, Outcome, Peer, Purpose, Rec, Rule, Via};
    const T: u64 = 1_794_000_000;
    // The monotonic clock starts apart from protocol time, so every
    // comparison shows which clock it takes; and the protocol clock steps
    // forward two hours from T + 5000 to T + 9000, then back.
    const MONO0: u64 = 50_000;
    let at =
        |t: u64| Now { protocol: if (T + 5000..T + 9000).contains(&t) { t + 7200 } else { t }, mono: t - T + MONO0 };
    const DAY: u64 = 86_400;
    let peer = |i: u8| Peer(Keypair::ed25519_from_bytes([i; 32]).unwrap().public().to_peer_id());
    let addr = |i: u8| format!("/onion3/{:0>56}:6529", i);
    let rec = |i: u8, seq: u64, now: u64| Rec {
        peer: peer(i),
        seq,
        expires: now + 5 * 3600,
        state: RecordState::Open,
        addrs: vec![addr(i)],
        bytes: vec![i, seq as u8],
    };
    let number = |p: &Peer| (1..=80u8).find(|i| peer(*i) == *p).unwrap_or(0);
    let outcome = |p: &Peer, now: u64| match number(p) {
        _ if now >= T + 30 * DAY => Outcome::Failed(Fail::Other),
        n if n % 11 == 0 => Outcome::Failed(Fail::TorNotReady),
        n if n % 7 == 0 => Outcome::Failed(Fail::OnionNotFound),
        n if n % 5 == 0 => Outcome::Failed(Fail::Other),
        _ => Outcome::Reached,
    };
    let mut out = Vec::new();
    let walk = |cfg: Cfg, script: Vec<(Event, u64)>, out: &mut Vec<Case>| {
        let mut b = Book::new(&cfg, [7; 32]);
        for (e, t) in script {
            let now = at(t);
            let mut queue = vec![e];
            while let Some(e) = queue.pop() {
                let before = b.clone();
                let (to, fx) = step(&cfg, b, e.clone(), now);
                out.push((json!(cfg), json!(before), json!(e), json!(now), book_expect(&cfg, &to, &fx, now)));
                for f in fx.iter().rev() {
                    match f {
                        Effect::Dial { peer, addr, purpose, .. } => {
                            let o = outcome(peer, t);
                            if *purpose == Purpose::Outbound && o == Outcome::Reached {
                                queue.push(Event::Connected { peer: *peer, link: Link::Mesh });
                            }
                            queue.push(Event::Dialed {
                                peer: *peer,
                                addr: addr.clone(),
                                outcome: o,
                                purpose: *purpose,
                            });
                        }
                        Effect::Close(p) => queue.push(Event::Disconnected { peer: *p }),
                    }
                }
                b = to;
            }
        }
    };
    let home = Cfg { relay_sourced: true, ..Cfg::home(Rule::Teller) };
    // 1. A home: most records from one relay, all reachable, so its 8
    // Tried slots collide; a few from a second relay.
    let mut script: Vec<(Event, u64)> =
        vec![(Event::Started { rand: 1 }, T), (Event::Connected { peer: peer(1), link: Link::Relay }, T)];
    let reachable = [12u8, 13, 16, 17, 18, 19, 23, 24, 26, 27, 29, 31, 32, 34, 36, 37, 38, 39, 41, 43, 46, 47];
    for (n, i) in reachable.into_iter().enumerate() {
        script.push((Event::Learned { record: rec(i, 1, T), source: peer(1), via: Via::Relay }, T + n as u64));
    }
    for i in [14u8, 15, 21, 25, 30] {
        script.push((Event::Learned { record: rec(i, 1, T), source: peer(2), via: Via::Relay }, T + 30 + u64::from(i)));
    }
    script.push((Event::Learned { record: rec(48, 1, T), source: peer(12), via: Via::Dialed }, T + 60));
    script.push((Event::Added { peer: peer(60), addr: addr(60) }, T + 51));
    for n in 0..50u64 {
        script.push((Event::Tick { rand: n.wrapping_mul(0x9E37_79B9_7F4A_7C15) }, T + 120 * (n + 1)));
        if n % 10 == 0 {
            script.push((Event::NeedOutbound { rand: n * 7919 }, T + 120 * (n + 1) + 1));
        }
    }
    script.push((Event::Rotate { rand: 5 }, T + 5000));
    script.push((Event::Learned { record: rec(12, 2, T + 5100), source: peer(2), via: Via::Relay }, T + 5100));
    let mut down = rec(42, 1, T + 5101);
    down.state = RecordState::Unreachable;
    script.push((Event::Learned { record: down, source: peer(2), via: Via::Relay }, T + 5101));
    script.push((Event::Disconnected { peer: peer(1) }, T + 5200));
    script.push((Event::Removed { peer: peer(60) }, T + 5300));
    script.push((Event::Started { rand: 2 }, T + 5400));
    script.push((Event::Rotate { rand: 6 }, T + 9000));
    for n in 0..12u64 {
        script.push((Event::Tick { rand: n + 99 }, T + 31 * DAY + 120 * n));
    }
    // A relay's record that ran out long ago, by protocol time: it adds no
    // peer.
    script.push((Event::Learned { record: rec(70, 1, T), source: peer(2), via: Via::Relay }, T + 31 * DAY + 2000));
    walk(home, script, &mut out);
    // 2. A relay: first-hand records, one outbound pick, so Tried entries
    // are answered.
    let relay = Cfg::relay_first_hand(Rule::Teller);
    let mut script: Vec<(Event, u64)> = vec![(Event::Started { rand: 3 }, T)];
    for i in 10..40u8 {
        script.push((Event::Learned { record: rec(i, 1, T), source: peer(i), via: Via::Inbound }, T + u64::from(i)));
    }
    script.push((Event::Learned { record: rec(50, 1, T), source: peer(10), via: Via::Inbound }, T + 50));
    script.push((Event::Learned { record: rec(51, 1, T), source: peer(2), via: Via::Relay }, T + 51));
    for n in 0..30u64 {
        script.push((Event::Tick { rand: n.wrapping_mul(0x2545_F491_4F6C_DD1D) }, T + 120 * (n + 1)));
    }
    script.push((Event::NeedOutbound { rand: 104_729 }, T + 3700));
    script.push((Event::Learned { record: rec(13, 2, T + 3710), source: peer(13), via: Via::Inbound }, T + 3710));
    script.push((Event::Rotate { rand: 8 }, T + 3720));
    for n in 0..4u64 {
        script.push((Event::Tick { rand: n + 77 }, T + 3720 + 120 * (n + 1)));
    }
    walk(relay, script, &mut out);
    // 3. A small home whose few entries are checked often enough for the
    // fallback.
    let mut script: Vec<(Event, u64)> = vec![(Event::Started { rand: 4 }, T)];
    for i in [12u8, 13, 16, 17] {
        script.push((Event::Learned { record: rec(i, 1, T), source: peer(1), via: Via::Relay }, T + u64::from(i)));
    }
    script.push((Event::Learned { record: rec(18, 1, T), source: peer(2), via: Via::Relay }, T + 20));
    for n in 0..100u64 {
        script.push((Event::Tick { rand: n.wrapping_mul(0x9E37_79B9_7F4A_7C15) }, T + 120 * (n + 1)));
    }
    script.push((Event::NeedOutbound { rand: 3 }, T + 12_200));
    script.push((Event::Rotate { rand: 9 }, T + 12_300));
    walk(home, script, &mut out);
    out
}

fn samples(machine: &str) -> Vec<Case> {
    match machine {
        "address_book" => book_samples(),
        "home_hosts" => home_samples(),
        "own_record" => own_samples(),
        "onion_health" => onion_samples(),
        "redial" => redial_samples(),
        "mesh_alert" => mesh_samples(),
        m => panic!("no machine {m}"),
    }
}

/// `step` of one case, as JSON.
fn run_case(machine: &str, id: &str, case: &Value) -> Value {
    // address_book's `now` is its two clocks (version 3); the others' a
    // number of protocol seconds.
    let now = if machine == "address_book" { 0 } else { case["now"].as_u64().unwrap_or_else(|| panic!("{id}: now")) };
    macro_rules! de {
        ($t:ty, $k:expr) => {
            serde_json::from_value::<$t>(case[$k].clone()).unwrap_or_else(|e| panic!("{id}: {}: {e}", $k))
        };
    }
    match machine {
        "onion_health" => {
            let (to, fx) =
                onion_health::step(de!(onion_health::OnionHealth, "state"), de!(onion_health::Event, "event"), now);
            json!({ "state": to, "effects": fx })
        }
        "redial" => {
            let (to, fx) =
                redial::step(&de!(redial::Cfg, "cfg"), de!(redial::Plan, "state"), de!(redial::Event, "event"), now);
            json!({ "state": to, "effects": fx })
        }
        "mesh_alert" => {
            let (to, fx) = mesh_alert::step(de!(mesh_alert::MeshAlert, "state"), de!(mesh_alert::Tick, "event"), now);
            json!({ "state": to, "effects": fx })
        }
        "home_hosts" => {
            let (to, fx) = home_hosts::step(
                &de!(home_hosts::Cfg, "cfg"),
                de!(home_hosts::OnionHost, "state"),
                de!(home_hosts::Event, "event"),
                now,
            );
            json!({ "state": to, "effects": fx })
        }
        "address_book" => {
            let cfg = de!(address_book::Cfg, "cfg");
            let at = de!(address_book::Now, "now");
            let (to, fx) =
                address_book::step(&cfg, de!(address_book::Book, "state"), de!(address_book::Event, "event"), at);
            book_expect(&cfg, &to, &fx, at)
        }
        "own_record" => {
            let (to, fx) = own_record::step(
                &de!(own_record::Cfg, "cfg"),
                de!(own_record::OwnRecord, "state"),
                de!(own_record::Event, "event"),
                now,
            );
            json!({ "state": to, "effects": fx, "given": own_record::given(&to) })
        }
        "peer_record" => {
            let field = |k: &str| unhex(case[k].as_str().unwrap_or_else(|| panic!("{id}: {k}")));
            let nid: [u8; 32] = field("network_id").try_into().unwrap_or_else(|_| panic!("{id}: network_id"));
            let held = case["held"].as_object().map(|h| {
                (h["seq"].as_u64().unwrap_or_else(|| panic!("{id}: held seq")), unhex(h["record"].as_str().unwrap()))
            });
            verdict(records::verify(&field("record"), &nid, now, held.as_ref().map(|(s, b)| (*s, b.as_slice()))))
        }
        m => panic!("no machine {m}"),
    }
}

/// The kind of every case of `machine`: `verify` for the record check,
/// `step` for the machines.
fn kind(machine: &str) -> &'static str {
    if machine == "peer_record" {
        "verify"
    } else {
        "step"
    }
}

/// The machine's version, as its transition log names it.
fn version(machine: &str) -> u32 {
    match machine {
        "onion_health" => onion_health::VERSION,
        "redial" => redial::VERSION,
        "mesh_alert" => mesh_alert::VERSION,
        "home_hosts" => home_hosts::VERSION,
        "own_record" => own_record::VERSION,
        "address_book" => address_book::VERSION,
        "peer_record" => records::VERSION,
        m => panic!("no machine {m}"),
    }
}

/// Runs one vector file; returns the cases run.
fn run_file(machine: &str, path: &Path) -> usize {
    let text = std::fs::read_to_string(path).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(file["format"], "6529-sm-vectors/1", "{}", path.display());
    assert_eq!(file["machine"], machine, "{}", path.display());
    let now = u64::from(version(machine));
    let v = file["version"].as_u64().unwrap_or_else(|| panic!("{}: no version (the machine is {now})", path.display()));
    assert_eq!(v, now, "{}: vectors of {machine} version {v}; the machine is version {now}", path.display());
    let cases = file["cases"].as_array().expect("cases");
    for case in cases {
        let id = case["id"].as_str().unwrap_or("?");
        assert_eq!(case["kind"], kind(machine), "{id}");
        assert_eq!(run_case(machine, id, case), case["expect"], "{}: {id}", path.display());
    }
    cases.len()
}

fn write_samples_to(machine: &str, path: &Path) {
    let cases: Vec<Value> = if machine == "peer_record" {
        record_samples()
            .into_iter()
            .enumerate()
            .map(|(i, mut c)| {
                c["id"] = json!(format!("{machine}/{i}"));
                c
            })
            .collect()
    } else {
        samples(machine)
            .into_iter()
            .enumerate()
            .map(|(i, (cfg, state, event, now, expect))| {
                json!({ "id": format!("{machine}/{i}"), "kind": "step", "cfg": cfg, "state": state, "event": event,
                        "now": now, "expect": expect })
            })
            .collect()
    };
    let file =
        json!({ "format": "6529-sm-vectors/1", "machine": machine, "version": version(machine), "cases": cases });
    std::fs::write(path, serde_json::to_string_pretty(&file).unwrap()).unwrap();
}

/// Where the vectors are: `vectors/sm/<machine>` at the repository's root.
fn dir(machine: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm").join(machine)
}

const MACHINES: [&str; 7] =
    ["onion_health", "redial", "mesh_alert", "home_hosts", "own_record", "address_book", "peer_record"];

/// Runs every file under `vectors/sm/<machine>` for each machine; a machine
/// with no case fails.
#[test]
fn the_vector_files_run() {
    for machine in MACHINES {
        let mut n = 0;
        if let Ok(rd) = std::fs::read_dir(dir(machine)) {
            for f in rd.flatten() {
                if f.path().extension().is_some_and(|x| x == "json") {
                    n += run_file(machine, &f.path());
                }
            }
        }
        assert!(n > 0, "{}: no case", dir(machine).display());
    }
}

/// Writes the samples of each machine to `<PEERS_SAMPLES>/<machine>.json`,
/// for the vectors' authors to read: every variant's encoding as the Rust
/// gives it. Run by hand.
#[test]
#[ignore = "writes files; run by hand with PEERS_SAMPLES=<folder>"]
fn write_samples() {
    let Ok(dir) = std::env::var("PEERS_SAMPLES") else { return };
    for machine in MACHINES {
        let path = Path::new(&dir).join(format!("{machine}.json"));
        write_samples_to(machine, &path);
        assert!(run_file(machine, &path) > 0);
    }
}

/// Replays vector files given by path, `PEERS_REPLAY=<file>[;<file>...]`,
/// each against its own machine: files the Lean lane sends back, checked
/// against the Rust before either side changes. Run by hand.
#[test]
#[ignore = "replays given files; run by hand with PEERS_REPLAY=<file>"]
fn replay_files() {
    let Ok(files) = std::env::var("PEERS_REPLAY") else { return };
    for f in files.split(';').filter(|f| !f.is_empty()) {
        let path = Path::new(f);
        let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let machine = file["machine"].as_str().expect("a machine").to_string();
        let n = run_file(&machine, path);
        eprintln!("{f}: the Rust agrees with its {n} cases of {machine}");
    }
}

/// A file that names no version is refused: the machine's forms change
/// with its version, and a file written for another would be read wrong.
#[test]
#[should_panic(expected = "no version")]
fn a_file_with_no_version_is_refused() {
    let path = std::env::temp_dir().join(format!("redial-noversion-{}.json", std::process::id()));
    std::fs::write(&path, r#"{"format":"6529-sm-vectors/1","machine":"redial","cases":[]}"#).unwrap();
    let r = std::panic::catch_unwind(|| run_file("redial", &path));
    let _ = std::fs::remove_file(&path);
    std::panic::resume_unwind(r.unwrap_err());
}

/// The onion arm's runs in vectors/sm/redial/onion.json, the model's own
/// (T12): the seven built-ins through a proven Tor, every onion dial failing
/// after 100 s and every plain one after 120 s, with k = 0, 1 or 2 plain
/// addresses each. Each run's first Tor restart offer lands within its
/// bound: 8-12, 9-14 and 14-18 minutes (k = 2 as measured over 100 seeds,
/// redial.rs `the_slowest_dials_offer_within_their_bound_for_any_seed`).
#[test]
fn the_onion_runs_offer_within_their_bounds() {
    let text = std::fs::read_to_string(dir("redial").join("onion.json")).expect("vectors/sm/redial/onion.json");
    let file: Value = serde_json::from_str(&text).unwrap();
    let cases = file["cases"].as_array().expect("cases");
    for (k, lo, hi) in [(0u64, 8u64, 12u64), (1, 9, 14), (2, 14, 18)] {
        let prefix = format!("onion/k{k}/");
        let first = cases
            .iter()
            .filter(|c| c["id"].as_str().is_some_and(|id| id.starts_with(&prefix)))
            .find(|c| {
                c["expect"]["effects"].as_array().is_some_and(|fx| fx.iter().any(|f| f.get("TorSuspect").is_some()))
            })
            .map(|c| c["now"].as_u64().expect("now"))
            .unwrap_or_else(|| panic!("k = {k}: no offer in the run"));
        assert!((lo * 60_000..=hi * 60_000).contains(&first), "k = {k}: the first offer at {} s", first / 1000);
    }
}
