//! Who takes part, and this node's connections (B96): the Network page's
//! accounts and keys from the roster, each key's day and days signed, its
//! newest report, and the peers connected with what each is.

mod common;

use common::*;
use node_api::ports::{InboundValidator, NetEvent, NetStatus, Network, PeerRef, SyncServer, TopicKind};
use node_api::status::Outcome;
use node_api::status::{
    MemberMachine, LINK_DIRECT, LINK_TOR, MEMBER_MISSED, MEMBER_NOT_KNOWN, MEMBER_NOT_YET, MEMBER_SIGNED, PEER_UNKNOWN,
    PEER_VALIDATOR, SOFTWARE_DEVELOPMENT,
};
use node_api::sync::{ObjectQuery, SyncAnswer, SyncRequest};
use node_api::PortError;
use protocol::messages::boundary;
use std::sync::Arc;
use std::time::Duration;

#[test]
fn the_network_view_lists_each_account_its_keys_and_their_days() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("members", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 600);
    // Node 3 goes off before the next day: its key hasn't signed it.
    sim.kill(3);
    sim.run_until(boundary(D0 + 2) + 6 * 3600, 600);
    let v = sim.node(0).status_api().network();
    let m = v.members.expect("node 0 holds today's roster");
    assert_eq!(m.cycle_day, D0 + 2);
    assert_eq!(m.accounts.len(), 4);
    assert_eq!(m.w, m.accounts.iter().map(|a| a.weight).sum::<u64>(), "every weight is part of W");
    assert!(m.signers_from.is_some_and(|f| f <= D0 + 1), "{:?}", m.signers_from);
    for a in &m.accounts {
        assert_eq!(a.machines.len(), 1);
        assert_eq!(a.machines[0].weight, a.weight);
        assert!(a.tdh >= a.weight, "TDH before the limit: {a:?}");
    }
    let of = |i: usize| {
        let wallet = ids[i].wallet.to_string();
        m.accounts.iter().find(|a| a.wallet == wallet).unwrap_or_else(|| panic!("account {i}: {:?}", m.accounts))
    };
    // This node's own account and key, and no other.
    assert!(of(0).own && of(0).machines[0].own);
    assert!((1..4).all(|i| !of(i).own && !of(i).machines[0].own));
    assert_eq!(of(0).machines[0].code, node_api::hex::key_code(&keys[0].public_key().to_bytes()));
    assert_eq!(of(0).machines[0].key_id, node_api::hex::h32(&kid(&keys[0])));
    for i in 0..3 {
        let k = &of(i).machines[0];
        assert_eq!(k.today, MEMBER_SIGNED, "node {i}: {k:?}");
        assert!(k.signed_unix.is_some_and(|t| t >= boundary(D0 + 2)), "node {i}: {k:?}");
        assert_eq!(k.last_signed_day, Some(D0 + 2));
        assert_eq!(k.first_signed_day, Some(D0), "node {i}: {k:?}");
        assert!(k.first_signed_sure, "the network's first day: {k:?}");
        assert_eq!((k.signed_7, k.signed_30), (2, 2), "D0 and D0 + 1: {k:?}");
        // rc.26: every day since the network's first is known here.
        assert_eq!((k.known_7, k.known_30, k.unknown_7, k.unknown_30), (2, 2, 0, 0), "node {i}: {k:?}");
        assert_eq!(k.unknown_after_last, Some(0), "node {i}: {k:?}");
        let r = k.report.as_ref().expect("its signed report");
        assert!(r.cycle_day > D0, "{r:?}");
        assert_eq!(r.software.as_deref(), Some(SOFTWARE_DEVELOPMENT));
        assert!(r.source_class.is_some());
    }
    let off = &of(3).machines[0];
    assert_eq!(off.today, MEMBER_NOT_YET);
    assert_eq!((off.signed_unix, off.last_signed_day), (None, Some(D0 + 1)));
    assert_eq!(off.signed_7, 2);
    assert_eq!(off.unknown_after_last, Some(0), "no day since is unknown here: {off:?}");
    // Heaviest first: four equal accounts, by wallet.
    let wallets: Vec<&str> = m.accounts.iter().map(|a| a.wallet.as_str()).collect();
    let mut sorted = wallets.clone();
    sorted.sort_unstable();
    assert_eq!(wallets, sorted);

    // The connections, once a round asked each peer which keys run on it.
    assert!(sim.node(0).status_api().network().connections.is_empty(), "no round yet");
    sim.node(0).refresh_peers();
    sim.step();
    let v = sim.node(0).status_api().network();
    // The sim still links node 3, which no longer answers: it named no
    // account.
    assert_eq!(v.connections.len(), 3, "{:?}", v.connections);
    let gone = v.connections.iter().find(|c| c.peer_id == peer(3).0).unwrap();
    assert_eq!((gone.role.as_str(), gone.accounts.len()), (PEER_UNKNOWN, 0));
    for c in v.connections.iter().filter(|c| c.peer_id != peer(3).0) {
        assert_eq!(c.role, PEER_VALIDATOR, "{c:?}");
        assert!([LINK_TOR, LINK_DIRECT].contains(&c.link.as_str()), "{c:?}");
        assert_eq!(c.accounts.len(), 1);
        assert_eq!(c.keys.len(), 1);
        assert!(!c.built_in);
    }
    let m = v.members.unwrap();
    let link = |i: usize| {
        let wallet = ids[i].wallet.to_string();
        m.accounts.iter().find(|a| a.wallet == wallet).unwrap().machines[0].link.clone()
    };
    assert!(link(1).is_some() && link(2).is_some());
    assert_eq!(link(3), None, "not connected");
    assert_eq!(link(0), None, "this node itself");

    // Past the close, a key that never signed missed the day.
    sim.run_until(after_final(D0 + 2), 600);
    let m = sim.node(0).status_api().network().members.unwrap();
    let wallet = ids[3].wallet.to_string();
    let k = &m.accounts.iter().find(|a| a.wallet == wallet).unwrap().machines[0];
    assert_eq!(k.today, MEMBER_MISSED);
}

/// A devnet run: one computer's daily report never reached the other
/// nodes, so its place stayed unknown on their Keys and Network pages.
/// Every other node signed first and sent its report with its vote while
/// node 0 had not built the day yet. Such a report is kept aside, as an
/// early vote is, and judged once the day is: node 0 holds every key's
/// report of the day, and shows where each runs.
#[test]
fn a_report_before_the_day_is_built_still_counts() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    // Node 0 sees the day's data three hours after the others.
    specs[0].finality_delay = 3 * 3600;
    let mut sim = Sim::new("members-early-report", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0) + 2 * 3600, 600);
    assert!(sim.record(0, D0).cycle_root.is_none(), "node 0 has not computed the day yet");
    for i in 1..4 {
        assert_eq!(sim.record(i, D0).keys[0].outcome, Outcome::Signed, "node {i} signed first");
    }
    sim.run_until(after_final(D0), 600);
    let held = sim.node(0).status_api().cycle(D0).unwrap().reports;
    for k in &keys {
        let id = node_api::hex::h32(&kid(k));
        assert!(held.iter().any(|(key, status, _)| *key == id && status == "SIGNED"), "{id}: {held:?}");
    }
    let m = sim.node(0).status_api().network().members.expect("node 0 holds today's roster");
    for (i, id) in ids.iter().enumerate().skip(1) {
        let wallet = id.wallet.to_string();
        let k = &m.accounts.iter().find(|a| a.wallet == wallet).unwrap().machines[0];
        let r = k.report.as_ref().unwrap_or_else(|| panic!("node {i}'s report: {k:?}"));
        assert_eq!(r.cycle_day, D0, "node {i}: {r:?}");
    }
}

/// A report kept aside is checked first, against the key a held grant
/// proves: one made up for another key is refused, and the key's own
/// report, which comes later, is still the one kept.
#[test]
fn a_made_up_report_before_the_day_is_built_is_refused() {
    use node_api::ports::Verdict;
    use node_api::Clock;
    use protocol::ce::TopLevel;
    use protocol::messages::{CycleReport, Message};
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[0].finality_delay = 3 * 3600;
    specs[3].finality_delay = 2 * 3600;
    let mut sim = Sim::new("members-made-up-report", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0) + 3600 + 1800, 600);
    let theirs = sim
        .published(TopicKind::Reports)
        .into_iter()
        .filter(|(i, _)| *i == 1)
        .find_map(|(_, ce)| CycleReport::decode(&ce).ok().filter(|r| r.cycle_day == D0))
        .expect("node 1's report of the day");
    let mut made_up = theirs.clone();
    made_up.key_id = kid(&keys[3]);
    let v =
        sim.node(0).inbound().validate(TopicKind::Reports, &Message::CycleReport(made_up), &peer(1), sim.clock.now());
    assert_eq!(v, Verdict::Reject, "signed by another key");
    sim.run_until(after_final(D0), 600);
    let held = sim.node(0).status_api().cycle(D0).unwrap().reports;
    assert_eq!(held.len(), 4, "{held:?}");
    let own = sim
        .published(TopicKind::Reports)
        .into_iter()
        .filter(|(i, _)| *i == 3)
        .find_map(|(_, ce)| CycleReport::decode(&ce).ok().filter(|r| r.cycle_day == D0))
        .expect("node 3's report of the day");
    let stored = sim
        .node(0)
        .inbound()
        .answer(&peer(9), &node_api::sync::SyncRequest::Objects(node_api::sync::ObjectQuery::CycleReports(D0)));
    let node_api::sync::SyncAnswer::Objects(ces) = stored else { panic!("{stored:?}") };
    assert!(ces.contains(&own.encode().unwrap()), "node 3's own report, as it signed it");
}

/// A node's network that is never served the votes or certificates of
/// `days`: it holds of them only what it held before (it was off then).
struct NotServed {
    inner: Arc<dyn Network>,
    days: std::ops::RangeInclusive<u32>,
}

impl Network for NotServed {
    fn start(&self, v: Arc<dyn InboundValidator>, s: Arc<dyn SyncServer>) -> Result<(), PortError> {
        self.inner.start(v, s)
    }
    fn publish(&self, topic: TopicKind, ce: Vec<u8>) -> Result<(), PortError> {
        self.inner.publish(topic, ce)
    }
    fn request(&self, p: &PeerRef, r: &SyncRequest, timeout: Duration) -> Result<SyncAnswer, PortError> {
        let day = match r {
            SyncRequest::Objects(ObjectQuery::Certificates(d)) | SyncRequest::Votes { cycle_day: d, .. } => Some(*d),
            _ => None,
        };
        if day.is_some_and(|d| self.days.contains(&d)) {
            return Err(PortError::Unavailable("not served".into()));
        }
        self.inner.request(p, r, timeout)
    }
    fn peers(&self) -> Vec<PeerRef> {
        self.inner.peers()
    }
    fn next_event(&self, max_wait: Duration) -> Option<NetEvent> {
        self.inner.next_event(max_wait)
    }
    fn status(&self) -> NetStatus {
        self.inner.status()
    }
    fn shutdown(&self) {
        self.inner.shutdown()
    }
}

/// rc.26 (owner, 22 Nov): a laptop that was off three days showed every
/// validator missing those days, and "Last signed" named the last day
/// before them. Node 0 is off from D0 + 2 to D0 + 4 and is never served
/// those days when it comes back: they are not known here, counted
/// neither way. The others signed every day node 0 knows, so none shows a
/// miss; the newest day it knows node 4 signed is said with the three
/// unknown days after it; and once D0 + 5's signing closes, node 4, which
/// is off that day, is not known here until node 0 holds the day's final
/// certificate, then didn't sign.
#[test]
fn a_node_that_was_off_counts_only_the_days_it_holds() {
    let (specs, ids, keys) = equal(5, 1_000);
    let mut sim = Sim::new("members-off", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 600);
    sim.kill(0);
    sim.run_until(after_final(D0 + 4), 600);
    sim.kill(4);
    // Back: no certificate of the days it was off reaches it.
    let off = D0 + 2..=D0 + 4;
    sim.specs[0].wrap_net = Some(Arc::new(move |inner: Arc<dyn Network>| {
        Arc::new(NotServed { inner, days: off.clone() }) as Arc<dyn Network>
    }));
    sim.bus.deaf.lock().unwrap().insert((0, TopicKind::Certs));
    sim.start(0);
    sim.run_until(boundary(D0 + 5) + 6 * 3600, 600);
    let key = |m: &node_api::status::MembersView, i: usize| -> MemberMachine {
        let wallet = ids[i].wallet.to_string();
        let a = m.accounts.iter().find(|a| a.wallet == wallet).unwrap_or_else(|| panic!("account {i}: {m:?}"));
        a.machines[0].clone()
    };
    let m = sim.node(0).status_api().network().members.expect("node 0 holds D0 + 5's roster");
    assert_eq!(m.cycle_day, D0 + 5);
    for i in 0..5 {
        let k = key(&m, i);
        // D0 and D0 + 1 known and signed; D0 + 2 to D0 + 4 not known here.
        assert_eq!((k.signed_7, k.known_7, k.unknown_7), (2, 2, 3), "key {i}: {k:?}");
        assert_eq!((k.signed_30, k.known_30, k.unknown_30), (2, 2, 3), "key {i}: {k:?}");
        assert_eq!(k.first_signed_day, Some(D0), "key {i}: {k:?}");
        assert!(k.first_signed_sure, "the network's first day: {k:?}");
    }
    for i in 1..4 {
        let k = key(&m, i);
        assert_eq!(k.today, MEMBER_SIGNED, "key {i}: {k:?}");
        assert_eq!((k.last_signed_day, k.unknown_after_last), (Some(D0 + 5), Some(0)), "key {i}: {k:?}");
    }
    // Node 4 signed D0 + 2 to D0 + 4, which node 0 doesn't know: its last
    // signed day here is D0 + 1, with three days after it not known.
    let k = key(&m, 4);
    assert_eq!(k.today, MEMBER_NOT_YET);
    assert_eq!((k.last_signed_day, k.unknown_after_last), (Some(D0 + 1), Some(3)), "{k:?}");

    // Signing closed; node 0 holds no final certificate of the day yet.
    sim.run_until(boundary(D0 + 5) + 19 * 3600 + 600, 300);
    let m = sim.node(0).status_api().network().members.unwrap();
    assert_eq!(m.cycle_day, D0 + 5);
    assert_eq!(key(&m, 4).today, MEMBER_NOT_KNOWN, "not \"didn't sign\" before the final certificate");
    assert!((1..4).all(|i| key(&m, i).today == MEMBER_SIGNED), "{m:?}");
    // The final certificate lacks node 4's key: it didn't sign.
    sim.run_until(after_final(D0 + 5) + 600, 300);
    let m = sim.node(0).status_api().network().members.unwrap();
    let k = key(&m, 4);
    assert_eq!(k.today, MEMBER_MISSED, "{k:?}");
    assert_eq!((k.signed_7, k.known_7, k.unknown_7), (2, 2, 3), "{k:?}");
}

/// rc.26 (judge): FINAL is the final time's stamp, not agreement. Node 0
/// is cut off from the others all of D0 + 1: at the final time it holds
/// its own vote alone and stamps that one-signer certificate FINAL. It
/// says nobody missed the day, records nothing of who signed it, and,
/// once the others are back, asks them for the day's final certificate:
/// theirs, above two thirds, is then the day's record.
#[test]
fn a_final_certificate_made_alone_counts_nobody_as_missing() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("members-alone", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    sim.bus.set_links(&[0], &[1, 2, 3], false);
    sim.run_until(after_final(D0 + 1) + 600, 300);
    let key = |m: &node_api::status::MembersView, i: usize| -> MemberMachine {
        let wallet = ids[i].wallet.to_string();
        let a = m.accounts.iter().find(|a| a.wallet == wallet).unwrap_or_else(|| panic!("account {i}: {m:?}"));
        a.machines[0].clone()
    };
    let rec = sim.record(0, D0 + 1).certificate.expect("node 0's own certificate");
    assert!(rec.flags.iter().any(|f| f == "FINAL") && rec.signed_keys == 1 && rec.level != "STRONG", "{rec:?}");
    let m = sim.node(0).status_api().network().members.expect("node 0 holds D0 + 1's roster");
    assert_eq!(m.cycle_day, D0 + 1);
    for i in 1..4 {
        assert_eq!(key(&m, i).today, MEMBER_NOT_KNOWN, "key {i}: never \"didn't sign\" on a certificate made alone");
    }
    assert_eq!(key(&m, 0).today, MEMBER_SIGNED, "its own vote");
    // The others are back: node 0 asks them for the day it holds no STRONG
    // final certificate of (once an hour), and takes theirs as the record.
    sim.bus.set_links(&[0], &[1, 2, 3], true);
    sim.run_until(after_final(D0 + 1) + 2 * 3600, 300);
    let m = sim.node(0).status_api().network().members.unwrap();
    assert_eq!(m.cycle_day, D0 + 1);
    for i in 1..4 {
        assert_eq!(key(&m, i).today, MEMBER_SIGNED, "key {i}: on the network's final certificate");
    }
    // The next day counts D0 + 1 as known: the others signed it.
    sim.run_until(boundary(D0 + 2) + 6 * 3600, 600);
    let m = sim.node(0).status_api().network().members.unwrap();
    assert_eq!(m.cycle_day, D0 + 2);
    for i in 1..4 {
        let k = key(&m, i);
        assert_eq!((k.signed_7, k.known_7, k.unknown_7), (2, 2, 0), "key {i}: {k:?}");
    }
}

/// A node's network whose peers named releases in identify, as
/// `Network::peer_releases` gives them; a test changes them as it goes.
struct Named {
    inner: Arc<dyn Network>,
    releases: Arc<std::sync::Mutex<Vec<(PeerRef, String)>>>,
}

impl Network for Named {
    fn start(&self, v: Arc<dyn InboundValidator>, s: Arc<dyn SyncServer>) -> Result<(), PortError> {
        self.inner.start(v, s)
    }
    fn publish(&self, topic: TopicKind, ce: Vec<u8>) -> Result<(), PortError> {
        self.inner.publish(topic, ce)
    }
    fn request(&self, p: &PeerRef, r: &SyncRequest, timeout: Duration) -> Result<SyncAnswer, PortError> {
        self.inner.request(p, r, timeout)
    }
    fn peers(&self) -> Vec<PeerRef> {
        self.inner.peers()
    }
    fn next_event(&self, max_wait: Duration) -> Option<NetEvent> {
        self.inner.next_event(max_wait)
    }
    fn status(&self) -> NetStatus {
        self.inner.status()
    }
    fn shutdown(&self) {
        self.inner.shutdown()
    }
    fn peer_releases(&self) -> Vec<(PeerRef, String)> {
        self.releases.lock().unwrap().clone()
    }
}

/// 0.31.2: each connection shows the release its peer named in identify,
/// beside the keys it runs, so a watcher can weigh releases by the keys'
/// weights on the roster: peer 1 named one, peer 2 a string this build
/// can't read ("unknown"), peer 3 an odd one, which the API shows as
/// "unknown" too; peer 4 hasn't identified, and its connection has no
/// release at all. The other fields are as before. A round that reads
/// nothing keeps each release; one that reads another replaces it.
#[test]
fn each_connection_shows_the_release_its_peer_named() {
    use node_api::status::AGENT_RELEASE_UNKNOWN;
    let (mut specs, ids, keys) = equal(5, 1_000);
    let releases = Arc::new(std::sync::Mutex::new(vec![
        (peer(1), "0.31.2".to_string()),
        (peer(2), AGENT_RELEASE_UNKNOWN.to_string()),
        (peer(3), "0.31.2\u{7}<b>".to_string()),
        // Not connected: never shown.
        (peer(9), "0.31.2".to_string()),
    ]));
    let named = releases.clone();
    specs[0].wrap_net = Some(Arc::new(move |inner: Arc<dyn Network>| {
        Arc::new(Named { inner, releases: named.clone() }) as Arc<dyn Network>
    }));
    let mut sim = Sim::new("members-releases", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 600);
    sim.node(0).refresh_peers();
    sim.step();
    let v = sim.node(0).status_api().network();
    assert_eq!(v.connections.len(), 4, "{:?}", v.connections);
    let conn = |i: usize| v.connections.iter().find(|c| c.peer_id == peer(i).0).unwrap().clone();
    for (i, key) in keys.iter().enumerate().skip(1) {
        let c = conn(i);
        assert_eq!(c.role, PEER_VALIDATOR, "{c:?}");
        assert_eq!(c.keys, [node_api::hex::h32(&kid(key))], "{c:?}");
        assert_eq!(c.accounts.len(), 1, "{c:?}");
    }
    assert_eq!(conn(1).agent_release.as_deref(), Some("0.31.2"));
    assert_eq!(conn(2).agent_release.as_deref(), Some(AGENT_RELEASE_UNKNOWN));
    assert_eq!(conn(3).agent_release.as_deref(), Some(AGENT_RELEASE_UNKNOWN), "never the odd string");
    assert_eq!(conn(4).agent_release, None);
    let json = serde_json::to_value(conn(4)).unwrap();
    assert!(json.get("agent_release").is_none(), "absent while not known: {json}");
    assert_eq!(serde_json::to_value(conn(1)).unwrap()["agent_release"], "0.31.2");

    // What a watcher works out: the weight of the keys on a release, from
    // the connections' keys and the roster's weights (the same keyIds).
    let m = v.members.clone().expect("node 0 holds today's roster");
    let on: Vec<&str> = v
        .connections
        .iter()
        .filter(|c| c.agent_release.as_deref() == Some("0.31.2"))
        .flat_map(|c| c.keys.iter().map(String::as_str))
        .collect();
    let machines: Vec<&MemberMachine> = m.accounts.iter().flat_map(|a| &a.machines).collect();
    let weight_on: u64 = machines.iter().filter(|k| on.contains(&k.key_id.as_str())).map(|k| k.weight).sum();
    let key1 = node_api::hex::h32(&kid(&keys[1]));
    assert_eq!(weight_on, machines.iter().find(|k| k.key_id == key1).unwrap().weight);
    assert!(weight_on > 0 && weight_on < m.w, "{weight_on} of {}", m.w);

    // A round whose read of the releases came back empty keeps the last
    // one of each peer still connected.
    releases.lock().unwrap().clear();
    sim.node(0).refresh_peers();
    sim.step();
    assert_eq!(sim.node(0).status_api().network().connections, v.connections);

    // A later read replaces it: peer 1 now names another release (as
    // after an update and a reconnect between two rounds); the others
    // keep theirs.
    *releases.lock().unwrap() = vec![(peer(1), "0.31.3".to_string())];
    sim.node(0).refresh_peers();
    sim.step();
    let later = sim.node(0).status_api().network();
    let rel = |i: usize| later.connections.iter().find(|c| c.peer_id == peer(i).0).unwrap().agent_release.clone();
    assert_eq!(rel(1).as_deref(), Some("0.31.3"), "the new release, not the first");
    assert_eq!(rel(2).as_deref(), Some(AGENT_RELEASE_UNKNOWN));
    assert_eq!(rel(4), None);
}
