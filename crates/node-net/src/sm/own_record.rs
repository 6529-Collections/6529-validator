//! A host's own peer record as a machine (the peer-to-peer release, step
//! 2): when it makes a new record, what the record says, and which record
//! is handed out.
//!
//! A host that takes connections (a home's onion host, a rack, a relay)
//! keeps one signed record of itself ([`crate::records`]). The record
//! follows what the host can say of itself, looked at every [`LOOK_EVERY`]
//! and at once when its onion service's reach changes:
//!
//! - Its addresses: the onion address while the service is up (a passed
//!   self-test and no trouble), and a relay's one public address.
//! - With an address, it is `open`, or `full` at the inbound cap.
//! - With none (the service in trouble or closed, at home), a record it
//!   made before is superseded by an `unreachable` one at that look, with
//!   the last addresses. With none and no record yet, there is nothing to
//!   say.
//! - The same record is made again an hour before it expires.
//!
//! The record handed out ([`given`]) is the last one saved, in whatever
//! state, so an `unreachable` or `full` record replaces the `open` copy its
//! holders have. It is handed out only while the latest look asks for that
//! very record: a look that asks for another (the service went down, say)
//! stops it at once, before the new record is signed and whether or not
//! that works. Nothing is handed out after a restart until the first look.
//!
//! Each new record takes the next sequence number: one above the last, or
//! the time rounded down to 10 minutes if that is higher. The shell keeps
//! the last on disk before the record goes out, and each start of the host
//! begins from it ([`Event::Restarted`]), so the numbers rise across
//! restarts. A record's expiry is the time plus 5 hours 50 minutes, rounded
//! down to 10 minutes: no record says the time to better than 10 minutes,
//! and a receiver whose clock is 10 minutes behind still takes it.
//!
//! `now` is protocol time in seconds.

use crate::records::RecordState;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// The version of this machine in the transition log and the vectors.
pub const VERSION: u32 = 1;

/// How often the shell looks ([`Event::Look`]).
pub const LOOK_EVERY: Duration = Duration::from_secs(30);

/// The machine's settings, in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// The grid of a record's times: 600.
    pub grid: u64,
    /// How far ahead a record may expire: 6 hours.
    pub lifetime: u64,
    /// How much sooner than `lifetime` a record is made to expire: 10
    /// minutes, the clock difference a receiver may have.
    pub allowance: u64,
    /// How long before it expires a record is made again: an hour.
    pub renew_before: u64,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg {
            grid: crate::records::GRID,
            lifetime: crate::records::MAX_AHEAD,
            allowance: crate::records::GRID,
            renew_before: 3600,
        }
    }
}

/// Whether the host's onion service may be given out, from its watcher
/// (`network::OnionReach`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reach {
    /// No onion service was launched in this run, or none runs here.
    Unknown,
    /// Up, at this address.
    Up {
        /// The onion address, with its port.
        addr: String,
    },
    /// Down: in trouble, starting, relaunching, or closed.
    Down,
}

/// What the shell sees.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Look {
    /// The onion service's reach.
    pub reach: Reach,
    /// A relay's public address; never at home.
    pub public: Option<String>,
    /// Inbound connections now.
    pub inbound: u32,
    /// The inbound cap.
    pub cap: u32,
}

/// A record as the machine made it; the shell signs it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Made {
    /// What it says.
    pub state: RecordState,
    /// Its addresses, one or two.
    pub addrs: Vec<String>,
    /// Its sequence number.
    pub seq: u64,
    /// When it expires, a multiple of the grid.
    pub expires: u64,
}

/// What a look asks the record to say.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wanted {
    /// Its state.
    pub state: RecordState,
    /// Its addresses.
    pub addrs: Vec<String>,
}

/// The machine's state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnRecord {
    /// The highest sequence number used: the one on disk at the host's
    /// start, then each record's, whether its save worked or not.
    pub last_seq: u64,
    /// The record made and saved last, if any since the host's identity
    /// was taken.
    pub current: Option<Made>,
    /// A record asked to be signed ([`Effect::Sign`]), until
    /// [`Event::Saved`].
    pub signing: Option<Made>,
    /// What the latest look asked for; none before the first look of a
    /// start, or when a look had nothing to say.
    pub wanted: Option<Wanted>,
}

/// What happens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// A look.
    Look(Look),
    /// The shell kept the sequence number on disk and signed the record
    /// ([`Effect::Sign`]): `ok`, or it could not.
    Saved {
        /// Whether the record was saved and signed.
        ok: bool,
    },
    /// The host started (again). `last_seq` is the number on disk (or the
    /// number to go on from when the file can't be read); `same_identity`
    /// when the host signs with the identity the current record was
    /// signed with. A record being signed is dropped: the shell never
    /// reports its save.
    Restarted {
        /// The number to go on from.
        last_seq: u64,
        /// The host's identity is the one before.
        same_identity: bool,
    },
}

/// What the shell does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Keep the record's sequence number on disk, then sign it, then send
    /// [`Event::Saved`].
    Sign(Made),
    /// An event this state has no row for: the state is unchanged, and the
    /// shell reports it ([`node_api::sm::illegal`]).
    Illegal {
        /// The state, by name.
        from: String,
        /// The event, by name.
        event: String,
    },
}

/// The state's name, for the log.
pub fn state_name(s: &OwnRecord) -> &'static str {
    if s.signing.is_some() {
        "Signing"
    } else {
        "Idle"
    }
}

fn event_name(e: &Event) -> &'static str {
    match e {
        Event::Look(_) => "Look",
        Event::Saved { ok: true } => "Saved",
        Event::Saved { ok: false } => "SaveFailed",
        Event::Restarted { .. } => "Restarted",
    }
}

/// The record `look` asks for, given `current`: its state and addresses.
fn wanted(look: &Look, current: Option<&Made>) -> Option<Wanted> {
    let mut addrs = Vec::new();
    if let Reach::Up { addr } = &look.reach {
        addrs.push(addr.clone());
    }
    addrs.extend(look.public.iter().cloned());
    if !addrs.is_empty() {
        let state = if look.inbound >= look.cap { RecordState::Full } else { RecordState::Open };
        return Some(Wanted { state, addrs });
    }
    // No address to give: a record made before is withdrawn.
    current.map(|c| Wanted { state: RecordState::Unreachable, addrs: c.addrs.clone() })
}

/// Whether `w` asks for `m`'s state and addresses.
fn asks_for(w: &Wanted, m: &Made) -> bool {
    w.state == m.state && w.addrs == m.addrs
}

/// The next record: `w` made at `now`.
fn make(cfg: &Cfg, last_seq: u64, w: Wanted, now: u64) -> Made {
    let floor = now - now % cfg.grid;
    let seq = last_seq.saturating_add(1).max(floor);
    let ahead = now.saturating_add(cfg.lifetime.saturating_sub(cfg.allowance));
    Made { state: w.state, addrs: w.addrs, seq, expires: ahead - ahead % cfg.grid }
}

/// One step of the machine: `event` at `now` (protocol seconds).
pub fn step(cfg: &Cfg, s: OwnRecord, event: Event, now: u64) -> (OwnRecord, Vec<Effect>) {
    match (&s.signing, event) {
        // A start: what was being signed is gone, and nothing is handed out
        // until the first look. A new identity starts with no record.
        // The number of a record being signed is burned: it may be on disk.
        (_, Event::Restarted { last_seq, same_identity }) => {
            let burned = s.signing.as_ref().map_or(0, |m| m.seq);
            let current = if same_identity { s.current } else { None };
            let last_seq = s.last_seq.max(last_seq).max(burned);
            (OwnRecord { last_seq, current, signing: None, wanted: None }, vec![])
        }
        (None, Event::Look(look)) => {
            let w = wanted(&look, s.current.as_ref());
            let s = OwnRecord { wanted: w.clone(), ..s };
            let Some(w) = w else { return (s, vec![]) };
            let due = match &s.current {
                None => true,
                Some(c) if !asks_for(&w, c) => true,
                // The same record, made again before it expires.
                Some(c) => now.saturating_add(cfg.renew_before) >= c.expires,
            };
            if !due {
                return (s, vec![]);
            }
            let m = make(cfg, s.last_seq, w, now);
            (OwnRecord { signing: Some(m.clone()), ..s }, vec![Effect::Sign(m)])
        }
        // A look while a record is being signed asks for nothing new yet,
        // but what it wants still decides what is handed out.
        (Some(_), Event::Look(look)) => {
            let w = wanted(&look, s.current.as_ref());
            (OwnRecord { wanted: w, ..s }, vec![])
        }
        (Some(m), Event::Saved { ok: true }) => {
            let m = m.clone();
            (OwnRecord { last_seq: s.last_seq.max(m.seq), current: Some(m), signing: None, ..s }, vec![])
        }
        // Not kept on disk, or not signed: the last record stays, handed
        // out only if the latest look still asks for it, and the next takes
        // a number above this one's, which may be on disk.
        (Some(m), Event::Saved { ok: false }) => {
            let seq = m.seq;
            (OwnRecord { last_seq: s.last_seq.max(seq), signing: None, ..s }, vec![])
        }
        (None, e @ Event::Saved { .. }) => {
            let fx = vec![Effect::Illegal { from: state_name(&s).to_string(), event: event_name(&e).to_string() }];
            (s, fx)
        }
    }
}

/// The record handed out: the current one, in whatever state, while the
/// latest look asks for it.
pub fn given(s: &OwnRecord) -> Option<&Made> {
    let w = s.wanted.as_ref()?;
    s.current.as_ref().filter(|c| asks_for(w, c))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONION: &str = "/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid:6529";
    const PUBLIC: &str = "/ip4/198.51.100.7/tcp/4001";
    /// A protocol time on the grid.
    const T: u64 = 1_794_000_000;

    fn look(reach: Reach, inbound: u32) -> Event {
        Event::Look(Look { reach, public: None, inbound, cap: 40 })
    }

    fn up() -> Reach {
        Reach::Up { addr: ONION.into() }
    }

    fn open(addrs: &[&str]) -> Wanted {
        Wanted { state: RecordState::Open, addrs: addrs.iter().map(|a| a.to_string()).collect() }
    }

    /// Steps `events`, answering each `Sign` with `Saved { ok: true }` as
    /// the shell does; the records made, in order.
    fn run(mut s: OwnRecord, events: &[(Event, u64)]) -> (OwnRecord, Vec<Made>) {
        let cfg = Cfg::default();
        let mut made = Vec::new();
        for (e, now) in events {
            let (next, fx) = step(&cfg, s, e.clone(), *now);
            s = next;
            for f in fx {
                if let Effect::Sign(m) = f {
                    made.push(m);
                    s = step(&cfg, s, Event::Saved { ok: true }, *now).0;
                }
            }
        }
        (s, made)
    }

    /// Up gives an `open` record, the inbound cap a `full` one; each is
    /// handed out in turn.
    #[test]
    fn up_gives_an_open_record_and_the_cap_a_full_one() {
        let (s, made) = run(OwnRecord::default(), &[(look(up(), 3), T + 7)]);
        assert_eq!(made.len(), 1);
        assert_eq!(made[0].state, RecordState::Open);
        assert_eq!(made[0].addrs, vec![ONION.to_string()]);
        assert_eq!(given(&s), Some(&made[0]));
        let (s, made) = run(s, &[(look(up(), 40), T + 37)]);
        assert_eq!(made[0].state, RecordState::Full);
        assert_eq!(given(&s), Some(&made[0]), "a full record goes out, so it replaces the open one");
        let (s, made) = run(s, &[(look(up(), 39), T + 67)]);
        assert_eq!(made[0].state, RecordState::Open);
        assert_eq!(given(&s), Some(&made[0]));
    }

    /// The design's rule: on trouble, a superseding `unreachable` record,
    /// at the very look that sees it, with the address it withdraws and the
    /// next sequence number. The open record stops at that look, before
    /// the new one is signed; the new one is then handed out, so holders of
    /// the open one replace it.
    #[test]
    fn down_gives_an_unreachable_record_within_one_look() {
        let (s, first) = run(OwnRecord::default(), &[(look(up(), 0), T)]);
        let (at_look, fx) = step(&Cfg::default(), s.clone(), look(Reach::Down, 0), T + 30);
        let Some(Effect::Sign(m)) = fx.first() else { panic!("no record at the look: {fx:?}") };
        assert_eq!(m.state, RecordState::Unreachable);
        assert_eq!(m.addrs, first[0].addrs);
        assert_eq!(m.seq, first[0].seq + 1);
        assert_eq!(given(&at_look), None, "the open record stops at the look");
        let s = step(&Cfg::default(), at_look, Event::Saved { ok: true }, T + 30).0;
        assert_eq!(given(&s).map(|g| (g.state, g.seq)), Some((RecordState::Unreachable, first[0].seq + 1)));
        // It stays unreachable while down, and is open again when up.
        let (s, more) = run(s, &[(look(Reach::Down, 0), T + 60), (look(Reach::Unknown, 0), T + 90)]);
        assert!(more.is_empty());
        assert_eq!(given(&s).map(|g| g.state), Some(RecordState::Unreachable));
        let (_, back) = run(s, &[(look(up(), 0), T + 120)]);
        assert_eq!(back[0].state, RecordState::Open);
        // With no record yet, down says nothing.
        let (s, none) = run(OwnRecord::default(), &[(look(Reach::Down, 0), T), (look(Reach::Unknown, 0), T + 30)]);
        assert!(none.is_empty() && s.current.is_none() && given(&s).is_none());
    }

    /// The withdrawal never waits on the disk: down, then a save that
    /// fails, again and again, and the open record is not handed out.
    #[test]
    fn a_failed_save_never_keeps_a_withdrawn_record_out() {
        let cfg = Cfg::default();
        let (mut s, first) = run(OwnRecord::default(), &[(look(up(), 0), T)]);
        for i in 1..=10 {
            s = step(&cfg, s, look(Reach::Down, 0), T + 30 * i).0;
            assert!(s.signing.is_some());
            s = step(&cfg, s, Event::Saved { ok: false }, T + 30 * i + 1).0;
            assert_eq!(s.current.as_ref(), Some(&first[0]), "the open record is still the last saved");
            assert_eq!(given(&s), None, "but it is not handed out");
        }
        // A look while signing that asks for another record stops the one
        // given; the record being signed is given only if the latest look
        // still asks for it.
        let (s, _) = run(OwnRecord::default(), &[(look(up(), 0), T)]);
        let (s, _) = step(&cfg, s, look(up(), 40), T + 1);
        let (s, _) = step(&cfg, s, look(Reach::Down, 0), T + 2);
        assert_eq!(given(&s), None);
        let (s, _) = step(&cfg, s, Event::Saved { ok: true }, T + 3);
        assert_eq!(s.current.as_ref().map(|c| c.state), Some(RecordState::Full));
        assert_eq!(given(&s), None, "the latest look asked for unreachable");
    }

    /// A start: the record being signed is dropped and nothing goes out
    /// until the first look; the numbers go on from the disk or what was
    /// used, whichever is higher; a new identity starts with no record.
    #[test]
    fn a_restart_drops_the_signing_and_gives_nothing_until_the_first_look() {
        let cfg = Cfg::default();
        let (s, first) = run(OwnRecord::default(), &[(look(up(), 0), T)]);
        let (signing, _) = step(&cfg, s, look(up(), 40), T + 1);
        let (s, fx) = step(&cfg, signing.clone(), Event::Restarted { last_seq: 3, same_identity: true }, T + 2);
        assert!(fx.is_empty());
        assert_eq!(s.signing, None);
        assert_eq!(s.current.as_ref(), Some(&first[0]));
        assert_eq!(given(&s), None, "nothing before the first look");
        assert_eq!(s.last_seq, first[0].seq + 1, "the number being signed is burned");
        let (s, more) = run(s, &[(look(up(), 0), T + 3)]);
        assert!(more.is_empty(), "the same record still stands");
        assert_eq!(given(&s), Some(&first[0]));
        // A start while the record is given: not given until the next look.
        let (s, _) = step(&cfg, s, Event::Restarted { last_seq: 0, same_identity: true }, T + 3);
        assert_eq!(given(&s), None);
        let (s, _) = run(s, &[(look(up(), 0), T + 3)]);
        assert_eq!(given(&s), Some(&first[0]));
        // From disk, higher.
        let (s, _) = step(&cfg, s, Event::Restarted { last_seq: T + 50, same_identity: true }, T + 4);
        assert_eq!(s.last_seq, T + 50);
        // Another identity: no record, and the next look makes one.
        let (s, _) = step(&cfg, s, Event::Restarted { last_seq: 0, same_identity: false }, T + 5);
        assert!(s.current.is_none() && given(&s).is_none());
        let (_, made) = run(s, &[(look(up(), 0), T + 6)]);
        assert_eq!(made[0].seq, T + 51);
    }

    /// No record says the time to better than 10 minutes: two records a
    /// second apart in one 10-minute window differ in `seq` by exactly one
    /// and expire together, on the grid, and nothing else in them moves
    /// with the clock; a record of the next window takes the time's floor.
    #[test]
    fn a_record_carries_no_time_finer_than_ten_minutes() {
        let cfg = Cfg::default();
        for start in [T, T + 1, T + 300, T + 598] {
            let a = make(&cfg, 0, open(&[ONION]), start);
            let b = make(&cfg, a.seq, open(&[ONION]), start + 1);
            assert_eq!(b.seq, a.seq + 1, "{start}");
            assert_eq!(a.expires, b.expires, "{start}");
            assert_eq!(a.expires % 600, 0);
            assert_eq!(a.seq % 600, 0, "the first of a window is the time's floor");
            assert!(a.expires <= start + 6 * 3600 && a.expires > start + 5 * 3600 + 30 * 60);
        }
        // Within a window only `seq`'s count moves.
        let base = make(&cfg, 0, open(&[ONION]), T);
        for t in T..T + 600 {
            let m = make(&cfg, 0, open(&[ONION]), t);
            assert_eq!(m, base, "{t}");
        }
        let next = make(&cfg, base.seq + 3, open(&[ONION]), T + 600);
        assert_eq!((next.seq, next.expires), (T + 600, base.expires + 600));
    }

    #[test]
    fn the_same_record_is_made_again_an_hour_before_it_expires() {
        let (s, made) = run(OwnRecord::default(), &[(look(up(), 0), T)]);
        let expires = made[0].expires;
        let (s, again) = run(s, &[(look(up(), 0), expires - 3601)]);
        assert!(again.is_empty());
        let (s, again) = run(s, &[(look(up(), 0), expires - 3600)]);
        assert_eq!(again.len(), 1);
        assert!(again[0].seq > made[0].seq && again[0].expires > expires);
        assert_eq!(s.current.as_ref(), Some(&again[0]));
        assert_eq!(given(&s), Some(&again[0]));
    }

    #[test]
    fn a_relays_record_has_its_public_address_and_drops_the_onion_when_down() {
        let relay = |reach| Event::Look(Look { reach, public: Some(PUBLIC.into()), inbound: 0, cap: 64 });
        let (s, made) = run(OwnRecord::default(), &[(relay(up()), T)]);
        assert_eq!(made[0].addrs, vec![ONION.to_string(), PUBLIC.to_string()]);
        let (s, made) = run(s, &[(relay(Reach::Down), T + 30)]);
        assert_eq!((made[0].state, made[0].addrs.clone()), (RecordState::Open, vec![PUBLIC.to_string()]));
        let (_, made) = run(s, &[(relay(Reach::Unknown), T + 60)]);
        assert!(made.is_empty());
    }

    #[test]
    fn a_failed_save_keeps_the_last_record_and_burns_its_number() {
        let cfg = Cfg::default();
        let (s, made) = run(OwnRecord::default(), &[(look(up(), 0), T)]);
        let (s, fx) = step(&cfg, s, look(up(), 40), T + 1);
        assert!(matches!(&fx[..], [Effect::Sign(m)] if m.seq == made[0].seq + 1));
        // A look while it signs makes no record.
        let (s, fx) = step(&cfg, s, look(up(), 40), T + 2);
        assert!(fx.is_empty());
        let (s, _) = step(&cfg, s, Event::Saved { ok: false }, T + 3);
        assert_eq!(s.current.as_ref(), Some(&made[0]));
        assert_eq!(s.last_seq, made[0].seq + 1);
        let (_, fx) = step(&cfg, s, look(up(), 40), T + 4);
        assert!(matches!(&fx[..], [Effect::Sign(m)] if m.seq == made[0].seq + 2));
    }

    #[test]
    fn a_save_out_of_turn_is_illegal_and_changes_nothing() {
        let s = OwnRecord { last_seq: 5, ..OwnRecord::default() };
        for ok in [true, false] {
            let (after, fx) = step(&Cfg::default(), s.clone(), Event::Saved { ok }, T);
            assert_eq!(after, s);
            assert!(matches!(&fx[..], [Effect::Illegal { .. }]), "{fx:?}");
        }
    }

    /// Any order of looks, saves and restarts: every record takes a number
    /// above every number used since the last start and above every record
    /// that went out (a start goes on from the disk); every expiry is on
    /// the grid, at most 6 hours ahead and more than an hour ahead; the
    /// record handed out is always the one the latest look asked for, so
    /// after a look with no address no `open` or `full` record goes out,
    /// saved or not; an illegal event changes nothing.
    #[test]
    fn property_numbers_rise_times_stay_on_the_grid_and_down_withdraws() {
        let cfg = Cfg::default();
        let mut seed = 0x6529_0002_u64;
        let mut next = || {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            seed >> 33
        };
        for _ in 0..200 {
            let mut s = OwnRecord::default();
            let mut disk = 0u64;
            // The highest number used since the last start, and of a record
            // that went out in any run.
            let mut used = 0u64;
            let mut out = 0u64;
            let mut now = T + next() % 600;
            // Whether the latest look had no address.
            let mut no_addr = false;
            for _ in 0..300 {
                now += next() % 900;
                let e = match next() % 9 {
                    0..=4 => {
                        let reach = match next() % 3 {
                            0 => Reach::Unknown,
                            1 => Reach::Down,
                            _ => up(),
                        };
                        let public = (next() % 4 == 0).then(|| PUBLIC.to_string());
                        Event::Look(Look { reach, public, inbound: (next() % 5) as u32, cap: 3 })
                    }
                    5..=7 => Event::Saved { ok: next() % 4 != 0 },
                    _ => Event::Restarted { last_seq: disk, same_identity: next() % 3 != 0 },
                };
                let before = s.clone();
                let (after, fx) = step(&cfg, s, e.clone(), now);
                if let Event::Restarted { .. } = e {
                    used = 0;
                    assert!(given(&after).is_none() && after.signing.is_none());
                }
                for f in &fx {
                    match f {
                        Effect::Sign(m) => {
                            assert!(m.seq > used && m.seq > out, "{m:?} after {used}, {out} out");
                            used = m.seq;
                            assert_eq!(m.expires % 600, 0);
                            assert!(m.expires <= now + 6 * 3600 && m.expires > now + 3600, "{m:?} at {now}");
                            assert!(!m.addrs.is_empty() && m.addrs.len() <= 2);
                        }
                        Effect::Illegal { .. } => assert_eq!(after, before),
                    }
                }
                // The shell keeps the number on disk before it reports a
                // save that worked; a failed one may or may not have.
                if let (Some(m), Event::Saved { ok }) = (&before.signing, &e) {
                    if *ok || next() % 2 == 0 {
                        disk = disk.max(m.seq);
                    }
                    if *ok {
                        out = out.max(m.seq);
                    }
                }
                if let Event::Look(l) = &e {
                    no_addr = !matches!(l.reach, Reach::Up { .. }) && l.public.is_none();
                }
                if let Some(g) = given(&after) {
                    assert_eq!(after.wanted.as_ref().map(|w| (w.state, &w.addrs)), Some((g.state, &g.addrs)));
                    if no_addr {
                        assert_eq!(g.state, RecordState::Unreachable, "{before:?} {e:?}");
                    }
                }
                s = after;
            }
        }
    }
}
