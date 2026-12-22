//! N processes on one machine create a champion key together and sign with
//! it, through a message hub on the loopback address.
//!
//! ```text
//! cargo run -p champion-keys --example n_process -- [processes] [seats] [threshold]
//! ```
//!
//! Defaults: 4 processes, 16 seats, and two thirds plus one of the seats as
//! the threshold. The parent starts the children and relays every frame it
//! gets from one of them to all of them; it holds no key and reads nothing.
//! Each child stands for one validator. It makes its own message key and
//! encryption key and announces them. Every child then computes the same seat
//! table from a roster of the children (equal weights) and a fixed mix,
//! runs one participant per seat it holds through key creation, and signs
//! a transaction id with the first `threshold` seats. The holder of seat 0
//! is the collector. Every child checks the signature with chain-tx's
//! keyType 2 check and prints one line.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::error::Error;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Child, Command, ExitCode, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use chain_tx::hash::{hex, keccak256, tag, B32};
use chain_tx::sig::{verify_tx_signature, Native, SignerKey};
use champion_keys::dkg::{DkgParams, Finish, SeatDkg};
use champion_keys::msgkey::{EncKey, MessageKey};
use champion_keys::seats::{self, DrawInput, RosterEntry};
use champion_keys::sign;
use champion_keys::wire::{Added, Envelope, Inbox, Kind};
use champion_keys::{Seat, Session};
use rand_core::OsRng;

type Res<T> = Result<T, Box<dyn Error>>;

/// The longest frame the hub or a child accepts.
const MAX_FRAME: usize = 1 << 20;
/// How long a child waits for the next frame.
const WAIT: Duration = Duration::from_secs(300);

/// Frame kinds: a hello (process, message key, encryption key), a signed
/// message, or a process's last frame.
const HELLO: u8 = 0;
const MESSAGE: u8 = 1;
const DONE: u8 = 2;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.split_first() {
        Some((first, rest)) if first == "--child" => child(rest),
        _ => parent(&args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("n_process: {e}");
            ExitCode::FAILURE
        }
    }
}

struct Sizes {
    processes: usize,
    seats: u16,
    threshold: u16,
}

fn sizes(args: &[String]) -> Res<Sizes> {
    let number = |i: usize| -> Res<Option<usize>> {
        match args.get(i) {
            Some(a) => Ok(Some(a.parse().map_err(|_| format!("not a number: {a}"))?)),
            None => Ok(None),
        }
    };
    let processes = number(0)?.unwrap_or(4);
    let seats = u16::try_from(number(1)?.unwrap_or(16))?;
    let threshold = match number(2)? {
        Some(t) => u16::try_from(t)?,
        None => seats::threshold_for(seats),
    };
    if processes == 0 || processes > 64 {
        return Err("from 1 to 64 processes".into());
    }
    if threshold < 2 || threshold >= seats {
        return Err("a threshold from 2 to one below the seats: a key needs more seats than its threshold".into());
    }
    Ok(Sizes { processes, seats, threshold })
}

fn read_frame(s: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too long"));
    }
    let mut frame = vec![0u8; len];
    s.read_exact(&mut frame)?;
    Ok(frame)
}

fn write_frame(s: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    let len = u32::try_from(frame.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too long"))?;
    s.write_all(&len.to_be_bytes())?;
    s.write_all(frame)
}

// The parent: start the children, relay their frames, wait for them.

fn parent(args: &[String]) -> Res<()> {
    let sizes = sizes(args)?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let exe = env::current_exe()?;
    let started = Instant::now();
    let mut children = Vec::new();
    for i in 0..sizes.processes {
        let child_args = [
            "--child".to_string(),
            i.to_string(),
            port.to_string(),
            sizes.processes.to_string(),
            sizes.seats.to_string(),
            sizes.threshold.to_string(),
        ];
        children.push(Command::new(&exe).args(&child_args).stdin(Stdio::null()).spawn()?);
    }
    let result = hub(&listener, &mut children);
    for c in &mut children {
        let _ = c.kill();
        let _ = c.wait();
    }
    result?;
    println!(
        "n_process: {} processes, {} seats, threshold {}: one key, and a signature every process checked, in {:?}",
        sizes.processes,
        sizes.seats,
        sizes.threshold,
        started.elapsed()
    );
    Ok(())
}

fn hub(listener: &TcpListener, children: &mut [Child]) -> Res<()> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut streams = Vec::new();
    while streams.len() < children.len() {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                streams.push(stream);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() > deadline {
                    return Err("the processes did not all connect within a minute".into());
                }
                for (i, c) in children.iter_mut().enumerate() {
                    if let Some(status) = c.try_wait()? {
                        return Err(format!("process {i} ended before it connected: {status}").into());
                    }
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e.into()),
        }
    }
    let writers = streams.iter().map(TcpStream::try_clone).collect::<io::Result<Vec<_>>>()?;
    let writers = Arc::new(Mutex::new(writers));
    for stream in streams {
        let writers = Arc::clone(&writers);
        thread::spawn(move || relay(stream, &writers));
    }
    let deadline = Instant::now() + Duration::from_secs(1800);
    let mut failed = Vec::new();
    for (i, c) in children.iter_mut().enumerate() {
        let status = wait(c, deadline)?;
        if !status.success() {
            failed.push(format!("process {i}: {status}"));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; ").into())
    }
}

/// Every frame from one child goes to every child, the sender included.
fn relay(mut from: TcpStream, to: &Mutex<Vec<TcpStream>>) {
    while let Ok(frame) = read_frame(&mut from) {
        let mut all = to.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        for s in all.iter_mut() {
            let _ = write_frame(s, &frame);
        }
    }
}

fn wait(c: &mut Child, deadline: Instant) -> Res<ExitStatus> {
    loop {
        if let Some(status) = c.try_wait()? {
            return Ok(status);
        }
        if Instant::now() > deadline {
            return Err("a process ran for more than 30 minutes".into());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

// A child: one validator.

struct Net {
    stream: TcpStream,
    frames: Receiver<Vec<u8>>,
    /// Each process's message key and encryption key.
    hellos: BTreeMap<usize, ([u8; 32], [u8; 32])>,
    /// Processes whose last frame came.
    done: BTreeSet<usize>,
    /// Messages that came before this child had the seat table.
    early: Vec<Vec<u8>>,
    /// Each seat's holder.
    holders: Vec<usize>,
    inbox: Option<Inbox>,
}

impl Net {
    fn send_frame(&mut self, kind: u8, body: &[u8]) -> Res<()> {
        let mut frame = Vec::with_capacity(1 + body.len());
        frame.push(kind);
        frame.extend_from_slice(body);
        write_frame(&mut self.stream, &frame)?;
        Ok(())
    }

    fn send(&mut self, e: &Envelope) -> Res<()> {
        self.send_frame(MESSAGE, &e.encode()?)
    }

    /// Reads one frame and files it.
    fn pump(&mut self) -> Res<()> {
        let frame = self.frames.recv_timeout(WAIT).map_err(|_| "no frame from the hub for five minutes")?;
        let Some((&kind, body)) = frame.split_first() else {
            return Err("an empty frame".into());
        };
        match kind {
            HELLO => {
                if body.len() != 66 {
                    return Err("a malformed hello".into());
                }
                let process = usize::from(u16::from_be_bytes([body[0], body[1]]));
                self.hellos.insert(process, (body[2..34].try_into()?, body[34..66].try_into()?));
            }
            MESSAGE => {
                if self.inbox.is_some() {
                    self.file(body)?;
                } else {
                    self.early.push(body.to_vec());
                }
            }
            DONE => {
                if body.len() != 2 {
                    return Err("a malformed last frame".into());
                }
                self.done.insert(usize::from(u16::from_be_bytes([body[0], body[1]])));
            }
            _ => return Err("an unknown frame".into()),
        }
        Ok(())
    }

    /// Checks a message's signature against its seat holder's key and adds
    /// it to the inbox.
    fn file(&mut self, bytes: &[u8]) -> Res<()> {
        let e = Envelope::decode(bytes)?;
        let holder = *self.holders.get(usize::from(e.seat)).ok_or("a message from a seat outside the table")?;
        let (key, _) = *self.hellos.get(&holder).ok_or("a message from a process that said no hello")?;
        e.verify(&key)?;
        let inbox = self.inbox.as_mut().ok_or("no inbox")?;
        if inbox.add(e) == Added::Equivocation {
            return Err(format!("seats {:?} sent two versions of one message", inbox.cheaters()).into());
        }
        Ok(())
    }

    fn set_table(&mut self, session: Session, holders: Vec<usize>) -> Res<()> {
        self.holders = holders;
        self.inbox = Some(Inbox::new(session));
        for bytes in std::mem::take(&mut self.early) {
            self.file(&bytes)?;
        }
        Ok(())
    }

    /// Waits until `n` messages of a kind are in, and returns their bodies.
    fn wait_for(&mut self, kind: Kind, n: usize) -> Res<BTreeMap<Seat, Vec<u8>>> {
        loop {
            let inbox = self.inbox.as_ref().ok_or("no inbox")?;
            if inbox.count(kind) >= n {
                return Ok(inbox.bodies(kind));
            }
            self.pump()?;
        }
    }
}

fn child(args: &[String]) -> Res<()> {
    let number = |i: usize| -> Res<usize> { Ok(args.get(i).ok_or("missing argument")?.parse()?) };
    let index = number(0)?;
    let port = u16::try_from(number(1)?)?;
    let processes = number(2)?;
    let seat_count = u16::try_from(number(3)?)?;
    let threshold = u16::try_from(number(4)?)?;

    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    let mut reader = stream.try_clone()?;
    let (sender, frames) = mpsc::channel();
    // A thread that always reads, so the hub never blocks writing to us.
    thread::spawn(move || {
        while let Ok(frame) = read_frame(&mut reader) {
            if sender.send(frame).is_err() {
                break;
            }
        }
    });
    let mut net = Net {
        stream,
        frames,
        hellos: BTreeMap::new(),
        done: BTreeSet::new(),
        early: Vec::new(),
        holders: Vec::new(),
        inbox: None,
    };
    let mut rng = OsRng;
    let message_key = MessageKey::generate(&mut rng);
    let enc_key = EncKey::generate(&mut rng);
    let mut hello = u16::try_from(index)?.to_be_bytes().to_vec();
    hello.extend_from_slice(&message_key.public());
    hello.extend_from_slice(&enc_key.public());
    net.send_frame(HELLO, &hello)?;
    while net.hellos.len() < processes {
        net.pump()?;
    }

    // The seat table: a roster of the processes by keyId, equal weights.
    let mut roster: Vec<(B32, usize)> = net.hellos.iter().map(|(p, (key, _))| (keccak256(key), *p)).collect();
    roster.sort();
    let entries: Vec<RosterEntry> =
        roster.iter().map(|(key_id, _)| RosterEntry { key_id: *key_id, weight: 1_000 }).collect();
    let session = Session {
        network_id: tag("6529.ChampionKeysExample.network"),
        champion_id: tag("6529.ChampionKeysExample.champion"),
        term: 1,
        attempt: 0,
    };
    let input = DrawInput {
        network_id: session.network_id,
        champion_id: session.champion_id,
        term: session.term,
        roster_day: 0,
        mix: tag("6529.ChampionKeysExample.mix"),
    };
    let table = seats::draw(&input, &entries, seat_count)?;
    let holders: Vec<usize> = table.iter().map(|i| roster[*i].1).collect();
    let seat_table = seats::seat_table_hash(&input, &seats::seat_keys(&entries, &table)?);
    let mine: Vec<Seat> = (0..seat_count).filter(|s| holders[usize::from(*s)] == index).collect();
    let holder_keys: BTreeMap<Seat, [u8; 32]> =
        (0..seat_count).map(|s| (s, net.hellos[&holders[usize::from(s)]].1)).collect();
    net.set_table(session, holders.clone())?;
    // Every seat takes part, at the floor key creation starts with.
    let schedule = &champion_keys::floor::SCHEDULE;
    let floor = schedule.floor_at(0, seat_count, threshold, schedule.wait_ms);
    // One process plays every seat, so no list is agreed: the zero first
    // list.
    let params = DkgParams {
        session,
        roster_day: 0,
        seat_table,
        first_list: [0; 32],
        seats: seat_count,
        participants: (0..seat_count).collect(),
        threshold,
        floor,
    };
    let all = usize::from(seat_count);

    // Key creation.
    let mut dkgs = Vec::new();
    for &s in &mine {
        let (dkg, body) = SeatDkg::start(params.clone(), s, &mut rng)?;
        net.send(&Envelope::new(session, Kind::Round1, s, body, &message_key)?)?;
        dkgs.push(dkg);
    }
    let round1 = net.wait_for(Kind::Round1, all)?;
    for dkg in &mut dkgs {
        let body = dkg.deal(&round1, &holder_keys, &mut rng)?;
        net.send(&Envelope::new(session, Kind::Round2, dkg.seat(), body, &message_key)?)?;
    }
    let round2 = net.wait_for(Kind::Round2, all)?;
    let mut shares = Vec::new();
    for dkg in &dkgs {
        match dkg.finish(&round2, &enc_key, &BTreeMap::new())? {
            Finish::Done(created) => {
                let body = created.outcome.encode();
                net.send(&Envelope::new(session, Kind::Result, dkg.seat(), body, &message_key)?)?;
                shares.push(created.share);
            }
            Finish::Complain(dealers) => return Err(format!("seat {} complains about {dealers:?}", dkg.seat()).into()),
        }
    }
    let results = net.wait_for(Kind::Result, all)?;
    let first = results.values().next().ok_or("no result")?.clone();
    if results.values().any(|r| *r != first) {
        return Err("the seats ended with different keys or transcripts".into());
    }
    let group_key: [u8; 32] = first.get(..32).ok_or("a short result")?.try_into()?;

    // Signing by the first `threshold` seats; the holder of seat 0 collects.
    let tx_id = tag("6529.ChampionKeysExample.transaction");
    let mut nonces = Vec::new();
    for share in shares.iter().filter(|s| s.seat() < threshold) {
        let (n, body) = sign::commit(share, &tx_id, &mut rng)?;
        net.send(&Envelope::new(session, Kind::Commit, share.seat(), body, &message_key)?)?;
        nonces.push(n);
    }
    let commitments = net.wait_for(Kind::Commit, usize::from(threshold))?;
    let collector = holders.first().copied() == Some(index);
    if collector {
        let signers: BTreeSet<Seat> = params.participants.iter().copied().collect();
        let package = sign::package(&tx_id, &commitments, threshold, &signers)?;
        net.send(&Envelope::new(session, Kind::Package, 0, package, &message_key)?)?;
    }
    let package = net.wait_for(Kind::Package, 1)?.remove(&0).ok_or("no package from seat 0")?;
    for n in nonces {
        let share = shares.iter().find(|s| s.seat() == n.seat()).ok_or("nonces without a share")?;
        let part = sign::sign(share, n, &package, &tx_id)?;
        net.send(&Envelope::new(session, Kind::Share, share.seat(), part, &message_key)?)?;
    }
    let parts = net.wait_for(Kind::Share, usize::from(threshold))?;
    if collector {
        let share = shares.iter().find(|s| s.seat() == 0).ok_or("the collector holds no seat 0")?;
        let sig = sign::aggregate(share.public(), &package, &parts)?;
        net.send(&Envelope::new(session, Kind::Signature, 0, sig.to_vec(), &message_key)?)?;
    }
    let sig: [u8; 64] = net.wait_for(Kind::Signature, 1)?.remove(&0).ok_or("no signature")?.as_slice().try_into()?;

    // Every process checks it as the chain does; one holding seats also
    // adds up the parts itself.
    verify_tx_signature(&Native, &tx_id, &sig, &[], SignerKey::Ed25519(&group_key))
        .map_err(|e| format!("the chain's check refuses the signature: {e:?}"))?;
    if let Some(share) = shares.first() {
        if sign::aggregate(share.public(), &package, &parts)? != sig {
            return Err("this process's sum differs from the collector's".into());
        }
    }

    // Leave only when every process has all it needs.
    net.send_frame(DONE, &u16::try_from(index)?.to_be_bytes())?;
    while net.done.len() < processes {
        net.pump()?;
    }
    println!("process {index}: seats {mine:?}, key {}, signature checked", hex(&group_key));
    Ok(())
}
